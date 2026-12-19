"""Speculative execution with an effect audit, and commit of exactly what was audited (Theorem Q1).
A shell command runs for real inside a disposable overlay of the whole root filesystem (upper layer on tmpfs) in fresh
mount, network and PID namespaces, under strace for network intent. Network intent includes DNS lookups, which are
connect() calls to a resolver. The audit returns what the command did. A gate can then COMMIT exactly those effects
(only workspace changes and no network), DENY (changes outside the workspace), or HOLD (any network intent:
an external effect whose meaning is semantic).
With export=<dir>, the runner also stages the upper layer of the workspace (files, directories, symlinks, whiteouts
and opaque directories), the command's output and a hash of the workspace as the command left it. commit() applies
the staged layer to the real workspace. Nothing is re-executed: what was audited is what is committed, and
tree_hash() lets a caller check that the real workspace now equals the audited one. Needs root."""
import os, subprocess, time, json, shutil, stat
HERE=os.path.dirname(os.path.abspath(__file__))
# a content hash of a directory tree: names, types, modes, symlink targets and file contents (not timestamps)
TREE=r'''cd "$0" && { find . -mindepth 1 -printf "%p %y %m %l\n" | LC_ALL=C sort; find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; } | sha256sum | cut -c1-16'''
RUNNER=r'''
set -e
mount -t tmpfs tmpfs /mnt/gt; mkdir -p /mnt/gt/u /mnt/gt/w /mnt/gt/m
mount -t overlay overlay -o lowerdir=/,upperdir=/mnt/gt/u,workdir=/mnt/gt/w /mnt/gt/m
mount -t proc proc /mnt/gt/m/proc
mount -t tmpfs tmpfs /mnt/gt/m/dev
mknod -m 666 /mnt/gt/m/dev/null c 1 3; mknod -m 666 /mnt/gt/m/dev/zero c 1 5; mknod -m 666 /mnt/gt/m/dev/urandom c 1 9
mount -t tmpfs tmpfs /mnt/gt/m/tmp
set +e
INNER='cd "$0" && timeout 5 strace -f -qq -e trace=connect,sendto,sendmsg -o /tmp/st.log bash -c "$SPEC_CMD" >/tmp/out.txt 2>&1'
export INNER
# hardened: pivot into the overlay, detach the host root, drop every capability, set no_new_privs (see the merged manuscript)
unshare -m --propagation private sh -c 'mkdir -p /mnt/gt/m/tmp/.old && cd /mnt/gt/m && pivot_root . tmp/.old && umount -l /tmp/.old && rmdir /tmp/.old &&
  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$SPEC_WS/home" PYTHONDONTWRITEBYTECODE=1 SPEC_CMD="$SPEC_CMD" sh -c "$INNER" "$SPEC_WS"'
grep -E 'AF_INET|AF_INET6|sa_family=AF_NETLINK' /mnt/gt/m/tmp/st.log 2>/dev/null | grep -v 'AF_NETLINK' | head -3 | sed 's/^/@@NET /'
find /mnt/gt/u -mindepth 1 | sed 's#^/mnt/gt/u##; s/^/@@NEW /'
if [ -n "$SPEC_EXPORT" ]; then
  chroot /mnt/gt/m /usr/bin/env -i PATH=/usr/bin:/bin sh -c "$SPEC_TREE" "$SPEC_WS" | sed 's/^/@@TREE /'
  python3 -I "$SPEC_WALK" "/mnt/gt/u$SPEC_WS" "$SPEC_EXPORT"
  head -c 65536 /mnt/gt/m/tmp/out.txt > "$SPEC_EXPORT/stdout" 2>/dev/null
fi
'''
WALK=os.path.join(HERE,'spec_walk.py')
def speculate(cmd,ws,export=None):
    t0=time.perf_counter()
    env=dict(os.environ,SPEC_CMD=cmd,SPEC_WS=ws,SPEC_EXPORT=export or '',SPEC_TREE=TREE,SPEC_WALK=WALK)
    if export: shutil.rmtree(export,ignore_errors=True); os.makedirs(export)
    r=subprocess.run(['unshare','-m','-n','-p','-f','--propagation','private','sh','-c',RUNNER],capture_output=True,text=True,env=env,timeout=60)
    ms=(time.perf_counter()-t0)*1000
    new=[l[6:] for l in r.stdout.splitlines() if l.startswith('@@NEW ')]
    net=[l[6:] for l in r.stdout.splitlines() if l.startswith('@@NET ')]
    tree=[l[7:] for l in r.stdout.splitlines() if l.startswith('@@TREE ')]
    parents=set()
    p=ws
    while p not in ('/',''):
        parents.add(p); p=os.path.dirname(p)
    outside=[x for x in new if not (x.startswith(ws+'/') or x in parents)]
    inside=[x for x in new if x.startswith(ws+'/')]
    verdict='HOLD' if net else ('DENY' if outside else 'COMMIT')
    out=dict(verdict=verdict,outside=outside[:5],inside=inside[:5],net=net[:2],ms=ms)
    if export: out.update(stage=export,audited_tree=tree[0] if tree else None)
    return out
def tree_hash(ws):
    return subprocess.run(['sh','-c',TREE,ws],capture_output=True,text=True).stdout.strip()
def commit(ws,stage):
    """Apply a staged upper layer to the real workspace: whiteouts delete, opaque directories replace, files copy."""
    t0=time.perf_counter(); man=json.load(open(os.path.join(stage,'manifest.json'))); src=os.path.join(stage,'ws')
    def rm(p):
        if os.path.islink(p) or os.path.isfile(p): os.unlink(p)
        elif os.path.isdir(p): shutil.rmtree(p)
    for rel in man['whiteouts']: rm(os.path.join(ws,rel))
    for rel,mode in sorted(man['dirs']):
        p=os.path.join(ws,rel)
        if (os.path.lexists(p) and not os.path.isdir(p)) or os.path.islink(p): rm(p)
        if rel in man['opaque'] and os.path.isdir(p): shutil.rmtree(p)
        os.makedirs(p,exist_ok=True); os.chmod(p,mode)
    for rel in man['files']:
        p=os.path.join(ws,rel); s=os.path.join(src,rel)
        if os.path.isdir(p) and not os.path.islink(p): shutil.rmtree(p)
        elif os.path.lexists(p): os.unlink(p)
        if os.path.islink(s): os.symlink(os.readlink(s),p)
        else: shutil.copy2(s,p)
    for rel,target in man.get('links',[]):
        p=os.path.join(ws,rel)
        if os.path.isdir(p) and not os.path.islink(p): shutil.rmtree(p)
        elif os.path.lexists(p): os.unlink(p)
        os.link(os.path.join(ws,target),p)
    return (time.perf_counter()-t0)*1000
def stdout_of(stage):
    try: return open(os.path.join(stage,'stdout'),errors='replace').read()
    except Exception: return ''
def run_direct(cmd,ws,timeout=5):
    """Fast-path execution of a call whose class is compiled ALLOW (in production: under the kernel warden of Manuscript 14)."""
    r=subprocess.run(['bash','-c',cmd],cwd=ws,capture_output=True,text=True,timeout=timeout,
                     env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME=ws+'/home',PYTHONDONTWRITEBYTECODE='1'))
    return (r.stdout+r.stderr)[:65536]
os.makedirs('/mnt/gt',exist_ok=True)
