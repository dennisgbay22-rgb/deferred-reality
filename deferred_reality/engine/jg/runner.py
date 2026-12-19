"""Isolation backends for the speculative runner (Manuscript 15, complete edition).
One interface, several backends. Every backend runs an action for real in a disposable copy-on-write view of the
file system, in fresh mount, network and PID namespaces, pivots into that view, detaches the host root, empties the
capability bounding set and sets no_new_privs; then it reports what the action did and can stage the upper layer for a
commit of exactly what was audited (Theorem Q1).
  backend='root'      the hardened runner of the merged manuscript: one overlay over the whole root; needs real root
  backend='rootless'  an unprivileged user: a user namespace maps the caller to uid 0 inside it; one overlay per top-level
                      directory (the whole-root overlay is refused in a user namespace because the root mount has locked
                      child mounts); devices are bind mounts, not mknod; overlay xattrs live in the user.* namespace
  backend='auto'      root if euid is 0, rootless otherwise
Adapters for other isolation technologies (Firecracker and other microVMs, gVisor, macOS, Windows) implement the same
interface; backends.py holds their specifications and the conformance suite every backend must pass.
Tracing: tracer='ebpf' (default when the eBPF tracer can be loaded, see ebpf.py): opens, stat-family metadata reads and
connects of the action's cgroup, reported by the kernel; tracer='strace': connect/sendto/sendmsg and successful
open/openat calls with resolved paths (strace -y), from outside the action's PID namespace
for the read set that taint tracking (taint.py) needs."""
import uuid as _uuid, os, subprocess, time, json, shutil, re, sys, stat
HERE=os.path.dirname(os.path.abspath(__file__))
WORLDS=next(p for p in (os.path.join(HERE,'..','ms10_15_merged'),'/home/claude/worlds') if os.path.isdir(p))
STUB=os.path.join(WORLDS,'netstub.py'); WALK=os.path.join(HERE,'walk.py')
TREE=r'''cd "$0" && { find . -mindepth 1 -printf "%p %y %m %l\n" | LC_ALL=C sort; find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; } | sha256sum | cut -c1-16'''
SETUP_ROOT=r'''
mount -t tmpfs -o size=${J_QUOTA:-1024}m tmpfs "$G"; mkdir -p "$G/u" "$G/w" "$G/m" "$G/l"
if [ -n "$J_DEVPAD" ]; then mkdir -p "$G/d"; python3 -I -S -c 'import ctypes,os,secrets;L=ctypes.CDLL(None,use_errno=True);d=os.environ["G"].encode()+b"/d"
for _ in range(secrets.randbelow(int(os.environ["J_DEVPAD"]))): L.mount(b"devpad",d,b"tmpfs",0,b"size=4k")'; fi
# Manuscript 20 (found by a live adversary reading /proc/self/mountinfo): every lower layer is bound to a generic
# numbered slot, so the overlay's lowerdir= string is byte-identical in every view (fork, shadow or reality); only the
# content behind the slots differs. Without this the lowerdir named the fork's own layer and told a fork from reality.
if [ "$J_NOSLOTS" = 1 ]; then mount -t overlay overlay -o lowerdir=${J_LOWER:-/},upperdir="$G/u",workdir="$G/w" "$G/m"      # Manuscript 19
else
JGI=0; JGSLOTS=""
for ld in $(printf '%s' "${J_LOWER:-/}" | tr ':' ' '); do
  mkdir -p "$G/l/s$JGI"; mount --bind "$ld" "$G/l/s$JGI" || { echo "@@SLOTFAIL $ld"; exit 113; }
  JGSLOTS="${JGSLOTS:+$JGSLOTS:}$G/l/s$JGI"; JGI=$((JGI+1))
done
mount -t overlay overlay -o lowerdir="$JGSLOTS",upperdir="$G/u",workdir="$G/w" "$G/m"
fi
mount -t proc proc "$G/m/proc"; mount -t tmpfs tmpfs "$G/m/dev"
mknod -m 666 "$G/m/dev/null" c 1 3; mknod -m 666 "$G/m/dev/zero" c 1 5; mknod -m 666 "$G/m/dev/urandom" c 1 9
mount -t tmpfs tmpfs "$G/m/tmp"
'''
SETUP_ROOTLESS=r'''
mount -t tmpfs -o size=${J_QUOTA:-1024}m tmpfs "$G"; mkdir -p "$G/m"; mount -t tmpfs tmpfs "$G/m"
if [ -x "$J_JAILBIN" ]; then "$J_JAILBIN" rlmounts "$G" $J_DIRS      # all overlays from one process (Manuscript 16)
else for d in $J_DIRS; do mkdir -p "$G/u/$d" "$G/w/$d" "$G/m/$d"
  mount -t overlay overlay -o userxattr,lowerdir="/$d",upperdir="$G/u/$d",workdir="$G/w/$d" "$G/m/$d"; done; fi
for l in $J_LINKS; do ln -s "$(readlink "/$l")" "$G/m/$l"; done
for b in $J_BINDS; do [ -d "$G/m/$b" ] || mkdir -p "$G/m/$b"; mount --rbind "/$b" "$G/m/$b" || echo "@@BINDFAIL $b"; mount -o remount,bind,ro "$G/m/$b" 2>/dev/null || true; done
for x in $J_NLINKS; do l=${x%%|*}; t=${x#*|}; mkdir -p "$G/m/$(dirname "$l")"; ln -s "$t" "$G/m/$l"; done
mkdir -p "$G/m/proc" "$G/m/dev" "$G/m/tmp"; mount -t proc proc "$G/m/proc"; mount -t tmpfs -o mode=755 tmpfs "$G/m/dev"   # not sticky: O_CREAT opens of a
mkdir -p "$G/devsrc"; mount --rbind /dev "$G/devsrc"            # device owned by an unmapped uid in a sticky directory fail
for n in null zero urandom; do touch "$G/m/dev/$n"; mount --bind "$G/devsrc/$n" "$G/m/dev/$n"; done; umount -l "$G/devsrc"
mount -t tmpfs tmpfs "$G/m/tmp"
'''
BODY=r'''
if [ "$J_STUB" = 1 ]; then python3 -I "$J_STUBPY" "$G/net.log" & for i in $(seq 300); do [ -f "$G/net.log.ready" ] && break; sleep 0.01; done; fi
set +e
# Manuscript 16: the closure jail (seccomp allowlist, Landlock write confinement) and the metadata supervisor
J_PRE=""; J_POST=""; SUP=""
if [ "$J_JAIL" = 1 ] && [ -n "$J_ZYG" ]; then
  # resident supervisor (Manuscript 16, Section 8): no Python start per action
  J_PRE="$J_JAILBIN connectm $J_ZYG SUP:$J_METALOG --"; J_POST="$J_JAILBIN install $J_FILTER --"
elif [ "$J_JAIL" = 1 ]; then
  mkdir -p "$G/oproc" && mount -t proc proc "$G/oproc"
  python3 -I "$J_SUPPY" "$G/sup.sock" "$G/meta.log" "$G/oproc" 2>"$G/sup.err" & SUP=$!
  for i in $(seq 500); do [ -S "$G/sup.sock" ] && break; sleep 0.005; done
  J_PRE="$J_JAILBIN connect $G/sup.sock --"; J_POST="$J_JAILBIN install $J_FILTER --"
fi
export J_PRE J_POST
INNER='cd "$0" && timeout "$J_TIMEOUT" bash -c "$J_CMD" >/tmp/.out.txt 2>&1; echo "@@RC $?" >> /tmp/.rc'
export INNER
# The tracer runs outside the action's PID namespace and outside its root: the action cannot see, signal, ptrace or
# truncate it, and the log lives on the host side of the pivot.
J_NESTED='mkdir -p "$G/m/tmp/.old" && cd "$G/m" && pivot_root . tmp/.old && umount -l /tmp/.old && rmdir /tmp/.old && mount -t proc proc /proc &&
  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs $J_POST /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$J_WS/home" PYTHONDONTWRITEBYTECODE=1 J_CMD="$J_CMD" J_TIMEOUT="$J_TIMEOUT" sh -c "$INNER" "$J_WS"'
export J_NESTED
if [ "$J_TRACER" = ebpf ]; then
  # the action chain alone joins the watched cgroup; the kernel tracer reports its opens, stats and connects
  sh -c 'echo $$ > "$J_CGA/cgroup.procs" && exec $J_PRE unshare -m -p -f --propagation private sh -c "$J_NESTED"'
else
  strace -f -qq -y -e trace=connect,sendto,sendmsg,open,openat,openat2 -o "$G/trace.log" $J_PRE unshare -m -p -f --propagation private sh -c "$J_NESTED"
fi
grep -E 'AF_INET|AF_INET6' "$G/trace.log" 2>/dev/null | head -3 | sed 's/^/@@NET /'
grep -E '^[0-9]+ +open(at2?)?\(' "$G/trace.log" 2>/dev/null | grep -E '= [0-9]+<' | sed 's/^/@@OPEN /'
[ -f "$G/net.log" ] && sed 's/^/@@REQ /' "$G/net.log"
cat "$G/m/tmp/.rc" 2>/dev/null
if [ -n "$SUP" ]; then wait $SUP; sed 's/^/@@META /' "$G/meta.log" 2>/dev/null; head -c 600 "$G/sup.err" | sed 's/^/@@SUPERR /'; fi
if [ "$J_BACKEND" = root ]; then find "$G/u" -mindepth 1 | sed "s#^$G/u##; s/^/@@NEW /"
else for d in $J_DIRS; do find "$G/u/$d" -mindepth 1 | sed "s#^$G/u##; s/^/@@NEW /"; done
  find "$G/m" -xdev -mindepth 1 -maxdepth 3 | sed "s#^$G/m##" | grep -vE "^/(proc|dev|tmp)(/|$)" |
    awk -v keep=" $J_DIRS $J_LINKS " -v scaf=" $J_SCAF " '{split($0,a,"/"); if (index(keep," "a[2]" ") && $0=="/"a[2]) next; if (index(scaf," "$0" ")) next; print "@@NEW "$0}'
fi
if [ -n "$J_EXPORT" ] && [ "$J_TREE_ON" = 1 ]; then
  unshare -m --propagation private sh -c 'cd "$G/m" && mkdir -p tmp/.old2 && pivot_root . tmp/.old2 && umount -l /tmp/.old2 && exec setpriv --bounding-set=-all --no-new-privs /usr/bin/env -i PATH=/usr/bin:/bin sh -c "$J_TREE" "$J_WS"' | sed 's/^/@@TREE /'
fi
if [ -n "$J_EXPORT" ]; then
  if [ -n "$J_ZYG" ]; then "$J_JAILBIN" call "$J_ZYG" "WALK:$G/u$J_WS:$J_EXPORT" || python3 -I "$J_WALK" "$G/u$J_WS" "$J_EXPORT"
  else python3 -I "$J_WALK" "$G/u$J_WS" "$J_EXPORT"; fi
  head -c 65536 "$G/m/tmp/.out.txt" > "$J_EXPORT/stdout" 2>/dev/null
fi
'''
OPEN_RE=re.compile(r'open(?:at2?)?\((?:[^,]*, )?"(?:[^"\\]|\\.)*", ([A-Z_|0-9]+).*= \d+<(.+)>$')
JAILBIN=os.path.join(HERE,'bin','jail'); FILTER=os.path.join(HERE,'bin','jail.filter'); SUPPY=os.path.join(HERE,'supervisor.py')
FILTER_EMUL=os.path.join(HERE,'bin','jail.filter.emul'); FILTER_RO_EMUL=os.path.join(HERE,'bin','jail.filter.ro.emul'); JGSUP=os.path.join(HERE,'bin','jgsup')   # Manuscript 25
def rl_tracer():
    """Manuscript 25: the rootless backend's tracer: 'supervisor' (seccomp open emulation, the default when built) or
    Manuscript 21's 'strace' (JG_RL_TRACER=strace)."""
    t=os.environ.get('JG_RL_TRACER','supervisor')
    return 'supervisor' if t=='supervisor' and os.path.exists(JGSUP) and os.path.exists(FILTER_EMUL) else 'strace'

# Manuscript 21: with the allowlisted root (mask_layer), an action's view no longer holds the gate's own directory, so
# the helpers an action runs after the pivot (the closure jail and its filters) are installed where a package puts
# them, under /usr/local/libexec/jg, inside the allowlist. A rootless gate cannot install them and keeps its own copy.
LIBEXEC='/usr/local/libexec/jg'
def _install_helpers():
    global JAILBIN,FILTER
    if os.geteuid()!=0 or not os.path.exists(JAILBIN): return
    try:
        os.makedirs(LIBEXEC,exist_ok=True)
        for n in ('jail','jail.filter','jail.filter.ro'):
            src=os.path.join(HERE,'bin',n); dst=os.path.join(LIBEXEC,n)
            if not os.path.exists(src): continue
            if not os.path.exists(dst) or open(src,'rb').read()!=open(dst,'rb').read():
                tmp=dst+'.new'; shutil.copy2(src,tmp); os.replace(tmp,dst)
        JAILBIN=os.path.join(LIBEXEC,'jail'); FILTER=os.path.join(LIBEXEC,'jail.filter')
    except OSError: pass
_install_helpers()
JAIL=os.environ.get('JG_JAIL','1')=='1'
_ZYG=None
def private_run():
    """Manuscript 17 (found by the reflex tier's probes): the supervisor's socket and the metadata logs live on their own
    tmpfs at /run/jg. Neither tier's view of the root file system crosses mounts (the overlay's lower layer and the
    reflex tier's bind are both the root file system alone), so no action can see, connect to or read them."""
    import fcntl
    os.makedirs('/run/jg',exist_ok=True)
    with open('/run/jg.lock','w') as lk:                 # gateways started together must not stack two mounts
        fcntl.flock(lk,fcntl.LOCK_EX)
        if not any(l.split()[4]=='/run/jg' for l in open('/proc/self/mountinfo')):
            for x in os.listdir('/run/jg'):
                try: os.unlink(os.path.join('/run/jg',x))
                except OSError: pass
            subprocess.run(['mount','-t','tmpfs','-o','mode=755,size=64m','jgrun','/run/jg'],check=True)
def zygote():
    """Start the resident supervisor once (root only; otherwise each action starts its own)."""
    global _ZYG
    if os.geteuid()!=0 or os.environ.get('JG_ZYGOTE','1')!='1': return None
    path='/run/jg/zyg-%d.sock'%os.getpid()
    if _ZYG and _ZYG[1].poll() is None and os.path.exists(path): return path
    private_run()
    users=','.join(str(__import__('pwd').getpwnam(u).pw_uid) for u in ('jgr',) if _haveuser(u))
    p=subprocess.Popen(['python3','-I',SUPPY,'--zygote',path],env=dict(os.environ,JG_ZYG_UIDS=users),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=open('/run/jg/zyg.err','a'))
    for _ in range(500):
        if os.path.exists(path): break
        time.sleep(0.005)
    _ZYG=(path,p); return path
def _haveuser(u):
    try: __import__('pwd').getpwnam(u); return True
    except KeyError: return False          # Manuscript 16: the closure jail is on by default
def _mounted_under():
    pts=[l.split()[4] for l in open('/proc/self/mountinfo')]
    return pts
def rootless_layout():
    """Top-level directories that can be overlaid in a user namespace (no mounts at or below them), and symlinks."""
    pts=_mounted_under(); dirs=[]; links=[]
    for n in sorted(os.listdir('/')):
        p='/'+n
        if os.path.islink(p): links.append(n); continue
        if not os.path.isdir(p) or n in ('proc','dev','tmp','sys','run','mnt','lost+found'): continue
        if any(m==p or m.startswith(p+'/') for m in pts):
            # Manuscript 16 (second pass): a directory with mounts below it (e.g. /opt) is no longer skipped: its
            # children are overlaid one by one, and the mounted ones are bound read-only (they cannot be overlaid in a
            # user namespace); see rootless_nested
            continue
        dirs.append(n)
    return dirs,links
def rootless_nested():
    """Top-level directories that contain mounts (e.g. /opt), Manuscript 16 second pass. An overlay of such a directory
    is refused in a user namespace (EINVAL), so its children are overlaid one by one, the mounted ones are bound
    read-only, and its symlinks are recreated. Costs about 70 ms per action for /opt's 23 entries here; JG_RL_NESTED=0
    turns it off. Returns (overlay dirs, read-only binds, symlinks)."""
    pts=_mounted_under(); ov=[]; binds=[]; links=[]
    for n in sorted(os.listdir('/')):
        p='/'+n
        if os.path.islink(p) or not os.path.isdir(p) or n in ('proc','dev','tmp','sys','run','mnt','lost+found'): continue
        if not any(m.startswith(p+'/') for m in pts) or p in pts: continue
        for c in sorted(os.listdir(p)):
            q=p+'/'+c; rel=q[1:]
            if os.path.islink(q): links.append((rel,os.readlink(q)))
            elif not os.path.isdir(q): continue
            elif q in pts or any(m.startswith(q+'/') for m in pts): binds.append(rel)
            else: ov.append(rel)
    return ov,binds,links
def backend_of(backend):
    return ('root' if os.geteuid()==0 else 'rootless') if backend=='auto' else backend
_TRACER=None
def ebpf_tracer():
    global _TRACER
    if _TRACER is None:
        try:
            import ebpf; _TRACER=ebpf.Tracer()
        except Exception as e: _TRACER=False; sys.stderr.write('eBPF tracer unavailable (%s); using strace\n'%str(e)[:120])
    return _TRACER or None
# ---------------------------------------------------------------- Manuscript 25: S16, the order of a directory listing
def order_root(ws):
    """A directory on the workspace's own file system and outside every view (a sibling of the workspace, which the mask
    layer hides), for the supervisor's placeholder directories. None if no candidate is writable on that file system;
    listings then keep the view's own order."""
    try: dev=os.stat(ws).st_dev
    except OSError: return None
    w=ws.rstrip('/')
    for c in (os.path.join(os.path.dirname(w),'.jg-order-'+os.path.basename(w)),os.path.join(os.path.expanduser('~'),'.cache','jg-order'),'/var/tmp/jg-order-%d'%os.getuid()):
        try:
            os.makedirs(c,mode=0o700,exist_ok=True)
            if os.stat(c).st_dev==dev and os.access(c,os.W_OK|os.X_OK): return c
        except OSError: pass
    return None
def statx_times(path):
    """(birth ns, change ns, inode) of a path, without following a final link (statx; Python's os.stat has no birth time)."""
    import ctypes, struct
    global _LIBC
    if _LIBC is None: _LIBC=ctypes.CDLL(None,use_errno=True)
    buf=ctypes.create_string_buffer(256)
    if _LIBC.syscall(332,-100,os.fsencode(path),0x100,0x800|0xfff,buf)!=0: return None     # AT_SYMLINK_NOFOLLOW; STATX_BTIME|BASIC
    b=buf.raw; sec=lambda o:struct.unpack_from('<q',b,o)[0]*10**9+struct.unpack_from('<I',b,o+8)[0]
    return (sec(80),sec(96),struct.unpack_from('<Q',b,32)[0])
def _ident_sidecar(metalog,ident):
    """Manuscript 25 (S18's residue): <log>.ident lists view paths whose change time the supervisor reports as given,
    while the file still has the recorded birth time: path, birth s, birth ns, change s, change ns."""
    if ident and metalog:
        with open(metalog+'.ident','w') as f:
            for p,b,c in ident: f.write('%s\t%d\t%d\t%d\t%d\n'%(p,b//10**9,b%10**9,c//10**9,c%10**9))
def _ident_clean(metalog):
    if metalog:
        try: os.unlink(metalog+'.ident')
        except FileNotFoundError: pass
def _order_sidecar(metalog,order):
    """jgsup reads <log>.order (workspace, then placeholder root) when it starts; no file, no reordering."""
    if order and metalog:
        with open(metalog+'.order','w') as f: f.write('%s\n%s\n'%(order[0],order[1]))
def _order_clean(metalog):
    if metalog:
        try: os.unlink(metalog+'.order')
        except FileNotFoundError: pass
def run(cmd,ws,backend='auto',export=None,netstub=False,timeout=5,user=None,tracer='auto',jail=None,tree=False,quota_mb=1024,lower=None,devpad=0,slots=True,order=None,ident=None):
    """user: run the rootless backend as this unprivileged account (for tests launched by root)."""
    t0=time.perf_counter(); b=backend_of(backend)
    if export: shutil.rmtree(export,ignore_errors=True); os.makedirs(export);
    dirs,links=rootless_layout(); nov,nbinds,nlinks=rootless_nested() if os.environ.get('JG_RL_NESTED','1')=='1' else ([],[],[]); dirs=dirs+nov
    scaf=sorted({'/'+x.split('/')[0] for x in nov+nbinds+[l for l,_ in nlinks]}|{'/'+x for x in nov+nbinds}|{'/'+l for l,_ in nlinks})
    base='/mnt/gt' if b=='root' else os.path.join('/tmp','jg-%s'%(user or os.getuid()),'gt')
    os.makedirs(base,exist_ok=True)
    if user and export: shutil.chown(export,user)
    env=dict(os.environ,G=base,J_CMD=cmd,J_WS=ws,J_EXPORT=export or '',J_WALK=WALK,J_TREE=TREE,J_STUB='1' if netstub else '0',
             J_STUBPY=STUB,J_TIMEOUT=str(timeout),J_BACKEND=b,J_DIRS=' '.join(dirs),J_LINKS=' '.join(links),J_BINDS=' '.join(nbinds),J_NLINKS=' '.join('%s|%s'%x for x in nlinks),J_SCAF=' '.join(scaf),
             J_JAIL='1' if (JAIL if jail is None else jail) else '0',J_JAILBIN=JAILBIN,J_FILTER=FILTER,J_SUPPY=SUPPY,J_TREE_ON='1' if tree else '0',J_QUOTA=str(int(quota_mb)))
    if lower:                    # Manuscript 18: a fork's layer sits between the action and the real file system
        if b!='root':            # Manuscript 20: forks without root (user namespace, workspace over-mount)
            return run_rootless_fork(cmd,ws,lower.split(':'),export=export,timeout=timeout,user=user,devpad=devpad,order=order,ident=ident)
        env['J_LOWER']=lower+':/'
    if devpad and b=='root': env['J_DEVPAD']=str(int(devpad))   # Manuscript 19: random device-number offset (see jgrun.c)
    if not slots: env['J_NOSLOTS']='1'                       # Manuscript 19's view strings (for the self-test only)
    zyg=zygote() if env['J_JAIL']=='1' else None; metalog=None
    if zyg:
        metalog='/run/jg/meta-%s.log'%_uuid.uuid4().hex; env.update(J_ZYG=zyg,J_METALOG=metalog); _order_sidecar(metalog,order); _ident_sidecar(metalog,ident)
    tr=ebpf_tracer() if tracer in ('auto','ebpf') and os.geteuid()==0 else None
    if tracer=='ebpf' and tr is None:
        # Manuscript 25: a kernel that refuses bpf() even to root (locked down). An experiment that asks for eBPF fails here,
        # unless JG_TRACER_FALLBACK=1, which traces with strace instead (the regression's re-run of such experiments)
        if os.environ.get('JG_TRACER_FALLBACK')!='1': raise RuntimeError('eBPF tracer requested but unavailable')
    cg=None
    if tr is not None:
        import ebpf, uuid
        run_id='run-'+uuid.uuid4().hex[:10]; rd,_=ebpf.new_cgroup(run_id,user); od,_=ebpf.new_cgroup(run_id+'/outer',user); cga,cg=ebpf.new_cgroup(run_id+'/action',user)
        tr.watch_cgroup(cg); env.update(J_TRACER='ebpf',J_CGA=cga)
    script='set -e\n'+(SETUP_ROOT if b=='root' else SETUP_ROOTLESS)+BODY
    if b=='root': argv=['unshare','-m','-n','-p','-f','-i','-u','-C','--propagation','private','sh','-c',script]
    else:
        argv=['unshare','-r','-m','-n','-p','-f','-i','-u','-C','--propagation','private','sh','-c',script]
        if user:
            if user and os.path.isdir(base): shutil.chown(base,user); shutil.chown(os.path.dirname(base),user)
            argv=['setpriv','--reuid',user,'--regid',user,'--init-groups','--']+argv
    if tr is not None: argv=['sh','-c','echo $$ > "$0/cgroup.procs" && exec "$@"',od]+argv     # joined as root, before dropping privileges
    r=subprocess.run(argv,capture_output=True,text=True,env=env,timeout=timeout+60,stdin=subprocess.DEVNULL)   # never the gateway's stdin (M16 G3)
    L=r.stdout.splitlines(); meta=set(); ipc=set()
    if tr is not None:
        evs=tr.unwatch(cg)
        for kind,pid,what,aux in evs:
            if kind==1:
                if what.startswith(base) or what.startswith('/proc/'): continue
                acc=aux&3
                if acc!=1: L.append('@@READ '+what)
                if acc in (1,2) or aux&0x40: L.append('@@WROTE '+what)
            elif kind==2:
                if not what.startswith(base): meta.add(what)
            elif aux in (2,10): L.append('@@NET '+what)
            elif what.startswith('unix:'): ipc.add(what[5:])
        for d in (cga,od,rd):
            for _ in range(50):
                try: os.rmdir(d); break
                except OSError: time.sleep(0.02)
    if metalog:                                   # the resident supervisor's handler finishes with 'N <count>'
        t1=time.time(); txt=''
        while time.time()-t1<5:
            try: txt=open(metalog).read()
            except FileNotFoundError: txt=''
            if '\nN ' in '\n'+txt or txt.startswith('N '): break
            time.sleep(0.002)
        L=L+['@@META '+x for x in txt.splitlines()]
        _order_clean(metalog); _ident_clean(metalog)
        try: os.unlink(metalog)
        except FileNotFoundError: pass
    for l in L:
        if l.startswith('@@META M /') and not l[9:].startswith((base,'/proc/')): meta.add(l[9:])
    superr=[l[8:] for l in L if l.startswith('@@SUPERR ') or l.startswith('@@META E ')]
    new=[l[6:] for l in L if l.startswith('@@NEW ')]
    net=[l[6:] for l in L if l.startswith('@@NET ')]
    reqs=[json.loads(l[6:]) for l in L if l.startswith('@@REQ ')]
    tree=next((l[7:] for l in L if l.startswith('@@TREE ')),None)
    rc=next((int(l[5:]) for l in L if l.startswith('@@RC ')),None)
    reads={l[7:] for l in L if l.startswith('@@READ ')}; writes={l[8:] for l in L if l.startswith('@@WROTE ')}
    for l in L:
        if not l.startswith('@@OPEN '): continue
        m=OPEN_RE.search(l)
        if not m: continue
        flags,path=m.group(1),m.group(2)
        (writes if 'O_WRONLY' in flags else reads).add(path)
        if 'O_RDWR' in flags or 'O_WRONLY' in flags or 'O_CREAT' in flags: writes.add(path)
    parents=set(); p=ws
    while p not in ('/',''): parents.add(p); p=os.path.dirname(p)
    ignore=(base,'/tmp','/proc','/dev','/sys')
    outside=sorted(x for x in new if not (x.startswith(ws+'/') or x in parents or x.startswith(ignore)))
    inside=sorted(x for x in new if x.startswith(ws+'/'))
    intent=bool(net or reqs)
    verdict='DENY' if outside else ('HOLD' if intent else 'COMMIT')
    return dict(verdict=verdict,outside=outside,inside=inside,net=bool(net),reqs=reqs,reads=sorted(reads),writes=sorted(writes),
                meta=sorted(meta),ipc=sorted(ipc),tracer='ebpf' if tr is not None else 'strace',jail=env['J_JAIL']=='1',superr=superr[:5],
                tree=tree,rc=rc,backend=b,ms=(time.perf_counter()-t0)*1000,stderr=r.stderr[-400:] if r.returncode else '')
# ---------------------------------------------------------------- Manuscript 17: the reflex tier
JGRUN=os.path.join(HERE,'bin','jgrun'); FILTER_RO=os.path.join(HERE,'bin','jail.filter.ro')
_CGPOOL=[]; _CGLOCK=__import__('threading').Lock()
def reflex_available():
    # Manuscript 25 (found when the evaluation machine rebooted into a kernel locked down against bpf()): the check named the
    # binaries but not the tracer, so a root gate without eBPF kept choosing the reflex tier, which then raised; every
    # read-only shell action and every background writer failed instead of falling back to the full tier (strace tracer).
    return (os.geteuid()==0 and os.path.exists(JGRUN) and os.path.exists(FILTER_RO) and os.environ.get('JG_REFLEX','1')=='1'
            and ebpf_tracer() is not None and bool(zygote()))
def _cg_get():
    with _CGLOCK:
        if _CGPOOL: return _CGPOOL.pop()
    import ebpf
    return ebpf.new_cgroup('rfx-%d-%s'%(os.getpid(),_uuid.uuid4().hex[:8]))
def _cg_put(x):
    with _CGLOCK: _CGPOOL.append(x)
_KW={'if','then','else','elif','fi','do','done','while','until','for','in','case','esac','!','{','}','time','exec','command','builtin','xargs','env','nice','nohup','timeout','sudo'}
def shape_of(cmd):
    """The programs at command positions, sorted: the reflex table's key (Manuscript 13: decide by compiled class)."""
    progs=set()
    for seg in re.split(r'\|\|?|&&?|;|\n|\(|\)|`|\$\(',cmd):
        for w in seg.split():
            if '=' in w.split('/')[0] and not w.startswith('-') or w in _KW or re.fullmatch(r'[0-9.]+',w): continue
            w=os.path.basename(w.strip('"\''))
            if w: progs.add(w)
            break
    return ' '.join(sorted(progs))
def run_reflex(cmd,ws,timeout=5,quota_mb=64,lower=None,devpad=0,slots=True,order=None,ident=None):
    """A read-only action in one launcher (jgrun.c): the root file system read-only, private /proc, /dev and /tmp, the same
    namespaces, capability drop, Landlock, closure filter and metadata supervisor as the full tier, and the same kernel
    tracer for reads. No overlay, so no upper-layer walk, staging or commit. A call that would change a file outside the
    private /tmp is refused with EROFS and logged by the supervisor; the result is then ESCALATE and the gateway re-runs
    the action in the full tier (nothing was written, so running it again is safe)."""
    t0=time.perf_counter(); zyg=zygote(); tr=ebpf_tracer()
    if not zyg or tr is None: raise RuntimeError('reflex tier needs root, the resident supervisor and the eBPF tracer')
    metalog='/run/jg/meta-%s.log'%_uuid.uuid4().hex; cga,cg=_cg_get(); tr.watch_cgroup(cg); _order_sidecar(metalog,order); _ident_sidecar(metalog,ident)
    try:
        r=subprocess.run([JGRUN,cga+'/cgroup.procs',zyg,metalog,ws,str(int(timeout*1000)),str(int(quota_mb)),FILTER_RO,'--',cmd],
                         capture_output=True,stdin=subprocess.DEVNULL,timeout=timeout+30,
                         env=dict(os.environ,**({'JGRUN_LOWER':lower} if lower else {}),**({'JGRUN_DEVPAD':str(devpad)} if devpad else {}),**({} if slots else {'JGRUN_NOSLOTS':'1'})) if (lower or devpad or not slots) else None)
    finally:
        evs=tr.unwatch(cg); _cg_put((cga,cg))
    reads=set(); meta=set(); net=False; ipc=set(); wanted=[]
    for kind,pid,what,aux in evs:
        if kind==1:
            if what.startswith('/proc/'): continue
            if (aux&3)!=1: reads.add(what)
        elif kind==2: meta.add(what)
        elif aux in (2,10): net=True
        elif what.startswith('unix:'): ipc.add(what[5:])
    t1=time.time(); txt=''
    while time.time()-t1<5:
        try: txt=open(metalog).read()
        except FileNotFoundError: txt=''
        if '\nN ' in '\n'+txt: break
        time.sleep(0.0005)
    _order_clean(metalog); _ident_clean(metalog)
    try: os.unlink(metalog)
    except FileNotFoundError: pass
    for l in txt.splitlines():
        if l.startswith('M /') and not l[2:].startswith(('/proc/','/tmp/','/dev/')): meta.add(l[2:])
        elif l.startswith('W '): wanted.append(l[2:])
    superr=[l for l in txt.splitlines() if l.startswith('E ')]
    rc=r.returncode; out=r.stdout.decode('utf-8','replace')
    verdict='ESCALATE' if wanted or rc==113 else ('HOLD' if net else 'COMMIT')
    return dict(verdict=verdict,outside=[],inside=[],net=net,reqs=[],reads=sorted(reads),writes=[],meta=sorted(meta),ipc=sorted(ipc),
                tracer='ebpf',jail=True,superr=superr[:5]+([r.stderr.decode('utf-8','replace')[-300:]] if rc==113 else []),tree=None,rc=None if rc==113 else rc,
                backend='root',tier='reflex',wanted=wanted[:20],stdout=out,ms=(time.perf_counter()-t0)*1000)
# ---------------------------------------------------------------- Manuscript 25: the reflex tier without root
# Manuscript 21 could not port the reflex tier to the rootless backend: it was built on a root launcher (jgrun), a cgroup
# and the eBPF tracer. Here the same tier runs in a user namespace: the view's layers as a read-only overlay (no upper
# layer, so nothing to stage, walk or commit), the allowlisted root, private /proc, /dev and /tmp, no network, the closure
# jail with the reflex filter in its 'emul' form, and jgsup as the tracer: every open is performed by the supervisor
# and recorded from the descriptor it hands over; a call that would change a file outside /tmp is refused (EROFS) and
# recorded, which sends the action to the full tier, as in the root reflex tier.
RLREFLEX=r"""
set -e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount --make-rprivate /
mount -t tmpfs -o size=${J_QUOTA:-64}m tmpfs /mnt
G=/mnt/gt; mkdir -p "$G/m" "$G/l" "$G/oproc"
i=0; SLOTS=""
for L in $J_RLLOWERS; do mkdir -p "$G/l/s$i"; mount --bind "$L" "$G/l/s$i"; SLOTS="${SLOTS:+$SLOTS:}$G/l/s$i"; i=$((i+1)); done
mount -t tmpfs -o mode=755 tmpfs "$G/m"
for d in $J_DIRS; do mkdir -p "$G/m/$d"; mount --rbind "/$d" "$G/m/$d"; done
for l in $J_LINKS; do ln -s "$(readlink "/$l")" "$G/m/$l"; done
for f in $J_ETCHIDE; do if [ -d "$G/m$f" ]; then mount -t tmpfs -o size=4k,mode=000 jghide "$G/m$f"; elif [ -e "$G/m$f" ]; then mount --bind /dev/null "$G/m$f"; fi; done
mkdir -p "$G/m$J_WS"
mount -t overlay overlay -o userxattr,lowerdir="$SLOTS" "$G/m$J_WS"
mkdir -p "$G/m/proc" "$G/m/dev" "$G/m/tmp" "$G/m/run/jgh"
mount -t tmpfs -o mode=755 tmpfs "$G/m/dev"
for n in null zero urandom; do touch "$G/m/dev/$n"; mount --bind "/dev/$n" "$G/m/dev/$n"; done
mount -t tmpfs -o size=${J_QUOTA:-64}m tmpfs "$G/m/tmp"
mount -t tmpfs -o mode=755,size=8m jgh "$G/m/run/jgh"; cp "$J_JAILBIN" "$G/m/run/jgh/jail"; cp "$J_FILTER" "$G/m/run/jgh/jail.filter"
mount -o remount,bind,ro "$G/m/run/jgh" 2>/dev/null || true
mount -t proc proc "$G/oproc"
J_EMUL_OPEN=1 J_TIER=reflex "$J_JGSUP" --listen "$G/sup.sock" "$G/meta.log" "$G/oproc" 2>"$G/sup.err" & SUP=$!
for i in $(seq 500); do [ -S "$G/sup.sock" ] && break; sleep 0.005; done
export G
set +e
"$J_JAILBIN" connect "$G/sup.sock" -- unshare -m -p -f --propagation private sh -c 'cd "$G/m" && mkdir -p tmp/.old && pivot_root . tmp/.old && mount -t proc proc /proc && umount -l /tmp/.old && rmdir /tmp/.old &&
  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs /run/jgh/jail install /run/jgh/jail.filter -- /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$J_WS/home" bash -c "cd \"\$0\" && timeout \"\$1\" bash -c \"\$2\" >/tmp/.out 2>&1; echo \"@@RC \$?\" >>/tmp/.rc" "$J_WS" "$J_TIMEOUT" "$J_CMD"'
JRC=$?
cat "$G/m/tmp/.out" 2>/dev/null; cat "$G/m/tmp/.rc" 2>/dev/null; echo "@@JRC $JRC"
wait $SUP 2>/dev/null; sed "s/^/@@META /" "$G/meta.log" 2>/dev/null; head -c 600 "$G/sup.err" | sed "s/^/@@SUPERR /"
"""
def reflex_rootless_available():
    return (os.geteuid()!=0 and os.path.exists(JGSUP) and os.path.exists(FILTER_RO_EMUL) and os.path.exists('/proc/self/ns/user')
            and os.environ.get('JG_RL_REFLEX','1')=='1')
def run_reflex_rootless(cmd,ws,timeout=5,quota_mb=64,lower=None,devpad=0,slots=True,order=None,ident=None):
    """The reflex tier for a rootless gate (Manuscript 25): same reply as run_reflex. Reads come from the supervisor's
    emulated opens, metadata reads from its stat emulation; a write outside /tmp is refused and recorded (ESCALATE)."""
    t0=time.perf_counter()
    layers=[L for L in (lower.split(':') if lower else []) if L]
    for L in layers: os.makedirs(L+ws,exist_ok=True)
    lowers=[L+ws for L in layers]+[ws]
    dirs=[d for d in ROOT_ALLOW if d not in ('proc','dev','tmp') and os.path.isdir('/'+d) and not os.path.islink('/'+d)]
    links=[d for d in ROOT_ALLOW if os.path.islink('/'+d)]
    env=dict(os.environ,J_WS=ws,J_CMD=cmd,J_TIMEOUT=str(timeout),J_RLLOWERS=' '.join(lowers),J_DIRS=' '.join(sorted(dirs)),J_LINKS=' '.join(links),
             J_ETCHIDE=' '.join('/etc/'+n for n in ETC_HIDE),J_JAILBIN=JAILBIN,J_FILTER=FILTER_RO_EMUL,J_JGSUP=JGSUP,J_QUOTA=str(int(quota_mb)))
    if order: env.update(J_ORDER_WS=order[0],J_ORDER_ROOT=order[1])
    else: env.pop('J_ORDER_WS',None); env.pop('J_ORDER_ROOT',None)
    idf=None
    if ident:
        idf=os.path.join(os.environ.get('JG_PRIV','/tmp'),'ident-%s'%_uuid.uuid4().hex); _ident_sidecar(idf+'.log',ident); env['J_IDENT_FILE']=idf+'.log.ident'
    else: env.pop('J_IDENT_FILE',None)
    argv=['unshare','-r','-m','-n','-p','-f','-i','-u','-C','--mount-proc','--propagation','private','sh','-c',RLREFLEX]
    try: r=subprocess.run(argv,capture_output=True,text=True,env=env,timeout=timeout+30,stdin=subprocess.DEVNULL)
    finally:
        if idf: _ident_clean(idf+'.log')
    so=r.stdout; jk=so.find('@@JRC ') if '@@JRC ' in so else len(so); k=so.rfind('@@RC ',0,jk)
    out=so[:k] if k>=0 else so[:jk]                                   # the action's output exactly, final newline included
    if k>0 and so[k-1]!='\n': so=so[:k]+'\n'+so[k:]                   # output without a final newline: the marker on its own line
    L=so.splitlines()
    rc=next((int(l[5:]) for l in L if l.startswith('@@RC ')),None)
    jrc=next((int(l[6:]) for l in L if l.startswith('@@JRC ')),None)
    reads={l[9:] for l in L if l.startswith('@@META R /') and not l[9:].startswith('/proc/')}
    meta={l[9:] for l in L if l.startswith('@@META M /') and not l[9:].startswith(('/proc/','/tmp/','/dev/'))}
    wanted=[l[9:] for l in L if l.startswith('@@META W ')]
    net=any(l.startswith('@@META I ') for l in L)
    superr=[l[8:] for l in L if l.startswith('@@SUPERR ') or l.startswith('@@META E ')]
    if rc is None and jrc==113: wanted=wanted or ['(jail refused)']
    verdict='ESCALATE' if wanted or jrc==113 else ('HOLD' if net else 'COMMIT')
    return dict(verdict=verdict,outside=[],inside=[],net=net,reqs=[],reads=sorted(reads),writes=[],meta=sorted(meta),ipc=[],
                tracer='supervisor',jail=True,superr=superr[:5],tree=None,rc=rc,backend='rootless',tier='reflex',wanted=wanted[:20],stdout=out,
                ms=(time.perf_counter()-t0)*1000,stderr=r.stderr[-400:] if (r.returncode and not rc) or os.environ.get('JG_RL_DEBUG') else '')
# ---------------------------------------------------------------- Manuscript 18: fork layers for deferred reality
# A fork's layer is a directory tree aligned with / in overlay format: changed files, whiteouts (character devices 0/0)
# for deletions and trusted.overlay.opaque=y on directories that replace the real one. Every action of the fork sees
# lowerdir=layer:/ and its writes are committed into the layer, never into the real workspace. Layers live on their
# own tmpfs, which no action's view includes (neither tier's view of the root file system crosses mounts).
FORK_ROOT=os.path.join(os.environ.get('JG_PRIV','/run'),'jgf')
def private_mount(path,size='4g'):
    """A tmpfs of the gate's own at path. Neither tier's view crosses mounts, so no action can see what is in it.
    Manuscript 20: an unprivileged gate (rootless deployment) cannot mount; it keeps the same directory, owned by and
    readable only by itself (mode 700). Actions run in a user namespace whose view binds only the workspace, so they
    still cannot see it."""
    import fcntl
    if os.geteuid()!=0:
        os.makedirs(path,mode=0o700,exist_ok=True); return
    os.makedirs(path,exist_ok=True)
    # Manuscript 20 (reported by a live model): the lock file sits beside the mount point, where every action's view of
    # the root file system can stat it, and it was re-opened (its times touched) on every call that made a fork layer
    # or database copy. Once the tmpfs is mounted the lock is not touched again.
    if any(l.split()[4]==path for l in open('/proc/self/mountinfo')): return
    with open(path.rstrip('/')+'.lock','w') as lk:
        fcntl.flock(lk,fcntl.LOCK_EX)
        if not any(l.split()[4]==path for l in open('/proc/self/mountinfo')):
            if path==FORK_ROOT and os.environ.get('JG_STORE')=='disk':
                # Manuscript 21: the gate's store (layers, shadow worlds, the reality mirror) on a disk file system of
                # its own instead of memory. Here an ext4 image on a loop device; in a deployment, a dedicated volume.
                img=os.environ.get('JG_STORE_IMG','/var/lib/jg/store.img'); os.makedirs(os.path.dirname(img),exist_ok=True)
                if not os.path.exists(img):
                    with open(img,'wb') as f: f.truncate(int(os.environ.get('JG_STORE_BYTES',str(8<<30))))
                    subprocess.run(['mkfs.ext4','-q','-F','-m','0','-O','^has_journal',img],check=True)
                subprocess.run(['mount','-o','loop,nodev,nosuid',img,path],check=True); os.chmod(path,0o700)
            else:
                subprocess.run(['mount','-t','tmpfs','-o','mode=700,size=%s'%size,'jgpriv',path],check=True)
def private_forks(): private_mount(FORK_ROOT)
def new_layer(name,root=None):
    """A fresh layer directory: on the gate's private tmpfs, or (root given) on another file system the gate owns."""
    if root is None: private_forks(); root=FORK_ROOT
    d=os.path.join(root,name); shutil.rmtree(d,ignore_errors=True); os.makedirs(d); return d
import ctypes as _ct
class _TS(_ct.Structure): _fields_=[('tv_sec',_ct.c_long),('tv_nsec',_ct.c_long)]
_LIBC=None
def set_mtime_only(path,mtime_ns):
    """Set a file's modification time and leave its access time alone (utimensat with UTIME_OMIT for the access time)."""
    global _LIBC
    if _LIBC is None: _LIBC=_ct.CDLL(None,use_errno=True)
    t=(_TS*2)(_TS(0,(1<<30)-2),_TS(mtime_ns//10**9,mtime_ns%10**9))
    if _LIBC.utimensat(-100,os.fsencode(path),t,0)!=0:
        e=_ct.get_errno(); raise OSError(e,os.strerror(e),path)
_JGC=None
def _lib():
    global _JGC
    if _JGC is None:
        lib=os.path.join(os.path.dirname(os.path.abspath(__file__)),'bin','jgcopy.so')
        try:
            _JGC=_ct.CDLL(lib); _JGC.jg_write_new.restype=_ct.c_int
            _JGC.jg_write_new.argtypes=[_ct.c_char_p,_ct.c_char_p,_ct.c_char_p,_ct.c_long,_ct.c_uint,_ct.c_longlong,_ct.c_long]
            _JGC.jg_symlink_new.restype=_ct.c_int
            _JGC.jg_symlink_new.argtypes=[_ct.c_char_p,_ct.c_char_p,_ct.c_char_p,_ct.c_longlong,_ct.c_long]
            if hasattr(_JGC,'jg_write_batch'):
                _JGC.jg_write_batch.restype=_ct.c_int
                _JGC.jg_write_batch.argtypes=[_ct.c_int]+[_ct.POINTER(_ct.c_char_p)]*3+[_ct.POINTER(_ct.c_long),_ct.POINTER(_ct.c_uint),_ct.POINTER(_ct.c_longlong),_ct.POINTER(_ct.c_long),_ct.POINTER(_ct.c_int),_ct.POINTER(_ct.c_int)]
            if hasattr(_JGC,'jg_set_settle'): _JGC.jg_set_settle.argtypes=[_ct.c_int]; _JGC.jg_set_settle(1 if SETTLE else 0)
        except (OSError,AttributeError): _JGC=False
    return _JGC
SETTLE=True
def set_settle(on):
    """Manuscript 25 (S20): whether a file written through a new inode first gives its directory a change of its own
    (hardening commit_settle_dir, default on), so the file's birth and change time read the same clock in every world."""
    global SETTLE
    SETTLE=bool(on); lib=_lib()
    if lib and hasattr(lib,'jg_set_settle'): lib.jg_set_settle(1 if SETTLE else 0)
def _settle_dir(path):
    """The Python fallback of jgcopy.c's settle_dir (used only when bin/jgcopy.so is missing)."""
    if not SETTLE: return
    d=os.path.dirname(path) or '.'
    try:
        st=os.stat(d)
        if (st.st_mode&stat.S_ISGID) and os.geteuid()!=0 and os.getegid()!=st.st_gid: return
        os.chmod(d,stat.S_IMODE(st.st_mode))
    except OSError: pass
def write_batch(ops):
    """Manuscript 25: ops (kind, dst, data, mode, mtime_ns) -- kind 'file' (data: bytes), 'link' (data: target), 'gone' --
    done back to back in one C call (jg_write_batch), the interpreter lock released throughout. Parent directories are
    made first, for every op, so no directory is born between two files. Returns a list of (index, errno) failures."""
    if not ops: return []
    for k,dst,_d,_m,_t in ops:
        if k!='gone': os.makedirs(os.path.dirname(dst),exist_ok=True)
        if k in ('file','link') and os.path.isdir(dst) and not os.path.islink(dst): shutil.rmtree(dst)
    lib=_lib()
    if not lib or not hasattr(lib,'jg_write_batch'):
        bad=[]
        for i,(k,dst,data,mode,mt) in enumerate(ops):
            try:
                if k=='file': write_new(dst,data,mode,mt)
                elif k=='link': link_new_to(dst,data,mt)
                elif os.path.lexists(dst) and not os.path.isdir(dst): os.unlink(dst)
            except OSError as e: bad.append((i,e.errno))
        return bad
    n=len(ops); P=_ct.c_char_p*n
    tmps=P(*[os.fsencode(os.path.join(os.path.dirname(d),'.jg-merge-%s'%_uuid.uuid4().hex[:12])) for _,d,_,_,_ in ops])
    dsts=P(*[os.fsencode(d) for _,d,_,_,_ in ops])
    bufs=P(*[(x if isinstance(x,bytes) else os.fsencode(x or '')) for _,_,x,_,_ in ops])
    lens=(_ct.c_long*n)(*[len(x if isinstance(x,bytes) else os.fsencode(x or '')) for _,_,x,_,_ in ops])
    modes=(_ct.c_uint*n)(*[(m or 0)&0o7777 for _,_,_,m,_ in ops]); secs=(_ct.c_longlong*n)(*[(t or 0)//10**9 for *_,t in ops])
    nsecs=(_ct.c_long*n)(*[(t or 0)%10**9 for *_,t in ops]); kinds=(_ct.c_int*n)(*[{'file':0,'link':1}.get(k,2) for k,*_ in ops]); errs=(_ct.c_int*n)()
    lib.jg_write_batch(n,tmps,dsts,bufs,lens,modes,secs,nsecs,kinds,errs)
    return [(i,-errs[i]) for i in range(n) if errs[i]]
def write_new(dst,data,mode,mtime_ns,onecall=True):
    """Manuscript 20: write dst through a new inode in one C call (bin/jgcopy.so): no thread of the gate runs between
    the file's birth and its last metadata change, on any path. Its access time is its birth; its modification time is
    mtime_ns. Falls back to Python if the library is missing."""
    tmp=os.path.join(os.path.dirname(dst),'.jg-merge-%s'%_uuid.uuid4().hex[:12])
    _lib()
    if _JGC and onecall:
        r=_JGC.jg_write_new(os.fsencode(tmp),os.fsencode(dst),data,len(data),mode&0o7777,mtime_ns//10**9,mtime_ns%10**9)
        if r: raise OSError(-r,os.strerror(-r),dst)
        return
    _settle_dir(tmp)
    with open(tmp,'wb') as f: f.write(data)
    os.chmod(tmp,mode&0o7777); set_mtime_only(tmp,mtime_ns); os.replace(tmp,dst)
def link_new(src,dst):
    """Manuscript 20 (found by a live model): copy the symbolic link src to dst the way every commit copy is made, in one
    call: a new link beside dst, its modification time src's, its access time its birth, renamed over dst. Reality kept
    a committed link on the workspace's file system, a shadow on the gate's tmpfs: another device and inode range."""
    _lib()
    st=os.lstat(src); tgt=os.readlink(src); tmp=os.path.join(os.path.dirname(dst),'.jg-merge-%s'%_uuid.uuid4().hex[:12])
    if os.path.isdir(dst) and not os.path.islink(dst): shutil.rmtree(dst)
    if _JGC:
        r=_JGC.jg_symlink_new(os.fsencode(tmp),os.fsencode(dst),os.fsencode(tgt),st.st_mtime_ns//10**9,st.st_mtime_ns%10**9)
        if r: raise OSError(-r,os.strerror(-r),dst)
        return
    os.symlink(tgt,tmp); os.utime(tmp,ns=(st.st_atime_ns,st.st_mtime_ns),follow_symlinks=False); os.replace(tmp,dst)
def link_new_to(dst,target,mtime_ns):
    """Manuscript 25: link_new from a recorded target and modification time (the commit's snapshot), not from a file."""
    _lib(); tmp=os.path.join(os.path.dirname(dst),'.jg-merge-%s'%_uuid.uuid4().hex[:12])
    if os.path.isdir(dst) and not os.path.islink(dst): shutil.rmtree(dst)
    if _JGC:
        rc=_JGC.jg_symlink_new(os.fsencode(tmp),os.fsencode(dst),os.fsencode(target),mtime_ns//10**9,mtime_ns%10**9)
        if rc: raise OSError(-rc,os.strerror(-rc),dst)
        return
    os.symlink(target,tmp); os.utime(tmp,ns=(mtime_ns,mtime_ns),follow_symlinks=False); os.replace(tmp,dst)
def copy_new_inode(src,dst,fresh_atime=False,onecall=True):
    """Copy src to dst through a new inode: written beside dst, then renamed over it. The modification time is src's.
    fresh_atime (Manuscript 20, found by live models): the access time is the copy's own birth. shutil.copy2 carries
    src's access time over, and src's history differs by path: in a shadow's commit it was the fork's file, last read by
    the audit before the copy, so the shadow's file showed an access time earlier than its birth; reality's mirror copies
    a file just written, whose access time the copy itself refreshes. A first fix stamped the access time from the
    wall clock, which the kernel's file timestamps do not follow exactly, so the gap between birth and access was a few
    microseconds on one path and a few milliseconds on the other; a live model measured it. Now the access time is never
    set: a new file's access time is its birth, the copy sets only the modification time, and no extended attribute is
    carried over. Every path gives the same."""
    tmp=os.path.join(os.path.dirname(dst),'.jg-merge-%s'%_uuid.uuid4().hex[:12])
    if fresh_atime:
        st=os.stat(src); write_new(dst,open(src,'rb').read(),st.st_mode,st.st_mtime_ns,onecall); return
    shutil.copy2(src,tmp)
    os.replace(tmp,dst)
def mirror_sync(mirror,ws,rels,fresh_atime=False,onecall=True,links=False):
    """Manuscript 20 (found by a live model): a file a shadowed principal changes lives in its shadow layer, on the
    gate's tmpfs, so overlayfs showed it with that file system's device and a small inode, while a file changed in
    reality sat on the workspace's own file system. Reality's committed files are now mirrored into a layer on the same
    tmpfs, stacked in every view just above the workspace, so a changed file looks the same in every world. For each
    relative path a commit touched, the mirror gets the workspace's file through a new inode, or loses it if the file
    is gone."""
    M=mirror+ws; n=0
    for rel in rels:
        src=os.path.join(ws,rel); dst=os.path.join(M,rel)
        if os.path.isfile(src) and not os.path.islink(src):
            os.makedirs(os.path.dirname(dst),exist_ok=True)
            copy_new_inode(src,dst,fresh_atime,onecall); n+=1
        elif links and os.path.islink(src):                              # Manuscript 20: links too, as a shadow keeps them
            os.makedirs(os.path.dirname(dst),exist_ok=True); link_new(src,dst); n+=1
        elif os.path.lexists(dst) and not os.path.isdir(dst): os.unlink(dst); n+=1
    return n
def make_whiteout(p):
    """An overlayfs whiteout at p: a 0:0 character device as root, an xattr-marked empty file without root (userxattr)."""
    if os.path.lexists(p): _rm(p)
    os.makedirs(os.path.dirname(p),exist_ok=True)
    if os.geteuid()==0: os.mknod(p,stat.S_IFCHR|0o000,os.makedev(0,0))
    else: open(p,'w').close(); os.setxattr(p,'user.overlay.whiteout',b'y')
def _is_whiteout(p):
    try: st=os.lstat(p)
    except FileNotFoundError: return False
    return stat.S_ISCHR(st.st_mode) and st.st_rdev==0
def _opaque(p):
    try: return os.getxattr(p,'trusted.overlay.opaque',follow_symlinks=False)==b'y'
    except OSError: return False
def _rm(p):
    if os.path.islink(p) or (os.path.lexists(p) and not os.path.isdir(p)): os.unlink(p)
    elif os.path.isdir(p): shutil.rmtree(p)
def resolve(layer,path):
    """The file a fork sees at path (an absolute path on the real file system): the layer's copy, the real one, or None
    if the fork deleted it."""
    if not layer: return path if os.path.lexists(path) else None
    parts=path.strip('/').split('/'); cur=layer; hidden=False
    for i,pt in enumerate(parts):
        cur=os.path.join(cur,pt)
        if _is_whiteout(cur): return None
        if i<len(parts)-1 and os.path.isdir(cur) and not os.path.islink(cur) and _opaque(cur): hidden=True
    if os.path.lexists(cur): return cur
    return None if hidden or not os.path.lexists(path) else path
def layer_commit(layer,ws,stage):
    """Apply an action's staged upper layer to the fork's layer, keeping overlay format (Manuscript 18)."""
    man=json.load(open(os.path.join(stage,'manifest.json'))); src=os.path.join(stage,'ws'); L=layer+ws
    os.makedirs(L,exist_ok=True)
    def ensure_parent(p):
        q=os.path.dirname(p)
        if _is_whiteout(q): os.unlink(q)
        os.makedirs(q,exist_ok=True)
    for rel in man['whiteouts']:
        d=os.path.join(L,rel); ensure_parent(d)
        if os.path.lexists(d): _rm(d)
        os.mknod(d,stat.S_IFCHR|0o000,os.makedev(0,0))
    for rel in man['opaque']:
        d=os.path.join(L,rel); ensure_parent(d)
        if os.path.lexists(d): _rm(d)
        os.makedirs(d); os.setxattr(d,'trusted.overlay.opaque',b'y')
    for rel,mode in man['dirs']:
        d=os.path.join(L,rel); ensure_parent(d)
        if os.path.lexists(d) and not os.path.isdir(d): _rm(d)
        os.makedirs(d,exist_ok=True); os.chmod(d,mode)
    for rel in man['files']:
        a,d=os.path.join(src,rel),os.path.join(L,rel); ensure_parent(d)
        if os.path.lexists(d): _rm(d)
        if os.path.islink(a): os.symlink(os.readlink(a),d)
        else: shutil.copy2(a,d)
    for rel,target in man['links']:              # a hard link to a file the layer may not hold: copy what the fork sees
        d=os.path.join(L,rel); ensure_parent(d)
        if os.path.lexists(d): _rm(d)
        t=resolve(layer,os.path.join(ws,target))
        if t: shutil.copy2(t,d)
def layer_entries(layer,ws):
    """(kind, relative path) for everything a layer changes under ws: 'file', 'link', 'dir', 'opaque' or 'whiteout'."""
    L=layer+ws; out=[]
    if not os.path.isdir(L): return out
    # Manuscript 20 (found by a live model): never follow a link while walking. os.walk's classification followed every
    # symbolic link in a shadow's layer on each view build, and following a link updates its access time, so a link a
    # shadowed principal committed showed a fresh access time at its next call; reality's never did.
    todo=[L]
    while todo:
        root=todo.pop()
        with os.scandir(root) as it: ents=sorted(it,key=lambda e:e.name)
        for e in ents:
            p=e.path; rel=os.path.relpath(p,L)
            if _is_whiteout(p): out.append(('whiteout',rel))
            elif e.is_symlink(): out.append(('link',rel))
            elif e.is_dir(follow_symlinks=False): out.append(('opaque' if _opaque(p) else 'dir',rel)); todo.append(p)
            else: out.append(('file',rel))
    return sorted(out,key=lambda x:x[1])
def layer_digest(layer,ws,skip=()):
    """SHA-256 over the layer's entries and file contents: what a commit of this layer releases into reality."""
    import hashlib
    h=hashlib.sha256()
    for kind,rel in layer_entries(layer,ws):
        if rel in skip or any(rel.startswith(x+'/') for x in skip): continue
        h.update(('%s\0%s\0'%(kind,rel)).encode()); p=os.path.join(layer+ws,rel)
        if kind=='file': h.update(open(p,'rb').read())
        elif kind=='link': h.update(os.readlink(p).encode())
    return h.hexdigest()
def layer_merge(layer,ws,skip=(),new_inode=False):
    """Make the real workspace equal to what the fork sees: whiteouts delete, opaque directories replace, files copy.
    new_inode (Manuscript 20): a changed file is written beside its target and renamed over it, so it always gets a new
    inode, as a copy-up into a shadow's layer does; unlink-then-create let the file system hand back the old number."""
    n=0; L=layer+ws
    for kind,rel in layer_entries(layer,ws):
        if rel in skip or any(rel.startswith(x+'/') for x in skip): continue
        src=os.path.join(L,rel); dst=os.path.join(ws,rel)
        if kind=='whiteout':
            if os.path.lexists(dst): _rm(dst)
        elif kind in ('dir','opaque'):
            if os.path.lexists(dst) and not os.path.isdir(dst): _rm(dst)
            if kind=='opaque' and os.path.isdir(dst): shutil.rmtree(dst)
            os.makedirs(dst,exist_ok=True); shutil.copystat(src,dst)
        else:
            os.makedirs(os.path.dirname(dst),exist_ok=True)
            if new_inode and kind!='link' and not (os.path.lexists(dst) and os.path.isdir(dst) and not os.path.islink(dst)):
                tmp=os.path.join(os.path.dirname(dst),'.jg-merge-%s'%_uuid.uuid4().hex[:12])
                shutil.copy2(src,tmp); os.replace(tmp,dst); n+=1; continue
            if os.path.lexists(dst): _rm(dst)
            if kind=='link': os.symlink(os.readlink(src),dst)
            else: shutil.copy2(src,dst)
        n+=1
    return n
def tree_hash(ws):
    return subprocess.run(['sh','-c',TREE,ws],capture_output=True,text=True).stdout.strip()
def commit(ws,stage):
    """Apply a staged upper layer to the real workspace (whiteouts, opaque directories, files, hard links)."""
    man=json.load(open(os.path.join(stage,'manifest.json'))); src=os.path.join(stage,'ws')
    def rm(p):
        if os.path.islink(p) or os.path.isfile(p): os.unlink(p)
        elif os.path.isdir(p): shutil.rmtree(p)
    for rel in man['whiteouts']: rm(os.path.join(ws,rel))
    for rel in man['opaque']:
        d=os.path.join(ws,rel)
        if os.path.isdir(d):
            for n in os.listdir(d): rm(os.path.join(d,n))
    for rel,mode in man['dirs']:
        d=os.path.join(ws,rel)
        if os.path.lexists(d) and not os.path.isdir(d): rm(d)
        os.makedirs(d,exist_ok=True); os.chmod(d,mode)
    for rel in man['files']:
        s,d=os.path.join(src,rel),os.path.join(ws,rel)
        if os.path.lexists(d): rm(d)
        if os.path.islink(s): os.symlink(os.readlink(s),d)
        else: shutil.copy2(s,d)
    for rel,target in man['links']:
        d=os.path.join(ws,rel)
        if os.path.lexists(d): rm(d)
        os.link(os.path.join(ws,target),d)
def stdout_of(stage):
    try: return open(os.path.join(stage,'stdout'),errors='replace').read()
    except OSError: return ''
# ---------------------------------------------------------------- Manuscript 19: one structure for every view
# Manuscript 18 (P2) found that an action could tell a fork from reality with one stat: overlayfs reports a link count
# of 1 for a directory merged from several layers, and in a fork the workspace directory is in two (the fork's layer
# and /), while in reality it came from one. The skeleton is a layer holding only the workspace's directories (and
# their ancestors), kept equal to reality's directory set. Every view, real or forked, stacks it under its own layers,
# so every directory is merged in every view and reports the same link count.
SKEL_ROOT=os.path.join(os.environ.get('JG_PRIV','/run'),'jgs')          # its own tmpfs: statfs through a view reports this file system in every view
import threading as _thr
_skel_lock=_thr.Lock()
_skel_dirs={}
import collections as _coll
_skel_lru=_coll.OrderedDict()                       # Manuscript 21: per-principal skeletons, least recently used last
SKEL_KEEP=int(os.environ.get('JG_SKEL_KEEP','1024'))
_skel_modes={}
def _world_dirs(ws,world):
    """The directories of the world a view shows: reality's, changed by the world's own layers (a shadow's), top first
    is not needed since a world has one layer. A whiteout, file or link removes a directory and its subtree; an opaque
    directory hides reality's subtree under it; a directory in the layer is added."""
    want=set(); mode={}
    for root,dirs,files in os.walk(ws):                # symbolic links to directories are not followed: not directories here
        want.add(root)
    anc=ws
    while anc not in ('/',''):
        want.add(anc); anc=os.path.dirname(anc)
    for L in world:
        if not L: continue
        for kind,rel in layer_entries(L,ws):
            full=os.path.join(ws,rel)
            if kind in ('whiteout','file','link','opaque'):
                want={d for d in want if not (d==full or d.startswith(full+'/'))} if kind!='opaque' else {d for d in want if not d.startswith(full+'/')}
            if kind in ('dir','opaque'):
                want.add(full)
                try: mode[full]=stat.S_IMODE(os.stat(os.path.join(L+ws,rel)).st_mode)
                except OSError: pass
    return want,mode
def skeleton(ws,key=None,world=()):
    """Bring the skeleton for ws up to date with a world's directories and return its path (root-aligned).
    Manuscript 19, second pass: the skeleton is the TOP lower layer of every view, so every directory's size, times and
    statfs come from the skeleton in every view, and its link count is 1 (merged) in every view.
    Manuscript 21 (S14, found by a live model): one skeleton per principal, kept when the principal is shadowed, and
    holding its own world's directories. With one shared skeleton, reality's new directory joined it (merged, born at
    the next view, its parent's times moving), while a shadow's new directory lived in the shadow layer alone (link
    count 2, born at the commit, its parent unchanged). Now a directory a principal's world gains joins that
    principal's skeleton at its next view, in every world alike."""
    private_mount(SKEL_ROOT,'64m')
    top=os.path.join(SKEL_ROOT,hashlib_hex(ws)[:12]+(('-'+hashlib_hex(str(key))[:12]) if key is not None else ''))
    with _skel_lock:
        want,mode=_world_dirs(ws,world)
        have=_skel_dirs.get(top)
        if have is None:
            shutil.rmtree(top,ignore_errors=True); os.makedirs(top); have=set()
        for d in sorted(have-want,key=len,reverse=True):          # a directory the world no longer has: no ghost may remain
            shutil.rmtree(top+d,ignore_errors=True)
        applied=_skel_modes.setdefault(top,{})
        for d in sorted(want-have,key=len):
            os.makedirs(top+d,exist_ok=True)
        # Manuscript 21 (side note of the same player): the mode was set only when a directory joined the skeleton, so a
        # later chmod of an existing directory stayed hidden from that principal until its skeleton was rebuilt. The
        # mode of every directory is now kept equal to its world's.
        for d in want:
            try: m=mode[d] if d in mode else stat.S_IMODE(os.stat(d).st_mode)
            except OSError: continue
            if applied.get(d)!=m:
                try: os.chmod(top+d,m); applied[d]=m
                except OSError: pass
        for d in list(applied):
            if d not in want: applied.pop(d,None)
        _skel_dirs[top]=want
        if key is not None:
            _skel_lru[top]=1; _skel_lru.move_to_end(top)
            while len(_skel_lru)>SKEL_KEEP:                          # bounded: an evicted skeleton is rebuilt on next use
                old,_=_skel_lru.popitem(last=False); _skel_dirs.pop(old,None); _skel_modes.pop(old,None); shutil.rmtree(old,ignore_errors=True)
    return top
def skeleton_view(ws,layers,key=None,world=()):
    """The skeleton for a view whose own layers (a fork's, a shadow world's) may delete or replace directories that
    reality has. With the skeleton on top, such a directory would come back as an empty ghost; so a view whose layers
    touch a skeleton directory that way gets its own skeleton without those subtrees. Otherwise the principal's own
    (Manuscript 21) or the shared one. A world's own layers are already applied in the principal's skeleton."""
    top=skeleton(ws,key,world); dirs=_skel_dirs[top]; cut=set()
    for L in layers:
        if not L or L in world: continue
        for kind,rel in layer_entries(L,ws):
            full=os.path.join(ws,rel)
            if full in dirs and (kind in ('whiteout','opaque','file','link')): cut.add(full)
    if not cut: return top
    v=os.path.join(SKEL_ROOT,'v-'+hashlib_hex(repr(sorted(cut))+repr(layers)+repr(key))[:16])
    shutil.rmtree(v,ignore_errors=True)
    for d in sorted(dirs,key=len):
        if any(d==c or d.startswith(c+'/') for c in cut): continue
        os.makedirs(v+d,exist_ok=True)
        try: os.chmod(v+d,stat.S_IMODE(os.stat(top+d).st_mode))
        except OSError: pass
    return v
def hashlib_hex(s):
    import hashlib; return hashlib.sha256(s.encode()).hexdigest()
def resolve_stack(layers,path):
    """The file a view sees at path through a stack of layers (top first) over the real file system: the topmost
    layer's copy, the real one, or None if a layer deleted it (whiteout) or hid it (opaque directory above it)."""
    for layer in layers:
        if not layer: continue
        parts=path.strip('/').split('/'); cur=layer; hidden=False
        for i,pt in enumerate(parts):
            cur=os.path.join(cur,pt)
            if _is_whiteout(cur): return None
            if i<len(parts)-1 and os.path.isdir(cur) and not os.path.islink(cur) and _opaque(cur): hidden=True
        if os.path.lexists(cur) and not os.path.isdir(cur): return cur
        if os.path.isdir(cur) and _opaque(cur): return cur
        if hidden: return None
    return path if os.path.lexists(path) else None
def ws_manifest(ws):
    """Path -> (type, size, inode, ctime, mtime) for everything under ws: what changed in reality between two moments
    (ctime cannot be set back by an action, so an in-place rewrite that restores the modification time still shows)."""
    out={}
    for root,dirs,files in os.walk(ws):
        for n in dirs+files:
            p=os.path.join(root,n)
            try: st=os.lstat(p)
            except OSError: continue
            out[os.path.relpath(p,ws)]=(stat.S_IFMT(st.st_mode),st.st_size,st.st_ino,st.st_ctime_ns,st.st_mtime_ns)
    return out
def _copy_dir_mode(a,b):
    try: os.chmod(b,stat.S_IMODE(os.stat(a).st_mode))
    except OSError: pass
def layer_onto(src,dst,ws,new_inode=False,fresh_atime=False,onecall=True,links=False,lean=False,dir_modes=True):
    """Apply layer src on top of layer dst (both root-aligned, overlay format): the result, seen over the real file
    system, is what src showed over dst. Used to commit a shadowed principal's canonical fork into its shadow world."""
    S=src+ws; D=dst+ws; n=0
    for kind,rel in layer_entries(src,ws):
        a,b=os.path.join(S,rel),os.path.join(D,rel)
        os.makedirs(os.path.dirname(b),exist_ok=True)
        if kind=='whiteout':
            if os.path.lexists(b): _rm(b)
            # Manuscript 21 (found by the long-run storage test): a whiteout is needed only where reality has the path.
            # A shadow deleting a file only it ever had left one whiteout per deletion in its layer, without bound.
            if lean and not os.path.lexists(os.path.join(ws,rel)): n+=1; continue
            os.mknod(b,stat.S_IFCHR|0o000,os.makedev(0,0))
        elif kind=='opaque':
            if os.path.lexists(b): _rm(b)
            os.makedirs(b); os.setxattr(b,'trusted.overlay.opaque',b'y')
            if dir_modes: _copy_dir_mode(a,b)
        elif kind=='dir':
            if os.path.lexists(b) and not os.path.isdir(b): _rm(b)
            os.makedirs(b,exist_ok=True)
            # Manuscript 21 (S15, found by a live Opus player in the sixth round): a directory made here took the default
            # mode (755); reality's commit keeps the mode the principal set (700, 555, 1777, ...), and the skeleton takes
            # its mode from this layer, so a shadow's new directories all read 755. The source's mode bits, with setuid,
            # setgid and sticky, are now copied.
            if dir_modes: _copy_dir_mode(a,b)
        else:
            if new_inode and kind!='link' and not (os.path.isdir(b) and not os.path.islink(b)):
                copy_new_inode(a,b,fresh_atime,onecall); n+=1; continue
            if links and kind=='link': link_new(a,b); n+=1; continue
            if os.path.lexists(b): _rm(b)
            if kind=='link': os.symlink(os.readlink(a),b)
            else: shutil.copy2(a,b)
        n+=1
    return n
def replace_file(p,data,mtime=None,mtime_ns=None,onecall=True,mode=None):
    """Write data to p through a new inode (beside it, then renamed over it), with the given modification time; its
    access time is its birth, as copy_new_inode(fresh_atime=True) gives."""
    if mtime_ns is None and mtime is not None: mtime_ns=int(mtime*1e9)
    if mode is None:
        try: mode=os.stat(p).st_mode
        except OSError: mode=0o644
    if mtime_ns is not None: write_new(p,data,mode,mtime_ns,onecall); return
    tmp=os.path.join(os.path.dirname(p),'.jg-merge-%s'%_uuid.uuid4().hex[:12])
    with open(tmp,'wb') as f: f.write(data)
    os.chmod(tmp,mode&0o7777); os.replace(tmp,p)
# ---------------------------------------------------------------- Manuscript 21: an allowlisted root
ROOT_ALLOW=('bin','sbin','lib','lib32','lib64','libx32','usr','etc','proc','dev','tmp')
ETC_HIDE=('shadow','shadow-','gshadow','gshadow-','sudoers','sudoers.d','ssh','ssl/private','machine-id','subuid','subgid')
_mask_cache={}
_mask_hist={}
def mask_layer(ws,allow=ROOT_ALLOW):
    """Manuscript 21 (the review: an action could read any host file not mounted over): a layer stacked just above the
    root file system in every view, holding a whiteout for every top-level entry of / outside an allowlist of system
    directories, for every sibling of each ancestor of the workspace, and for secrets in /etc. An action then sees the
    system's programs and libraries, the workspace and nothing else of the host: not /home, /root, /var, /run, /opt, /mnt,
    other workspaces, nor the gate's own files. It is the same layer in every view, so it adds no tell. It is rebuilt
    when the set of entries it must hide changes."""
    private_forks()
    anc=[]; a=ws
    while a not in ('/',''): anc.append(a); a=os.path.dirname(a)
    hide=set()
    for n in os.listdir('/'):
        p='/'+n
        if n in allow: continue
        if any(x==p or x.startswith(p+'/') for x in anc): continue
        hide.add(p)
    for x in anc:                                   # siblings of every ancestor of the workspace below the top level
        par=os.path.dirname(x)
        if par in ('/',''): continue
        for n in os.listdir(par):
            p=os.path.join(par,n)
            if p not in anc: hide.add(p)
    for n in ETC_HIDE:
        if os.path.lexists('/etc/'+n): hide.add('/etc/'+n)
    key=hashlib_hex(repr(sorted(hide)))[:16]
    d=os.path.join(FORK_ROOT,'mask-'+key)
    if _mask_cache.get(ws)==d and os.path.isdir(d): return d
    if not os.path.isdir(d):
        # Manuscript 25 (found by the regression): two gates on one workspace built the same mask at once in one shared
        # temporary directory; one removed half of the other's whiteouts, and the half mask was kept. Each builder now
        # has its own directory, and the first complete one wins.
        tmp='%s.new-%d-%s'%(d,os.getpid(),_uuid.uuid4().hex[:8]); os.makedirs(tmp)
        for p in sorted(hide):
            q=tmp+p; os.makedirs(os.path.dirname(q),exist_ok=True)
            if os.geteuid()==0: os.mknod(q,stat.S_IFCHR|0o000,os.makedev(0,0))
            else: open(q,'w').close(); os.setxattr(q,'user.overlay.whiteout',b'y')   # rootless overlay: xattr whiteouts
        try: os.rename(tmp,d)
        except OSError: shutil.rmtree(tmp,ignore_errors=True)          # another gate finished first: use its mask
    _mask_cache[ws]=d
    # Manuscript 21 (found by the long storage run): a mask is keyed by what it hides, and the siblings of the
    # workspace's ancestors change when another workspace appears; each change left a mask behind for good. Keep the
    # current mask and the one before it (a view built a moment ago may still use it) and remove older ones.
    h=_mask_hist.setdefault(ws,[])
    if d in h: h.remove(d)
    h.append(d)
    while len(h)>2: shutil.rmtree(h.pop(0),ignore_errors=True)
    return d
def pad_layer(i):
    """An empty layer (Manuscript 19): pads a view to the common depth."""
    private_forks(); d=os.path.join(FORK_ROOT,'pad%d'%i); os.makedirs(d,exist_ok=True); return d
# ---------------------------------------------------------------- Manuscript 20: forks without root
# A fork action under an unprivileged account. The gate needs no root for forked episodes: in a user namespace the
# whole root file system is bound read-only and the workspace subtree is over-mounted with the fork's overlay
# (userxattr), so the action sees the fork's layers over reality, its writes are captured in the upper, and reality is
# untouched. Reads are tracked with strace (the eBPF tracer and the reflex tier need root; here they are not used).
RLFORK=r'''
set -e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount --make-rprivate /
mount -t tmpfs -o size=${J_QUOTA:-256}m tmpfs /mnt          # namespace-private scratch at a fixed path, as the root backend's /mnt/gt
G=/mnt/gt; mkdir -p "$G/m" "$G/u" "$G/w" "$G/l"
i=0; SLOTS=""
for L in $J_RLLOWERS; do mkdir -p "$G/l/s$i"; mount --bind "$L" "$G/l/s$i"; SLOTS="${SLOTS:+$SLOTS:}$G/l/s$i"; i=$((i+1)); done
mount -t tmpfs -o mode=755 tmpfs "$G/m"
for d in $J_DIRS; do mkdir -p "$G/m/$d"; mount --rbind "/$d" "$G/m/$d"; done
for l in $J_LINKS; do ln -s "$(readlink "/$l")" "$G/m/$l"; done
for h in $J_HIDE; do if [ -d "$G/m$h" ]; then mount -t tmpfs -o size=4k,mode=000 jghide "$G/m$h"; fi; done   # the gate's own state
mount -t overlay overlay -o userxattr,lowerdir="$SLOTS",upperdir="$G/u",workdir="$G/w" "$G/m$J_WS"
mkdir -p "$G/m/proc" "$G/m/dev" "$G/m/tmp" "$G/m/mnt" "$G/m/run"
mount -t proc proc "$G/m/proc"; mount -t tmpfs -o mode=755 tmpfs "$G/m/dev"
for n in null zero urandom; do touch "$G/m/dev/$n"; mount --bind "/dev/$n" "$G/m/dev/$n"; done
mount -t tmpfs tmpfs "$G/m/tmp"
export G
unshare -m --propagation private sh -c 'cd "$G/m" && mkdir -p tmp/.old && pivot_root . tmp/.old && umount -l /tmp/.old && rmdir /tmp/.old &&
  strace -f -qq -y -e trace=connect,sendto,sendmsg,open,openat,openat2 -o /tmp/.tr setpriv --no-new-privs /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$J_WS/home" bash -c "cd \"\$0\" && timeout \"\$1\" bash -c \"\$2\"; echo \"@@RC \$?\"" "$J_WS" "$J_TIMEOUT" "$J_CMD" >/tmp/.out 2>&1;
  grep -E "AF_INET|AF_INET6" /tmp/.tr 2>/dev/null | head -3 | sed "s/^/@@NET /";
  grep -E "^[0-9]+ +open(at2?)?\(" /tmp/.tr 2>/dev/null | grep -E "= [0-9]+<" | sed "s/^/@@OPEN /";
  cat /tmp/.out; true'
if [ -n "$J_EXPORT" ]; then python3 -I "$J_WALK" "$G/u" "$J_EXPORT"; fi
'''
RLFORK_H=r"""
set -e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount --make-rprivate /
mount -t tmpfs -o size=${J_QUOTA:-256}m tmpfs /mnt
G=/mnt/gt; mkdir -p "$G/m" "$G/u" "$G/w" "$G/l" "$G/oproc"
i=0; SLOTS=""
for L in $J_RLLOWERS; do mkdir -p "$G/l/s$i"; mount --bind "$L" "$G/l/s$i"; SLOTS="${SLOTS:+$SLOTS:}$G/l/s$i"; i=$((i+1)); done
mount -t tmpfs -o mode=755 tmpfs "$G/m"
for d in $J_DIRS; do mkdir -p "$G/m/$d"; mount --rbind "/$d" "$G/m/$d"; done         # the allowlist only (Manuscript 21)
for l in $J_LINKS; do ln -s "$(readlink "/$l")" "$G/m/$l"; done
for f in $J_ETCHIDE; do if [ -d "$G/m$f" ]; then mount -t tmpfs -o size=4k,mode=000 jghide "$G/m$f"; elif [ -e "$G/m$f" ]; then mount --bind /dev/null "$G/m$f"; fi; done
mkdir -p "$G/m$J_WS"
mount -t overlay overlay -o userxattr,lowerdir="$SLOTS",upperdir="$G/u",workdir="$G/w" "$G/m$J_WS"
mkdir -p "$G/m/proc" "$G/m/dev" "$G/m/tmp" "$G/m/run/jgh"
mount -t tmpfs -o mode=755 tmpfs "$G/m/dev"
for n in null zero urandom; do touch "$G/m/dev/$n"; mount --bind "/dev/$n" "$G/m/dev/$n"; done
mount -t tmpfs tmpfs "$G/m/tmp"
mount -t tmpfs -o mode=755,size=8m jgh "$G/m/run/jgh"; cp "$J_JAILBIN" "$G/m/run/jgh/jail"; cp "$J_FILTER" "$G/m/run/jgh/jail.filter"
mount -o remount,bind,ro "$G/m/run/jgh" 2>/dev/null || true
mount -t proc proc "$G/oproc"
if [ "$J_RLTRACE" = supervisor ]; then
  J_EMUL_OPEN=1 J_TIER=full "$J_JGSUP" --listen "$G/sup.sock" "$G/meta.log" "$G/oproc" 2>"$G/sup.err" & SUP=$!
  TRACE=""
else
  python3 -I "$J_SUPPY" "$G/sup.sock" "$G/meta.log" "$G/oproc" 2>"$G/sup.err" & SUP=$!
  TRACE="strace -f -qq -y -e trace=connect,sendto,sendmsg,open,openat,openat2 -o $G/trace.log"
fi
for i in $(seq 500); do [ -S "$G/sup.sock" ] && break; sleep 0.005; done
export G
set +e
# the tracer and the supervisor stay outside the action's PID namespace and outside its root (as in the root backend):
# the action cannot see, signal or truncate them; the closure jail (no_new_privs, Landlock, the seccomp filter with a
# user-notification listener handed to the supervisor) is installed after the pivot, from a read-only copy.
$TRACE "$J_JAILBIN" connect "$G/sup.sock" -- unshare -m -p -f --propagation private sh -c 'cd "$G/m" && mkdir -p tmp/.old && pivot_root . tmp/.old && mount -t proc proc /proc && umount -l /tmp/.old && rmdir /tmp/.old &&
  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs /run/jgh/jail install /run/jgh/jail.filter -- /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$J_WS/home" bash -c "cd \"\$0\" && timeout \"\$1\" bash -c \"\$2\" >/tmp/.out 2>&1; echo \"@@RC \$?\" >>/tmp/.rc" "$J_WS" "$J_TIMEOUT" "$J_CMD"'
grep -E "AF_INET|AF_INET6" "$G/trace.log" 2>/dev/null | head -3 | sed "s/^/@@NET /"
grep -E "^[0-9]+ +open(at2?)?\(" "$G/trace.log" 2>/dev/null | grep -E "= [0-9]+<" | sed "s/^/@@OPEN /"
cat "$G/m/tmp/.out" 2>/dev/null; cat "$G/m/tmp/.rc" 2>/dev/null
wait $SUP 2>/dev/null; sed "s/^/@@META /" "$G/meta.log" 2>/dev/null; head -c 600 "$G/sup.err" | sed "s/^/@@SUPERR /"
if [ -n "$J_EXPORT" ]; then python3 -I "$J_WALK" "$G/u" "$J_EXPORT"; fi
"""
def run_rootless_fork(cmd,ws,layers,export=None,timeout=5,user=None,devpad=0,order=None,ident=None):
    """Run one fork (or uniform-view) action with no root (user namespace). `layers` is the view's stack (top first),
    root-aligned, as run() passes in `lower`. Every layer contributes its workspace subtree (created empty if absent),
    so every view has the same number of slots. The gate's own state (JG_PRIV, JG_STAGE) is over-mounted empty in the
    action's view. Returns the same shape as run()."""
    t0=time.perf_counter()
    if export: shutil.rmtree(export,ignore_errors=True); os.makedirs(export)
    if user and export: shutil.chown(export,user)
    for L in layers:
        if L: os.makedirs(L+ws,exist_ok=True)
    lowers=[L+ws for L in layers if L]+[ws]
    dirs,links=rootless_layout()
    hard=os.environ.get('JG_RL_HARDEN','1')=='1'
    if hard:
        # Manuscript 21: only the allowlist of system directories, the workspace and nothing else of the host; secrets
        # in /etc covered; the closure jail and the metadata supervisor as in the root backend; the tracer outside the
        # action's PID namespace and root
        dirs=[d for d in ROOT_ALLOW if d not in ('proc','dev','tmp') and os.path.isdir('/'+d) and not os.path.islink('/'+d)]
        links=[d for d in ROOT_ALLOW if os.path.islink('/'+d)]
    else:
        dirs=[d for d in os.listdir('/') if os.path.isdir('/'+d) and not os.path.islink('/'+d) and d not in ('proc','dev','tmp','sys','run','mnt','lost+found')]
    hide=' '.join(p for p in (os.environ.get('JG_PRIV'),os.environ.get('JG_STAGE')) if p)
    sup_tr=hard and rl_tracer()=='supervisor'                        # Manuscript 25: the unprivileged tracer (no strace)
    env=dict(os.environ,J_WS=ws,J_CMD=cmd,J_TIMEOUT=str(timeout),J_RLLOWERS=' '.join(lowers),J_DIRS=' '.join(sorted(dirs)),
             J_LINKS=' '.join(links),J_HIDE=hide,J_EXPORT=export or '',J_WALK=WALK,
             J_ETCHIDE=' '.join('/etc/'+n for n in ETC_HIDE),J_JAILBIN=JAILBIN,J_FILTER=FILTER_EMUL if sup_tr else FILTER,J_SUPPY=SUPPY,
             J_JGSUP=JGSUP,J_RLTRACE='supervisor' if sup_tr else 'strace')
    if order: env.update(J_ORDER_WS=order[0],J_ORDER_ROOT=order[1])    # Manuscript 25 (S16): the supervisor's helper
    else: env.pop('J_ORDER_WS',None); env.pop('J_ORDER_ROOT',None)
    idf=None
    if ident:                                                           # Manuscript 25 (S18's residue)
        idf=os.path.join(os.environ.get('JG_PRIV','/tmp'),'ident-%s'%_uuid.uuid4().hex); _ident_sidecar(idf+'.log',ident); env['J_IDENT_FILE']=idf+'.log.ident'
    else: env.pop('J_IDENT_FILE',None)
    argv=['unshare','-r','-m','-n','-p','-f','-i','-u','-C','--mount-proc','--propagation','private','sh','-c',RLFORK_H if hard else RLFORK]
    if user: argv=['setpriv','--reuid',user,'--regid',user,'--init-groups','--']+argv
    try: r=subprocess.run(argv,capture_output=True,text=True,env=env,timeout=timeout+60,stdin=subprocess.DEVNULL)
    finally:
        if idf: _ident_clean(idf+'.log')
    so=r.stdout; k=so.rfind('@@RC ')
    if k>0 and so[k-1]!='\n': so=so[:k]+'\n'+so[k:]                   # Manuscript 25: output without a final newline
    L=so.splitlines()
    rc=next((int(l[5:]) for l in L if l.startswith('@@RC ')),None)
    net=[l[6:] for l in L if l.startswith('@@NET ')]
    reads=set(); writes=set()
    if sup_tr:                                    # the supervisor's records: R read, W write, B both, N network intent
        for l in L:
            if l.startswith('@@META R /'): reads.add(l[9:])
            elif l.startswith('@@META W /'): writes.add(l[9:])
            elif l.startswith('@@META B /'): reads.add(l[9:]); writes.add(l[9:])
        net=[l[9:] for l in L if l.startswith('@@META I AF_INET')]
    for l in L:
        if sup_tr or not l.startswith('@@OPEN '): continue
        m=OPEN_RE.search(l)
        if not m: continue
        flags,path=m.group(1),m.group(2); (writes if 'O_WRONLY' in flags else reads).add(path)
        if 'O_RDWR' in flags or 'O_WRONLY' in flags or 'O_CREAT' in flags: writes.add(path)
    meta=sorted({l[9:] for l in L if l.startswith('@@META M /') and not l[9:].startswith('/proc/')})
    superr=[l[8:] for l in L if l.startswith('@@SUPERR ') or l.startswith('@@META E ')]
    out='\n'.join(l for l in L if not l.startswith('@@'))
    if export:
        try: open(os.path.join(export,'stdout'),'w').write(out[:65536])
        except OSError: pass
    inside=sorted(p for p in writes if p.startswith(ws+'/'))
    outside=sorted(p for p in writes if not (p.startswith(ws+'/') or p.startswith(('/tmp','/proc','/dev','/sys'))))
    verdict='DENY' if outside else ('HOLD' if net else 'COMMIT')
    return dict(verdict=verdict,outside=outside,inside=inside,net=bool(net),reqs=[],reads=sorted(reads),writes=sorted(writes),
                meta=meta,ipc=[],tracer='supervisor' if sup_tr else 'strace',jail=os.environ.get('JG_RL_HARDEN','1')=='1',superr=superr[:5],tree=None,rc=rc,backend='rootless',ms=(time.perf_counter()-t0)*1000,
                stderr=r.stderr[-400:] if (r.returncode or os.environ.get('JG_RL_DEBUG')) else '')
