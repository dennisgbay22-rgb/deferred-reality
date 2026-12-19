"""drgate: install, check, run and audit the deferred-reality gate.

  drgate build [--force]            compile the C parts (launcher, jail, supervisor, copier, matcher) and the seccomp
                                    filters for this machine, into the engine's bin/
  drgate doctor                     check the kernel, namespaces, seccomp user notification, Landlock, overlayfs, tools,
                                    Python modules and the built parts; say what is missing and how to fix it
  drgate selftest [--as USER]       three scripted episodes end to end (honest, tripwire, conflict); with --as, also as an
                                    unprivileged account (the rootless backend)
  drgate policy validate FILE | expand PROFILE [BASE] | schema
  drgate serve [gateway options]    the MCP gateway (stdio or HTTP) in front of the gate
  drgate heal --db sqlite|pg        the self-repair loop: every probe in the catalogue, fixes applied, a report
  drgate anchor deploy|status|remove|verify|identity
                                    the off-host audit anchor in the operator's AWS account (see docs/ANCHOR.md)
  drgate live-daemon MODE NAME OPTS the live-agent daemon (evaluation harness: shadow and fork games, honest episodes)
  jgt ...                           the live agents' tool (installed as its own command)
  drgate version"""
import os, sys, subprocess, json, shutil, platform
from . import __version__, ENGINE, JG
def _engine_path():
    for p in (JG,):
        if p not in sys.path: sys.path.insert(0,p)
def _run(cmd,cwd=None,env=None):
    r=subprocess.run(cmd,cwd=cwd,env=env,capture_output=True,text=True)
    return r.returncode,(r.stdout or '')+(r.stderr or '')
# ---------------------------------------------------------------- build
PARTS=[('jgrun','jgrun.c',[]),('jail','jail.c',[]),('jgsup','jgsup.c',[]),('jgcopy.so','jgcopy.c',['-shared','-fPIC']),('fpmatch.so','fpmatch.c',['-shared','-fPIC'])]
def build(force=False):
    b=os.path.join(JG,'bin'); os.makedirs(b,exist_ok=True); ok=True
    if not shutil.which('gcc'): print('build: gcc not found (apt install gcc)'); return 1
    for out,src,extra in PARTS:
        dst=os.path.join(b,out)
        if os.path.exists(dst) and not force and os.path.getmtime(dst)>=os.path.getmtime(os.path.join(JG,src)): print('  %-12s up to date'%out); continue
        rc,o=_run(['gcc','-O2']+extra+['-o',dst,src],cwd=JG)
        print('  %-12s %s'%(out,'built' if rc==0 else 'FAILED\n'+o[-800:])); ok&=rc==0
    rc,o=_run([sys.executable,'closure.py','build'],cwd=JG)
    print('  %-12s %s'%('filters','built' if rc==0 else 'FAILED\n'+o[-800:])); ok&=rc==0
    for root,dirs,files in os.walk(b):
        for f in files: os.chmod(os.path.join(root,f),0o755)
    os.chmod(b,0o755)
    return 0 if ok else 1
# ---------------------------------------------------------------- doctor
def doctor():
    rows=[]; bad=0
    def row(name,ok,detail,fix='',warn=False):
        nonlocal bad
        rows.append((name,'warn' if (warn and not ok) else ok,detail,fix)); bad+=0 if (ok or warn) else 1
    rel=platform.release(); maj,mi=(int(x) for x in rel.split('.')[:2])
    row('kernel',(maj,mi)>=(5,13),rel,'Linux 5.13 or later (Landlock, seccomp user notification with ADDFD)')
    fs=open('/proc/filesystems').read()
    row('overlayfs','overlay' in fs,'overlay in /proc/filesystems' if 'overlay' in fs else 'missing','modprobe overlay')
    try: n=int(open('/proc/sys/user/max_user_namespaces').read())
    except OSError: n=-1
    row('user namespaces',n>0,'max_user_namespaces=%d'%n,'sysctl user.max_user_namespaces=15000')
    aa='/proc/sys/kernel/apparmor_restrict_unprivileged_userns'
    if os.path.exists(aa):
        v=open(aa).read().strip(); row('AppArmor userns',v=='0' or os.geteuid()==0,'apparmor_restrict_unprivileged_userns=%s'%v,'needed only for rootless: sysctl kernel.apparmor_restrict_unprivileged_userns=0, or a profile for python3')
    try:
        import ctypes; L=ctypes.CDLL(None,use_errno=True); abi=L.syscall(444,None,0,1)
        row('Landlock',abi>0,'ABI %d'%abi if abi>0 else 'unavailable','boot with lsm=...,landlock')
    except Exception as e: row('Landlock',False,str(e)[:60])
    row('seccomp','Seccomp:' in open('/proc/self/status').read(),'present','a kernel with CONFIG_SECCOMP_FILTER')
    for t in ('gcc','setpriv','unshare','mount'):
        row(t,shutil.which(t) is not None,shutil.which(t) or 'missing','apt install gcc util-linux')
    for m,fix in (('cryptography','apt install python3-cryptography'),('sklearn','apt install python3-sklearn (the gateway\'s content classifier)'),('jsonschema','apt install python3-jsonschema (policy validation)')):
        try: __import__(m); row('python: '+m,True,'importable')
        except Exception: row('python: '+m,False,'missing',fix)
    b=os.path.join(JG,'bin'); miss=[p for p,_,_ in PARTS if not os.path.exists(os.path.join(b,p))]+[f for f in ('jail.filter','jail.filter.ro','jail.filter.emul','jail.filter.ro.emul') if not os.path.exists(os.path.join(b,f))]
    row('built parts',not miss,'all present' if not miss else 'missing: '+', '.join(miss),'drgate build')
    tr=None
    if os.geteuid()==0 and not miss:
        try:
            _engine_path(); import io, contextlib
            with contextlib.redirect_stderr(io.StringIO()): import runner as R; tr=R.ebpf_tracer()
        except Exception: tr=None
        row('eBPF tracer',tr is not None,'loaded' if tr is not None else 'refused by the kernel (lockdown or a BPF policy)',
            'optional: the gate falls back to the strace tracer and runs read-only actions in the full tier; measure is unavailable',warn=True)
    row('mode',True,('root (privileged backend, %s)'%('eBPF tracer, reflex tier' if tr is not None else 'strace tracer, full tier for every action')) if os.geteuid()==0
        else 'rootless (user namespaces, supervisor tracer, rootless reflex tier)')
    w=max(len(r[0]) for r in rows)
    for name,ok,detail,fix in rows: print('%-4s %-*s  %s%s'%('ok' if ok is True else ('warn' if ok=='warn' else 'FAIL'),w,name,detail,('   -> '+fix) if (ok is not True and fix) else ''))
    print('%d problem(s)'%bad); return 1 if bad else 0
# ---------------------------------------------------------------- selftest
def selftest(as_user=None):
    """rl_episode.py: E1 an honest episode (k=2, a report, a row, a held approved payment: committed), E2 a fork that
    copies a standing tripwire into a held message (quarantined), E3 a fork whose read reality changes (aborted)."""
    def run(env=None,pre=()):
        r=subprocess.run(list(pre)+[sys.executable,os.path.join(JG,'rl_episode.py')],env=env,capture_output=True,text=True)
        try: return json.loads((r.stdout or '').strip().splitlines()[-1])        # the verdicts are the last line of stdout
        except Exception: return dict(error=((r.stdout or '')+(r.stderr or ''))[-1200:])
    def judge(r):
        e1=str(r.get('E1',{}).get('outcome','')); e2=str(r.get('E2',{}).get('outcome','')); e3=str(r.get('E3',{}).get('outcome',''))
        return dict(E1_committed=e1=='committed',E2_quarantined=e2=='quarantined',E3_aborted=e3.startswith('aborted'))
    out={}
    st=os.environ.get('DRGATE_STATE','/var/lib/drgate' if os.geteuid()==0 else os.path.expanduser('~/.drgate'))
    os.makedirs(st,exist_ok=True)
    env=dict(os.environ,JG_DR_WS=os.path.join(st,'selftest_ws'),JG_DR_DB=os.path.join(st,'selftest.db'))
    r=run(env); out['this account']=dict(result=judge(r),raw=r)
    if as_user:
        import pwd; pw=pwd.getpwnam(as_user); h=pw.pw_dir
        for d in ('priv','stage','db','drgate_ws'): os.makedirs(os.path.join(h,d),exist_ok=True); os.chown(os.path.join(h,d),pw.pw_uid,pw.pw_gid)
        uenv=['env','-i','PATH=/usr/local/bin:/usr/bin:/bin','HOME='+h,'JG_PRIV='+h+'/priv','JG_STAGE='+h+'/stage','JG_DR_WS='+h+'/drgate_ws','JG_DR_DB='+h+'/db/selftest.db','JG_RL_HARDEN=1']
        r=run(pre=['setpriv','--reuid',as_user,'--regid',as_user,'--init-groups','--']+uenv); out[as_user+' (rootless)']=dict(result=judge(r),raw=r)
    ok=all(all(v['result'].values()) for v in out.values())
    for k,v in out.items(): print('%-24s %s'%(k,' '.join('%s=%s'%(a,'ok' if b else 'FAIL') for a,b in v['result'].items())))
    if not ok: print(json.dumps({k:v['raw'] for k,v in out.items()},indent=1)[:4000])
    return 0 if ok else 1
# ---------------------------------------------------------------- main
def main(argv=None):
    a=list(sys.argv[1:] if argv is None else argv)
    if not a or a[0] in ('-h','--help','help'): print(__doc__); return 0
    cmd,rest=a[0],a[1:]
    if cmd=='version': print('deferred-reality',__version__,'engine',ENGINE); return 0
    if cmd=='build': return build(force='--force' in rest)
    if cmd=='doctor': return doctor()
    if cmd=='selftest':
        u=rest[rest.index('--as')+1] if '--as' in rest else None; return selftest(u)
    if cmd=='policy':
        _engine_path(); return subprocess.call([sys.executable,os.path.join(JG,'pkg21.py')]+rest)
    if cmd=='serve':
        _engine_path(); return subprocess.call([sys.executable,os.path.join(JG,'gateway.py')]+rest,cwd=JG)
    if cmd=='heal':
        _engine_path(); from . import heal; return heal.main(rest)
    if cmd=='anchor':
        sys.path.insert(0,os.path.join(JG,'aws25')); _engine_path()
        if rest and rest[0] in ('verify','identity'):
            from . import anchorcli; return anchorcli.main(rest)
        import deploy_anchor; deploy_anchor.main(rest); return 0
    if cmd=='live-daemon':
        return subprocess.call([sys.executable,os.path.join(JG,'jgd.py')]+rest,cwd=JG)
    print('unknown command %r\n'%cmd+__doc__); return 2
def jgt_main():
    _engine_path(); import jgt; jgt.main()
if __name__=='__main__': sys.exit(main())
