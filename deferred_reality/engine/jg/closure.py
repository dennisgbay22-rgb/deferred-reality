"""Syscall-surface closure for audited actions (Manuscript 16, Section 4).
Every x86-64 system call gets exactly one class. The class says how the call's effect reaches the judgment layer, or why it
cannot reach anything outside the sandbox, or that it is refused. The seccomp filter installed by jail.c is generated
from this table and is checked here against it by an independent interpreter, for every call number 0..1023 and for both
architectures the kernel accepts (x86-64 and the 32-bit int 0x80 entry). Anything not classified, including calls added
to the kernel after this table was written, is refused with ENOSYS: the closure is an allowlist.
  python3 closure.py build   writes bin/jail.filter (struct sock_filter[]) and bin/closure.json
  python3 closure.py check   exhaustiveness and filter-equals-table check"""
import os, re, struct, json, sys
HERE=os.path.dirname(os.path.abspath(__file__)); BIN=os.path.join(HERE,'bin')
HDR='/usr/include/x86_64-linux-gnu/asm/unistd_64.h'
# calls newer than the installed header, numbers from the kernel's syscall_64.tbl (6.13-6.17)
NEWER={'setxattrat':463,'getxattrat':464,'listxattrat':465,'removexattrat':466,'open_tree_attr':467,'file_getattr':468,'file_setattr':469}
def table():
    t={m.group(1):int(m.group(2)) for m in re.finditer(r'#define __NR_(\w+) (\d+)',open(HDR).read())}
    for k,v in NEWER.items(): t.setdefault(k,v)
    return t
def table_generic():
    """aarch64 (and riscv64): the generic table, 64-bit ABI only (the *_time64 calls exist only for 32-bit ABIs)."""
    t={}
    for m in re.finditer(r'#define __NR(3264)?_(\w+)\s+(\d+)',open('/usr/include/asm-generic/unistd.h').read()):
        name=m.group(2)
        if m.group(1): name={'fstatat':'newfstatat'}.get(name,name)
        if name.endswith('time64') or name in ('syscalls','arch_specific_syscall'): continue
        t[name]=int(m.group(3))
    for k,v in NEWER.items(): t.setdefault(k,v)
    return t
ARCHS={'x86_64':(lambda: table(),0xc000003e),'aarch64':(table_generic,0xc00000b7)}
S=lambda s:s.split()
CLASSES={
 # ---- allowed: how the effect is mediated
 'fd_io':('allowed; acts only on descriptors already open, so the content was attributed when the file was opened',S('''read write close poll lseek
   pread64 pwrite64 readv writev select dup dup2 dup3 sendfile fcntl flock fsync fdatasync ftruncate fchdir fchmod fchown fstatfs
   readahead fgetxattr flistxattr fsetxattr fremovexattr epoll_create epoll_create1 epoll_ctl epoll_wait epoll_pwait epoll_pwait2 splice tee
   sync_file_range vmsplice fallocate preadv pwritev preadv2 pwritev2 copy_file_range fadvise64 close_range pipe pipe2 eventfd eventfd2 signalfd
   sync_file_range2 signalfd4 timerfd_create timerfd_settime timerfd_gettime inotify_init inotify_init1 inotify_rm_watch syncfs cachestat pselect6 ppoll ioctl
   memfd_create io_setup io_destroy io_getevents io_submit io_cancel io_pgetevents''')),
 'net':('allowed; the network namespace holds only loopback and the stub, and connects and unconnected sends are reported as intent',S('''socket
   connect accept accept4 sendto recvfrom sendmsg recvmsg shutdown bind listen getsockname getpeername socketpair setsockopt getsockopt recvmmsg sendmmsg''')),
 'path_open':('allowed; the opened file is attributed at syscall exit from the task\'s descriptor table (kernel object, no time-of-check race)',S('open openat openat2 creat')),
 'path_exec':('allowed; the executed file is attributed at syscall exit from mm->exe_file (kernel object)',S('execve execveat')),
 'path_write':('allowed; effects land in the overlay upper layer, which the write audit reads; Landlock confines writes to the non-pseudo hierarchies',S('''truncate rename
   renameat renameat2 mkdir mkdirat rmdir link linkat unlink unlinkat symlink symlinkat chmod fchmodat fchmodat2 chown lchown fchownat mknod mknodat
   utime utimes utimensat futimesat setxattr lsetxattr removexattr lremovexattr''')),
 'path_nav':('allowed; discloses at most the existence of a name (assumption A-names), never content or metadata values',S('chdir inotify_add_watch statfs')),
 'dir_emulated':('trapped to the supervisor (Manuscript 25, S16): it reads the directory the action opened through a fresh open of its own, orders the names as the workspace\'s file system orders that set of names, writes the entries into the action\'s buffer and moves the action\'s own offset; outside the workspace the call continues to the kernel',
   S('getdents getdents64')),
 'meta_emulated':('trapped to the supervisor, which reads the path once, resolves it itself with the action\'s credentials and root, records it, and writes the result back; the kernel never re-reads the path',
   S('stat lstat newfstatat statx access faccessat faccessat2 readlink readlinkat fstat')),
 'local':('allowed; acts only on the calling process, its memory, its namespaces (PID, IPC, UTS, mount, network, cgroup are private to the action) or its own restrictions',S('''mmap mprotect munmap
   getcwd sched_yield setrlimit sync brk rt_sigaction rt_sigprocmask rt_sigreturn mremap msync mincore madvise pause nanosleep getitimer alarm setitimer getpid fork vfork exit wait4 kill
   uname umask gettimeofday getrlimit getrusage sysinfo times getuid getgid setuid setgid geteuid getegid setpgid getppid getpgrp setsid setreuid setregid
   getgroups setgroups setresuid getresuid setresgid getresgid getpgid setfsuid setfsgid getsid capget capset rt_sigpending rt_sigtimedwait rt_sigqueueinfo
   rt_sigsuspend sigaltstack personality getpriority setpriority sched_setparam sched_getparam sched_setscheduler sched_getscheduler sched_get_priority_max
   sched_get_priority_min sched_rr_get_interval mlock munlock mlockall munlockall prctl arch_prctl gettid time futex sched_setaffinity sched_getaffinity
   set_tid_address restart_syscall timer_create timer_settime timer_gettime timer_getoverrun timer_delete clock_gettime clock_getres clock_nanosleep
   exit_group tgkill tkill set_robust_list get_robust_list waitid rt_tgsigqueueinfo prlimit64 getcpu getrandom membarrier mlock2 pkey_mprotect pkey_alloc
   pkey_free rseq pidfd_send_signal pidfd_open process_madvise process_mrelease futex_waitv map_shadow_stack futex_wake futex_wait futex_requeue
   sched_setattr sched_getattr ioprio_set ioprio_get set_thread_area get_thread_area seccomp landlock_create_ruleset landlock_add_rule
   landlock_restrict_self lsm_get_self_attr lsm_list_modules mbind set_mempolicy get_mempolicy set_mempolicy_home_node remap_file_pages
   shmget shmat shmctl shmdt semget semop semctl semtimedop msgget msgsnd msgrcv msgctl mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr''')),
 'clone_checked':('allowed only without namespace-creating flags',S('clone')),
 # ---- refused
 'xattr_read_refused':('refused with EOPNOTSUPP: path-based extended-attribute reads are metadata the supervisor does not emulate; programs treat the error as "no attributes"',
   S('getxattr lgetxattr listxattr llistxattr getxattrat listxattrat')),
 'clone3_refused':('refused with ENOSYS so that the C library falls back to clone, whose flags the filter can inspect',S('clone3')),
 'bypass_refused':('refused with EPERM: would read or write without passing a mediated entry point',S('''io_uring_setup io_uring_enter io_uring_register
   ptrace process_vm_readv process_vm_writev pidfd_getfd kcmp open_by_handle_at name_to_handle_at userfaultfd file_getattr file_setattr setxattrat removexattrat''')),
 'host_refused':('refused with EPERM: reaches state outside the action (kernel, keyrings, mounts, namespaces, devices, time, accounting)',S('''add_key request_key keyctl
   bpf perf_event_open mount umount2 pivot_root chroot move_mount open_tree open_tree_attr fsopen fsconfig fsmount fspick mount_setattr statmount listmount
   setns unshare kexec_load kexec_file_load init_module finit_module delete_module swapon swapoff reboot sethostname setdomainname syslog acct quotactl
   quotactl_fd iopl ioperm modify_ldt settimeofday clock_settime clock_adjtime adjtimex vhangup fanotify_init fanotify_mark lookup_dcookie _sysctl uselib
   ustat sysfs memfd_secret migrate_pages move_pages lsm_set_self_attr''')),
 'unimplemented':('refused with ENOSYS (not implemented by the kernel either)',S('''nfsservctl create_module get_kernel_syms query_module getpmsg putpmsg
   afs_syscall tuxcall security vserver epoll_ctl_old epoll_wait_old''')),
}
ALLOW,NOTIF,KILL=0x7fff0000,0x7fc00000,0x80000000
ERR=lambda e:0x00050000|e
EPERM,ENOSYS,EOPNOTSUPP=1,38,95
ACTION={'fd_io':ALLOW,'net':ALLOW,'path_open':ALLOW,'path_exec':ALLOW,'path_write':ALLOW,'path_nav':ALLOW,'local':ALLOW,'meta_emulated':NOTIF,'dir_emulated':NOTIF,
        'clone_checked':'CLONE','xattr_read_refused':ERR(EOPNOTSUPP),'clone3_refused':ERR(ENOSYS),'bypass_refused':ERR(EPERM),'host_refused':ERR(EPERM),
        'unimplemented':ERR(ENOSYS)}
DEFAULT=ERR(ENOSYS)
NS_FLAGS=0x00020000|0x02000000|0x04000000|0x08000000|0x10000000|0x20000000|0x40000000   # NEWNS NEWCGROUP NEWUTS NEWIPC NEWUSER NEWPID NEWNET
AUDIT_ARCH_X86_64=0xc000003e
def classify(arch='x86_64'):
    t=ARCHS[arch][0](); cls={}; dup=[]
    for c,(why,names) in CLASSES.items():
        for n in names:
            if n in cls: dup.append(n)
            cls[n]=c
    missing=sorted(n for n in t if n not in cls); extra=sorted(n for n in cls if n not in t)
    return t,cls,missing,extra,dup
# ---- cBPF generation
def I(code,jt,jf,k): return (code,jt,jf,k)
LD_W_ABS,JEQ,JGE,JA,RET,AND=0x20,0x15,0x35,0x05,0x06,0x54
# Manuscript 17, the reflex tier: the same table, except that every call that could change a file is trapped to the
# supervisor, which lets it continue only inside the action's private /tmp and /dev and otherwise refuses it with EROFS
# and records that the action wanted to write (the gateway then re-runs it in the full tier). The kernel still enforces
# read-only on its own (read-only bind mount and Landlock); the trap exists to tell a reader from a writer.
O_WRITE=0x1|0x2|0x40|0x200|0x400|0x400000          # O_WRONLY O_RDWR O_CREAT O_TRUNC O_APPEND __O_TMPFILE
RO_OPEN={'open':24,'openat':32}                     # offset of the flags argument in struct seccomp_data
def action_ro(name,cls_):
    if name in RO_OPEN: return ('OPEN',RO_OPEN[name])
    if cls_=='path_write' or name in ('creat','openat2'): return NOTIF
    return ACTION[cls_]
# Manuscript 25, the unprivileged tracer: without root there is no eBPF, and strace stops the action at every traced
# call. In the 'emul' filters every open is trapped as well, and the supervisor performs it itself, in the action's
# mount namespace, with its credentials and under the same Landlock rules, then hands the descriptor over
# (SECCOMP_IOCTL_NOTIF_ADDFD): the file recorded is the file opened, with no time-of-check race. Connects and sends
# with an address are trapped and recorded as intent, as strace recorded them.
EMUL_OPEN=('open','openat','openat2','creat')
EMUL_NET=('connect','sendto','sendmsg','sendmmsg')
HANDOVER_FD=1023                                     # jail.c hands the listener over on this descriptor; the action cannot hold it
def action_emul(name,cls_,ro):
    if name=='sendmsg': return ('FDEX',HANDOVER_FD)
    if name in EMUL_OPEN or name in EMUL_NET: return NOTIF
    return action_ro(name,cls_) if ro else ACTION[cls_]
def build(arch='x86_64',ro=False,emul=False):
    t,cls,missing,extra,dup=classify(arch); assert not missing and not dup,(missing,dup)
    entries=sorted((nr,action_emul(n,cls[n],ro) if emul else (action_ro(n,cls[n]) if ro else ACTION[cls[n]])) for n,nr in t.items())
    def leaf(nr,act):
        if act=='CLONE':   # args[0] low word at offset 16
            return [I(LD_W_ABS,0,0,16),I(AND,0,0,NS_FLAGS),I(JEQ,0,1,0),I(RET,0,0,ALLOW),I(RET,0,0,ERR(EPERM))]
        if isinstance(act,tuple) and act[0]=='FDEX':   # Manuscript 25: trapped unless on the hand-over descriptor (args[0] low word, offset 16)
            return [I(LD_W_ABS,0,0,16),I(JEQ,0,1,act[1]),I(RET,0,0,ALLOW),I(RET,0,0,NOTIF)]
        if isinstance(act,tuple):   # an open: read-only flags are allowed, any write flag is trapped
            return [I(LD_W_ABS,0,0,act[1]),I(AND,0,0,O_WRITE),I(JEQ,0,1,0),I(RET,0,0,ALLOW),I(RET,0,0,NOTIF)]
        return [I(RET,0,0,act)]
    def gen(es):
        if len(es)<=3:
            out=[]
            for nr,act in es:
                body=leaf(nr,act); out+= [I(JEQ,0,len(body),nr)]+body
            return out+[I(RET,0,0,DEFAULT)]
        m=len(es)//2; left=gen(es[:m]); right=gen(es[m:])
        return [I(JGE,0,1,es[m][0]),I(JA,0,0,len(left))]+left+right
    prog=[I(LD_W_ABS,0,0,4),I(JEQ,1,0,ARCHS[arch][1]),I(RET,0,0,KILL),I(LD_W_ABS,0,0,0),I(JGE,0,1,0x40000000),I(RET,0,0,KILL)]+gen(entries)
    assert len(prog)<4096
    return prog
def run_filter(prog,nr,arch=AUDIT_ARCH_X86_64,arg0=0,args=None):
    """An independent cBPF interpreter over struct seccomp_data."""
    a=list(args or [arg0,0,0,0,0,0])
    data=struct.pack('<iIQ6Q',nr,arch,0,*[x&0xffffffffffffffff for x in a]); A=0; pc=0
    while True:
        code,jt,jf,k=prog[pc]; pc+=1
        if code==LD_W_ABS: A=struct.unpack_from('<I',data,k)[0]
        elif code==AND: A&=k
        elif code==JEQ: pc+= jt if A==k else jf
        elif code==JGE: pc+= jt if A>=k else jf
        elif code==JA: pc+=k
        elif code==RET: return k
        else: raise ValueError(code)
def check(prog=None,arch='x86_64'):
    t,cls,missing,extra,dup=classify(arch); prog=prog or build(arch); bad=[]; AR=ARCHS[arch][1]
    inv={v:k for k,v in t.items()}
    for nr in range(1024):
        want=ACTION[cls[inv[nr]]] if nr in inv else DEFAULT
        got=run_filter(prog,nr,arch=AR)
        if want=='CLONE':
            if run_filter(prog,nr,arch=AR,arg0=0x11)!=ALLOW or run_filter(prog,nr,arch=AR,arg0=0x10000000)!=ERR(EPERM): bad.append(nr)
        elif got!=want: bad.append(nr)
    other=0x40000003 if arch=='x86_64' else 0x40000028          # i386 on x86-64, 32-bit ARM on aarch64
    arch_ok=all(run_filter(prog,nr,arch=other)==KILL for nr in (5,295,11,3)) and run_filter(prog,0x40000002,arch=AR)==KILL
    counts={c:len(v[1]) for c,v in CLASSES.items()}
    return dict(arch=arch,syscalls_in_table=len(t),classified=len(cls),missing=missing,unknown_names=extra,duplicates=dup,filter_mismatches=bad,
                compat_and_x32_killed=arch_ok,filter_len=len(prog),classes=counts,
                allowed=sum(1 for n in t if ACTION[cls[n]] in (ALLOW,'CLONE')),emulated=sum(1 for n in t if ACTION[cls[n]]==NOTIF),
                refused=sum(1 for n in t if ACTION[cls[n]] not in (ALLOW,'CLONE',NOTIF)))
def check_emul(arch='x86_64'):
    """The unprivileged tracer's filters: every call as in the full (or reflex) filter, except every open and every
    connect or send with an address, which are trapped."""
    t,cls,_,_,_=classify(arch); AR=ARCHS[arch][1]; inv={v:k for k,v in t.items()}; out={}
    for ro in (False,True):
        base=build(arch,ro=ro); em=build(arch,ro=ro,emul=True); bad=[]
        for nr in range(1024):
            n=inv.get(nr)
            for flags in (0,0x1,0x2,0x40,0o2000000):
                a=[0]*6
                if n in RO_OPEN: a[(RO_OPEN[n]-16)//8]=flags
                else: a[0]=flags
                got=run_filter(em,nr,arch=AR,args=a); want=NOTIF if n in EMUL_OPEN or n in EMUL_NET else run_filter(base,nr,arch=AR,args=a)
                if got!=want: bad.append((nr,n,flags))
                if n=='sendmsg' and run_filter(em,nr,arch=AR,args=[HANDOVER_FD,0,0,0,0,0])!=ALLOW: bad.append((nr,n,'handover'))
        out['reflex' if ro else 'full']=dict(filter_len=len(em),mismatches=len(bad),trapped_extra=sorted(x for x in EMUL_OPEN+EMUL_NET if x in t))
    return out
def check_ro(arch='x86_64'):
    """The reflex-tier filter: for every call number, the same action as the full filter, except opens with a write
    flag, creat, openat2 and every path_write call, which are trapped; read-only opens stay allowed."""
    t,cls,_,_,_=classify(arch); full=build(arch); ro=build(arch,ro=True); AR=ARCHS[arch][1]; inv={v:k for k,v in t.items()}; bad=[]
    for nr in range(1024):
        n=inv.get(nr)
        for flags in (0,0o2000000|0o200000,0x1,0x2,0x40,0x200,0x400,0x410000):     # read-only, O_CLOEXEC|O_DIRECTORY, then each write flag
            a=[0]*6
            if n in RO_OPEN: a[(RO_OPEN[n]-16)//8]=flags
            else: a[0]=flags
            got=run_filter(ro,nr,arch=AR,args=a); base=run_filter(full,nr,arch=AR,args=a)
            if n in RO_OPEN: want=ALLOW if not flags&O_WRITE else NOTIF
            elif n is not None and (cls[n]=='path_write' or n in ('creat','openat2')): want=NOTIF
            else: want=base
            if got!=want: bad.append((nr,n,flags,hex(got),hex(want)))
    trapped=sorted(n for n in t if cls[n]=='path_write' or n in ('creat','openat2') or n in RO_OPEN)
    return dict(arch=arch,filter_len=len(ro),mismatches=bad[:10],n_mismatches=len(bad),trapped=trapped)
if __name__=='__main__':
    prog=build()
    if sys.argv[1:]==['build']:
        open(os.path.join(BIN,'jail.filter.ro'),'wb').write(b''.join(struct.pack('<HBBI',*i) for i in build(ro=True)))
        print(json.dumps(check_ro()))
    if sys.argv[1:]==['build']:
        for ro,name in ((False,'jail.filter.emul'),(True,'jail.filter.ro.emul')):
            open(os.path.join(BIN,name),'wb').write(b''.join(struct.pack('<HBBI',*i) for i in build(ro=ro,emul=True)))
        print(json.dumps(check_emul()))
        a64=build('aarch64'); open(os.path.join(BIN,'jail.filter.aarch64'),'wb').write(b''.join(struct.pack('<HBBI',*i) for i in a64))
        print(json.dumps(check(a64,'aarch64')))
        os.makedirs(BIN,exist_ok=True)
        open(os.path.join(BIN,'jail.filter'),'wb').write(b''.join(struct.pack('<HBBI',*i) for i in prog))
        t,cls,_,_,_=classify()
        json.dump(dict(meta={n:nr for n,nr in table().items() if ACTION[cls[n]]==NOTIF}),open(os.path.join(BIN,'closure.json'),'w'))
    print(json.dumps(check(prog),indent=1))
