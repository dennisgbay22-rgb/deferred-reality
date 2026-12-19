"""Metadata supervisor (Manuscript 16, Section 4.2). The closure filter traps every path-based metadata call of the action
(stat, lstat, newfstatat, statx, access, faccessat, faccessat2, readlink, readlinkat) to this process, which:
  1. reads the path from the action's memory exactly once,
  2. resolves it itself, in the action's mount namespace (so its root and mounts), relative to the action's cwd or
     directory descriptor, with the action's credentials (so the same permission checks),
  3. performs the call on the descriptor it resolved, writes the result into the action's memory and returns,
  4. records the resolved path for labelling.
The kernel never reads the path a second time, so a second thread that rewrites the path buffer cannot make the
recorded file differ from the file whose metadata the action receives (the time-of-check race of syscall tracers).
usage: supervisor.py SOCK LOG PROCDIR   (PROCDIR: a procfs of the PID namespace in which this process runs)"""
import os, sys, socket, struct, ctypes, array, select, errno, re, fcntl, stat as _stat, subprocess
libc=ctypes.CDLL(None,use_errno=True)
NOTIF_RECV,NOTIF_SEND,NOTIF_ID_VALID=0xc0502100,0xc0182101,0x40082102
AT_FDCWD,AT_SYMLINK_NOFOLLOW,AT_EMPTY_PATH,AT_EACCESS=-100,0x100,0x1000,0x200
NR=dict(stat=4,lstat=6,newfstatat=262,statx=332,access=21,faccessat=269,faccessat2=439,readlink=89,readlinkat=267,fstat=5)
O_PATH=0o10000000
DEBUG=os.environ.get('JG_SUP_DEBUG')=='1'
def sc(*a):
    r=libc.syscall(*a)
    return r if r>=0 else -ctypes.get_errno()
class Sup:
    def __init__(s,sock,log,procdir,conn=None):
        if conn is None:
            srv=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); srv.bind(sock); srv.listen(1); c,_=srv.accept(); srv.close()
        else: c=conn
        s.proc=os.open(procdir,os.O_PATH|os.O_DIRECTORY); s.log=open(log,'w'); s.me=os.getpid(); s.mem={}; s.ns={}; s.entered=False; s.n=0
        msg,anc,_,_=c.recvmsg(1,socket.CMSG_SPACE(4)); fds=array.array('i')
        for lvl,typ,data in anc: fds.frombytes(data[:4])
        s.lis=fds[0]; c.close()
        s.osock=None; s.ows=None; s.dc_key=None; s.dc=[]; s.ocalls=0; s.onative=0
        s.ident={}                          # Manuscript 25 (S18's residue): view path -> (birth ns, change ns to report)
        idf=os.environ.get('J_IDENT_FILE')
        if idf and os.path.exists(idf):
            for l in open(idf):
                p,bs,bn,cs,cn=l.rstrip('\n').split('\t'); s.ident[p]=(int(bs)*10**9+int(bn),int(cs)*10**9+int(cn))
        ws,root=os.environ.get('J_ORDER_WS'),os.environ.get('J_ORDER_ROOT')
        if ws and root:                     # Manuscript 25 (S16): the placeholder helper, started before entering the action
            a_,b_=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
            jgsup=os.path.join(os.path.dirname(os.path.abspath(__file__)),'bin','jgsup')
            try:
                subprocess.Popen([jgsup,'--order-helper',str(b_.fileno()),root,ws],pass_fds=[b_.fileno()],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                s.osock=a_; s.ows=ws.rstrip('/') or '/'
            except OSError: a_.close()
            b_.close()
    def enter(s,pid):
        """join the action's mount namespace (root, mounts) and take on its credentials (uids, gids, groups, no capabilities)"""
        st=dict(l.split(':\t',1) for l in open('%d/status'%pid,opener=s._o).read().splitlines() if ':\t' in l)
        # ids in stat results must be the action's own: a resident supervisor runs in the host's user namespace, so map
        # host ids back through the action's uid_map and gid_map (unmapped ids show as the overflow id, as the kernel does)
        def inv(name):
            rows=[tuple(map(int,l.split())) for l in open('%d/%s'%(pid,name),opener=s._o).read().splitlines() if l.strip()]
            if rows==[(0,0,4294967295)]: return None
            return lambda x: next((inside+(x-outside) for inside,outside,n in rows if outside<=x<outside+n),65534)
        s.umap,s.gmap=inv('uid_map'),inv('gid_map')
        fd=os.open('%d/ns/mnt'%pid,os.O_RDONLY,dir_fd=s.proc)
        if sc(308,fd,0x00020000)<0: raise OSError('setns')
        os.close(fd)
        u=[int(x) for x in st['Uid'].split()][:3]; g=[int(x) for x in st['Gid'].split()][:3]; gr=[int(x) for x in st['Groups'].split()]
        try: os.setgroups(gr)
        except PermissionError:                     # a user namespace made with setgroups denied: groups must already match
            if sorted(os.getgroups())!=sorted(gr): raise
        os.setresgid(*g); os.setresuid(*u)
        hdr=struct.pack('<Ii',0x20080522,0); data=b'\0'*24                       # capset v3: drop every capability
        if sc(126,ctypes.c_char_p(hdr),ctypes.c_char_p(data))!=0: raise OSError('capset')
        s.entered=True
    def _o(s,path,flags): return os.open(path,flags,dir_fd=s.proc)
    umap=gmap=None
    def remap(s,raw,uo,go):
        if not (s.umap or s.gmap): return raw
        b=bytearray(raw)
        if s.umap: struct.pack_into('<I',b,uo,s.umap(struct.unpack_from('<I',b,uo)[0]))
        if s.gmap: struct.pack_into('<I',b,go,s.gmap(struct.unpack_from('<I',b,go)[0]))
        return bytes(b)
    def memfd(s,pid):
        # opened afresh for every notification: a /proc/PID/mem descriptor stays bound to the address space it was
        # opened on, and the action's processes exec (a cached descriptor would read the old, empty address space)
        if pid not in s.mem: s.mem[pid]=os.open('%d/mem'%pid,os.O_RDWR,dir_fd=s.proc)
        return s.mem[pid]
    def nsids(s,pid):
        if pid not in s.ns:
            st=dict(l.split(':\t',1) for l in open('%d/status'%pid,opener=s._o).read().splitlines() if ':\t' in l)
            s.ns[pid]=(int(st['NStgid'].split()[-1]),int(st['NSpid'].split()[-1]))
        return s.ns[pid]
    def rpath(s,pid,addr):
        b=os.pread(s.memfd(pid),4096,addr); i=b.find(b'\0')
        if i<0: raise OSError(errno.ENAMETOOLONG,'')
        p=b[:i]
        if p==b'/proc/self' or p.startswith(b'/proc/self/'): p=b'/proc/%d'%s.nsids(pid)[0]+p[10:]
        elif p==b'/proc/thread-self' or p.startswith(b'/proc/thread-self/'): p=b'/proc/%d/task/%d'%s.nsids(pid)+p[17:]
        return p
    def resolve(s,pid,dirfd,path,nofollow,empty):
        """O_PATH descriptor of the object the call names, resolved once, as the action would."""
        if dirfd==AT_FDCWD: base=os.open('%d/cwd'%pid,O_PATH|os.O_CLOEXEC,dir_fd=s.proc)
        else: base=os.open('%d/fd/%d'%(pid,dirfd),O_PATH|os.O_CLOEXEC,dir_fd=s.proc)
        if path==b'':
            if not empty: os.close(base); raise OSError(errno.ENOENT,'')
            return base
        try: return os.open(path,O_PATH|os.O_CLOEXEC|(os.O_NOFOLLOW if nofollow else 0),dir_fd=base)
        finally: os.close(base)
    CONT='continue'
    def _ask(s,rel,names):
        m=rel.encode()+b'\0'+b''.join(n+b'\0' for n in names)
        s.osock.sendall(struct.pack('<I',len(m))+m)
        def rd(n):
            b=b''
            while len(b)<n:
                x=s.osock.recv(n-len(b))
                if not x: raise OSError('order helper gone')
                b+=x
            return b
        n=struct.unpack('<I',rd(4))[0]; r=rd(n) if n else b''
        return [x for x in r.split(b'\0') if x] if r else None
    @staticmethod
    def _listdir(dfd):
        fd=os.open('.',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC,dir_fd=dfd); out=[]; buf=ctypes.create_string_buffer(65536)
        try:
            while True:
                k=libc.syscall(217,fd,buf,65536)
                if k<0: raise OSError(ctypes.get_errno(),'getdents64')
                if k==0: break
                raw=buf.raw[:k]; off=0
                while off<k:
                    ino,_,rec,typ=struct.unpack_from('<QqHB',raw,off); nm=raw[off+19:off+rec].split(b'\0',1)[0]
                    out.append((ino,typ,nm)); off+=rec
        finally: os.close(fd)
        return out
    def getdents(s,nid,pid,nr,a):
        """Manuscript 25 (S16): the directory listing in the order the workspace's own file system gives the view's names
        (the same as jgsup.c's handle_getdents)."""
        if s.osock is None: s.onative+=1; return s.CONT
        fd=ctypes.c_int32(a[0]&0xffffffff).value; ubuf=a[1]; count=a[2]&0xffffffff
        try: t=os.readlink('%d/fd/%d'%(pid,fd),dir_fd=s.proc)
        except OSError: s.onative+=1; return s.CONT
        ws=s.ows
        if not (t==ws or t.startswith(ws+'/')): s.onative+=1; return s.CONT
        pfd=sc(434,pid,0)
        if pfd<0: s.onative+=1; return s.CONT
        if not s.valid(nid): os.close(pfd); return None
        dfd=sc(438,pfd,fd,0); os.close(pfd)
        if dfd<0: s.onative+=1; return s.CONT
        try:
            if fcntl.fcntl(dfd,fcntl.F_GETFL)&O_PATH: return -errno.EBADF
            st=os.fstat(dfd)
            if not _stat.S_ISDIR(st.st_mode): return -errno.ENOTDIR
            pos=os.lseek(dfd,0,os.SEEK_CUR); key=(pid,fd,st.st_dev,st.st_ino)
            if pos==0 or s.dc_key!=key:
                ents=s._listdir(dfd); rel=t[len(ws)+1:] if t!=ws else ''
                try: order=s._ask(rel,[e[2] for e in ents if e[2] not in (b'.',b'..')])
                except OSError: order=None
                if order:
                    by={e[2]:e for e in ents}; seen=set(); o=[]
                    for n in order:
                        if n in by and n not in seen: seen.add(n); o.append(by[n])
                    o+=[e for e in ents if e[2] not in seen]; ents=o; s.ocalls+=1
                else: s.onative+=1
                s.dc_key=key; s.dc=ents
            ents=s.dc; i=idx=min(pos,len(ents)); out=bytearray()
            while i<len(ents):
                ino,typ,nm=ents[i]
                if nr==217:
                    rec=(19+len(nm)+1+7)&~7
                    if len(out)+rec>count: break
                    out+=struct.pack('<QqHB',ino,i+1,rec,typ)+nm+b'\0'*(rec-19-len(nm))
                else:
                    rec=(18+len(nm)+2+7)&~7
                    if len(out)+rec>count: break
                    ent=bytearray(struct.pack('<QQH',ino,i+1,rec)+nm+b'\0'*(rec-18-len(nm))); ent[rec-1]=typ; out+=ent
                i+=1
            if i==idx and idx<len(ents): return -errno.EINVAL
            if out: os.pwrite(s.memfd(pid),bytes(out),ubuf)
            if i!=idx: os.lseek(dfd,i,os.SEEK_SET)
            return len(out)
        except OSError as e: return -(e.errno or errno.EIO)
        finally: os.close(dfd)
    def handle(s,nid,pid,nr,a):
        i32=lambda x:ctypes.c_int32(x&0xffffffff).value
        if nr in (78,217): return s.getdents(nid,pid,nr,a)
        if nr in (NR['stat'],NR['lstat']): dfd,pa,fl,out=AT_FDCWD,a[0],(AT_SYMLINK_NOFOLLOW if nr==NR['lstat'] else 0),a[1]
        elif nr==NR['newfstatat']: dfd,pa,out,fl=i32(a[0]),a[1],a[2],a[3]
        elif nr==NR['statx']: dfd,pa,fl,out=i32(a[0]),a[1],a[2],a[4]
        elif nr==NR['access']: dfd,pa,fl,out=AT_FDCWD,a[0],0,None
        elif nr==NR['faccessat']: dfd,pa,fl,out=i32(a[0]),a[1],0,None
        elif nr==NR['faccessat2']: dfd,pa,fl,out=i32(a[0]),a[1],a[3],None
        elif nr==NR['readlink']: dfd,pa,fl,out=AT_FDCWD,a[0],AT_SYMLINK_NOFOLLOW,a[1]
        elif nr==NR['readlinkat']: dfd,pa,fl,out=i32(a[0]),a[1],AT_SYMLINK_NOFOLLOW,a[2]
        elif nr==NR['fstat']: dfd,pa,fl,out=i32(a[0]),0,AT_EMPTY_PATH,a[1]
        else: return -errno.ENOSYS
        try: path=s.rpath(pid,pa) if pa else b''
        except OSError as e:
            if DEBUG: s.log.write('E rpath %s pid %d addr %x\n'%(e,pid,pa))
            return -(e.errno or errno.EFAULT)
        if not s.valid(nid): return None
        if DEBUG: s.log.write('D nr %d dfd %d path %r\n'%(nr,dfd,path[:80]))
        try: fd=s.resolve(pid,dfd,path,fl&AT_SYMLINK_NOFOLLOW,fl&AT_EMPTY_PATH or (nr==NR['newfstatat'] and pa==0) or (nr==NR['statx'] and pa==0))
        except OSError as e:
            if nr==NR['fstat']: return s.CONT                # a descriptor /proc cannot reopen: the kernel's own fstat
            # Manuscript 16 (second pass): a probe for a name that does not exist still learns something about the
            # directory it looked in (A-names), so that directory is recorded as read
            if e.errno in (errno.ENOENT,errno.ENOTDIR) and b'/' in path.rstrip(b'/'):
                try:
                    pfd=s.resolve(pid,dfd,os.path.dirname(path.rstrip(b'/')) or b'/',False,False)
                    try: s.log.write('M %s\n'%os.readlink('%d/fd/%d'%(s.me,pfd),dir_fd=s.proc))
                    finally: os.close(pfd)
                except OSError: pass
            elif e.errno in (errno.ENOENT,errno.ENOTDIR):
                try:
                    pfd=s.resolve(pid,dfd,b'.',False,False)
                    try: s.log.write('M %s\n'%os.readlink('%d/fd/%d'%(s.me,pfd),dir_fd=s.proc))
                    finally: os.close(pfd)
                except OSError: pass
            return -(e.errno or errno.ENOENT)
        try:
            try: s.log.write('M %s\n'%os.readlink('%d/fd/%d'%(s.me,fd),dir_fd=s.proc)); s.n+=1
            except OSError: s.log.write('M ?\n')
            if nr in (NR['stat'],NR['lstat'],NR['newfstatat'],NR['fstat']):
                buf=ctypes.create_string_buffer(144); r=sc(262,fd,b'',buf,AT_EMPTY_PATH)
                if r==0: os.pwrite(s.memfd(pid),s._ctime(fd,s.remap(buf.raw,28,32),104,8),out)
            elif nr==NR['statx']:
                buf=ctypes.create_string_buffer(256); r=sc(332,fd,b'',AT_EMPTY_PATH|(fl&0x6000),ctypes.c_uint(a[3]&0xffffffff),buf)
                if r==0: os.pwrite(s.memfd(pid),s._ctime(fd,s.remap(buf.raw,20,24),96,4,statx=True),out)
            elif nr in (NR['access'],NR['faccessat'],NR['faccessat2']):
                r=sc(439,fd,b'',ctypes.c_int(a[1] if nr==NR['access'] else a[2]),AT_EMPTY_PATH|(fl&AT_EACCESS))
            else:
                size=a[2] if nr==NR['readlink'] else a[3]; buf=ctypes.create_string_buffer(max(1,min(size,65536)))
                r=sc(267,fd,b'',buf,ctypes.c_size_t(len(buf.raw)))
                if r>0: os.pwrite(s.memfd(pid),buf.raw[:r],out)
            return r
        finally: os.close(fd)
    def _ctime(s,fd,raw,off,nsz,statx=False):
        """Manuscript 25: the recorded change time for a listed path that still has its recorded birth time."""
        if not s.ident: return raw
        try: p=os.readlink('%d/fd/%d'%(s.me,fd),dir_fd=s.proc)
        except OSError: return raw
        if p not in s.ident: return raw
        b=ctypes.create_string_buffer(256)
        if sc(332,fd,b'',AT_EMPTY_PATH,ctypes.c_uint(0x800),b)!=0: return raw
        if not struct.unpack_from('<I',b.raw,0)[0]&0x800: return raw
        bt=struct.unpack_from('<q',b.raw,80)[0]*10**9+struct.unpack_from('<I',b.raw,88)[0]
        want_b,ct=s.ident[p]
        if bt!=want_b: return raw
        if statx and not struct.unpack_from('<I',raw,0)[0]&0x80: return raw      # STATX_CTIME not in the result
        x=bytearray(raw); struct.pack_into('<q',x,off,ct//10**9); struct.pack_into('<I' if nsz==4 else '<q',x,off+8,ct%10**9); return bytes(x)
    def valid(s,nid):
        v=ctypes.c_uint64(nid); return libc.ioctl(s.lis,NOTIF_ID_VALID,ctypes.byref(v))==0
    def loop(s):
        req=ctypes.create_string_buffer(80); resp=ctypes.create_string_buffer(24); p=select.poll(); p.register(s.lis,select.POLLIN)
        while True:
            ev=p.poll()
            if any(e&(select.POLLHUP|select.POLLERR) and not e&select.POLLIN for _,e in ev): break
            ctypes.memset(req,0,80)
            if libc.ioctl(s.lis,NOTIF_RECV,req)!=0:
                e_=ctypes.get_errno()
                if e_ in (errno.EINTR,errno.ENOENT): continue
                s.log.write('E notification receive failed: errno %d\n'%e_); break
            nid,pid,flags,nr,arch,ip=struct.unpack_from('<QIIiIQ',req.raw,0); a=struct.unpack_from('<6Q',req.raw,32)
            try:
                if not s.entered: s.enter(pid)
                r=s.handle(nid,pid,nr,a)
            except Exception as e:
                s.log.write('E %s\n'%str(e)[:200]); r=-errno.EIO
            for fd_ in s.mem.values(): os.close(fd_)
            s.mem.clear()
            if r is None: continue
            if r is Sup.CONT: struct.pack_into('<QqiI',resp,0,nid,0,0,1)      # SECCOMP_USER_NOTIF_FLAG_CONTINUE
            else: struct.pack_into('<QqiI',resp,0,nid,r if r>=0 else 0,r if r<0 else 0,0)
            libc.ioctl(s.lis,NOTIF_SEND,resp)
            if len(s.ns)>4096: s.ns.clear()
        if s.osock is not None or s.onative: s.log.write('O %d %d\n'%(s.ocalls,s.onative))
        s.log.write('N %d\n'%s.n); s.log.close()
def zygote(sock):
    """Resident mode (Manuscript 16, Section 8): one root process forks a handler per request, so an action no longer
    pays for starting Python twice. Requests (one line, then for SUP the listener descriptor):
      SUP:<log>            supervise one action's metadata calls, log to <log>, finish with 'N <count>'
      WALK:<upper>:<stage> stage an overlay upper layer, in the requesting process's mount namespace
    Only root and the uids in JG_ZYG_UIDS may connect (SO_PEERCRED)."""
    import signal, runpy
    allowed={0}|{int(x) for x in os.environ.get('JG_ZYG_UIDS','').split(',') if x}
    try: os.unlink(sock)
    except FileNotFoundError: pass
    srv=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); srv.bind(sock); os.chmod(sock,0o666); srv.listen(128)
    signal.signal(signal.SIGCHLD,signal.SIG_IGN)
    walk=os.path.join(os.path.dirname(os.path.abspath(__file__)),'walk.py')
    while True:
        c,_=srv.accept()
        pid,uid,gid=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid not in allowed: c.close(); continue
        if os.fork():
            c.close(); continue
        srv.close()
        try:
            line=b''
            while not line.endswith(b'\n') and len(line)<4096:
                b=c.recv(1)
                if not b: break
                line+=b
            op,_,arg=line.decode().strip().partition(':')
            # Manuscript 17: requests are checked even though no action can reach this socket (private_run in runner.py)
            if op=='SUP' and not re.fullmatch(r'/run/jg/meta-[0-9a-f]{32}\.log',arg): raise ValueError('bad SUP request')
            if op=='WALK' and not re.fullmatch(r'(/mnt/gt|/tmp/jg-[^/]+/gt)/u/[^:]*:/[^:]+',arg): raise ValueError('bad WALK request')
            if op=='SUP':
                jgsup=os.path.join(os.path.dirname(os.path.abspath(__file__)),'bin','jgsup')
                if os.path.exists(jgsup) and os.environ.get('JG_SUP_C','1')=='1':
                    # Manuscript 16, second pass: the handler in C (no Python per trapped call)
                    msg,anc,_,_=c.recvmsg(1,socket.CMSG_SPACE(4)); fds=array.array('i')
                    for lvl,typ,data in anc: fds.frombytes(data[:4])
                    os.set_inheritable(fds[0],True); c.close(); os.execv(jgsup,[jgsup,str(fds[0]),arg])
                Sup(None,arg,'/proc',conn=c).loop()
            elif op=='WALK':
                up,stage=arg.split(':',1)
                fd=os.open('/proc/%d/ns/mnt'%pid,os.O_RDONLY)
                if sc(308,fd,0x00020000)<0: raise OSError('setns')
                sys.argv=['walk.py',up,stage]; runpy.run_path(walk,run_name='__main__')
                if uid!=0:                         # the staged layer belongs to whoever asked (rootless backend's user)
                    for r_,ds,fs in os.walk(stage):
                        for x in [r_]+[os.path.join(r_,y) for y in ds+fs]: os.lchown(x,uid,gid)
                c.sendall(b'OK\n')
        except Exception as e:
            try: c.sendall(('ERR %s\n'%e).encode())
            except OSError: pass
        os._exit(0)
if __name__=='__main__':
    if sys.argv[1]=='--zygote': zygote(sys.argv[2])
    else:
        sock,log,procdir=sys.argv[1:4]
        Sup(sock,log,procdir).loop()
