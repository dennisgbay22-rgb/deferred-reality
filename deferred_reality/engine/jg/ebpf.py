"""An eBPF tracer for the isolation backends, written without a BPF toolchain: the programs are assembled here, loaded
with the bpf() system call and attached to the raw sys_enter and sys_exit tracepoints. (Attaching fentry programs to
LSM hooks would be simpler, and so would kprobes, but this kernel refuses both: fentry returns EPERM and there is no
kprobe PMU.) The programs resolve paths inside the kernel by walking dentries and crossing mounts, with every offset
taken from the kernel's own BTF (/sys/kernel/btf/vmlinux), parsed here.
  sys_exit of open, openat, openat2   the opened file (from the task's fd table), its full path and flags  -> reads
  sys_exit of execve, execveat        the executed file (mm->exe_file): the kernel read it                  -> reads
  sys_enter of newfstatat, statx      the raw name and the base directory (cwd or dirfd), resolved        -> metadata
  sys_enter of connect                the address                                                          -> intent
  sys_enter of sendto, sendmsg        an explicit destination address (unconnected UDP, e.g. DNS)          -> intent
Events go through a BPF ring buffer and are kept only for watched cgroups: each audited action runs in a fresh cgroup v2
whose id the runner registers. The tracer lives in the kernel and in a process outside every sandbox, so the action
cannot detach, signal or ptrace it (property B5), and no ptrace permission is needed. Path components are kept to 31
bytes and 40 levels (16 before Manuscript 16); a longer path is reported as truncated (a suffix), and the taint layer treats it conservatively."""
import os, ctypes, struct, mmap, threading, time, socket
libc=ctypes.CDLL(None,use_errno=True)
NR_BPF=321; PAGE=4096
def bpf(cmd,attr):
    buf=ctypes.create_string_buffer(bytes(attr),max(len(attr),160))
    r=libc.syscall(NR_BPF,cmd,buf,ctypes.c_uint(len(buf.raw)))
    if r<0: e=ctypes.get_errno(); raise OSError(e,'bpf(%d): %s'%(cmd,os.strerror(e)))
    return r
# ------------------------------------------------------------------ BTF
EXTRA={1:(4,0),2:(0,0),3:(12,0),4:(0,12),5:(0,12),6:(0,8),7:(0,0),8:(0,0),9:(0,0),10:(0,0),11:(0,0),12:(0,0),13:(0,8),14:(4,0),15:(0,12),16:(0,0),17:(4,0),18:(0,0),19:(0,12)}
class BTF:
    def __init__(self,path='/sys/kernel/btf/vmlinux'):
        d=open(path,'rb').read()
        magic,ver,flags,hl,toff,tlen,soff,slen=struct.unpack_from('<HBBIIIII',d,0); assert magic==0xeB9F
        self.strs=d[hl+soff:hl+soff+slen]; t=d[hl+toff:hl+toff+tlen]; self.types=[None]; self.byname={}; i=0
        while i<len(t):
            name_off,info,size=struct.unpack_from('<III',t,i); kind=(info>>24)&0x1f; vlen=info&0xffff; kflag=info>>31; i+=12
            fixed,per=EXTRA[kind]; members=[struct.unpack_from('<III',t,i+12*k) for k in range(vlen)] if kind in (4,5) else None
            i+=fixed+per*vlen; self.types.append((kind,name_off,size,kflag,members))
            if kind==4 and name_off: self.byname.setdefault(self.name(name_off),len(self.types)-1)
    def name(self,off): return self.strs[off:self.strs.index(b'\0',off)].decode()
    def off(self,struct_name,*path):
        """Byte offset of a (nested) member, looking through anonymous structs and unions."""
        tid=self.byname[struct_name]; total=0
        for m in path:
            r=self._find(tid,m)
            if r is None: raise KeyError('%s.%s'%(struct_name,m))
            o,typ=r; total+=o; tid=self._strip(typ)
        return total
    def _strip(self,t):
        while self.types[t][0] in (8,9,10,11,18): t=self.types[t][2]
        return t
    def _find(self,tid,member):
        kind,_,size,kflag,members=self.types[tid]
        for name_off,typ,o in members or []:
            bit=o&0xffffff if kflag else o; nm=self.name(name_off)
            if nm==member: return bit//8,typ
            if nm=='':
                t=self._strip(typ)
                if self.types[t][0] in (4,5):
                    r=self._find(t,member)
                    if r is not None: return bit//8+r[0],r[1]
        return None
# ------------------------------------------------------------------ assembler with labels
class Asm:
    def __init__(self): self.items=[]
    def raw(self,code,dst=0,src=0,off=0,imm=0): self.items.append(('i',struct.pack('<BBhi',code,(src<<4)|dst,off,imm)))
    def label(self,name): self.items.append(('l',name))
    def jmp(self,code,dst,label,imm=0,src=0): self.items.append(('j',code,dst,src,imm,label))
    def ldmap(self,dst,fd): self.items.append(('i',struct.pack('<BBhi',0x18,(1<<4)|dst,0,fd)+struct.pack('<BBhi',0,0,0,0)))
    def mov(self,d,s): self.raw(0xbf,d,s)
    def movi(self,d,imm): self.raw(0xb7,d,0,0,imm)
    def addi(self,d,imm): self.raw(0x07,d,0,0,imm)
    def add(self,d,s): self.raw(0x0f,d,s)
    def lshi(self,d,imm): self.raw(0x67,d,0,0,imm)
    def ldx(self,size,d,s,off): self.raw({8:0x79,4:0x61,1:0x71}[size],d,s,off)
    def stx(self,size,d,s,off): self.raw({8:0x7b,4:0x63,1:0x73}[size],d,s,off)
    def sti(self,size,d,off,imm): self.raw({8:0x7a,4:0x62,1:0x72}[size],d,0,off,imm)
    def call(self,h): self.raw(0x85,0,0,0,h)
    def code(self):
        pos={}; n=0
        for it in self.items:
            if it[0]=='l': pos[it[1]]=n
            else: n+=len(it[1])//8 if it[0]=='i' else 1
        out=b''; n=0
        for it in self.items:
            if it[0]=='l': continue
            if it[0]=='i': out+=it[1]; n+=len(it[1])//8
            else:
                _,code,dst,src,imm,lab=it; out+=struct.pack('<BBhi',code,(src<<4)|dst,pos[lab]-n-1,imm); n+=1
        return out
JEQ_I,JNE_X,JEQ_X,JSLT_I,JEQ32_I,JA=0x15,0x5d,0x1d,0xc5,0x16,0x05
H_LOOKUP,H_PIDTGID,H_TASK,H_CGID,H_PRU,H_PRK,H_PRUS,H_PRKS,H_RESERVE,H_SUBMIT=1,14,35,80,112,113,114,115,131,132
SLOTS,SLOT=40,32; RAW=24+SLOTS*SLOT; REC=RAW+128     # Manuscript 16: 40 levels (was 16)
K_OPEN,K_STAT,K_CONNECT,K_SEND=1,2,3,4
REGS=dict(di=112,si=104,dx=96,r10=56,r8=72,r9=64,orig_ax=120)
class Tracer:
    def __init__(self,rb_pages=2048,exec_attr=True):
        self.exec_attr=exec_attr; b=BTF(); self.O=dict(
            files=b.off('task_struct','files'),fs=b.off('task_struct','fs'),fdt=b.off('files_struct','fdt'),fdarr=b.off('fdtable','fd'),
            f_dentry=b.off('file','f_path','dentry'),f_mnt=b.off('file','f_path','mnt'),f_flags=b.off('file','f_flags'),
            pwd_dentry=b.off('fs_struct','pwd','dentry'),pwd_mnt=b.off('fs_struct','pwd','mnt'),
            d_parent=b.off('dentry','d_parent'),d_name=b.off('dentry','d_name','name'),
            mnt_root=b.off('vfsmount','mnt_root'),mm=b.off('task_struct','mm'),exe_file=b.off('mm_struct','exe_file'),m_mnt=b.off('mount','mnt'),m_parent=b.off('mount','mnt_parent'),m_point=b.off('mount','mnt_mountpoint'))
        self.events={}; self.lock=threading.Lock(); self.fds=[]; self.insns=0; self._keep=[]
        self.watch=bpf(0,struct.pack('<IIIII',1,8,8,4096,0))
        self.size=rb_pages*PAGE; self.rb=bpf(0,struct.pack('<IIIII',27,0,0,self.size,0))
        self.enter=self._load(self._prog_enter(),'jg_enter'); self.exit=self._load(self._prog_exit(),'jg_exit')
        for name,fd in ((b'sys_enter',self.enter),(b'sys_exit',self.exit)):
            nb=ctypes.create_string_buffer(name); self._keep.append(nb); self.fds.append(bpf(17,struct.pack('<QI',ctypes.addressof(nb),fd)))
        self.cons=mmap.mmap(self.rb,PAGE,mmap.MAP_SHARED,mmap.PROT_READ|mmap.PROT_WRITE,offset=0)
        self.prod=mmap.mmap(self.rb,PAGE+2*self.size,mmap.MAP_SHARED,mmap.PROT_READ,offset=PAGE)
        self.stop=False; threading.Thread(target=self._poll,daemon=True).start()
    # -------------------------------------------------------------- code generation
    def _rd(self,a,stack,base,off,size=8):
        a.mov(1,10); a.addi(1,stack); a.movi(2,size); a.mov(3,base); a.addi(3,off); a.call(H_PRK)
    def _head(self,a,kind):
        """cgroup filter, reserve a record in r8, fill kind/pid/cgid. Jumps to EXIT only before the reservation."""
        a.call(H_CGID); a.mov(7,0); a.stx(8,10,0,-8); a.ldmap(1,self.watch); a.mov(2,10); a.addi(2,-8); a.call(H_LOOKUP)
        a.jmp(JEQ_I,0,'EXIT'); a.ldmap(1,self.rb); a.movi(2,REC); a.movi(3,0); a.call(H_RESERVE); a.jmp(JEQ_I,0,'EXIT'); a.mov(8,0)
        a.sti(4,8,0,kind); a.call(H_PIDTGID); a.stx(4,8,0,4); a.stx(8,8,7,8); a.sti(1,8,RAW,0)
    def _fd_file(self,a,fd_stack,dst_stack):
        """file pointer of the fd stored at fd_stack, in the current task's fd table -> dst_stack."""
        O=self.O; a.call(H_TASK); a.mov(9,0)
        self._rd(a,-24,9,O['files']); a.ldx(8,9,10,-24)
        self._rd(a,-24,9,O['fdt']); a.ldx(8,9,10,-24)
        self._rd(a,-24,9,O['fdarr']); a.ldx(8,9,10,-24)
        a.ldx(8,1,10,fd_stack); a.lshi(1,32); a.raw(0xc7,1,0,0,32); a.lshi(1,3); a.add(9,1)   # sign-extend the 32-bit fd, times 8
        self._rd(a,dst_stack,9,0)
    def _walk(self,a,p):
        """r6 = dentry, r7 = vfsmount: write path components (leaf first) into the slots; 0 = skipped, 0xff = root."""
        O=self.O
        for i in range(SLOTS):
            s=24+i*SLOT; L='%s_%d'%(p,i)
            self._rd(a,-16,7,O['mnt_root']); a.ldx(8,1,10,-16); a.jmp(JNE_X,1,L+'n',src=6)
            a.mov(9,7); a.addi(9,-O['m_mnt'])
            self._rd(a,-24,9,O['m_parent']); a.ldx(8,1,10,-24); a.jmp(JEQ_X,1,L+'t',src=9)
            self._rd(a,-32,9,O['m_point']); a.ldx(8,6,10,-32); a.ldx(8,7,10,-24); a.addi(7,O['m_mnt'])
            a.sti(1,8,s,0); a.jmp(JA,0,L+'x')
            a.label(L+'n')
            self._rd(a,-40,6,O['d_parent']); self._rd(a,-48,6,O['d_name'])
            a.mov(1,8); a.addi(1,s); a.movi(2,SLOT); a.ldx(8,3,10,-48); a.call(H_PRKS)
            a.ldx(8,1,10,-40); a.jmp(JEQ_X,1,p+'_done',src=6); a.mov(6,1); a.jmp(JA,0,L+'x')
            a.label(L+'t'); a.sti(1,8,s,-1); a.jmp(JA,0,p+'_done')
            a.label(L+'x')
        a.label(p+'_done')
    def _tail(self,a):
        a.label('SUBMIT'); a.mov(1,8); a.movi(2,0); a.call(H_SUBMIT)
        a.label('EXIT'); a.movi(0,0); a.raw(0x95)
    def _prog_exit(self):
        a=Asm(); O=self.O
        a.mov(6,1); a.ldx(8,1,6,8); a.jmp(JSLT_I,1,'EXIT',imm=0); a.stx(8,10,1,-64)
        a.ldx(8,9,6,0); a.stx(8,10,9,-72); self._rd(a,-56,9,REGS['orig_ax']); a.ldx(8,1,10,-56)
        for nr in (257,437,2): a.jmp(JEQ_I,1,'go',imm=nr)
        for nr in ((59,322) if self.exec_attr else ()): a.jmp(JEQ_I,1,'exe',imm=nr)
        a.jmp(JA,0,'EXIT')
        if self.exec_attr:
            a.label('exe'); self._head(a,K_OPEN); a.sti(8,8,16,0)       # an executed file is read by the kernel: mm->exe_file
            a.call(H_TASK); a.mov(9,0); self._rd(a,-24,9,O['mm']); a.ldx(8,9,10,-24); self._rd(a,-24,9,O['exe_file']); a.ldx(8,9,10,-24)
            self._rd(a,-24,9,O['f_dentry']); a.ldx(8,6,10,-24); self._rd(a,-24,9,O['f_mnt']); a.ldx(8,7,10,-24)
            self._walk(a,'e'); a.jmp(JA,0,'SUBMIT')
        a.label('go')
        self._head(a,K_OPEN)
        self._fd_file(a,-64,-80); a.ldx(8,9,10,-80)
        self._rd(a,-24,9,O['f_flags'],4); a.ldx(4,1,10,-24); a.stx(8,8,1,16)
        self._rd(a,-24,9,O['f_dentry']); a.ldx(8,6,10,-24); self._rd(a,-24,9,O['f_mnt']); a.ldx(8,7,10,-24)
        self._walk(a,'w'); a.jmp(JA,0,'SUBMIT'); self._tail(a); return a.code()
    def _prog_enter(self):
        a=Asm(); O=self.O
        a.mov(6,1); a.ldx(8,1,6,8); a.stx(8,10,1,-56); a.ldx(8,1,6,0); a.stx(8,10,1,-72)
        a.ldx(8,1,10,-56)
        for nr,lab in ((262,'stat'),(332,'stat'),(42,'conn'),(44,'sendto'),(46,'sendmsg')): a.jmp(JEQ_I,1,lab,imm=nr)
        a.jmp(JA,0,'EXIT')
        a.label('stat'); self._head(a,K_STAT); a.ldx(8,9,10,-72)
        self._rd(a,-64,9,REGS['di']); self._rd(a,-88,9,REGS['si'])
        a.ldx(8,1,10,-64); a.stx(8,8,1,16)
        a.mov(1,8); a.addi(1,RAW); a.movi(2,128); a.ldx(8,3,10,-88); a.call(H_PRUS)
        a.ldx(8,1,10,-64); a.jmp(JEQ32_I,1,'cwd',imm=-100)
        self._fd_file(a,-64,-80); a.ldx(8,9,10,-80)
        self._rd(a,-24,9,O['f_dentry']); a.ldx(8,6,10,-24); self._rd(a,-24,9,O['f_mnt']); a.ldx(8,7,10,-24); a.jmp(JA,0,'walk')
        a.label('cwd'); a.call(H_TASK); a.mov(9,0); self._rd(a,-24,9,O['fs']); a.ldx(8,9,10,-24)
        self._rd(a,-24,9,O['pwd_dentry']); a.ldx(8,6,10,-24); self._rd(a,-24,9,O['pwd_mnt']); a.ldx(8,7,10,-24)
        a.label('walk'); self._walk(a,'s'); a.jmp(JA,0,'SUBMIT')
        a.label('conn'); self._head(a,K_CONNECT); a.ldx(8,9,10,-72); self._rd(a,-64,9,REGS['si'])
        a.mov(1,8); a.addi(1,RAW); a.movi(2,28); a.ldx(8,3,10,-64); a.call(H_PRU); a.jmp(JA,0,'SUBMIT')
        a.label('sendto'); a.ldx(8,9,10,-72); self._rd(a,-64,9,REGS['r8']); a.ldx(8,1,10,-64); a.jmp(JEQ_I,1,'EXIT')
        self._head(a,K_SEND); a.mov(1,8); a.addi(1,RAW); a.movi(2,28); a.ldx(8,3,10,-64); a.call(H_PRU); a.jmp(JA,0,'SUBMIT')
        a.label('sendmsg'); a.ldx(8,9,10,-72); self._rd(a,-64,9,REGS['si'])
        a.mov(1,10); a.addi(1,-88); a.movi(2,8); a.ldx(8,3,10,-64); a.call(H_PRU); a.ldx(8,1,10,-88); a.jmp(JEQ_I,1,'EXIT')
        self._head(a,K_SEND); a.mov(1,8); a.addi(1,RAW); a.movi(2,28); a.ldx(8,3,10,-88); a.call(H_PRU); a.jmp(JA,0,'SUBMIT')
        self._tail(a); return a.code()
    def _load(self,code,name):
        lic=ctypes.create_string_buffer(b'GPL'); insns=ctypes.create_string_buffer(code,len(code)); log=ctypes.create_string_buffer(1<<22)
        attr=bytearray(128); struct.pack_into('<II',attr,0,17,len(code)//8)                 # BPF_PROG_TYPE_RAW_TRACEPOINT
        struct.pack_into('<QQ',attr,8,ctypes.addressof(insns),ctypes.addressof(lic)); struct.pack_into('<IIQ',attr,24,1,len(log.raw),ctypes.addressof(log))
        attr[48:48+len(name)]=name.encode()
        try: fd=bpf(5,attr)
        except OSError as e: raise OSError('load %s failed: %s\n%s'%(name,e,log.value.decode(errors='replace')[-2500:]))
        self.fds.append(fd); self.insns+=len(code)//8; return fd
    # -------------------------------------------------------------- consumption
    def watch_cgroup(self,cgid):
        k=ctypes.c_uint64(cgid); v=ctypes.c_uint64(1)
        with self.lock: self.events[cgid]=[]
        bpf(2,struct.pack('<IIQQQ',self.watch,0,ctypes.addressof(k),ctypes.addressof(v),0))
    def unwatch(self,cgid):
        self.drain(); k=ctypes.c_uint64(cgid)
        try: bpf(3,struct.pack('<IIQ',self.watch,0,ctypes.addressof(k)))
        except OSError: pass
        with self.lock: return self.events.pop(cgid,[])
    def drain(self):
        with self.lock:
            cons=struct.unpack_from('<Q',self.cons,0)[0]; prod=struct.unpack_from('<Q',self.prod,0)[0]; mask=self.size-1
            while cons<prod:
                off=PAGE+(cons&mask); ln=struct.unpack_from('<I',self.prod,off)[0]
                if ln&(1<<31): break
                if not ln&(1<<30): self._handle(bytes(self.prod[off+8:off+8+(ln&0x3fffffff)]))
                cons+=((ln&0x3fffffff)+8+7)&~7
            struct.pack_into('<Q',self.cons,0,cons)
    @staticmethod
    def path_of(rec):
        comps=[]; root=False
        for i in range(SLOTS):
            s=rec[24+i*SLOT:24+(i+1)*SLOT]
            if s[0]==0xff: root=True; break
            if s[0]==0: continue
            n=s.split(b'\0',1)[0].decode(errors='replace')
            if n=='/': root=True; break
            comps.append(n)
        p='/'+'/'.join(reversed(comps))
        return p if root else '…'+p
    def _handle(self,rec):
        kind,pid,cgid,aux=struct.unpack_from('<IIQQ',rec,0); raw=rec[RAW:]
        if kind==K_OPEN: ev=(kind,pid,self.path_of(rec),aux)
        elif kind==K_STAT:
            name=raw.split(b'\0',1)[0].decode(errors='replace'); base=self.path_of(rec)
            ev=(kind,pid,os.path.normpath(name if name.startswith('/') else os.path.join(base,name)) if name else base,aux)
        else:
            fam=struct.unpack_from('<H',raw,0)[0]
            if fam==socket.AF_INET: a='%s:%d'%(socket.inet_ntoa(raw[4:8]),struct.unpack('>H',raw[2:4])[0])
            elif fam==socket.AF_INET6: a='[%s]:%d'%(socket.inet_ntop(socket.AF_INET6,raw[8:24]),struct.unpack('>H',raw[2:4])[0])
            elif fam==socket.AF_UNIX: a='unix:'+raw[2:28].split(b'\0',1)[0].decode(errors='replace')
            else: a='family %d'%fam
            ev=(kind,pid,a,fam)
        if cgid in self.events: self.events[cgid].append(ev)
    def _poll(self):
        while not self.stop:
            try: self.drain()
            except Exception: pass
            time.sleep(0.002)
CG='/sys/fs/cgroup/unified/jg'
def new_cgroup(name,owner=None):
    os.makedirs(CG,exist_ok=True); p=os.path.join(CG,name); os.makedirs(p,exist_ok=True)
    if owner:
        import shutil
        shutil.chown(p,owner); shutil.chown(os.path.join(p,'cgroup.procs'),owner)
    return p,os.stat(p).st_ino
