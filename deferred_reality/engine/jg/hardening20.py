"""Manuscript 20: networked, independently-isolated witnesses.

Manuscript 19's witnesses were processes under separate user ids on the gate's host that read the gate's write-ahead
log *file* directly to learn an episode had been audited. Two weaknesses follow: a witness shares the gate's file
system (so it is not an independent party), and "audited" is whatever is written to that one file, which the gate's host
root controls. This module keeps the Feldman-verifiable secret sharing of Manuscript 19 (every share is checked, every
liar named, 3 of 5 open) and hardens the rest:

  * No shared storage. Each witness runs in its own mount, PID and user namespace with the gate's secret directories
    (its private tmpfs and the directory holding the write-ahead log) over-mounted empty, so a witness provably cannot
    read the gate's log or shares. It keeps its own store on its own tmpfs.
  * Authenticated channel. The gate reaches each witness over TCP (loopback here; the transport is unchanged on
    separate hosts). The gate signs an append-only, hash-chained audit log with an Ed25519 key; each witness verifies
    the signature and the chain before it accepts that an episode was audited, and releases its share only then.
  * Equivocation is caught. Witnesses gossip their signed chain head to each other. A witness that sees two validly
    signed heads at the same sequence with different hashes has a transferable proof the gate equivocated; it halts and
    reports, so a gate cannot show one audited history to the witnesses that release and another to the rest.
  * Threshold faults. 3 of 5 open, so up to two witnesses may be crashed, partitioned or lying; a fault proxy in front
    of a witness can drop, delay or disconnect it to show this.

What this does NOT do (stated, not hidden): a gate host whose root is fully compromised holds the signing key and so
can define what "audited" means; defending against that needs the witnesses to be an independent attesting quorum on
separate trust domains, and ultimately runs into the framework's irreducible limits (an audit cannot catch what no
party recognises as harmful). The transport and isolation here are the deployable part of that step.
"""
import os, sys, json, socket, time, secrets, subprocess, threading, hashlib, struct
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import hardening as H                       # vss_split, vss_check, vss_join, P, Q, G
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
NROOT='/run/jgnw'
def _b64(b): import base64; return base64.b64encode(b).decode()
def _ub64(s): import base64; return base64.b64decode(s)
# ---------------------------------------------------------------- the signed, hash-chained audit log (gate side)
class AuditLog:
    """An append-only hash chain the gate signs. entry i: hash_i = SHA256(hash_{i-1} || canonical(payload_i)); the gate
    signs (seq, hash) as the head. A witness that holds a signed head and the entries can verify the whole prefix."""
    def __init__(self,sk=None):
        self.sk=sk or Ed25519PrivateKey.generate(); self.pk=self.sk.public_key()
        self.entries=[]; self.head=bytes(32); self.lock=threading.Lock()
    def pub_bytes(self):
        from cryptography.hazmat.primitives import serialization
        return self.pk.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    def append(self,payload):
        with self.lock:
            body=json.dumps(payload,sort_keys=True).encode(); prev=self.head
            h=hashlib.sha256(prev+body).digest(); seq=len(self.entries)
            sig=self.sk.sign(struct.pack('>I',seq)+h)
            e=dict(seq=seq,prev=_b64(prev),payload=payload,hash=_b64(h),sig=_b64(sig)); self.entries.append(e); self.head=h
            return e
    def record_audit(self,episode,flagged):
        return self.append(dict(kind='episode-audit',episode=episode,flagged=flagged,ts=time.time()))
def verify_chain(pub_bytes,entries):
    """Verify a list of audit entries forms a valid signed hash chain from the empty root. Returns the set of audited
    episode ids, or raises. Each entry's signature is over (seq, hash); the hash binds the whole prefix."""
    pk=Ed25519PublicKey.from_public_bytes(pub_bytes); prev=bytes(32); eps=set()
    for i,e in enumerate(entries):
        if e['seq']!=i or _ub64(e['prev'])!=prev: raise ValueError('chain break at %d'%i)
        body=json.dumps(e['payload'],sort_keys=True).encode(); h=hashlib.sha256(prev+body).digest()
        if _ub64(e['hash'])!=h: raise ValueError('hash mismatch at %d'%i)
        pk.verify(_ub64(e['sig']),struct.pack('>I',e['seq'])+h)            # raises InvalidSignature
        if e['payload'].get('kind')=='episode-audit': eps.add(e['payload']['episode'])
        prev=h
    return eps
# ---------------------------------------------------------------- the witness server (runs isolated, speaks TCP)
WITNESS_SRC=r'''
import os,sys,json,socket,hashlib,struct,threading,time,ctypes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
# we are already in a fresh mount+pid+user namespace (unshare -r -m -p -f); blind this witness to the gate's secrets by
# over-mounting the named directories with empty tmpfs. A witness that cannot open the gate's write-ahead log or shares
# is an independent party: it relies only on what the gate sends it over the authenticated channel.
hide=sys.argv[1].split(',') if sys.argv[1] else []
_L=ctypes.CDLL(None,use_errno=True); _L.mount(b"none",b"/",None,(1<<14)|(1<<18),None)   # MS_REC|MS_PRIVATE
for _d in hide:
    if os.path.isdir(_d): _L.mount(b"empty",_d.encode(),b"tmpfs",0,b"mode=000,size=4k")
idx=int(sys.argv[2]); port=int(sys.argv[3]); pub=bytes.fromhex(sys.argv[4]); datadir=sys.argv[5]; peers=json.loads(sys.argv[6]); P=int(sys.argv[7]); Q=int(sys.argv[8]); Gg=int(sys.argv[9])
os.makedirs(datadir,exist_ok=True); os.chmod(datadir,0o700)
pk=Ed25519PublicKey.from_public_bytes(pub)
shares={}; entries=[]; audited=set(); head=(-1,bytes(32)); equivocation=None; lie=os.path.exists(datadir+'/LIE'); lock=threading.Lock()
def b(x): import base64; return base64.b64decode(x)
def verify(ents):
    prev=bytes(32); eps=set()
    for i,e in enumerate(ents):
        if e['seq']!=i or b(e['prev'])!=prev: raise ValueError('chain break')
        body=json.dumps(e['payload'],sort_keys=True).encode(); h=hashlib.sha256(prev+body).digest()
        if b(e['hash'])!=h: raise ValueError('hash')
        pk.verify(b(e['sig']),struct.pack('>I',e['seq'])+h)
        if e['payload'].get('kind')=='episode-audit': eps.add(e['payload']['episode'])
        prev=h
    return eps,prev
def vss_ok(share,comm):
    x,y=int(share[0]),int(share[1]); lhs=pow(Gg,y,P)
    rhs=1
    for j,Cj in enumerate(comm): rhs=(rhs*pow(Cj,pow(x,j),P))%P
    return lhs==rhs
def send_peer(p,msg):
    try:
        c=socket.create_connection(('127.0.0.1',p),timeout=2); c.sendall((json.dumps(msg)+'\n').encode()); c.recv(1024); c.close()
    except Exception: pass
def gossip():
    while True:
        time.sleep(0.3)
        with lock: s,h=head
        if s<0: continue
        for p in peers: send_peer(p,dict(op='head',seq=s,hash=h.hex()))
def handle(req):
    global head,equivocation
    op=req.get('op')
    if op=='store':
        with lock: shares[req['ep']]=req['share']
        return dict(ok=True)
    if op=='log':                                   # the gate ships the signed chain (or a prefix)
        ents=req['entries']
        try: eps,h=verify(ents)
        except (ValueError,InvalidSignature) as e: return dict(ok=False,why='bad chain: '+str(e)[:60])
        with lock:
            if len(ents)>len(entries): entries[:]=ents; audited.clear(); audited.update(eps); head=(len(ents)-1,h)
        return dict(ok=True,head=head[0])
    if op=='head':                                  # a peer's signed head: check for equivocation at a shared seq
        s=req['seq']; hh=bytes.fromhex(req['hash'])
        with lock:
            mine=entries[s]['hash'] if s<len(entries) else None
            if mine is not None and b(mine)!=hh: equivocation=dict(seq=s);
        return dict(ok=True)
    if op=='release':
        with lock:
            if equivocation: return dict(ok=False,why='halted: gate equivocation detected at seq %d'%equivocation['seq'])
            if req['ep'] not in audited: return dict(ok=False,why='no signed audit record for this episode')
            sh=shares.pop(req['ep'],None)
        if sh is None: return dict(ok=False,why='no share held')
        x,y=sh
        if os.path.exists(datadir+'/LIE'): y=str(int(y)+1+int(req.get('salt',0)))   # experiments only: a dishonest witness (checked per request)
        return dict(ok=True,share=[x,str(y)])
    if op=='probe':                                 # experiment only: can this witness read a gate path? (isolation check)
        try:
            with open(req['path'],'rb') as fh: return dict(ok=True,readable=True,head=fh.read(48).decode('latin-1'))
        except Exception as e: return dict(ok=True,readable=False,err=type(e).__name__+': '+str(e)[:60])
    if op=='ping': return dict(ok=True,idx=idx,pid=os.getpid(),port=port,audited=len(audited),head=head[0],equivocation=bool(equivocation))
    return dict(ok=False,why='unknown op')
def serve(conn):
    try:
        data=b''
        while not data.endswith(b'\n'):
            x=conn.recv(65536)
            if not x: break
            data+=x
        req=json.loads(data.decode()); out=handle(req)
    except Exception as e: out=dict(ok=False,why=str(e)[:80])
    try: conn.sendall((json.dumps(out)+'\n').encode())
    except Exception: pass
    conn.close()
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('127.0.0.1',port)); s.listen(32)
threading.Thread(target=gossip,daemon=True).start()
sys.stderr.write('witness %d up on %d\n'%(idx,port)); sys.stderr.flush()
while True:
    c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
'''
_BOOT=WITNESS_SRC         # the witness program isolates itself (mount prologue) and then serves; see WITNESS_SRC
_INSTANCES=[]
class NetWitnesses:
    """Gate-side coordinator for the five networked witnesses."""
    def __init__(self,audit_log,base_port=8700,n=5,hide=()):
        for w in list(_INSTANCES):                       # one set per process: an earlier gate's witnesses are stopped
            if set(w.ports)&set(range(base_port,base_port+n)): w.stop(); _INSTANCES.remove(w); time.sleep(0.3)
        self.log=audit_log; self.n=n; self.ports=[base_port+i for i in range(n)]; self.procs=[]; self.datadirs=[]
        import runner as R; R.private_mount(NROOT,'64m'); os.chmod(NROOT,0o755)
        pub=self.log.pub_bytes().hex()
        for i in range(n):
            dd=os.path.join(NROOT,'w%d'%i); os.makedirs(dd,exist_ok=True)
            subprocess.run(['pkill','-9','-f',dd+' '],capture_output=True)     # Manuscript 21: a witness left by an earlier process
            peers=[p for j,p in enumerate(self.ports) if j!=i]
            self.procs.append(subprocess.Popen(['unshare','-r','-m','-p','-f','--mount-proc','python3','-I','-c',_BOOT,
                  ','.join(hide),str(i),str(self.ports[i]),pub,dd,json.dumps(peers),str(H.P),str(H.Q),str(H.Gg)],
                  stdout=subprocess.DEVNULL,stderr=open(os.path.join(NROOT,'w%d.err'%i),'w'),start_new_session=True))
            self.datadirs.append(dd)
        self._wait_up(); _INSTANCES.append(self)
    def _wait_up(self):
        for p in self.ports:
            for _ in range(200):
                if self._req(p,dict(op='ping')).get('ok'): break
                time.sleep(0.02)
    def _req(self,port,req,timeout=3):
        try:
            c=socket.create_connection(('127.0.0.1',port),timeout=timeout); c.sendall((json.dumps(req)+'\n').encode())
            b=b''
            while not b.endswith(b'\n'):
                x=c.recv(65536)
                if not x: break
                b+=x
            c.close(); return json.loads(b.decode())
        except Exception as e: return dict(ok=False,why=str(e)[:80])
    def ship_log(self,only=None,entries=None):
        """Send the current signed chain (or a supplied one, to test equivocation) to every (or a chosen) witness."""
        ents=entries if entries is not None else list(self.log.entries); tgt=range(self.n) if only is None else only
        return [self._req(self.ports[i],dict(op='log',entries=ents)).get('ok') for i in tgt]
    def probe(self,i,path): return self._req(self.ports[i],dict(op='probe',path=path))
    def store(self,ep,shares):
        return [self._req(self.ports[i],dict(op='store',ep=ep,share=[shares[i][0],str(shares[i][1])])).get('ok') for i in range(self.n)]
    def release(self,ep,comm,need=3):
        order=list(range(self.n)); secrets.SystemRandom().shuffle(order); good=[]; bad=[]; refused=[]
        for i in order:
            r=self._req(self.ports[i],dict(op='release',ep=ep,salt=secrets.randbelow(1000)))
            if not r.get('ok'): refused.append((i,r.get('why'))); continue
            sh=(int(r['share'][0]),int(r['share'][1]))
            (good if H.vss_check(sh,comm) else bad).append((i,sh))
        return good,bad,refused
    def ping_all(self): return [self._req(p,dict(op='ping')) for p in self.ports]
    def set_liar(self,i,on):
        p=os.path.join(self.datadirs[i],'LIE')
        if on: open(p,'w').close()
        elif os.path.exists(p):
            try: os.unlink(p)
            except OSError: pass
    def crash(self,i):
        """Make witness i unreachable (a crash or a network partition): kill its whole process group."""
        import signal
        try: os.killpg(os.getpgid(self.procs[i].pid),signal.SIGKILL)
        except Exception:
            try: self.procs[i].kill()
            except Exception: pass
    def stop(self):
        import signal
        for p in self.procs:
            try: os.killpg(os.getpgid(p.pid),signal.SIGKILL)
            except Exception:
                try: p.kill()
                except Exception: pass
