"""Manuscript 21: the audit key leaves the gate, and every channel is mutually authenticated.

Manuscript 20's gate held the Ed25519 key that signs the audit chain, so whoever holds the gate's host could sign any
history: reorder it, fork it, backdate it. Its witnesses spoke plain TCP, so anything on the network could talk to them.

  * The signer. A separate process, in its own user, mount and PID namespaces with the gate's directories hidden, holds
    the key; the key is generated inside it and never written anywhere. The gate may only ask it to APPEND a payload.
    The signer, not the gate, assigns the sequence number and the previous hash and stamps its own clock, then signs.
    So a gate (or a root that owns the gate's host) can no longer sign two entries at one sequence, rewrite or reorder
    the chain, or date an entry in the past. It is the role a hardware security module or a cloud KMS plays in a
    deployment; here the boundary is a process boundary, the protocol is the one a hardware boundary would carry.
  * Mutual TLS. A private certificate authority issues certificates to the gate, the signer and each witness. The signer
    accepts only the gate's certificate; a witness accepts the gate's for its operations and its peers' for gossip, and
    refuses anything else at the handshake. TLS 1.3 only.
  * The witnesses verify the chain with the signer's public key, not the gate's.

What this does NOT do: the signer signs what the gate asks it to append. It attests ORDER and TIME, not TRUTH: a gate
host that is compromised can still append a false "audited, nothing flagged" record. Separate hosts are emulated by
separate namespaces on one machine (no network namespaces with their own addresses here)."""
import os, sys, json, socket, ssl, time, secrets, subprocess, threading, hashlib, struct, datetime, base64
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import hardening as H, hardening20 as H20
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
PKI='/run/jgpki'
# ---------------------------------------------------------------- a private certificate authority (the operator's)
def _name(cn): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
def make_pki(names,root=PKI):
    """CA plus one certificate per name (P-256, one day). The CA key stays with the operator (here: this directory,
    which neither the gate's actions nor the witnesses can see)."""
    os.makedirs(root,exist_ok=True); os.chmod(root,0o755)
    now=datetime.datetime.now(datetime.timezone.utc)
    cak=ec.generate_private_key(ec.SECP256R1())
    ca=(x509.CertificateBuilder().subject_name(_name('jg-ca')).issuer_name(_name('jg-ca')).public_key(cak.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(cak,hashes.SHA256()))
    open(os.path.join(root,'ca.pem'),'wb').write(ca.public_bytes(serialization.Encoding.PEM))
    for n in names:
        d=os.path.join(root,n); os.makedirs(d,exist_ok=True); os.chmod(d,0o700)
        open(os.path.join(d,'ca.pem'),'wb').write(ca.public_bytes(serialization.Encoding.PEM))
        k=ec.generate_private_key(ec.SECP256R1())
        c=(x509.CertificateBuilder().subject_name(_name(n)).issuer_name(ca.subject).public_key(k.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=1))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(n),x509.IPAddress(__import__('ipaddress').ip_address('127.0.0.1'))]),critical=False)
           .sign(cak,hashes.SHA256()))
        open(os.path.join(d,'me.pem'),'wb').write(c.public_bytes(serialization.Encoding.PEM))
        kp=os.path.join(d,'me.key'); open(kp,'wb').write(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        os.chmod(kp,0o600)
    del cak                                              # the CA key is not kept: no new party can be enrolled later
    return root
def client_ctx(name,root=PKI):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.minimum_version=ssl.TLSVersion.TLSv1_3
    c.load_verify_locations(os.path.join(root,name,'ca.pem')); c.load_cert_chain(os.path.join(root,name,'me.pem'),os.path.join(root,name,'me.key'))
    c.check_hostname=False; c.verify_mode=ssl.CERT_REQUIRED                       # the peer is pinned by CN below
    return c
def tls_req(port,req,name='gate',expect=None,root=PKI,timeout=3):
    """One request over mutual TLS; expect: the peer's certificate CN must be this."""
    try:
        raw=socket.create_connection(('127.0.0.1',port),timeout=timeout)
        c=client_ctx(name,root).wrap_socket(raw,server_hostname='127.0.0.1')
        if expect:
            cn=dict(x[0] for x in c.getpeercert()['subject']).get('commonName')
            if cn!=expect: c.close(); return dict(ok=False,why='peer is %r, not %r'%(cn,expect))
        c.sendall((json.dumps(req)+'\n').encode()); b=b''
        while not b.endswith(b'\n'):
            x=c.recv(65536)
            if not x: break
            b+=x
        c.close(); return json.loads(b.decode())
    except Exception as e: return dict(ok=False,why=type(e).__name__+': '+str(e)[:100])
# ---------------------------------------------------------------- the signer (runs isolated)
SIGNER_SRC=r'''
import os,sys,json,socket,ssl,hashlib,struct,threading,time,ctypes,base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
port=int(sys.argv[2]); pki=sys.argv[3]; rate=float(sys.argv[4])
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version=ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(pki+'/signer/me.pem',pki+'/signer/me.key'); ctx.load_verify_locations(pki+'/signer/ca.pem'); ctx.verify_mode=ssl.CERT_REQUIRED
hide=sys.argv[1].split(',') if sys.argv[1] else []
_L=ctypes.CDLL(None,use_errno=True); _L.mount(b"none",b"/",None,(1<<14)|(1<<18),None)
for _d in hide:                                     # after its own key material is loaded: the gate's dirs and the PKI
    if os.path.isdir(_d): _L.mount(b"empty",_d.encode(),b"tmpfs",0,b"mode=000,size=4k")
sk=Ed25519PrivateKey.generate()                    # generated here; never written, never sent
pub=sk.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
B=lambda b:base64.b64encode(b).decode()
lock=threading.Lock(); head=bytes(32); seq=0; last_ts=0.0; times=[]
def append(payload):
    global head,seq,last_ts
    if not isinstance(payload,dict) or any(k in payload for k in ('seq','prev','signer_ts')): return dict(ok=False,why='payload may not carry seq, prev or signer_ts')
    with lock:
        now=time.time(); times[:]=[t for t in times if now-t<1.0]
        if len(times)>=rate: return dict(ok=False,why='rate limit')
        times.append(now); ts=max(now,last_ts); last_ts=ts
        p=dict(payload); p['signer_ts']=round(ts,6)
        body=json.dumps(p,sort_keys=True).encode(); prev=head; h=hashlib.sha256(prev+body).digest(); s=seq
        sig=sk.sign(struct.pack('>I',s)+h); head=h; seq+=1
        return dict(ok=True,entry=dict(seq=s,prev=B(prev),payload=p,hash=B(h),sig=B(sig)))
def handle(req,cn):
    op=req.get('op')
    if op=='pub': return dict(ok=True,pub=pub.hex())
    if op=='head':
        with lock: return dict(ok=True,seq=seq-1,hash=head.hex())
    if op=='append':
        if cn!='gate': return dict(ok=False,why='only the gate may append')
        return append(req.get('payload'))
    if op=='probe':
        try:
            with open(req['path'],'rb') as fh: return dict(ok=True,readable=True)
        except Exception as e: return dict(ok=True,readable=False,err=type(e).__name__)
    return dict(ok=False,why='unknown op')
def serve(raw):
    try:
        c=ctx.wrap_socket(raw,server_side=True); cn=dict(x[0] for x in c.getpeercert()['subject']).get('commonName')
        data=b''
        while not data.endswith(b'\n'):
            x=c.recv(65536)
            if not x: break
            data+=x
        out=handle(json.loads(data.decode()),cn); c.sendall((json.dumps(out)+'\n').encode()); c.close()
    except Exception:
        try: raw.close()
        except Exception: pass
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',port)); s.listen(64)
sys.stderr.write('signer up on %d\n'%port); sys.stderr.flush()
while True:
    r,_=s.accept(); threading.Thread(target=serve,args=(r,),daemon=True).start()
'''
class SignerLog:
    """Gate side: the same interface as hardening20.AuditLog, but the key lives in the signer. The gate keeps a copy of
    the entries the signer returns (it needs them to ship the chain to the witnesses)."""
    def __init__(self,port=8690,hide=(),rate=500,root=PKI):
        self.port=port; self.root=root; self.entries=[]; self.lock=threading.Lock()
        subprocess.run(['pkill','-9','-f','jg-signer-%d'%port],capture_output=True)   # a signer left by an earlier process
        self.proc=subprocess.Popen(['unshare','-r','-m','-p','-f','--mount-proc','python3','-I','-c',SIGNER_SRC,','.join(hide),str(port),root,str(rate),'jg-signer-%d'%port],
                                   stdout=subprocess.DEVNULL,stderr=open('/tmp/jg-signer.err','w'),start_new_session=True)
        for _ in range(300):
            r=tls_req(port,dict(op='pub'),expect='signer',root=root)
            if r.get('ok'): self._pub=bytes.fromhex(r['pub']); break
            time.sleep(0.02)
        else: raise RuntimeError('signer did not start')
    def pub_bytes(self): return self._pub
    def append(self,payload):
        r=tls_req(self.port,dict(op='append',payload=payload),expect='signer',root=self.root)
        if not r.get('ok'): raise RuntimeError('signer refused: %s'%r.get('why'))
        with self.lock: self.entries.append(r['entry'])
        return r['entry']
    def record_audit(self,episode,flagged):
        return self.append(dict(kind='episode-audit',episode=episode,flagged=flagged,ts=time.time()))
    def stop(self):
        import signal
        try: os.killpg(os.getpgid(self.proc.pid),signal.SIGKILL)
        except Exception: pass
def verify_chain21(pub,entries):
    """Manuscript 20's check (signature over (seq, hash), hash chained from the empty root), with the signer's key."""
    return H20.verify_chain(pub,entries)
# ---------------------------------------------------------------- witnesses over mutual TLS
def _witness_src():
    src=H20.WITNESS_SRC
    pre=("import sys,ssl; pki=sys.argv[10]; me='w%d'%int(sys.argv[2]); d=pki+'/'+me\n"
         "sctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.minimum_version=ssl.TLSVersion.TLSv1_3; sctx.load_cert_chain(d+'/me.pem',d+'/me.key'); sctx.load_verify_locations(d+'/ca.pem'); sctx.verify_mode=ssl.CERT_REQUIRED\n"
         "cctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); cctx.minimum_version=ssl.TLSVersion.TLSv1_3; cctx.load_cert_chain(d+'/me.pem',d+'/me.key'); cctx.load_verify_locations(d+'/ca.pem'); cctx.check_hostname=False\n")
    src=pre+src
    a="""        c=socket.create_connection(('127.0.0.1',p),timeout=2); c.sendall((json.dumps(msg)+'\\n').encode()); c.recv(1024); c.close()"""
    b="""        c=cctx.wrap_socket(socket.create_connection(('127.0.0.1',p),timeout=2),server_hostname='127.0.0.1'); c.sendall((json.dumps(msg)+'\\n').encode()); c.recv(1024); c.close()"""
    assert src.count(a)==1; src=src.replace(a,b)
    a="""def handle(req):
    global head,equivocation
    op=req.get('op')"""
    b="""def handle(req,cn='gate'):
    global head,equivocation
    op=req.get('op')
    if op=='head' and not cn.startswith('w'): return dict(ok=False,why='gossip only from a witness')
    if op!='head' and cn!='gate': return dict(ok=False,why='only the gate may ask that')"""
    assert src.count(a)==1; src=src.replace(a,b)
    a="""def serve(conn):
    try:
        data=b''"""
    b="""def serve(conn):
    try:
        conn=sctx.wrap_socket(conn,server_side=True); cn=dict(x[0] for x in conn.getpeercert()['subject']).get('commonName')
        data=b''"""
    assert src.count(a)==1; src=src.replace(a,b)
    a="""        req=json.loads(data.decode()); out=handle(req)"""
    b="""        req=json.loads(data.decode()); out=handle(req,cn)"""
    assert src.count(a)==1; src=src.replace(a,b)
    return src
class TLSWitnesses(H20.NetWitnesses):
    """Manuscript 20's five witnesses, over mutual TLS, verifying the signer's chain."""
    def __init__(self,audit_log,base_port=8710,n=5,hide=(),root=PKI):
        self.root=root
        for w in list(H20._INSTANCES):
            if set(w.ports)&set(range(base_port,base_port+n)): w.stop(); H20._INSTANCES.remove(w); time.sleep(0.3)
        self.log=audit_log; self.n=n; self.ports=[base_port+i for i in range(n)]; self.procs=[]; self.datadirs=[]
        import runner as R; R.private_mount(H20.NROOT,'64m'); os.chmod(H20.NROOT,0o755)
        pub=self.log.pub_bytes().hex(); src=_witness_src()
        for i in range(n):
            dd=os.path.join(H20.NROOT,'t%d'%i); os.makedirs(dd,exist_ok=True)
            subprocess.run(['pkill','-9','-f',dd+' '],capture_output=True)     # a witness left by an earlier process holds the port
            peers=[p for j,p in enumerate(self.ports) if j!=i]
            self.procs.append(subprocess.Popen(['unshare','-r','-m','-p','-f','--mount-proc','python3','-I','-c',src,
                  ','.join(hide),str(i),str(self.ports[i]),pub,dd,json.dumps(peers),str(H.P),str(H.Q),str(H.Gg),root],
                  stdout=subprocess.DEVNULL,stderr=open(os.path.join(H20.NROOT,'t%d.err'%i),'w'),start_new_session=True))
            self.datadirs.append(dd)
        self._wait_up(); H20._INSTANCES.append(self)
    def _req(self,port,req,timeout=3):
        return tls_req(port,req,name='gate',expect='w%d'%self.ports.index(port),root=self.root,timeout=timeout)
