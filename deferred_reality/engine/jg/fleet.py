"""Centralised policy distribution for a fleet of gateways.
A policy authority signs each policy version with Ed25519. A bundle is {version, issued_at, kid, payload (canonical
JSON, base64), sig}. A gateway accepts a bundle only if (1) the signature verifies under a key it trusts, (2) the
version is strictly greater than the one it runs (a replayed old bundle is refused; rolling back means issuing a new
version with the old content), and (3) the payload parses and names the same version. Gateways pull from a policy
server (or receive a push on their admin endpoint) and report the version they run; on a change they notify their MCP
clients (notifications/tools/list_changed)."""
import json, base64, time, threading, hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
def canon(obj): return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
class Authority:
    def __init__(self):
        self.key=Ed25519PrivateKey.generate(); pub=self.key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        self.pub=base64.b64encode(pub).decode(); self.kid=hashlib.sha256(pub).hexdigest()[:12]
    def sign(self,policy):
        payload=canon(policy); msg=canon(dict(version=str(policy['version']),payload=base64.b64encode(payload).decode()))
        return dict(version=str(policy['version']),issued_at=int(time.time()),kid=self.kid,payload=base64.b64encode(payload).decode(),
                    sig=base64.b64encode(self.key.sign(msg)).decode())
class Rejected(Exception): pass
def vkey(v):
    """Version order: dotted integers; a gateway running a canary baseline ('5-baseline') counts as running 5."""
    return tuple(int(x) for x in str(v).split('-')[0].split('.'))
def verify(bundle,trusted,current_version=None):
    """trusted: {kid: base64 raw public key}. Returns the policy dict or raises Rejected(reason)."""
    if bundle.get('kid') not in trusted: raise Rejected('untrusted signing key')
    pub=Ed25519PublicKey.from_public_bytes(base64.b64decode(trusted[bundle['kid']]))
    msg=canon(dict(version=bundle['version'],payload=bundle['payload']))
    try: pub.verify(base64.b64decode(bundle['sig']),msg)
    except (InvalidSignature,ValueError): raise Rejected('bad signature')
    pol=json.loads(base64.b64decode(bundle['payload']))
    if str(pol.get('version'))!=bundle['version']: raise Rejected('version mismatch')
    if current_version is not None and vkey(bundle['version'])<=vkey(current_version): raise Rejected('not newer than %s (replay or rollback)'%current_version)
    return pol
class PolicyServer:
    def __init__(self,port=9450):
        self.bundle=None; srv=self
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path!='/bundle' or srv.bundle is None: self.send_response(404); self.end_headers(); return
                b=json.dumps(srv.bundle).encode(); self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
            def log_message(self,*a): pass
        self.srv=ThreadingHTTPServer(('127.0.0.1',port),H); threading.Thread(target=self.srv.serve_forever,daemon=True).start()
        self.url='http://127.0.0.1:%d/bundle'%port
    def publish(self,bundle): self.bundle=bundle

# ------------------------------------------------------------------ TUF-style trust: threshold root, expiry, rotation
class Root:
    """Root of trust for policy: a set of Ed25519 keys and a threshold. A root is replaced only by a new root signed by
    a threshold of the current root's keys (and of the new one's), as in The Update Framework."""
    def __init__(self,keys,threshold,version=1):
        self.keys={k.kid:k for k in keys}; self.threshold=threshold; self.version=version
    def meta(self): return dict(version=self.version,threshold=self.threshold,keys={k:a.pub for k,a in self.keys.items()})
def sign_multi(payload_obj,signers,kind='policy'):
    payload=base64.b64encode(canon(payload_obj)).decode(); msg=canon(dict(kind=kind,payload=payload))
    return dict(kind=kind,payload=payload,sigs=[dict(kid=a.kid,sig=base64.b64encode(a.key.sign(msg)).decode()) for a in signers])
def _check(env,root_meta):
    msg=canon(dict(kind=env['kind'],payload=env['payload'])); ok=set()
    for s in env.get('sigs',[]):
        pub=root_meta['keys'].get(s['kid'])
        if pub is None or s['kid'] in ok: continue
        try: Ed25519PublicKey.from_public_bytes(base64.b64decode(pub)).verify(base64.b64decode(s['sig']),msg); ok.add(s['kid'])
        except (InvalidSignature,ValueError): pass
    if len(ok)<root_meta['threshold']: raise Rejected('%d valid signatures of %d required'%(len(ok),root_meta['threshold']))
    return json.loads(base64.b64decode(env['payload']))
class Trust:
    """What a gateway holds: the current root, the running policy version and its expiry, and revocations."""
    def __init__(self,root_meta): self.root=root_meta; self.version=None; self.expires=None; self.digest=None; self.revocation_seq=0
    def rotate_root(self,env):
        new=_check(env,self.root)                            # a threshold of the old root ...
        _check(env,new)                                      # ... and of the new root
        if new['version']<=self.root['version']: raise Rejected('root not newer')
        self.root=new; return new
    def accept_policy(self,env,now=None):
        now=now or time.time(); pol=_check(env,self.root)
        exp=pol.get('expires')
        if exp is None: raise Rejected('policy without expiry')
        if exp<=now: raise Rejected('expired bundle (freeze or replay)')
        d=hashlib.sha256(canon({k:v for k,v in pol.items() if k!='expires'})).hexdigest()
        if self.version is not None:
            if vkey(pol['version'])<vkey(self.version): raise Rejected('not newer than %s (replay or rollback)'%self.version)
            if vkey(pol['version'])==vkey(self.version) and (d!=self.digest or exp<=self.expires): raise Rejected('same version, different content or no newer expiry')
        self.version=str(pol['version']); self.expires=exp; self.digest=d; return pol
    def fresh(self,now=None): return self.expires is not None and (now or time.time())<self.expires
    def accept_revocations(self,env):
        r=_check(env,self.root)
        if r['seq']<=self.revocation_seq: raise Rejected('revocation list not newer')
        self.revocation_seq=r['seq']; return r
