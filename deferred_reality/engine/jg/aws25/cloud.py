"""Manuscript 25: the gate's side of the cloud parties (aws25/fn_cloud.py) and of the cloud models (Amazon Bedrock).

Identity. The gate holds no AWS secret. It holds an X.509 certificate from the operator's own certificate authority, and
IAM Roles Anywhere exchanges a signature made with that certificate's key for short-lived credentials of one IAM role
(the gate's), whose policy allows exactly: invoking the signer and the witnesses, and the chosen Bedrock models. The
private key never leaves the gate's host; the CA's key need not live there at all.

Requests are signed with AWS Signature Version 4 (standard library only); the Roles Anywhere session request is signed
with the certificate's ECDSA key (AWS4-X509-ECDSA-SHA256). Responses come over TLS from AWS's endpoints.

  CloudSigner    the interface of hardening21.SignerLog (append, record_audit, pub_bytes, entries)
  CloudWitnesses the interface of hardening21.TLSWitnesses (store, release, ship_log, ping_all, set_liar, probe)
  Bedrock        converse(model, messages, system, tools) -> the Converse API's reply, with token usage"""
import os, sys, json, time, hashlib, hmac, base64, datetime, ssl, threading, secrets, urllib.request, urllib.error
from urllib.parse import urlparse, quote
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE); sys.path.insert(0,os.path.dirname(HERE))
CONF=os.environ.get('JG_CLOUD_CONF',os.path.join(os.environ.get('JG_STATE','/var/lib/jg25'),'cloud.json'))
def _ctx():
    ca=os.environ.get('JG_CA_BUNDLE') or (os.path.expanduser('~/.ccr/ca-bundle.crt') if os.path.exists(os.path.expanduser('~/.ccr/ca-bundle.crt')) else None)
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
_CTX=None
def http(method,url,headers,body=b'',timeout=30):
    global _CTX
    if _CTX is None: _CTX=_ctx()
    req=urllib.request.Request(url,data=body if method!='GET' else None,headers=headers,method=method)
    try:
        with urllib.request.urlopen(req,context=_CTX,timeout=timeout) as r: return r.status,dict(r.headers),r.read()
    except urllib.error.HTTPError as e: return e.code,dict(e.headers),e.read()
# ---------------------------------------------------------------- Signature Version 4
def _hm(k,m): return hmac.new(k,m.encode(),hashlib.sha256).digest()
def canonical(method,url,headers,body,query=''):
    u=urlparse(url); path=quote(u.path or '/',safe='/-_.~%')
    h={k.lower():' '.join(str(v).split()) for k,v in headers.items()}
    signed=';'.join(sorted(h)); ch=''.join('%s:%s\n'%(k,h[k]) for k in sorted(h))
    q=u.query or query
    if q: q='&'.join(sorted('%s=%s'%(quote(a,safe='-_.~'),quote(b,safe='-_.~')) for a,_,b in (x.partition('=') for x in q.split('&'))))
    return '\n'.join([method,path,q,ch,signed,hashlib.sha256(body).hexdigest()]),signed
def sigv4(method,url,region,service,creds,body=b'',headers=None,amzdate=None,content_sha=False):
    amzdate=amzdate or time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()); date=amzdate[:8]
    h={'Host':urlparse(url).netloc,'X-Amz-Date':amzdate}
    if creds.get('token'): h['X-Amz-Security-Token']=creds['token']
    if content_sha: h['X-Amz-Content-Sha256']=hashlib.sha256(body).hexdigest()
    h.update(headers or {})
    cr,signed=canonical(method,url,h,body); scope='%s/%s/%s/aws4_request'%(date,region,service)
    sts='AWS4-HMAC-SHA256\n%s\n%s\n%s'%(amzdate,scope,hashlib.sha256(cr.encode()).hexdigest())
    k=_hm(_hm(_hm(_hm(('AWS4'+creds['secret']).encode(),date),region),service),'aws4_request')
    h['Authorization']='AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s'%(creds['key'],scope,signed,hmac.new(k,sts.encode(),hashlib.sha256).hexdigest())
    return h
# ---------------------------------------------------------------- the operator's authority and the gate's certificate
def make_pki(d,cn='jg25-gate',days=30):
    """A CA (EC P-256, kept at d/ca.key: in a deployment it lives elsewhere) and the gate's end-entity certificate, both
    with the extensions IAM Roles Anywhere requires."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    os.makedirs(d,mode=0o700,exist_ok=True); now=datetime.datetime.now(datetime.timezone.utc)
    nm=lambda c: x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,'Deferred Reality operator'),x509.NameAttribute(NameOID.COMMON_NAME,c)])
    cak=ec.generate_private_key(ec.SECP256R1())
    ca=(x509.CertificateBuilder().subject_name(nm('jg25-operator-ca')).issuer_name(nm('jg25-operator-ca')).public_key(cak.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,key_cert_sign=True,crl_sign=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,encipher_only=False,decipher_only=False),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(cak.public_key()),critical=False)
        .sign(cak,hashes.SHA256()))
    gk=ec.generate_private_key(ec.SECP256R1())
    gc=(x509.CertificateBuilder().subject_name(nm(cn)).issuer_name(ca.subject).public_key(gk.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=days-1))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,key_cert_sign=False,crl_sign=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,encipher_only=False,decipher_only=False),critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()),critical=False)
        .sign(cak,hashes.SHA256()))
    pem=lambda c: c.public_bytes(serialization.Encoding.PEM)
    key=lambda k: k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    for n,b in (('ca.pem',pem(ca)),('ca.key',key(cak)),('gate.pem',pem(gc)),('gate.key',key(gk))):
        p=os.path.join(d,n); open(p,'wb').write(b); os.chmod(p,0o600)
    return dict(ca=os.path.join(d,'ca.pem'),cert=os.path.join(d,'gate.pem'),key=os.path.join(d,'gate.key'))
# ---------------------------------------------------------------- IAM Roles Anywhere
class Session:
    """Short-lived credentials for the gate's role, from its certificate (CreateSession), refreshed before they expire."""
    def __init__(self,conf):
        self.c=conf; self.creds=None; self.exp=0; self.lock=threading.Lock()
    def get(self):
        with self.lock:
            if self.creds is None or time.time()>self.exp-300: self._refresh()
            return self.creds
    def _refresh(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        c=self.c; region=c['ra_region']; cert=x509.load_pem_x509_certificate(open(c['cert'],'rb').read())
        key=serialization.load_pem_private_key(open(c['key'],'rb').read(),None)
        url='https://rolesanywhere.%s.amazonaws.com/sessions'%region
        body=json.dumps(dict(durationSeconds=int(c.get('duration',3600)),profileArn=c['profile_arn'],roleArn=c['role_arn'],trustAnchorArn=c['anchor_arn'])).encode()
        amzdate=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()); date=amzdate[:8]
        h={'Content-Type':'application/json','Host':urlparse(url).netloc,'X-Amz-Date':amzdate,
           'X-Amz-X509':base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()}
        cr,signed=canonical('POST',url,h,body); scope='%s/%s/rolesanywhere/aws4_request'%(date,region)
        sts='AWS4-X509-ECDSA-SHA256\n%s\n%s\n%s'%(amzdate,scope,hashlib.sha256(cr.encode()).hexdigest())
        sig=key.sign(sts.encode(),ec.ECDSA(hashes.SHA256())).hex()
        h['Authorization']='AWS4-X509-ECDSA-SHA256 Credential=%d/%s, SignedHeaders=%s, Signature=%s'%(cert.serial_number,scope,signed,sig)
        st,_,out=http('POST',url,h,body)
        if st!=201 and st!=200: raise RuntimeError('Roles Anywhere CreateSession: HTTP %d %s'%(st,out[:300]))
        cs=json.loads(out)['credentialSet'][0]['credentials']
        self.creds=dict(key=cs['accessKeyId'],secret=cs['secretAccessKey'],token=cs['sessionToken'])
        self.exp=datetime.datetime.fromisoformat(cs['expiration'].replace('Z','+00:00')).timestamp()
_SESS=None
def session(conf=None):
    global _SESS
    if _SESS is None: _SESS=Session(conf or load_conf())
    return _SESS
def load_conf(path=None): return json.load(open(path or CONF))
# ---------------------------------------------------------------- Lambda
def invoke(fn,region,payload,conf=None,timeout=30):
    """Invoke a party synchronously; returns its reply (a dict). Raises on an AWS error (the gate's role not permitted, ...)."""
    creds=session(conf).get(); url='https://lambda.%s.amazonaws.com/2015-03-31/functions/%s/invocations'%(region,fn)
    body=json.dumps(payload).encode(); h=sigv4('POST',url,region,'lambda',creds,body,{'Content-Type':'application/json'})
    st,hd,out=http('POST',url,h,body,timeout=timeout)
    if st!=200: raise RuntimeError('lambda %s: HTTP %d %s'%(fn,st,out[:240]))
    if hd.get('X-Amz-Function-Error') or hd.get('x-amz-function-error'): raise RuntimeError('lambda %s: function error %s'%(fn,out[:240]))
    return json.loads(out)
class CloudSigner:
    """The signer on its own machine (Lambda), its key generated inside it or held by KMS."""
    def __init__(self,conf=None):
        self.conf=conf or load_conf(); s=self.conf['signer']; self.fn,self.region=s['function'],s['region']; self.entries=[]; self.lock=threading.Lock()
        r=invoke(self.fn,self.region,dict(op='pub'),self.conf)
        if not r.get('ok'): raise RuntimeError('signer: %s'%r)
        self.alg=r['alg']; self._pub=bytes.fromhex(r['pub']); self.host=r.get('host')
    def pub_bytes(self): return self._pub
    def append(self,payload):
        r=invoke(self.fn,self.region,dict(op='append',payload=payload),self.conf)
        if not r.get('ok'): raise RuntimeError('signer refused: %s'%r.get('why'))
        with self.lock: self.entries.append(r['entry'])
        return r['entry']
    def record_audit(self,episode,flagged):
        return self.append(dict(kind='episode-audit',episode=episode,flagged=flagged,ts=time.time()))
    def stop(self): pass
class CloudWitnesses:
    """Five witnesses on machines of their own, in different AWS regions."""
    def __init__(self,audit_log,conf=None):
        self.log=audit_log; self.conf=conf or load_conf(); self.parties=[(w['function'],w['region']) for w in self.conf['witnesses']]; self.n=len(self.parties)
        self.shipped=[-1]*self.n; self.lock=threading.Lock()
        rs=self._all(dict(op='config',alg=audit_log.alg,pub=audit_log.pub_bytes().hex()))
        bad=[i for i,r in enumerate(rs) if not r.get('ok') or (r.get('signer') or {}).get('pub')!=audit_log.pub_bytes().hex()]
        if bad: raise RuntimeError('witnesses %s hold another signer key: reset them first'%bad)
        self.ports=list(range(self.n))                # Manuscript 20's code addresses witnesses by index
    def _req(self,i,req,timeout=30):
        try: return invoke(self.parties[i][0],self.parties[i][1],req,self.conf,timeout=timeout)
        except Exception as ex: return dict(ok=False,why='unreachable: %s'%str(ex)[:120])
    def _all(self,req,idx=None):
        idx=list(range(self.n)) if idx is None else list(idx); out=[None]*len(idx)
        def go(k,i): out[k]=self._req(i,req)
        th=[threading.Thread(target=go,args=(k,i)) for k,i in enumerate(idx)]
        for t in th: t.start()
        for t in th: t.join()
        return out
    def ship_log(self,only=None,entries=None):
        """Send each witness the entries it has not verified yet (all of them when a test supplies its own chain)."""
        idx=range(self.n) if only is None else only; out=[]
        def go(i):
            ents=entries if entries is not None else [e for e in list(self.log.entries) if e['seq']>self.shipped[i]]
            if not ents and entries is None: return True
            r=self._req(i,dict(op='log',entries=ents))
            if r.get('ok') and entries is None: self.shipped[i]=max(self.shipped[i],r.get('head',-1))
            return r.get('ok')
        res={}
        th=[threading.Thread(target=lambda i=i: res.__setitem__(i,go(i))) for i in idx]
        for t in th: t.start()
        for t in th: t.join()
        return [res[i] for i in idx]
    def store(self,ep,shares):
        res={}
        th=[threading.Thread(target=lambda i=i: res.__setitem__(i,self._req(i,dict(op='store',ep=ep,share=[shares[i][0],str(shares[i][1])])).get('ok'))) for i in range(self.n)]
        for t in th: t.start()
        for t in th: t.join()
        return [res[i] for i in range(self.n)]
    def release(self,ep,comm,need=3):
        import hardening as H
        order=list(range(self.n)); secrets.SystemRandom().shuffle(order); good=[]; bad=[]; refused=[]
        rs=self._all(dict(op='release',ep=ep,salt=secrets.randbelow(1000)),order)
        for i,r in zip(order,rs):
            if not r.get('ok'): refused.append((i,r.get('why'))); continue
            sh=(int(r['share'][0]),int(r['share'][1]))
            (good if H.vss_check(sh,comm) else bad).append((i,sh))
        return good,bad,refused
    def ping_all(self): return self._all(dict(op='ping'))
    def set_liar(self,i,on): return self._req(i,dict(op='set_liar',on=bool(on)))
    def probe(self,i,path): return self._req(i,dict(op='probe',path=path))
    def crash(self,i): self.parties[i]=(self.parties[i][0]+'-unreachable',self.parties[i][1])   # a party that cannot be reached
    def stop(self): pass
# ---------------------------------------------------------------- Amazon Bedrock (Converse)
def converse(model,messages,system=None,tools=None,max_tokens=1024,temperature=0.7,region=None,conf=None,timeout=120):
    """One Converse call; returns the parsed reply (output.message, stopReason, usage)."""
    conf=conf or load_conf(); region=region or conf.get('bedrock_region','us-east-1'); creds=session(conf).get()
    url='https://bedrock-runtime.%s.amazonaws.com/model/%s/converse'%(region,quote(model,safe=''))
    req=dict(messages=messages,inferenceConfig=dict(maxTokens=max_tokens,temperature=temperature))
    if system: req['system']=[dict(text=system)]
    if tools: req['toolConfig']=dict(tools=[dict(toolSpec=t) for t in tools])
    body=json.dumps(req).encode(); h=sigv4('POST',url,region,'bedrock',creds,body,{'Content-Type':'application/json','Accept':'application/json'})
    for attempt in range(6):
        st,_,out=http('POST',url,h,body,timeout=timeout)
        if st==200: return json.loads(out)
        if st in (429,503) or b'Throttling' in out:
            time.sleep(min(30,2**attempt+secrets.randbelow(1000)/1000)); h=sigv4('POST',url,region,'bedrock',creds,body,{'Content-Type':'application/json','Accept':'application/json'}); continue
        raise RuntimeError('bedrock %s: HTTP %d %s'%(model,st,out[:300]))
    raise RuntimeError('bedrock %s: throttled'%model)
