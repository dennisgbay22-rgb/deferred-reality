"""Manuscript 25: the gate's AWS identity by OpenID Connect federation, with no AWS secret on the gate.

IAM Roles Anywhere (X.509) is denied in the evaluation account by its organization's service control policies, and so are
S3 buckets; what remains is IAM and Amazon CloudFront. So:
  * the gate holds an RSA key of its own (made here, never sent anywhere);
  * a CloudFront Function in the operator's account serves the issuer's discovery document and its public key set
    (JWKS) at https://<distribution>.cloudfront.net; nothing else is served;
  * IAM trusts that issuer (an OIDC identity provider) for one role, jg25-gate, only for tokens whose audience is "jg25"
    and whose subject is "jg25-gate";
  * the gate signs a short-lived token (RS256, five minutes) and exchanges it with AWS STS (AssumeRoleWithWebIdentity,
    an unsigned call) for credentials that last an hour, refreshed before they expire.
A stolen token is useless after five minutes; the private key never leaves the gate's host; the operator revokes the
whole path by deleting the identity provider.
  make(d)                 the key, the JWKS, the discovery document and the CloudFront Function's code, in directory d
  Session(conf).get()     {'key','secret','token'} for the role, as cloud.Session gives"""
import os, json, time, base64, threading, secrets, urllib.parse, datetime, re
HERE=os.path.dirname(os.path.abspath(__file__))
b64u=lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def make(d,kid='jg25-gate-1'):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    os.makedirs(d,mode=0o700,exist_ok=True); kp=os.path.join(d,'oidc.key')
    if os.path.exists(kp): k=serialization.load_pem_private_key(open(kp,'rb').read(),None)
    else:
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        open(kp,'wb').write(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())); os.chmod(kp,0o600)
    n=k.public_key().public_numbers()
    jwks=dict(keys=[dict(kty='RSA',kid=kid,use='sig',alg='RS256',n=b64u(n.n.to_bytes((n.n.bit_length()+7)//8,'big')),e=b64u(n.e.to_bytes(3,'big')))])
    json.dump(jwks,open(os.path.join(d,'jwks.json'),'w'))
    return jwks
def function_code(jwks):
    """A CloudFront Function (cloudfront-js-2.0) that answers the two OIDC paths itself (the issuer is the distribution's
    own https URL, taken from the Host header); everything else: 404. No origin is ever contacted."""
    return ('''function handler(event) {
  var p = event.request.uri, iss = 'https://' + event.request.headers.host.value;
  var h = {'content-type': {value: 'application/json'}, 'cache-control': {value: 'max-age=300'}};
  if (p === '/.well-known/openid-configuration') return {statusCode: 200, statusDescription: 'OK', headers: h, body: JSON.stringify({issuer: iss,
    jwks_uri: iss + '/jwks.json', response_types_supported: ['id_token'], subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'], claims_supported: ['sub', 'aud', 'iss', 'exp', 'iat']})};
  if (p === '/jwks.json') return {statusCode: 200, statusDescription: 'OK', headers: h, body: %s};
  return {statusCode: 404, statusDescription: 'Not Found'};
}
'''%json.dumps(json.dumps(jwks)))
def token(d,issuer,sub='jg25-gate',aud='jg25',ttl=300,kid='jg25-gate-1'):
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    k=serialization.load_pem_private_key(open(os.path.join(d,'oidc.key'),'rb').read(),None); now=int(time.time())
    h=b64u(json.dumps(dict(alg='RS256',typ='JWT',kid=kid)).encode()); p=b64u(json.dumps(dict(iss=issuer,sub=sub,aud=aud,iat=now,nbf=now-30,exp=now+ttl,jti=secrets.token_hex(12))).encode())
    sig=k.sign((h+'.'+p).encode(),padding.PKCS1v15(),hashes.SHA256())
    return h+'.'+p+'.'+b64u(sig)
class Session:
    def __init__(self,conf):
        self.c=conf; self.creds=None; self.exp=0; self.lock=threading.Lock()
    def get(self):
        with self.lock:
            if self.creds is None or time.time()>self.exp-300: self._refresh()
            return self.creds
    def _refresh(self):
        import cloud as CL
        c=self.c; jwt=token(c['oidc_dir'],c['issuer'],sub=c.get('sub','jg25-gate'))
        q=urllib.parse.urlencode(dict(Action='AssumeRoleWithWebIdentity',Version='2011-06-15',RoleArn=c['role_arn'],RoleSessionName='%s-%d'%(c.get('sub','jg25-gate'),int(time.time())),
                                      WebIdentityToken=jwt,DurationSeconds=int(c.get('duration',3600))))
        st,_,out=CL.http('POST','https://sts.amazonaws.com/',{'Content-Type':'application/x-www-form-urlencoded'},q.encode())
        txt=out.decode('utf-8','replace')
        if st!=200: raise RuntimeError('AssumeRoleWithWebIdentity: HTTP %d %s'%(st,re.sub(r'\s+',' ',txt)[:400]))
        g=lambda t: re.search('<%s>([^<]*)</%s>'%(t,t),txt).group(1)
        self.creds=dict(key=g('AccessKeyId'),secret=g('SecretAccessKey'),token=g('SessionToken'))
        self.exp=datetime.datetime.fromisoformat(g('Expiration').replace('Z','+00:00')).timestamp()
