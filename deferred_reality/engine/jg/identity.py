"""Enterprise identity for the gateway: OAuth 2.0 / OpenID Connect bearer tokens (JWT, RS256) verified against the
issuer's JWKS, with the audience bound to this gateway as the protected resource (RFC 8707 resource indicators, RFC 9728
protected resource metadata, served by the official MCP SDK's auth middleware). The verifier maps claims to the
principal the core needs: subject, roles (from 'roles' or 'groups', through a group-to-role map), tenant and scopes.
MiniIdP is a stand-in identity provider for tests (key generation, rotation, a JWKS endpoint, token minting); in
production the issuer is the organisation's IdP (Entra ID, Okta, Auth0, Keycloak, Google) and only its URL changes."""
import time, json, threading, uuid, base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import jwt
from jwt import PyJWKClient
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from mcp.server.auth.provider import AccessToken
class MiniIdP:
    def __init__(self,port=9400):
        self.port=port; self.issuer='http://127.0.0.1:%d'%port; self.keys=[]; self.rotate(); self.revoked=set()
        idp=self
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path!='/introspect': self.send_response(404); self.end_headers(); return
                import urllib.parse
                n=int(self.headers.get('Content-Length') or 0); tok=urllib.parse.parse_qs(self.rfile.read(n).decode()).get('token',[''])[0]
                try: jti=jwt.decode(tok,options=dict(verify_signature=False)).get('jti')
                except jwt.PyJWTError: jti=None
                b=json.dumps(dict(active=bool(jti) and jti not in idp.revoked)).encode(); self.send_response(200)
                self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
            def do_GET(self):
                if self.path=='/.well-known/openid-configuration':
                    body=dict(issuer=idp.issuer,jwks_uri=idp.issuer+'/jwks',token_endpoint=idp.issuer+'/token',
                              id_token_signing_alg_values_supported=['RS256'])
                elif self.path=='/jwks': body=dict(keys=[k['jwk'] for k in idp.keys])
                else: self.send_response(404); self.end_headers(); return
                b=json.dumps(body).encode(); self.send_response(200); self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
            def log_message(self,*a): pass
        self.srv=ThreadingHTTPServer(('127.0.0.1',port),H); threading.Thread(target=self.srv.serve_forever,daemon=True).start()
    def rotate(self,keep=1):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048); kid=uuid.uuid4().hex[:8]
        jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(k.public_key())); jwk.update(kid=kid,use='sig',alg='RS256')
        self.keys=[dict(kid=kid,key=k,jwk=jwk)]+self.keys[:keep]
        return kid
    def token(self,sub,aud,roles=(),scope='mcp:tools',tenant='acme',ttl=600,groups=None,key=None,iss=None,extra=None):
        k=key or self.keys[0]; now=int(time.time())
        claims=dict(iss=iss or self.issuer,sub=sub,aud=aud,iat=now,nbf=now-5,exp=now+ttl,scope=scope,tenant=tenant,
                    client_id='agent-host',jti=uuid.uuid4().hex)
        if roles: claims['roles']=list(roles)
        if groups: claims['groups']=list(groups)
        claims.update(extra or {})
        return jwt.encode(claims,k['key'],algorithm='RS256',headers=dict(kid=k['kid']))
    def forged(self,sub,aud,roles=()):
        """A token signed by a key the IdP never published (an attacker's key) with the IdP's issuer."""
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        return self.token(sub,aud,roles,key=dict(kid=self.keys[0]['kid'],key=k))
class JWTVerifier:
    """The SDK's TokenVerifier protocol: verify_token(token) -> AccessToken | None."""
    def __init__(self,issuer,audience,group_roles=None,required_scopes=('mcp:tools',)):
        self.issuer=issuer; self.audience=audience; self.group_roles=group_roles or {}
        self.jwks_url=issuer+'/jwks'; self.keys={}; self.fetched=0.0; self.klock=threading.Lock(); self.required=set(required_scopes)
        self.rejections={}; self.revoked=dict(jti=set(),sub=set(),kid=set()); self.introspect_url=None
    def _key(self,kid,lifespan=300,min_refetch=0.25):
        """JWKS cache: keys by kid; an unknown kid triggers a refetch (at most one per 0.25 s); a whole refresh every
        lifespan seconds drops keys the issuer removed; a pushed kid revocation drops a key at once."""
        import urllib.request
        with self.klock:
            now=time.time()
            if kid in self.revoked['kid']: return None
            if kid not in self.keys and now-self.fetched<min_refetch:      # rate limit: wait out the window, then refetch once
                time.sleep(min_refetch-(now-self.fetched)); now=time.time()
            if kid not in self.keys or now-self.fetched>lifespan:
                try:
                    ks=json.loads(urllib.request.urlopen(self.jwks_url,timeout=3).read())['keys']
                    self.keys={k['kid']:jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(k)) for k in ks if k.get('kid')}; self.fetched=now
                except OSError: pass
            return self.keys.get(kid)
    def revoke(self,jti=(),sub=(),kid=()):
        """Apply a revocation list (pushed, signed, to every gateway): effective on the next request, not at cache expiry."""
        self.revoked['jti'].update(jti); self.revoked['sub'].update(sub); self.revoked['kid'].update(kid)
        with self.klock:
            for k in kid: self.keys.pop(k,None)
    def _reject(self,why): self.rejections[why]=self.rejections.get(why,0)+1; return None
    def decode(self,token):
        try:
            if jwt.get_unverified_header(token).get('kid') in self.revoked['kid']: return self._reject('revoked signing key')
        except jwt.PyJWTError: return self._reject('malformed')
        key=self._key(jwt.get_unverified_header(token).get('kid'))
        if key is None: return self._reject('unknown signing key')
        try:
            c=jwt.decode(token,key,algorithms=['RS256'],audience=self.audience,issuer=self.issuer,
                              options=dict(require=['exp','iat','sub','aud','iss']),leeway=10)
        except jwt.ExpiredSignatureError: return self._reject('expired')
        except jwt.InvalidAudienceError: return self._reject('wrong audience')
        except jwt.InvalidIssuerError: return self._reject('wrong issuer')
        except jwt.InvalidSignatureError: return self._reject('bad signature')
        except jwt.PyJWTError as e: return self._reject(type(e).__name__)
        if c.get('jti') in self.revoked['jti'] or c.get('sub') in self.revoked['sub']: return self._reject('revoked token or subject')
        if self.introspect_url:                                  # RFC 7662 introspection, for deployments that require it
            import urllib.request, urllib.parse
            try:
                r=json.loads(urllib.request.urlopen(urllib.request.Request(self.introspect_url,data=urllib.parse.urlencode(dict(token=token)).encode()),timeout=3).read())
                if not r.get('active'): return self._reject('inactive (introspection)')
            except OSError: return self._reject('introspection unavailable (fail closed)')
        return c
    async def verify_token(self,token):
        c=self.decode(token)
        if c is None: return None
        return AccessToken(token=token,client_id=c.get('client_id') or c.get('azp') or 'unknown',scopes=c.get('scope','').split(),
                           expires_at=c.get('exp'),resource=self.audience,subject=c['sub'],claims=c)
    def principal(self,claims):
        roles=set(claims.get('roles',[]))
        for g in claims.get('groups',[]): roles|=set(self.group_roles.get(g,[]))
        return dict(sub=claims['sub'],iss=claims['iss'],roles=sorted(roles),tenant=claims.get('tenant'),scopes=claims.get('scope','').split(),
                    ceiling=claims.get('data_ceiling'),ctx=claims.get('ctx'),jti=claims.get('jti'))       # ctx: the agent context the IdP issued this credential for
