"""Unit tests that need no services, no root and no AWS account:
  python3 -m unittest -v tests.test_unit            (from the unpacked source)  or  python3 -m unittest deferred_reality_tests
"""
import os, sys, json, re, time, struct, hashlib, base64, unittest, tempfile, importlib
try:
    import deferred_reality as DR; JG=DR.JG
except ImportError:
    JG=os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','deferred_reality','engine','jg'); JG=os.path.abspath(JG)
sys.path.insert(0,JG); sys.path.insert(0,os.path.join(JG,'aws25'))
B64=lambda b: base64.b64encode(b).decode()
class Schema(unittest.TestCase):
    def test_every_switch_read_is_in_the_schema(self):
        import pkg21
        pat=[r"(?:hard\(\)|\bhard|\bhd|self\.hard\(\)|_hd\(pol\))\.get\('([a-z_0-9]+)'",r"(?:hard\(\)|\bhard|\bhd|_hd\(pol\))\['([a-z_0-9]+)'\]"]
        read=set()
        for f in ('deferred.py','core.py','runner.py','hardening.py','hardening20.py','hardening21.py','selfheal.py','selfheal20.py','selfheal25.py'):
            s=open(os.path.join(JG,f)).read()
            for p in pat: read|=set(re.findall(p,s))
        self.assertEqual(sorted(read-set(pkg21.HARD_KEYS)),[])
    def test_misspelt_switch_is_an_error_with_a_suggestion(self):
        import pkg21
        e,_=pkg21.validate(dict(deferred=dict(hardening=dict(listing_ordr=True))))
        self.assertTrue(any("did you mean 'listing_order'" in x for x in e))
    def test_anchor_needs_the_signer(self):
        import pkg21
        e,_=pkg21.validate(dict(deferred=dict(hardening=dict(witnesses='net',anchor='cwlogs'))))
        self.assertTrue(any('needs witnesses=tls' in x for x in e))
    def test_profiles_validate(self):
        import pkg21
        for p in pkg21.PROFILES:
            e,_=pkg21.validate(pkg21.expand(p)); self.assertEqual(e,[],p)
class Crypto(unittest.TestCase):
    def test_pure_ed25519_and_p256(self):
        import purecrypto as PC
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        k=Ed25519PrivateKey.generate(); pub=k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        m=b'deferred reality'; self.assertTrue(PC.ed25519_verify(pub,m,k.sign(m))); self.assertFalse(PC.ed25519_verify(pub,m+b'!',k.sign(m)))
class Anchor(unittest.TestCase):
    def chain(self,sk,n):
        out=[]; prev=bytes(32)
        for i in range(n):
            p=dict(kind='episode-audit',episode='ep-%d'%i,flagged=[],ts=1.0+i,signer_ts=1.0+i)
            h=hashlib.sha256(prev+json.dumps(p,sort_keys=True).encode()).digest()
            out.append(dict(seq=i,prev=B64(prev),payload=p,hash=B64(h),sig=B64(sk.sign(struct.pack('>I',i)+h)))); prev=h
        return out
    def events(self,pub,ents,t0=1_800_000_000_000):
        ev=[dict(stream='s',timestamp=t0,ingestion=t0,id='g',m=dict(kind='genesis',pub=pub))]
        for i,e in enumerate(ents): ev.append(dict(stream='s',timestamp=t0+i+1,ingestion=t0+i+1,id=str(i),m=dict(kind='head',seq=e['seq'],hash=e['hash'],prev=e['prev'],sig=e['sig'],pub=pub)))
        return ev
    def test_verify_finds_every_tamper(self):
        import anchor as AN
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        sk=Ed25519PrivateKey.generate(); pub=sk.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
        ents=self.chain(sk,5); ev=self.events(pub,ents)
        self.assertTrue(AN.verify(pub,ents,ev)['ok'])
        self.assertEqual(AN.verify(pub,ents[:3],ev)['rewritten'],[3,4])                       # truncated
        more=self.chain(sk,6); self.assertEqual([x['seq'] for x in AN.verify(pub,more,ev)['unanchored']],[5])
        eh=hashlib.sha256(b'x').digest(); bad=ev+[dict(stream='s',timestamp=9,ingestion=9,id='q',m=dict(kind='head',seq=1,hash=B64(eh),prev='',sig=B64(sk.sign(struct.pack('>I',1)+eh)),pub=pub))]
        self.assertEqual([x['seq'] for x in AN.verify(pub,ents,bad)['equivocation']],[1])
        old=ev+[dict(stream='s',timestamp=1,ingestion=1_800_000_900_000,id='b',m=dict(kind='heartbeat'))]
        self.assertEqual(len(AN.verify(pub,ents,old)['backdated']),1)
class Oidc(unittest.TestCase):
    def test_token_and_issuer_function(self):
        import oidc
        d=tempfile.mkdtemp(); jw=oidc.make(d); code=oidc.function_code(jw)
        self.assertIn('/.well-known/openid-configuration',code); self.assertIn(jw['keys'][0]['n'],code)
        t=oidc.token(d,'https://example.cloudfront.net',sub='jg25-gate'); h,p,s=t.split('.')
        pl=json.loads(base64.urlsafe_b64decode(p+'=='))
        self.assertEqual((pl['iss'],pl['sub'],pl['aud']),('https://example.cloudfront.net','jg25-gate','jg25')); self.assertLessEqual(pl['exp']-pl['iat'],300)
if __name__=='__main__': unittest.main()
