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
# The audit anchor and OIDC tests moved with those modules to the Pro add-on.
class Crypto(unittest.TestCase):
    def test_pure_ed25519_and_p256(self):
        import purecrypto as PC
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        k=Ed25519PrivateKey.generate(); pub=k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        m=b'deferred reality'; self.assertTrue(PC.ed25519_verify(pub,m,k.sign(m))); self.assertFalse(PC.ed25519_verify(pub,m+b'!',k.sign(m)))
if __name__=='__main__': unittest.main()
