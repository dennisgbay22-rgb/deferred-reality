"""Signing side of the dr1 licence tokens, for the owner's tools (keypair generation and offline minting). The private
seed never enters the repository; drgate itself only verifies (commercial/drgate_license/verifier.py)."""
import base64, importlib.util, json, os, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
VERIFIER = os.path.join(REPO, 'commercial', 'drgate_license', 'verifier.py')
DEFAULT_SEED_FILE = os.path.join(os.path.expanduser('~'), '.config', 'drgate-license', 'signing_key.hex')
ISSUER = 'drgate-license-v1'


def _purecrypto():
    path = os.path.join(REPO, 'deferred_reality', 'engine', 'jg', 'aws25', 'purecrypto.py')
    spec = importlib.util.spec_from_file_location('drgate_keys_purecrypto', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def keygen(seed=None):
    """(seed, public key), 32 bytes each."""
    return _purecrypto().ed25519_keygen(seed or os.urandom(32))


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode('ascii')


def mint(seed, tier, email, sub, seats, exp, iat=None):
    """A dr1 token signed with seed: dr1.<b64url(payload)>.<b64url(Ed25519 signature of 'dr1.<b64url(payload)>')>."""
    if tier not in ('pro', 'team'):
        raise ValueError('tier must be pro or team')
    payload = dict(sub=sub, email=email, tier=tier, seats=int(seats), exp=int(exp),
                   iat=int(time.time() if iat is None else iat), iss=ISSUER)
    head = 'dr1.' + b64url(json.dumps(payload, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))
    return head + '.' + b64url(_purecrypto().ed25519_sign(seed, head.encode('ascii')))


def read_seed(path):
    with open(path) as f:
        s = f.read().strip().lower()
    if len(s) != 64:
        raise ValueError('%s does not hold a 32-byte seed in hex' % path)
    return bytes.fromhex(s)
