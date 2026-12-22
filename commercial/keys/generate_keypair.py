#!/usr/bin/env python3
"""Generate the licence signing keypair (Ed25519), and point drgate builds at it.

  python3 commercial/keys/generate_keypair.py [--out FILE] [--install] [--license-url URL] [--checkout-url URL]
  python3 commercial/keys/generate_keypair.py --public-from FILE [--install] [--license-url URL] [--checkout-url URL]
  python3 commercial/keys/generate_keypair.py --public-key HEX --install [--license-url URL] [--checkout-url URL]

The private seed is written to FILE (default ~/.config/drgate-license/signing_key.hex) with mode 0600 and is never
printed. Give it to the licence server as a secret, then keep the file somewhere safe, outside any repository:

  npx wrangler secret put LICENSE_SIGNING_KEY_HEX < ~/.config/drgate-license/signing_key.hex

--public-key is for a key made elsewhere, such as inside Cloudflare (the private half then exists only as the
Worker secret, and /health on the licence server shows its public key). The public key is printed. --install writes it into commercial/drgate_license/verifier.py (PUBLIC_KEY_HEX), which
turns licensing on in builds made from this tree; --license-url and --checkout-url set the licence server and the
page where plans are bought. A new keypair invalidates every token signed with the old one."""
import argparse, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokens as T


def set_constant(name, value):
    src = open(T.VERIFIER).read()
    new, n = re.subn(r"^%s = '[^'\n]*'" % name, "%s = '%s'" % (name, value), src, flags=re.M)
    if n != 1:
        sys.exit('could not find %s in %s' % (name, T.VERIFIER))
    open(T.VERIFIER, 'w').write(new)
    print('set %s in %s' % (name, os.path.relpath(T.VERIFIER, T.REPO)))


def url(v):
    if not re.match(r'^https://[^\s\'"\\]+$', v) and not re.match(r'^http://(127\.0\.0\.1|localhost)(:\d+)?(/[^\s\'"\\]*)?$', v):
        raise argparse.ArgumentTypeError('expected an https:// URL')
    return v.rstrip('/')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--out', default=T.DEFAULT_SEED_FILE, help='where to write the private seed (hex)')
    ap.add_argument('--public-from', help='use the public key of an existing seed file instead of generating one')
    ap.add_argument('--public-key', help='use this public key (64 hex characters) instead of generating one')
    ap.add_argument('--install', action='store_true', help='write the public key into verifier.py')
    ap.add_argument('--license-url', type=url, help='the licence server, e.g. https://drgate-license.NAME.workers.dev')
    ap.add_argument('--checkout-url', type=url, help='the page where plans are bought')
    ap.add_argument('--force', action='store_true', help='overwrite an existing seed file')
    a = ap.parse_args()
    if a.public_key:
        if not re.match(r'^[0-9a-fA-F]{64}$', a.public_key):
            sys.exit('--public-key needs 64 hex characters (32 bytes)')
        pub = bytes.fromhex(a.public_key)
    elif a.public_from:
        _, pub = T.keygen(T.read_seed(os.path.expanduser(a.public_from)))
    else:
        out = os.path.abspath(os.path.expanduser(a.out))
        if out.startswith(T.REPO + os.sep):
            sys.exit('refusing to write the private seed inside the repository (%s)' % out)
        if os.path.exists(out) and not a.force:
            sys.exit('%s exists; use --force to replace it (every token signed with it would stop verifying)' % out)
        seed, pub = T.keygen()
        os.makedirs(os.path.dirname(out), mode=0o700, exist_ok=True)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (seed.hex() + '\n').encode('ascii'))
        finally:
            os.close(fd)
        os.chmod(out, 0o600)
        print('private seed written to', out, '(mode 0600; not printed)')
    print('public key:', pub.hex())
    if a.install:
        set_constant('PUBLIC_KEY_HEX', pub.hex())
    if a.license_url:
        set_constant('LICENSE_URL', a.license_url)
    if a.checkout_url:
        set_constant('CHECKOUT_URL', a.checkout_url)


if __name__ == '__main__':
    main()
