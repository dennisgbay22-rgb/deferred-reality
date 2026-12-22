#!/usr/bin/env python3
"""Build and seal a Pro add-on release.

  python3 commercial/keys/build_addon.py SRC --version 1.1.0 [--min-drgate 1.1.0] [--recipient HEX] [--out DIR]

SRC mirrors drgate's engine folder (deferred_reality/engine/jg): jgd.py, aws25/..., pro_profiles.json. The add-on's
sources live in a private repository, not here. This writes two files to publish together (by default as the assets
of the `pro` release of the public repository, which the licence server reads):

  drgate-pro.json   the manifest: version, SHA-256 and size of the archive, and the SHA-256 of every file
  drgate-pro.enc    the archive, encrypted to the licence server's add-on key: only the server can open it

The archive is reproducible: the same files and version give the same bytes. drgate-pro.enc is
"DRPRO1" | ephemeral X25519 public key | nonce | AES-256-GCM(archive), with the key derived by HKDF-SHA256 from the
X25519 shared secret (salt: ephemeral || recipient public key; info: "drgate-pro add-on v1") and "DRPRO1" | ephemeral
as associated data. Needs the `cryptography` package."""
import argparse, gzip, hashlib, io, json, os, sys, tarfile, time

MAGIC = b'DRPRO1'
INFO = b'drgate-pro add-on v1'
# The licence server's add-on public key (GET /health shows it as addon_public_key).
RECIPIENT_HEX = '9c23d7624d7c58f5517dc60f42c252fe33f7f09427ad8a9bee8e51ee2e403003'


def collect(src):
    """{relative path: bytes} for every file under src, skipping caches."""
    out = {}
    for d, dirs, files in os.walk(src):
        dirs[:] = sorted(x for x in dirs if x not in ('__pycache__', '.git', 'results'))
        for f in sorted(files):
            if f.endswith(('.pyc', '.pyo')) or f.startswith('.'):
                continue
            full = os.path.join(d, f)
            rel = os.path.relpath(full, src).replace(os.sep, '/')
            with open(full, 'rb') as fh:
                out[rel] = fh.read()
    if not out:
        sys.exit('no files under %s' % src)
    return out


def pack(files, version, min_drgate=None, created=None):
    """(archive bytes, manifest dict) for {path: bytes}. Same input, same bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.PAX_FORMAT) as tar:
        for rel in sorted(files):
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(files[rel]), 0o644, 0, 0, 0, '', ''
            tar.addfile(ti, io.BytesIO(files[rel]))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, compresslevel=9) as g:
        g.write(raw.getvalue())
    archive = gz.getvalue()
    manifest = dict(name='drgate-pro', version=version, sha256=hashlib.sha256(archive).hexdigest(), size=len(archive),
                    min_drgate=min_drgate or version, files={k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())},
                    created=created or time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    return archive, manifest


def seal(archive, recipient_hex):
    """Encrypts an archive to the licence server's X25519 add-on key."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes, serialization
    recipient = bytes.fromhex(recipient_hex)
    if len(recipient) != 32:
        raise ValueError('the recipient key is 32 bytes in hex')
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + recipient, info=INFO).derive(shared)
    nonce = os.urandom(12)
    return MAGIC + eph_pub + nonce + AESGCM(key).encrypt(nonce, archive, MAGIC + eph_pub)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('src', help='the add-on sources, laid out like the engine folder')
    ap.add_argument('--version', required=True)
    ap.add_argument('--min-drgate', help='the oldest drgate this build works with (default: --version)')
    ap.add_argument('--recipient', default=RECIPIENT_HEX, help="the licence server's add-on public key (hex)")
    ap.add_argument('--out', default='dist')
    a = ap.parse_args()
    if not a.recipient:
        sys.exit('pass --recipient: the licence server shows it as addon_public_key at /health')
    archive, manifest = pack(collect(a.src), a.version, a.min_drgate)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, 'drgate-pro.json'), 'w') as f:
        f.write(json.dumps(manifest, indent=1) + '\n')
    with open(os.path.join(a.out, 'drgate-pro.enc'), 'wb') as f:
        f.write(seal(archive, a.recipient))
    print('drgate-pro %s: %d files, %d bytes, sha256 %s; written to %s' % (a.version, len(manifest['files']), len(archive),
                                                                         manifest['sha256'], a.out))


if __name__ == '__main__':
    main()
