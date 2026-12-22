"""The Pro add-on: the paid parts of drgate (the throughput profile, the live evaluation harness and the audit anchor
tools), which are not in the public code. `drgate license activate` and `refresh` fetch the latest build from the
licence server, which hands it only to a valid Pro or Team licence, and install it into the engine folder.

Before anything is written, drgate checks the build: the manifest must carry the licence server's signature (the key
built into drgate), the archive must match the manifest's size and SHA-256, and every file in it must be a plain file
the manifest lists, with the SHA-256 the manifest gives. Nothing here runs during ordinary commands.

When no licence on the machine is valid any more, drgate removes the add-on again (remove): only the files its signed
manifest lists, and only while they are unchanged."""
import glob, hashlib, io, json, os, sys, tarfile, tempfile, urllib.error, urllib.parse, urllib.request
from . import verifier as V

MARKER = '.drgate-pro.json'
MAX_BYTES = 20 * 1024 * 1024
SIGNING_DOMAIN = 'drpro1.'


class AddonError(Exception):
    pass


def engine_dir():
    from deferred_reality import JG
    return JG


def _version_tuple(v):
    out = []
    for part in str(v).split('.'):
        digits = ''.join(c for c in part if c.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)


def _read_marker(root):
    try:
        with open(os.path.join(root, MARKER)) as f:
            rec = json.load(f)
        return json.loads(V.b64url_decode(rec['manifest_b64']).decode('utf-8'))
    except (OSError, ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None


def installed(root=None):
    """The manifest of the installed build when all its files are present, else None."""
    root = root or engine_dir()
    m = _read_marker(root)
    if not m or not all(os.path.isfile(os.path.join(root, p)) for p in m.get('files', {})):
        return None
    return m


def verify_manifest(manifest_b64, signature):
    """The manifest, if the licence server signed it; raises AddonError otherwise."""
    key = V.public_key_hex()
    if not V.configured(key):
        raise AddonError('licensing is not configured in this build')
    try:
        body, sig = V.b64url_decode(manifest_b64), V.b64url_decode(signature)
    except (ValueError, TypeError):
        raise AddonError('the add-on manifest is malformed')
    if len(sig) != 64 or not V.ed25519_verify(bytes.fromhex(key), (SIGNING_DOMAIN + manifest_b64).encode('ascii'), sig):
        raise AddonError('the add-on manifest is not signed by the licence server')
    try:
        m = json.loads(body.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise AddonError('the add-on manifest is not JSON')
    files = m.get('files') if isinstance(m, dict) else None
    if (not isinstance(m, dict) or m.get('name') != 'drgate-pro' or not isinstance(m.get('version'), str)
            or not isinstance(m.get('sha256'), str) or len(m['sha256']) != 64 or not isinstance(m.get('size'), int)
            or not isinstance(files, dict) or not files):
        raise AddonError('the add-on manifest is incomplete')
    for p in files:
        parts = p.split('/')
        if p.startswith('/') or '\\' in p or any(x in ('', '.', '..') for x in parts) or os.path.normpath(p) != p:
            raise AddonError('the add-on manifest names an unsafe path: %r' % p)
    return m


def _members(archive, m):
    """[(path, bytes)] for every file in the archive, after checking each against the manifest."""
    out, seen = [], set()
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
            for ti in tar.getmembers():
                if ti.isdir():
                    continue
                if not ti.isfile():
                    raise AddonError('the add-on contains a link or a device: %s' % ti.name)
                if ti.name not in m['files'] or ti.name in seen:
                    raise AddonError('the add-on contains a file its manifest does not list: %s' % ti.name)
                data = tar.extractfile(ti).read()
                if hashlib.sha256(data).hexdigest() != m['files'][ti.name]:
                    raise AddonError('%s does not match the manifest' % ti.name)
                seen.add(ti.name)
                out.append((ti.name, data))
    except (tarfile.TarError, OSError, EOFError) as e:
        raise AddonError('the add-on archive is damaged (%s)' % type(e).__name__)
    if seen != set(m['files']):
        raise AddonError('the add-on archive is missing files: %s' % ', '.join(sorted(set(m['files']) - seen)))
    return out


def _write(path, data, mode=0o644):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.drpro-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def install_archive(archive, manifest_b64, signature, root=None):
    """Checks a downloaded build and installs it into the engine folder. Returns its manifest."""
    m = verify_manifest(manifest_b64, signature)
    from deferred_reality import __version__
    if _version_tuple(m.get('min_drgate', '0')) > _version_tuple(__version__):
        raise AddonError('this add-on needs drgate %s or later; this is %s' % (m['min_drgate'], __version__))
    if len(archive) != m['size'] or hashlib.sha256(archive).hexdigest() != m['sha256']:
        raise AddonError('the download does not match its manifest')
    files = _members(archive, m)  # every file is checked before any is written
    root = root or engine_dir()
    old = _read_marker(root) or {}
    try:
        for name, data in files:
            _write(os.path.join(root, *name.split('/')), data)
        for p in old.get('files', {}):
            if p not in m['files']:
                try:
                    os.remove(os.path.join(root, *p.split('/')))
                except OSError:
                    pass
        _write(os.path.join(root, MARKER), json.dumps({'manifest_b64': manifest_b64, 'signature': signature}).encode())
    except PermissionError:
        raise AddonError('cannot write to %s: drgate is installed for all users, so run this with sudo' % root)
    return m


def remove(root=None):
    """Removes the installed add-on: the files its signed manifest lists, while they are unchanged, with their compiled
    copies, then the marker. Returns the number of files removed; raises AddonError when the folder is not writable."""
    root = root or engine_dir()
    marker = os.path.join(root, MARKER)
    try:
        with open(marker) as f:
            rec = json.load(f)
        m = verify_manifest(rec['manifest_b64'], rec['signature'])
    except (OSError, ValueError, KeyError, TypeError, AddonError):
        return 0
    removed = 0
    try:
        for p, digest in m['files'].items():
            path = os.path.join(root, *p.split('/'))
            try:
                with open(path, 'rb') as f:
                    unchanged = hashlib.sha256(f.read()).hexdigest() == digest
            except OSError:
                continue
            if not unchanged:
                continue  # edited here since it was installed: not drgate's to delete
            os.remove(path)
            removed += 1
            if p.endswith('.py'):
                d, name = os.path.split(path)
                for pyc in glob.glob(os.path.join(glob.escape(d), '__pycache__', glob.escape(name[:-3]) + '.*.pyc')):
                    os.remove(pyc)
        os.remove(marker)
    except PermissionError:
        raise AddonError('cannot write to %s: drgate is installed for all users, so run this with sudo' % root)
    return removed


def _get(base, path, token, timeout=30.0):
    base = base.rstrip('/')
    u = urllib.parse.urlparse(base)
    if u.scheme != 'https' and not (u.scheme == 'http' and u.hostname in ('127.0.0.1', 'localhost', '::1')):
        raise AddonError('the licence server must be reached over https')
    req = urllib.request.Request(base + path, headers={'Authorization': 'Bearer ' + token, 'Accept': '*/*',
                                                        'User-Agent': 'drgate-license/1'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise AddonError('the add-on is larger than drgate accepts')
            return r.headers, body
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read(65536).decode('utf-8')).get('error')
        except Exception:
            msg = None
        raise AddonError(msg or 'the licence server answered HTTP %d' % e.code)
    except AddonError:
        raise
    except Exception as e:
        raise AddonError('could not reach the licence server (%s)' % type(e).__name__)


def update(token, base=None, root=None, out=None):
    """Installs the latest build if it differs from the installed one. Returns (manifest, installed now?)."""
    out = out or sys.stdout
    base = base or V.server_url()
    if not base:
        raise AddonError('no licence server is set (DRGATE_LICENSE_URL)')
    _, body = _get(base, '/v1/pro/manifest', token)
    try:
        d = json.loads(body.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise AddonError('the licence server sent a malformed answer')
    latest = verify_manifest(d.get('manifest_b64', ''), d.get('signature', ''))
    cur = installed(root)
    if cur and cur.get('sha256') == latest['sha256']:
        out.write('Pro add-on %s is up to date\n' % latest['version'])
        return latest, False
    headers, archive = _get(base, '/v1/pro/download', token)
    m = install_archive(archive, headers.get('X-Drpro-Manifest', ''), headers.get('X-Drpro-Signature', ''), root)
    out.write('installed the Pro add-on %s (%d files)\n' % (m['version'], len(m['files'])))
    return m, True


def after_licence(lic, token, out=None):
    """Called once a licence is saved: installs or updates the add-on for Pro and Team, without failing the licence."""
    out = out or sys.stdout
    if lic.tier not in ('pro', 'team'):
        return
    try:
        update(token, out=out)
    except AddonError as e:
        out.write('the Pro add-on was not installed: %s.\n  Your licence is saved; run drgate license refresh to try again.\n' % e)
