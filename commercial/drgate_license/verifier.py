"""Offline licence verification and plan gating for drgate (Deferred Reality).

A licence is a token

    dr1.<base64url(payload JSON)>.<base64url(Ed25519 signature)>

signed by the licence server over the ASCII bytes "dr1.<base64url(payload JSON)>". The payload carries sub, email, tier
(pro or team), seats, exp, iat and iss ("drgate-license-v1"). Checking one needs no network: only the public key
below and the token's expiry. Without a valid licence the plan is community, and nothing that community covers ever
waits on the network or fails because the licence server is unreachable.

Before a Pro or Team command, drgate renews a saved licence that runs out within two days (at most once an hour, and
never with DRGATE_OFFLINE set), so a paid plan never lapses on its own; a free trial ends on its last day. When no
licence on the machine is valid any more, the Pro add-on (addon.py) is removed: only a valid licence may keep it.

drgate looks for a licence in this order: the --license flag, the DRGATE_LICENSE environment variable,
~/.config/drgate/license.key, /etc/drgate/license.key.
"""
import base64, importlib.util, io, json, os, sys, time, urllib.error, urllib.parse, urllib.request

PREFIX = 'dr1'
ISSUER = 'drgate-license-v1'
TIERS = ('community', 'pro', 'team')
RANK = {t: i for i, t in enumerate(TIERS)}
NAMES = dict(community='Community', pro='Pro', team='Team')

# The licence server's Ed25519 public key: 32 bytes, in hex. commercial/keys/generate_keypair.py --install writes it.
# While it is empty, licensing is not configured in this build: every feature is available and nothing is gated.
PUBLIC_KEY_HEX = 'c56b992df91d50d455e5e74251e0e4f00934f263224822469dccb43ecf4064c8'
# The licence server (commercial/worker) and the page where plans are bought. DRGATE_LICENSE_URL and
# DRGATE_CHECKOUT_URL override them.
LICENSE_URL = 'https://drgate-license.dennisgbay22.workers.dev'
CHECKOUT_URL = 'https://deferred-reality.pages.dev/#plans'
CLOCK_SKEW_S = 300                     # how far in the future a token's iat may be
RENEW_WITHIN_S = 2 * 86400             # renew a saved licence that runs out within two days...
RENEW_EVERY_S = 3600                   # ...asking the licence server at most once an hour
SYSTEM_FILE = '/etc/drgate/license.key'
EXIT_NEEDS_LICENCE = 3

cli_token = None                       # set by drgate's --license flag
_B64URL = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_')
_purecrypto = None
_cache = {}


class LicenseError(Exception):
    pass


class ServerUnreachable(LicenseError):
    """The licence server could not be reached, or failed for a moment: nothing was decided, try again later."""


class License:
    """What a check found: the plan it grants, whether the token is valid, why not, the payload, and where it was."""

    def __init__(self, tier='community', valid=False, reason='', payload=None, source=None):
        self.tier, self.valid, self.reason, self.payload, self.source = tier, valid, reason, payload or {}, source

    def __repr__(self):
        return 'License(tier=%r, valid=%r, reason=%r, source=%r)' % (self.tier, self.valid, self.reason, self.source)


def user_file():
    return os.path.join(os.path.expanduser('~'), '.config', 'drgate', 'license.key')


def public_key_hex():
    return PUBLIC_KEY_HEX.strip().lower()


def configured(key_hex=None):
    k = public_key_hex() if key_hex is None else key_hex.strip().lower()
    return len(k) == 64 and all(c in '0123456789abcdef' for c in k)


def b64url_decode(s):
    if not isinstance(s, str) or not s or any(c not in _B64URL for c in s) or len(s) % 4 == 1:
        raise ValueError('not base64url')
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def b64url_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode('ascii')


def _load_purecrypto():
    """The pure-Python Ed25519 that Manuscript 25 wrote for the cloud witnesses (engine/jg/aws25/purecrypto.py)."""
    global _purecrypto
    if _purecrypto is None:
        try:
            from deferred_reality import JG
            path = os.path.join(JG, 'aws25', 'purecrypto.py')
        except Exception:
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'deferred_reality', 'engine',
                                'jg', 'aws25', 'purecrypto.py')
        if not os.path.exists(path):
            raise LicenseError('no Ed25519 verifier is available')
        spec = importlib.util.spec_from_file_location('drgate_license_purecrypto', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _purecrypto = mod
    return _purecrypto


def ed25519_verify(pub, msg, sig):
    """True if sig is pub's signature of msg. Uses 'cryptography' when it is installed, else the pure-Python code."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except Exception:
        return bool(_load_purecrypto().ed25519_verify(pub, msg, sig))
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify(token, now=None, key_hex=None):
    """Check a dr1 token offline. Returns a License; any fault gives tier community with the reason."""
    key = public_key_hex() if key_hex is None else key_hex.strip().lower()
    now = time.time() if now is None else now
    if not configured(key):
        return License(reason='licensing is not configured in this build')
    parts = (token or '').strip().split('.')
    if len(parts) != 3 or parts[0] != PREFIX:
        return License(reason='not a dr1 licence token')
    try:
        body, sig = b64url_decode(parts[1]), b64url_decode(parts[2])
    except ValueError:
        return License(reason='the token is not valid base64url')
    if len(sig) != 64 or not ed25519_verify(bytes.fromhex(key), (parts[0] + '.' + parts[1]).encode('ascii'), sig):
        return License(reason='the signature does not verify (the token was changed, or signed by another key)')
    try:
        p = json.loads(body.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return License(reason='the payload is not JSON')
    if not isinstance(p, dict):
        return License(reason='the payload is not an object')
    if p.get('iss') != ISSUER:
        return License(reason='issued by %r, not %r' % (p.get('iss'), ISSUER), payload=p)
    tier = p.get('tier')
    if tier not in ('pro', 'team'):
        return License(reason='unknown plan %r' % (tier,), payload=p)
    exp, iat = p.get('exp'), p.get('iat')
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return License(reason='the token has no expiry', payload=p)
    if exp <= now:
        return License(reason='expired on %s' % _date(exp), payload=p)
    if isinstance(iat, (int, float)) and not isinstance(iat, bool) and iat > now + CLOCK_SKEW_S:
        return License(reason='issued in the future (check this machine\'s clock)', payload=p)
    return License(tier=tier, valid=True, reason='verified offline', payload=p)


def discover():
    """(token, where it was found), or (None, None)."""
    if cli_token and cli_token.strip():
        return cli_token.strip(), '--license'
    env = os.environ.get('DRGATE_LICENSE', '').strip()
    if env:
        return env, 'DRGATE_LICENSE'
    for f in (user_file(), SYSTEM_FILE):
        try:
            with open(f) as fh:
                t = fh.read().strip()
        except OSError:
            continue
        if t:
            return t, f
    return None, None


def current():
    """The licence this process runs under; community when there is none or it does not verify."""
    token, source = discover()
    if not token:
        return License(reason='no licence found')
    k = (token, source, public_key_hex())
    if k not in _cache:
        lic = verify(token)
        lic.source = source
        _cache[k] = lic
    return _cache[k]


def checkout_url():
    return os.environ.get('DRGATE_CHECKOUT_URL', '').strip() or CHECKOUT_URL


def require_tier(tier, feature='this feature', out=None):
    """True if the plan covers tier. Otherwise print what to do and return False. Nothing is gated while licensing is
    not configured in this build."""
    if tier not in RANK:
        raise ValueError('unknown tier %r' % (tier,))
    if not configured() or tier == 'community':
        return True
    lic = current()
    if RANK[lic.tier] >= RANK[tier]:
        return True
    out = out or sys.stderr
    why = (' (%s: %s)' % (lic.source, lic.reason)) if lic.source else ''
    out.write('drgate: %s needs a %s licence; this machine is on %s%s.\n'
              '  Get a licence:  %s\n'
              '  Then run:       drgate license activate YOUR-LICENCE-KEY\n'
              % (feature, NAMES[tier], NAMES[lic.tier], why, checkout_url()))
    return False


def _date(ts):
    return time.strftime('%Y-%m-%d', time.gmtime(ts))


def status(out=None):
    out = out or sys.stdout
    lic = current()
    p = lic.payload
    w = lambda k, v: out.write('%-12s %s\n' % (k, v))
    w('licensing', 'configured' if configured() else 'not configured in this build: every feature is available')
    w('plan', NAMES[lic.tier])
    if lic.source:
        w('licence', lic.source)
    if p.get('email') or p.get('sub'):
        w('licensed to', ' '.join(x for x in (p.get('email') or '', '(%s)' % p['sub'] if p.get('sub') else '') if x))
    if p.get('seats'):
        w('seats', p['seats'])
    if isinstance(p.get('exp'), (int, float)):
        left = int((p['exp'] - time.time()) // 86400)
        w('valid until', '%s%s' % (_date(p['exp']), (' (%d days left)' % left) if lic.valid else ''))
    w('check', lic.reason)
    try:
        from . import addon
        m = addon.installed()
        w('add-on', 'Pro add-on %s installed' % m['version'] if m else 'not installed')
    except Exception:
        pass
    if lic.valid and p['exp'] - time.time() < 10 * 86400:
        out.write('drgate renews this licence by itself before a Pro or Team command once it is due '
                  '(or run: drgate license refresh)\n')
    elif lic.source and not lic.valid and configured():
        out.write('Renew or buy a plan at %s, then run: drgate license activate YOUR-LICENCE-KEY\n' % checkout_url())
    return 0


def server_url():
    return (os.environ.get('DRGATE_LICENSE_URL', '').strip() or LICENSE_URL).rstrip('/')


def fetch_token(base, key, timeout=10.0):
    """Ask the licence server for a fresh token, for a licence key or a token it signed. The key travels in the
    request body, never in the URL."""
    base = base.rstrip('/')
    u = urllib.parse.urlparse(base)
    if u.scheme != 'https' and not (u.scheme == 'http' and u.hostname in ('127.0.0.1', 'localhost', '::1')):
        raise LicenseError('the licence server must be reached over https')
    req = urllib.request.Request(base + '/v1/license/verify', data=json.dumps({'key': key}).encode('utf-8'),
                                 method='POST', headers={'Content-Type': 'application/json', 'Accept': 'application/json',
                                                         'User-Agent': 'drgate-license/1'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read().decode('utf-8') or '{}')
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode('utf-8') or '{}')
        except Exception:
            body = None
        if e.code >= 500:  # a passing failure (the server, or the payment provider behind it): nothing was decided
            raise ServerUnreachable(body['error'] if isinstance(body, dict) and body.get('error')
                                    else 'the licence server answered HTTP %d' % e.code)
        if body is None:
            raise LicenseError('the licence server answered HTTP %d' % e.code)
    except Exception as e:
        raise ServerUnreachable('could not reach the licence server (%s)' % type(e).__name__)
    if not isinstance(body, dict) or not body.get('valid') or not body.get('token'):
        raise LicenseError(body.get('error') if isinstance(body, dict) and body.get('error')
                           else 'the licence server does not know this key, or it is no longer active')
    return body['token']


def save(path, token):
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token.strip() + '\n').encode('ascii'))
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def activate(arg, system=False, out=None):
    """Save a licence: a dr1 token is checked offline; anything else is a licence key, exchanged for a token once."""
    out = out or sys.stdout
    arg = (arg or '').strip()
    if not configured():
        out.write('licensing is not configured in this build: every feature is already available\n')
        return 1
    if arg.startswith(PREFIX + '.'):
        token = arg
    else:
        base = server_url()
        if not base:
            out.write('drgate license activate: no licence server is set (DRGATE_LICENSE_URL); paste the dr1. token '
                      'itself instead\n')
            return 1
        try:
            token = fetch_token(base, arg)
        except LicenseError as e:
            out.write('drgate license activate: %s; nothing changed\n' % e)
            return 1
    lic = verify(token)
    if not lic.valid:
        out.write('drgate license activate: %s; nothing changed\n' % lic.reason)
        return 1
    path = SYSTEM_FILE if system else user_file()
    try:
        save(path, token)
    except OSError as e:
        out.write('drgate license activate: could not write %s (%s)\n' % (path, e.strerror))
        return 1
    _cache.clear()
    out.write('activated: %s plan for %s, valid until %s; saved to %s\n'
              % (NAMES[lic.tier], lic.payload.get('email') or lic.payload.get('sub') or '-', _date(lic.payload['exp']), path))
    from . import addon
    addon.after_licence(lic, token, out)
    return 0


def refresh(out=None):
    """Exchange the current token for a fresh one (the licence server checks the subscription is still paid)."""
    out = out or sys.stdout
    if not configured():
        out.write('licensing is not configured in this build: every feature is already available\n')
        return 1
    token, source = discover()
    if not token:
        out.write('drgate license refresh: there is no licence to renew; run drgate license activate YOUR-LICENCE-KEY\n')
        return 1
    base = server_url()
    if not base:
        out.write('drgate license refresh: no licence server is set (DRGATE_LICENSE_URL)\n')
        return 1
    try:
        new = fetch_token(base, token)
    except LicenseError as e:
        out.write('drgate license refresh: %s; the current licence is unchanged\n' % e)
        if not isinstance(e, ServerUnreachable):
            remove_addon_if_lapsed(out)
        return 1
    lic = verify(new)
    if not lic.valid:
        out.write('drgate license refresh: %s; the current licence is unchanged\n' % lic.reason)
        return 1
    path = source if source in (user_file(), SYSTEM_FILE) else user_file()
    try:
        save(path, new)
    except OSError as e:
        out.write('drgate license refresh: could not write %s (%s)\n' % (path, e.strerror))
        return 1
    _cache.clear()
    out.write('renewed: %s plan, valid until %s; saved to %s\n' % (NAMES[lic.tier], _date(lic.payload['exp']), path))
    from . import addon
    addon.after_licence(lic, new, out)
    return 0


def _renewal_marker():
    return os.path.join(os.path.dirname(user_file()), '.last-renewal-attempt')


def renew_if_due(out=None):
    """Before a Pro or Team command: when the saved licence has run out, or runs out within two days, ask the licence
    server for a fresh one (at most once an hour) and install any add-on update that comes with it. Does nothing when
    the licence did not come from a file drgate manages, when DRGATE_OFFLINE is set, or when the server cannot be
    reached. Returns True when it saved a new licence."""
    out = out or sys.stderr
    if not configured() or os.environ.get('DRGATE_OFFLINE', '').strip() not in ('', '0'):
        return False
    token, source = discover()
    if not token or source not in (user_file(), SYSTEM_FILE):
        return False
    now = time.time()
    lic = verify(token, now=now)
    p = lic.payload or {}
    if not p.get('lkh') or not isinstance(p.get('exp'), (int, float)) or p['exp'] - now > RENEW_WITHIN_S:
        return False
    if not lic.valid and not lic.reason.startswith('expired'):
        return False  # not a licence this build accepts: nothing to renew
    marker = _renewal_marker()
    try:
        if now - os.stat(marker).st_mtime < RENEW_EVERY_S:
            return False
    except OSError:
        pass
    try:
        os.makedirs(os.path.dirname(marker), mode=0o700, exist_ok=True)
        with open(marker, 'w'):
            pass
    except OSError:
        pass
    base = server_url()
    if not base:
        return False
    try:
        new = fetch_token(base, token, timeout=5.0)
    except LicenseError:
        return False  # refused or unreachable: the licence stays as it is, and the command decides with it
    fresh = verify(new)
    if not fresh.valid:
        return False
    try:
        save(source, new)
    except OSError as e:
        out.write('drgate: renewed your licence but could not save it to %s (%s); run: sudo drgate license refresh\n'
                  % (source, e.strerror))
        return False
    _cache.clear()
    out.write('drgate: renewed your %s licence, valid until %s\n' % (NAMES[fresh.tier], _date(fresh.payload['exp'])))
    if fresh.tier in ('pro', 'team'):
        from . import addon
        said = io.StringIO()
        try:
            if addon.update(new, out=said)[1]:
                out.write(said.getvalue())
        except addon.AddonError:
            pass  # the add-on stays as it is; drgate license refresh says why
    return True


def _all_tokens():
    found = [cli_token.strip()] if cli_token and cli_token.strip() else []
    if os.environ.get('DRGATE_LICENSE', '').strip():
        found.append(os.environ['DRGATE_LICENSE'].strip())
    for f in (user_file(), SYSTEM_FILE):
        try:
            with open(f) as fh:
                t = fh.read().strip()
        except OSError:
            continue
        if t:
            found.append(t)
    return found


def remove_addon_if_lapsed(out=None):
    """After a paid command was refused: the Pro add-on may only stay on a machine with a valid licence. When no licence
    here is valid any more (a trial or a subscription ran out, or the add-on was copied from another machine), remove
    it. A valid licence for a lower plan keeps it. Returns the number of files removed."""
    out = out or sys.stderr
    if not configured() or any(verify(t).valid for t in _all_tokens()):
        return 0
    from . import addon
    try:
        n = addon.remove()
    except addon.AddonError as e:
        out.write('drgate: the Pro add-on should be removed from this machine, but %s\n' % e)
        return 0
    if n:
        out.write('drgate: there is no valid licence on this machine, so the Pro add-on was removed.\n'
                  '  To get it back, subscribe or renew at %s, then run: drgate license activate YOUR-LICENCE-KEY\n'
                  % checkout_url())
    return n


USAGE = """drgate license status                      the plan this machine is on, and why
drgate license activate KEY-OR-TOKEN [--system]
                                           a licence key from your purchase (exchanged once with the licence
                                           server for a token), or a dr1. token; saved to ~/.config/drgate/license.key,
                                           or with --system to /etc/drgate/license.key. Pro and Team also install the
                                           Pro add-on
drgate license refresh                     exchange the saved token for a fresh one after your plan renews,
                                           and install the latest Pro add-on (Pro and Team)
Plans: Community (noncommercial use), Pro and Team. """


def main(argv):
    if not argv or argv[0] in ('-h', '--help', 'help'):
        print(USAGE + checkout_url())
        return 0
    cmd, rest = argv[0], list(argv[1:])
    if cmd == 'status':
        return status()
    if cmd == 'activate':
        system = '--system' in rest
        rest = [x for x in rest if x != '--system']
        if len(rest) != 1:
            print(USAGE + checkout_url())
            return 2
        return activate(rest[0], system=system)
    if cmd == 'refresh' and not rest:
        return refresh()
    print(USAGE + checkout_url())
    return 2
