"""Licence tokens and plan gating (commercial/drgate_license, deferred_reality/cli.py). No root, no network: the
licence server is a stub on 127.0.0.1, and tokens are signed with the published test-only fixture key."""
import contextlib, importlib.util, io, json, os, shutil, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.join(ROOT, 'commercial') not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, 'commercial'))
import drgate_license.verifier as V
from deferred_reality import cli

with open(os.path.join(ROOT, 'commercial', 'test-fixtures', 'license_fixture.json')) as _f:
    FIX = json.load(_f)
_spec = importlib.util.spec_from_file_location('drgate_keys_tokens', os.path.join(ROOT, 'commercial', 'keys', 'tokens.py'))
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
_bspec = importlib.util.spec_from_file_location('drgate_keys_build_addon', os.path.join(ROOT, 'commercial', 'keys', 'build_addon.py'))
B = importlib.util.module_from_spec(_bspec)
_bspec.loader.exec_module(B)
import drgate_license.addon as A
ENV = ('HOME', 'DRGATE_LICENSE', 'DRGATE_LICENSE_URL', 'DRGATE_CHECKOUT_URL', 'DRGATE_OFFLINE')


@contextlib.contextmanager
def quiet():
    """Silence this process's stdout and stderr, child processes included."""
    sys.stdout.flush(), sys.stderr.flush()
    saved = os.dup(1), os.dup(2)
    null = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(null, 1), os.dup2(null, 2)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            yield
    finally:
        sys.stdout.flush(), sys.stderr.flush()
        os.dup2(saved[0], 1), os.dup2(saved[1], 2)
        os.close(null), os.close(saved[0]), os.close(saved[1])


class Stub(BaseHTTPRequestHandler):
    """A stand-in licence server: knows one key and one token, and serves an add-on build if given one."""
    answers, seen, addon = {}, [], None

    def do_GET(self):
        Stub.seen.append((self.path, self.headers.get('Authorization')))
        a = Stub.addon
        if not (self.headers.get('Authorization') or '').startswith('Bearer dr1.'):
            return self._send(401, json.dumps({'error': 'send your licence'}).encode(), 'application/json')
        if a is None:
            return self._send(404, json.dumps({'error': 'no add-on is published yet'}).encode(), 'application/json')
        if self.path == '/v1/pro/manifest':
            return self._send(200, json.dumps({'manifest_b64': a['b64'], 'signature': a['sig']}).encode(), 'application/json')
        if self.path == '/v1/pro/download':
            return self._send(200, a['archive'], 'application/gzip', {'X-Drpro-Manifest': a['b64'], 'X-Drpro-Signature': a['sig']})
        self._send(404, b'{}', 'application/json')

    def _send(self, status, data, ctype, extra=None):
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)) or b'{}')
        Stub.seen.append((self.path, body))
        status, out = Stub.answers.get(body.get('key'), (200, {'valid': False, 'tier': 'community',
                                                                  'error': 'unknown licence key, or it is no longer active'}))
        data = json.dumps(out).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class Base(unittest.TestCase):
    """Temp HOME, the fixture key as the build's licence key, and a temp engine folder for the add-on."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.saved = (V.PUBLIC_KEY_HEX, V.LICENSE_URL, V.SYSTEM_FILE, V.cli_token, {k: os.environ.get(k) for k in ENV})
        for k in ENV:
            os.environ.pop(k, None)
        os.environ['HOME'] = self.tmp
        V.PUBLIC_KEY_HEX, V.LICENSE_URL, V.cli_token = FIX['public_key_hex'], '', None
        V.SYSTEM_FILE = os.path.join(self.tmp, 'etc', 'drgate', 'license.key')
        V._cache.clear()
        self.seed = bytes.fromhex(FIX['seed_hex'])
        self.engine = os.path.join(self.tmp, 'engine')
        os.makedirs(self.engine)
        self._engine_dir, A.engine_dir = A.engine_dir, lambda: self.engine

    def tearDown(self):
        A.engine_dir = self._engine_dir
        V.PUBLIC_KEY_HEX, V.LICENSE_URL, V.SYSTEM_FILE, V.cli_token, env = self.saved
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        V._cache.clear()
        shutil.rmtree(self.tmp)

    def mint(self, tier='pro', days=30, iat=None, email='ops@example.com'):
        return T.mint(self.seed, tier, email, 'manual:' + email, 5 if tier == 'team' else 1, time.time() + days * 86400, iat=iat)

    def sign_payload(self, payload):
        head = 'dr1.' + T.b64url(json.dumps(payload, separators=(',', ':')).encode())
        return head + '.' + T.b64url(T._purecrypto().ed25519_sign(self.seed, head.encode()))

    def write(self, path, token):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write(token + '\n')

    def dump(self, path, obj):
        with open(path, 'w') as f:
            json.dump(obj, f)

    def read(self, path):
        with open(path) as f:
            return f.read().strip()


class LicenceTokens(Base):
    # ---------------------------------------------------------- tokens
    def test_valid_tokens_from_both_signers(self):
        lic = V.verify(FIX['token'])                       # minted by the licence server (Worker)
        self.assertEqual((lic.valid, lic.tier, lic.payload['seats']), (True, 'team', 5))
        lic = V.verify(FIX['python_token'])                # minted offline by commercial/keys
        self.assertEqual((lic.valid, lic.tier), (True, 'pro'))
        p = FIX['python_payload']
        self.assertEqual(T.mint(self.seed, p['tier'], p['email'], p['sub'], p['seats'], p['exp'], iat=p['iat']), FIX['python_token'])

    def test_pure_python_verifier_agrees(self):
        pc = V._load_purecrypto()
        head, sig = FIX['token'].rsplit('.', 1)
        self.assertTrue(pc.ed25519_verify(bytes.fromhex(FIX['public_key_hex']), head.encode(), V.b64url_decode(sig)))
        self.assertFalse(pc.ed25519_verify(bytes.fromhex(FIX['public_key_hex']), head.encode() + b'x', V.b64url_decode(sig)))

    def test_expired_token_is_community(self):
        lic = V.verify(self.mint(days=-1))
        self.assertEqual((lic.valid, lic.tier), (False, 'community'))
        self.assertIn('expired', lic.reason)

    def test_tampered_signature_is_community(self):
        tok = self.mint('team')
        head, sig = tok.rsplit('.', 1)
        bad = head + '.' + ('A' if sig[0] != 'A' else 'B') + sig[1:]
        lic = V.verify(bad)
        self.assertEqual((lic.valid, lic.tier), (False, 'community'))
        self.assertIn('signature', lic.reason)

    def test_tampered_payload_is_community(self):
        prefix, body, sig = self.mint('pro').split('.')
        payload = json.loads(V.b64url_decode(body))
        payload['tier'] = 'team'
        forged = '.'.join((prefix, T.b64url(json.dumps(payload, separators=(',', ':')).encode()), sig))
        self.assertEqual(V.verify(forged).tier, 'community')

    def test_wrong_tier_or_issuer_is_community(self):
        base = dict(sub='manual:x', email='x@example.com', seats=1, exp=int(time.time()) + 86400, iat=int(time.time()),
                    iss='drgate-license-v1')
        for tier in ('enterprise', 'community', None, 7):
            lic = V.verify(self.sign_payload(dict(base, tier=tier)))
            self.assertEqual((lic.valid, lic.tier), (False, 'community'), tier)
            self.assertIn('unknown plan', lic.reason)
        lic = V.verify(self.sign_payload(dict(base, tier='team', iss='someone-else')))
        self.assertEqual(lic.tier, 'community')
        lic = V.verify(self.sign_payload(dict(base, tier='team', exp='never')))
        self.assertEqual(lic.tier, 'community')

    def test_token_from_the_future_or_another_key_is_community(self):
        self.assertIn('future', V.verify(self.mint(iat=time.time() + 3600)).reason)
        other_seed, _ = T.keygen()
        tok = T.mint(other_seed, 'team', 'x@example.com', 'manual:x', 5, time.time() + 86400)
        self.assertEqual(V.verify(tok).tier, 'community')

    def test_garbage_never_raises(self):
        for junk in ('', 'dr1.', 'dr1..', 'dr2.a.b', 'dr1.!!!.@@@', 'dr1.e30.' + 'A' * 86, 'x' * 5000, 'dr1.a.b.c'):
            self.assertEqual(V.verify(junk).tier, 'community', junk[:20])

    # ---------------------------------------------------------- discovery
    def test_missing_licence_defaults_to_community(self):
        lic = V.current()
        self.assertEqual((lic.tier, lic.source, lic.reason), ('community', None, 'no licence found'))
        err = io.StringIO()
        self.assertFalse(V.require_tier('pro', 'the throughput policy profile', out=err))
        self.assertIn('needs a Pro licence; this machine is on Community', err.getvalue())
        self.assertIn('drgate license activate', err.getvalue())

    def test_discovery_order(self):
        self.write(V.SYSTEM_FILE, self.mint('team', email='system@example.com'))
        self.assertEqual(V.current().payload['email'], 'system@example.com')
        V._cache.clear()
        self.write(V.user_file(), self.mint('pro', email='user@example.com'))
        self.assertEqual(V.current().payload['email'], 'user@example.com')
        os.environ['DRGATE_LICENSE'] = self.mint('team', email='env@example.com')
        self.assertEqual(V.current().payload['email'], 'env@example.com')
        V.cli_token = self.mint('pro', email='flag@example.com')
        self.assertEqual((V.current().payload['email'], V.current().source), ('flag@example.com', '--license'))

    def test_unconfigured_build_gates_nothing(self):
        V.PUBLIC_KEY_HEX = ''
        self.assertFalse(V.configured())
        self.assertTrue(V.require_tier('team', 'anything', out=io.StringIO()))
        self.assertIn('not configured', V.verify(FIX['token']).reason)
        self.assertIsNone(cli._plan_needed('policy', ['expand', 'strict']))

    def test_require_tier_ranks_plans(self):
        os.environ['DRGATE_LICENSE'] = self.mint('pro')
        self.assertTrue(V.require_tier('pro', 'x', out=io.StringIO()))
        self.assertTrue(V.require_tier('community', 'x', out=io.StringIO()))
        err = io.StringIO()
        self.assertFalse(V.require_tier('team', 'the off-host audit anchor', out=err))
        self.assertIn('the off-host audit anchor needs a Team licence; this machine is on Pro', err.getvalue())
        os.environ['DRGATE_CHECKOUT_URL'] = 'https://example.com/buy'
        err = io.StringIO()
        V.require_tier('team', 'x', out=err)
        self.assertIn('https://example.com/buy', err.getvalue())

    # ---------------------------------------------------------- the CLI
    def test_which_commands_need_a_plan(self):
        pg = os.path.join(self.tmp, 'pg.json')
        lite = os.path.join(self.tmp, 'lite.json')
        self.dump(pg, {'database': {'kind': 'postgres'}})
        self.dump(lite, {'database': {'kind': 'sqlite'}})
        need = lambda *a: (cli._plan_needed(a[0], list(a[1:])) or ('community',))[0]
        self.assertEqual(need('policy', 'expand', 'throughput'), 'pro')
        self.assertEqual(need('live-daemon', 'shadow', 'gpt'), 'pro')
        self.assertEqual(need('heal', '--db', 'pg'), 'team')
        self.assertEqual(need('heal', '--db=pg'), 'team')
        self.assertEqual(need('serve', 'http', '--policy-file', pg), 'team')
        for sub in ('deploy', 'verify', 'identity'):
            self.assertEqual(need('anchor', sub), 'team', sub)
        for cmd in (('policy', 'expand', 'strict'), ('policy', 'expand', 'balanced'), ('policy', 'validate', 'x.json'),
                    ('serve', 'http', '--policy-file', lite), ('serve', 'stdio'), ('heal', '--db', 'sqlite'), ('heal',),
                    ('anchor', 'status'), ('anchor', 'remove'), ('anchor', '--region', 'us-east-1', 'remove'),
                    ('build',), ('doctor',), ('selftest',)):
            self.assertEqual(need(*cmd), 'community', cmd)

    def test_gated_commands_exit_3_without_a_licence(self):
        pg = os.path.join(self.tmp, 'pg.json')
        self.dump(pg, {'database': {'kind': 'postgres'}})
        for argv in (['policy', 'expand', 'throughput'], ['heal', '--db', 'pg'], ['anchor', 'deploy'],
                     ['live-daemon', 'shadow', 'x'], ['serve', 'http', '--policy-file', pg]):
            with quiet():
                rc = cli.main(argv)
            self.assertEqual(rc, 3, argv)

    def test_community_commands_run_without_a_licence(self):
        with quiet():
            rc = cli.main(['policy', 'expand', 'strict'])
        self.assertEqual(rc, 0)

    def test_licence_flag(self):
        a = ['--license', 'dr1.x.y', 'policy', 'expand']
        self.assertEqual((cli._take_licence_flag(a), a), ('dr1.x.y', ['policy', 'expand']))
        a = ['heal', '--license=dr1.z']
        self.assertEqual((cli._take_licence_flag(a), a), ('dr1.z', ['heal']))
        tok = self.mint('pro')
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(['--license', tok, 'policy', 'expand', 'throughput'])
        self.assertEqual(rc, 3)
        self.assertIn('the throughput policy profile is in the Pro add-on, which is not installed here', err.getvalue())

    def test_without_the_licence_module_nothing_is_gated(self):
        real = cli._licence_module
        cli._licence_module = lambda: None
        try:
            self.assertTrue(cli._gate('team', 'x'))
            with quiet():
                self.assertEqual(cli.main(['license', 'status']), 1)
        finally:
            cli._licence_module = real

    # ---------------------------------------------------------- activate, status, refresh
    def test_activate_token_saves_0600(self):
        out = io.StringIO()
        self.assertEqual(V.activate(FIX['token'], out=out), 0)
        f = V.user_file()
        self.assertEqual(self.read(f), FIX['token'])
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(f)).st_mode & 0o777, 0o700)
        self.assertIn('activated: Team plan for fixture@example.com', out.getvalue())
        st = io.StringIO()
        V.status(out=st)
        self.assertRegex(st.getvalue(), r'plan\s+Team')

    def test_activate_refuses_bad_input_and_changes_nothing(self):
        out = io.StringIO()
        self.assertEqual(V.activate(self.mint(days=-2), out=out), 1)
        self.assertEqual(V.activate('dr1.not.valid', out=out), 1)
        self.assertEqual(V.activate('drk_some_key', out=out), 1)        # a key needs a licence server
        self.assertIn('no licence server is set', out.getvalue())
        self.assertFalse(os.path.exists(V.user_file()))

    def test_activate_key_and_refresh_through_a_licence_server(self):
        srv = HTTPServer(('127.0.0.1', 0), Stub)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            first, second = self.mint('team'), self.mint('team', days=60)
            Stub.answers = {'drk_good': (200, {'valid': True, 'tier': 'team', 'token': first}),
                            first: (200, {'valid': True, 'tier': 'team', 'token': second})}
            Stub.seen = []
            os.environ['DRGATE_LICENSE_URL'] = 'http://127.0.0.1:%d' % srv.server_address[1]
            out = io.StringIO()
            self.assertEqual(V.activate('drk_good', out=out), 0, out.getvalue())
            self.assertEqual(Stub.seen[0], ('/v1/license/verify', {'key': 'drk_good'}))   # the key is in the body, not the URL
            self.assertEqual(self.read(V.user_file()), first)
            self.assertEqual(V.activate('drk_unknown', out=out), 1)
            self.assertIn('unknown licence key', out.getvalue())
            self.assertEqual(V.refresh(out=out), 0, out.getvalue())
            self.assertEqual(self.read(V.user_file()), second)
            Stub.answers = {}
            self.assertEqual(V.refresh(out=out), 1)
            self.assertEqual(self.read(V.user_file()), second)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_unreachable_or_plain_http_server_fails_softly(self):
        os.environ['DRGATE_LICENSE_URL'] = 'http://127.0.0.1:9'
        out = io.StringIO()
        self.assertEqual(V.activate('drk_good', out=out), 1)
        self.assertIn('could not reach the licence server', out.getvalue())
        with self.assertRaises(V.LicenseError):
            V.fetch_token('http://licence.example.com', 'drk_good')
        self.assertEqual(V.current().tier, 'community')


PRO_FILES = {
    'pro_profiles.json': json.dumps({'throughput': {'switches': {'view_quantum_ms': 'auto', 'quantum_tail': 0.01, 'late_fork': True,
                                                                 'k_late': 2, 'witnesses': 'tls', 'uniform_views': True,
                                                                 'telemetry': 'silent'}, 'gives_up': 'test'}}).encode(),
    'jgd.py': b'print("jgd from the add-on")\n',
    'aws25/anchorcli.py': b'def main(argv):\n    print("anchorcli", argv)\n    return 0\n',
}


class AddonBuilds:
    """Builds of the add-on signed with the fixture key, and installing them into the temp engine folder."""

    def build(self, files=PRO_FILES, version='1.1.0', min_drgate='1.1.0', seed=None, manifest=None, archive=None):
        arch, m = B.pack(files, version, min_drgate, created='2026-12-22T00:00:00Z')
        m = manifest or m
        b64 = T.b64url(json.dumps(m, separators=(',', ':')).encode())
        sig = T.b64url(T._purecrypto().ed25519_sign(seed or self.seed, ('drpro1.' + b64).encode()))
        return dict(archive=archive if archive is not None else arch, b64=b64, sig=sig, m=m)

    def install(self, a):
        return A.install_archive(a['archive'], a['b64'], a['sig'], self.engine)


class ProAddon(AddonBuilds, Base):
    """The Pro add-on: checked against the licence server's signature and its manifest before anything is written."""

    def test_build_is_reproducible(self):
        a1, m1 = B.pack(PRO_FILES, '1.1.0', created='x')
        a2, m2 = B.pack(dict(reversed(list(PRO_FILES.items()))), '1.1.0', created='x')
        self.assertEqual((a1, m1), (a2, m2))

    def test_install_writes_checked_files_and_a_marker(self):
        m = self.install(self.build())
        self.assertEqual(m['version'], '1.1.0')
        for rel, data in PRO_FILES.items():
            with open(os.path.join(self.engine, *rel.split('/')), 'rb') as f:
                self.assertEqual(f.read(), data)
        self.assertEqual(A.installed(self.engine)['sha256'], m['sha256'])
        os.remove(os.path.join(self.engine, 'jgd.py'))
        self.assertIsNone(A.installed(self.engine), 'a missing file means the add-on is not installed')

    def assertRefused(self, a, words):
        with self.assertRaises(A.AddonError) as cm:
            self.install(a)
        self.assertIn(words, str(cm.exception))
        self.assertEqual(os.listdir(self.engine), [], 'nothing may be written')

    def test_refuses_what_the_server_did_not_sign(self):
        other, _ = T.keygen()
        self.assertRefused(self.build(seed=other), 'not signed by the licence server')

    def test_refuses_a_changed_download(self):
        a = self.build()
        a['archive'] = a['archive'][:-1] + bytes([a['archive'][-1] ^ 1])
        self.assertRefused(a, 'does not match its manifest')

    def test_refuses_files_the_manifest_does_not_describe(self):
        arch, m = B.pack(PRO_FILES, '1.1.0')
        bad = dict(m, files=dict(m['files'], **{'jgd.py': '0' * 64}))
        self.assertRefused(self.build(manifest=bad, archive=arch), 'jgd.py does not match the manifest')
        extra = dict(PRO_FILES, **{'aws25/extra.py': b'x = 1\n'})
        arch2, m2 = B.pack(extra, '1.1.0')
        listed = dict(m2, files={k: v for k, v in m2['files'].items() if k != 'aws25/extra.py'})
        self.assertRefused(self.build(manifest=listed, archive=arch2), 'does not list: aws25/extra.py')

    def test_refuses_links_and_unsafe_paths(self):
        raw = io.BytesIO()
        import tarfile, gzip, hashlib
        with tarfile.open(fileobj=raw, mode='w') as tar:
            ti = tarfile.TarInfo('jgd.py'); ti.type = tarfile.SYMTYPE; ti.linkname = '/etc/passwd'; tar.addfile(ti)
        arch = gzip.compress(raw.getvalue())
        m = dict(name='drgate-pro', version='1.1.0', sha256=hashlib.sha256(arch).hexdigest(), size=len(arch), files={'jgd.py': '0' * 64})
        self.assertRefused(self.build(manifest=m, archive=arch), 'link or a device')
        m2 = dict(m, files={'../outside.py': '0' * 64})
        self.assertRefused(self.build(manifest=m2, archive=arch), 'unsafe path')

    def test_refuses_a_build_for_a_newer_drgate(self):
        self.assertRefused(self.build(min_drgate='99.0'), 'needs drgate 99.0 or later')

    def test_an_update_removes_files_no_longer_shipped(self):
        self.install(self.build())
        smaller = {k: v for k, v in PRO_FILES.items() if k != 'jgd.py'}
        self.install(self.build(files=smaller, version='1.1.1'))
        self.assertFalse(os.path.exists(os.path.join(self.engine, 'jgd.py')))
        self.assertEqual(A.installed(self.engine)['version'], '1.1.1')

    def test_cli_runs_the_profile_from_the_add_on(self):
        shutil.copy(os.path.join(cli.JG, 'pkg21.py'), self.engine)
        self.install(self.build())
        real = cli.JG
        cli.JG = self.engine
        try:
            with quiet():
                rc = cli.main(['--license', self.mint('pro'), 'policy', 'expand', 'throughput'])
        finally:
            cli.JG = real
        self.assertEqual(rc, 0)

    def test_update_through_the_licence_server(self):
        srv = HTTPServer(('127.0.0.1', 0), Stub)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            Stub.addon, Stub.seen = self.build(), []
            url = 'http://127.0.0.1:%d' % srv.server_address[1]
            tok, out = self.mint('team'), io.StringIO()
            m, fresh = A.update(tok, base=url, out=out)
            self.assertTrue(fresh)
            self.assertEqual([p for p, _ in Stub.seen], ['/v1/pro/manifest', '/v1/pro/download'])
            self.assertTrue(all(a == 'Bearer ' + tok for _, a in Stub.seen), 'the licence travels in a header, not the URL')
            m, fresh = A.update(tok, base=url, out=out)
            self.assertFalse(fresh)
            self.assertEqual(len(Stub.seen), 3, 'an up-to-date add-on is not downloaded again')
            self.assertIn('installed the Pro add-on 1.1.0 (3 files)', out.getvalue())
            self.assertIn('Pro add-on 1.1.0 is up to date', out.getvalue())
        finally:
            Stub.addon = None
            srv.shutdown()
            srv.server_close()

    def test_activation_succeeds_when_the_add_on_cannot_be_installed(self):
        srv = HTTPServer(('127.0.0.1', 0), Stub)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            Stub.answers = {'drk_good': (200, {'valid': True, 'tier': 'pro', 'token': self.mint('pro')})}
            Stub.addon = None
            os.environ['DRGATE_LICENSE_URL'] = 'http://127.0.0.1:%d' % srv.server_address[1]
            out = io.StringIO()
            self.assertEqual(V.activate('drk_good', out=out), 0)
            self.assertIn('the Pro add-on was not installed: no add-on is published yet', out.getvalue())
            self.assertEqual(V.current().tier, 'pro')
        finally:
            srv.shutdown()
            srv.server_close()


class Lapse(AddonBuilds, Base):
    """Renewal before a paid command, and removal of the add-on once no licence on the machine is valid (a trial or a
    subscription ran out, or the add-on was copied to a machine without a licence)."""

    def token(self, days, tier='pro'):
        now = int(time.time())
        return self.sign_payload({'sub': 'polar:cus_1', 'email': 'ops@example.com', 'tier': tier, 'seats': 1,
                                  'exp': now + int(days * 86400), 'iat': now - 3600, 'iss': V.ISSUER, 'lkh': 'a' * 64})

    def server(self):
        srv = HTTPServer(('127.0.0.1', 0), Stub)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        os.environ['DRGATE_LICENSE_URL'] = 'http://127.0.0.1:%d' % srv.server_address[1]
        Stub.seen, Stub.addon = [], None
        return srv

    def asked(self):
        return [s for s in Stub.seen if s[0] == '/v1/license/verify']

    def run_cli(self, args):
        shutil.copy(os.path.join(cli.JG, 'pkg21.py'), self.engine)
        real, cli.JG = cli.JG, self.engine
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(args)
        finally:
            cli.JG = real
        return rc, err.getvalue()

    def test_a_licence_due_soon_is_renewed_at_most_once_an_hour(self):
        self.server()
        old, new = self.token(1), self.token(30)
        Stub.answers = {old: (200, {'valid': True, 'tier': 'pro', 'token': new})}
        self.write(V.user_file(), old)
        out = io.StringIO()
        self.assertTrue(V.renew_if_due(out))
        self.assertEqual(self.read(V.user_file()), new)
        self.assertIn('renewed your Pro licence', out.getvalue())
        self.assertFalse(V.renew_if_due(out), 'thirty days left: nothing to do')
        self.write(V.user_file(), old)
        Stub.seen = []
        self.assertFalse(V.renew_if_due(out), 'due again, but already tried this hour')
        self.assertEqual(self.asked(), [])
        os.utime(V._renewal_marker(), (time.time() - 3700,) * 2)
        self.assertTrue(V.renew_if_due(out))
        self.assertEqual(len(self.asked()), 1)

    def test_renewal_stays_quiet_when_offline_unreachable_or_not_a_saved_licence(self):
        old = self.token(1)
        self.write(V.user_file(), old)
        os.environ['DRGATE_LICENSE_URL'] = 'http://127.0.0.1:9'
        out = io.StringIO()
        self.assertFalse(V.renew_if_due(out))
        self.assertEqual((out.getvalue(), self.read(V.user_file())), ('', old))
        self.server()
        Stub.answers = {old: (200, {'valid': True, 'tier': 'pro', 'token': self.token(30)})}
        os.remove(V._renewal_marker())
        os.environ['DRGATE_OFFLINE'] = '1'
        self.assertFalse(V.renew_if_due(out))
        del os.environ['DRGATE_OFFLINE']
        V.cli_token = old
        self.assertFalse(V.renew_if_due(out), 'a licence given with --license is never rewritten')
        self.assertEqual(self.asked(), [])

    def test_the_add_on_is_removed_when_no_licence_is_valid(self):
        self.install(self.build())
        self.write(V.user_file(), self.token(-1))  # a trial that ended yesterday
        rc, err = self.run_cli(['policy', 'expand', 'throughput'])
        self.assertEqual(rc, 3)
        self.assertIn('the Pro add-on was removed', err)
        self.assertIsNone(A.installed(self.engine))
        self.assertFalse(os.path.exists(os.path.join(self.engine, 'jgd.py')))
        self.assertTrue(os.path.exists(os.path.join(self.engine, 'pkg21.py')), "only the add-on's own files go")
        self.install(self.build())
        os.remove(V.user_file())  # an add-on copied to a machine with no licence at all
        self.assertEqual(self.run_cli(['live-daemon'])[0], 3)
        self.assertIsNone(A.installed(self.engine))

    def test_a_valid_lower_plan_keeps_the_add_on(self):
        self.install(self.build())
        self.write(V.user_file(), self.token(20))
        rc, err = self.run_cli(['anchor', 'deploy'])  # a Team command on a Pro licence
        self.assertEqual(rc, 3)
        self.assertNotIn('removed', err)
        self.assertIsNotNone(A.installed(self.engine))

    def test_remove_takes_only_unchanged_files_and_their_compiled_copies(self):
        self.install(self.build())
        cache = os.path.join(self.engine, 'aws25', '__pycache__')
        os.makedirs(cache)
        for name in ('anchorcli.cpython-312.pyc', 'cloud.cpython-312.pyc'):
            with open(os.path.join(cache, name), 'wb') as f:
                f.write(b'compiled')
        with open(os.path.join(self.engine, 'jgd.py'), 'a') as f:
            f.write('# edited on this machine\n')
        self.assertEqual(A.remove(self.engine), 2)
        self.assertTrue(os.path.exists(os.path.join(self.engine, 'jgd.py')), "an edited file is not drgate's to delete")
        self.assertEqual(os.listdir(cache), ['cloud.cpython-312.pyc'])
        self.assertFalse(os.path.exists(os.path.join(self.engine, A.MARKER)))
        self.assertEqual(A.remove(self.engine), 0)
        other, _ = T.keygen()
        self.install(self.build())
        self.dump(os.path.join(self.engine, A.MARKER), {'manifest_b64': self.build(seed=other)['b64'],
                                                        'signature': self.build(seed=other)['sig']})
        self.assertEqual(A.remove(self.engine), 0, 'a marker the licence server did not sign removes nothing')

    def test_refresh_removes_a_lapsed_add_on_only_when_the_server_refuses(self):
        self.install(self.build())
        self.write(V.user_file(), self.token(-1))
        os.environ['DRGATE_LICENSE_URL'] = 'http://127.0.0.1:9'
        out = io.StringIO()
        self.assertEqual(V.refresh(out=out), 1)
        self.assertIsNotNone(A.installed(self.engine), 'an unreachable server decides nothing')
        self.server()
        Stub.answers = {}
        self.assertEqual(V.refresh(out=out), 1)
        self.assertIsNone(A.installed(self.engine))
        self.assertIn('the Pro add-on was removed', out.getvalue())


if __name__ == '__main__':
    unittest.main()
