// End to end: a Paystack purchase reaches the licence server, the buyer activates drgate with the key, drgate installs
// the Pro add-on the server opens from its (stand-in) release, a Pro command runs from it, and after the subscription
// is disabled the server stops renewing. drgate (Python, a temporary copy) talks to this Worker over real HTTP on
// 127.0.0.1. Skipped when python3 is not available.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { route } from '../src/index.ts';
import { ADDON, ADMIN, FIXTURE, MemoryKV, fromB64, makeEnv, paystackEvent, paystackModern } from './helpers.ts';

const REPO = fileURLToPath(new URL('../../../', import.meta.url));
const PYTHON = spawnSync('python3', ['--version']).status === 0;
const now = () => Math.floor(Date.now() / 1000);

/** A stand-in for the GitHub release that holds the sealed add-on. */
function release(): Promise<{ url: string; close: () => void }> {
  const files: Record<string, Uint8Array | string> = { '/pro/drgate-pro.json': ADDON.manifest_json, '/pro/drgate-pro.enc': fromB64(ADDON.enc_b64) };
  const server = createServer((req, res) => {
    const body = files[req.url || ''];
    res.writeHead(body ? 200 : 404, { 'content-type': 'application/octet-stream' });
    res.end(body ?? 'Not Found');
  });
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => {
    ok({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/pro`, close: () => server.close() });
  }));
}

/** A temporary copy of drgate and its licence module, so installing the add-on never touches the repository. */
function copyOfDrgate(): string {
  const dir = mkdtempSync(join(tmpdir(), 'drgate-copy-'));
  const skip = (p: string) => !p.includes('__pycache__');
  cpSync(join(REPO, 'deferred_reality'), join(dir, 'deferred_reality'), { recursive: true, filter: skip });
  cpSync(join(REPO, 'commercial', 'drgate_license'), join(dir, 'drgate_license'), { recursive: true, filter: skip });
  return dir;
}

function serve(env: any): Promise<{ url: string; close: () => void }> {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
    const body = req.method === 'GET' || req.method === 'HEAD' ? undefined : Buffer.concat(chunks);
    const r = await route(new Request('http://127.0.0.1' + req.url, { method: req.method, headers, body }), env, now());
    res.writeHead(r.status, Object.fromEntries(r.headers));
    res.end(Buffer.from(await r.arrayBuffer()));
  });
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => {
    ok({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close: () => server.close() });
  }));
}

let DRGATE = REPO;

/** Runs Python code with drgate importable from the copy and licensing configured with the fixture key. */
function py(code: string, home: string, url: string): Promise<{ status: number | null; out: string }> {
  const prelude = [
    'import sys',
    `sys.path[:0] = [${JSON.stringify(DRGATE)}]`,
    'import drgate_license.verifier as V',
    `V.PUBLIC_KEY_HEX = ${JSON.stringify(FIXTURE.public_key_hex)}`,
    'from deferred_reality import cli',
  ].join('\n');
  return new Promise((ok) => {
    const p = spawn('python3', ['-c', prelude + '\n' + code], { env: { ...process.env, HOME: home, DRGATE_LICENSE_URL: url, DRGATE_LICENSE: '' } });
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (out += d));
    p.on('close', (status) => ok({ status, out }));
  });
}

const drgate = (args: string[], home: string, url: string) => py(`sys.exit(cli.main(${JSON.stringify(args)}))`, home, url);

async function paystack(url: string, ev: object) {
  const body = JSON.stringify(ev);
  const r = await fetch(url + '/webhooks/paystack', { method: 'POST', body, headers: await paystackModern(body, now()) });
  assert.equal(r.status, 200);
}

test('end to end: Paystack purchase -> licence key -> activate installs the add-on -> Pro command runs -> disable stops renewal', { skip: !PYTHON && 'python3 not found' }, async () => {
  const kv = new MemoryKV();
  const rel = await release();
  DRGATE = copyOfDrgate();
  const engine = join(DRGATE, 'deferred_reality', 'engine', 'jg');
  const srv = await serve(makeEnv(kv, { ADDON_PRIVATE_KEY_HEX: ADDON.x25519_private_hex, ADDON_BASE_URL: rel.url }));
  const home = mkdtempSync(join(tmpdir(), 'drgate-e2e-'));
  const stranger = mkdtempSync(join(tmpdir(), 'drgate-e2e-'));
  try {
    // a buyer subscribes to Team in rand; Paystack sends the signed webhook
    await paystack(srv.url, paystackEvent('subscription.create', { subscription_code: 'SUB_e2e', status: 'active', next_payment_date: new Date((now() + 30 * 86400) * 1000).toISOString() }));
    // the seller looks up the key to send
    const admin = (await (await fetch(srv.url + '/v1/admin/licenses?email=koper@example.co.za', { headers: { authorization: 'Bearer ' + ADMIN } })).json()) as any;
    const key = admin.customers[0].licence_key;
    assert.match(key, /^drk_/);

    // without a licence, a Team command is refused with exit status 3 and directions
    const refused = await drgate(['policy', 'expand', 'throughput'], stranger, srv.url);
    assert.equal(refused.status, 3, refused.out);
    assert.match(refused.out, /needs a Pro licence; this machine is on Community/);
    assert.match(refused.out, /drgate license activate/);

    // the buyer activates: the key goes to the server once, the token is saved 0600 and checked offline from then on
    // without the add-on, even a licensed machine cannot run the Pro parts: they are not in the public code
    const act = await drgate(['license', 'activate', key], home, srv.url);
    assert.equal(act.status, 0, act.out);
    assert.match(act.out, /activated: Team plan for koper@example\.co\.za/);
    assert.match(act.out, /installed the Pro add-on 1\.1\.0 \(2 files\)/);
    assert.equal(readFileSync(join(engine, 'jgd.py'), 'utf8'), 'print("jgd from the add-on fixture")\n');
    const file = join(home, '.config', 'drgate', 'license.key');
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.equal(statSync(join(home, '.config', 'drgate')).mode & 0o777, 0o700);
    assert.match(readFileSync(file, 'utf8'), /^dr1\./);

    const st = await drgate(['license', 'status'], home, srv.url);
    assert.match(st.out, /plan\s+Team/);
    assert.match(st.out, /add-on\s+Pro add-on 1\.1\.0 installed/);
    const runs = await drgate(['policy', 'expand', 'throughput'], home, srv.url);
    assert.equal(runs.status, 0, runs.out);
    assert.match(runs.out, /"quantum_tail": 0\.01/);
    const daemon = await drgate(['live-daemon'], home, srv.url);
    assert.match(daemon.out, /jgd from the add-on fixture/);
    const gate = await py("print(cli._gate('team', 'the off-host audit anchor'))", home, srv.url);
    assert.match(gate.out, /True/);

    // the licence server unreachable: renewal fails softly and the saved licence keeps working
    const offline = await drgate(['license', 'refresh'], home, 'http://127.0.0.1:9');
    assert.equal(offline.status, 1);
    assert.match(offline.out, /could not reach the licence server \(URLError\); the current licence is unchanged/);
    assert.match((await drgate(['license', 'status'], home, srv.url)).out, /plan\s+Team/);

    // renewal while paid works and finds the add-on current; after the subscription is disabled the server refuses
    const renew = await drgate(['license', 'refresh'], home, srv.url);
    assert.equal(renew.status, 0, renew.out);
    assert.match(renew.out, /Pro add-on 1\.1\.0 is up to date/);
    await paystack(srv.url, paystackEvent('subscription.disable', { subscription_code: 'SUB_e2e', status: 'cancelled' }));
    const ended = await drgate(['license', 'refresh'], home, srv.url);
    assert.equal(ended.status, 1);
    assert.match(ended.out, /ended; the current licence is unchanged/);
  } finally {
    srv.close();
    rel.close();
  }
});
