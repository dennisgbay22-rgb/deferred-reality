import { test } from 'node:test';
import assert from 'node:assert/strict';
import { route } from '../src/index.ts';
import { mintToken, readToken, sha256Hex, signingKeys } from '../src/license.ts';
import {
  DAY, FIXTURE, MemoryKV, NOW, checkToken, get, makeEnv, mockPolar, notFound, polarGranted, polarHeaders, polarSub, post,
} from './helpers.ts';

async function verifyPost(env: any, key: string, now = NOW) {
  const r = await route(post('/v1/license/verify', JSON.stringify({ key }), { 'content-type': 'application/json' }), env, now);
  return { status: r.status, body: (await r.json()) as any };
}

async function subscribe(env: any, tier = 'pro', over: Record<string, any> = {}) {
  const body = JSON.stringify(polarSub('subscription.created', over, tier));
  const r = await route(post('/webhooks/polar', body, await polarHeaders(body, NOW)), env, NOW);
  assert.equal(r.status, 200);
}

test('/v1/license/verify returns a valid dr1 token: signed, right plan, expiring 7 days after the paid period', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await subscribe(env, 'team');
  const polar = mockPolar(() => polarGranted('cus_1', 'ben_team'));
  try {
    const { status, body } = await verifyPost(env, 'POLAR-KEY-TEAM');
    assert.equal(status, 200);
    assert.deepEqual([body.valid, body.tier, body.exp], [true, 'team', NOW + 28 * DAY + 7 * DAY]);
    const p = await checkToken(body.token);
    assert.deepEqual(p, {
      sub: 'polar:cus_1', email: 'buyer@example.com', tier: 'team', seats: 5, exp: NOW + 35 * DAY, iat: NOW,
      iss: 'drgate-license-v1', lkh: await sha256Hex('POLAR-KEY-TEAM'),
    });
    assert.equal(polar.calls[0].auth, 'Bearer polar_oat_test');
    assert.equal(polar.calls[0].org, 'org_test');
    const viaGet = await route(get('/v1/license/verify?key=POLAR-KEY-TEAM'), env, NOW);
    assert.equal(((await viaGet.json()) as any).tier, 'team');
  } finally {
    polar.restore();
  }
});

test('an unknown key is refused as community', async () => {
  const env = makeEnv(new MemoryKV());
  const polar = mockPolar(() => notFound());
  try {
    const { status, body } = await verifyPost(env, 'POLAR-NOT-A-KEY');
    assert.equal(status, 200);
    assert.deepEqual([body.valid, body.tier], [false, 'community']);
    assert.equal(body.token, undefined);
  } finally {
    polar.restore();
  }
});

test('Polar down: 503 when nothing is cached, the cached validation when there is one', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await subscribe(env);
  let up = false;
  const polar = mockPolar(() => (up ? polarGranted() : new Response('bad gateway', { status: 502 })));
  try {
    assert.equal((await verifyPost(env, 'POLAR-KEY-1')).status, 503);
    up = true;
    assert.equal((await verifyPost(env, 'POLAR-KEY-1')).body.valid, true);
    up = false;
    const later = await verifyPost(env, 'POLAR-KEY-1', NOW + 2 * 3600); // past the hourly re-check, Polar failing
    assert.deepEqual([later.status, later.body.valid], [200, true]);
  } finally {
    polar.restore();
  }
});

test('Polar validation is cached for an hour', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await subscribe(env);
  const polar = mockPolar(() => polarGranted());
  try {
    await verifyPost(env, 'POLAR-KEY-1');
    await verifyPost(env, 'POLAR-KEY-1', NOW + 1800);
    assert.equal(polar.calls.length, 1);
    await verifyPost(env, 'POLAR-KEY-1', NOW + 3600);
    assert.equal(polar.calls.length, 2);
  } finally {
    polar.restore();
  }
});

test('a key checked before any subscription event uses its benefit mapping, for PENDING_HOURS only', async () => {
  const polar = mockPolar(() => polarGranted('cus_new', 'ben_mapped'));
  try {
    const mapped = await verifyPost(makeEnv(new MemoryKV(), { POLAR_BENEFIT_PRO: 'ben_mapped' }), 'POLAR-KEY-NEW');
    assert.deepEqual([mapped.body.valid, mapped.body.tier, mapped.body.exp], [true, 'pro', NOW + 24 * 3600]);
    const unmapped = await verifyPost(makeEnv(new MemoryKV()), 'POLAR-KEY-NEW');
    assert.equal(unmapped.body.valid, false);
    assert.match(unmapped.body.error, /no active subscription/);
  } finally {
    polar.restore();
  }
});

test('a token renews while the subscription is paid; a changed or ended one does not', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await subscribe(env);
  const polar = mockPolar(() => polarGranted());
  try {
    const first = (await verifyPost(env, 'POLAR-KEY-1')).body.token;
    const renewed = await verifyPost(env, first, NOW + 5 * DAY);
    assert.equal(renewed.body.valid, true);
    assert.equal((await checkToken(renewed.body.token)).iat, NOW + 5 * DAY);
    assert.equal(polar.calls.length, 1, 'renewing with a token does not ask Polar');
    const parts = first.split('.');
    const forged = parts[0] + '.' + Buffer.from(Buffer.from(parts[1], 'base64url').toString().replace('"pro"', '"team"')).toString('base64url') + '.' + parts[2];
    assert.equal((await verifyPost(env, forged)).body.valid, false);
    const body = JSON.stringify(polarSub('subscription.revoked', { status: 'canceled', modified_at: new Date(NOW * 1000).toISOString() }));
    await route(post('/webhooks/polar', body, await polarHeaders(body, NOW)), env, NOW);
    assert.equal((await verifyPost(env, first)).body.valid, false);
  } finally {
    polar.restore();
  }
});

test('shared fixture: the Worker re-mints its token byte for byte and accepts the Python-minted one', async () => {
  const keys = await signingKeys(makeEnv(new MemoryKV()));
  assert.ok(keys);
  assert.equal(keys.pubHex, FIXTURE.public_key_hex);
  assert.equal(await mintToken(keys, FIXTURE.payload), FIXTURE.token);
  const p = await checkToken(FIXTURE.python_token);
  assert.deepEqual(p, FIXTURE.python_payload);
  assert.deepEqual(await readToken(keys, FIXTURE.python_token), FIXTURE.python_payload);
});

test('/health reports the service and its public key; without a signing key, verify answers 503', async () => {
  const ok = (await (await route(get('/health'), makeEnv(new MemoryKV()), NOW)).json()) as any;
  assert.deepEqual([ok.ok, ok.service, ok.public_key], [true, 'drgate-license', FIXTURE.public_key_hex]);
  const bare = makeEnv(new MemoryKV(), { LICENSE_SIGNING_KEY_HEX: undefined });
  assert.equal(((await (await route(get('/health'), bare, NOW)).json()) as any).public_key, null);
  assert.equal((await verifyPost(bare, 'POLAR-KEY-1')).status, 503);
});

test('routing: unknown paths 404, wrong methods 405, a missing key 400', async () => {
  const env = makeEnv(new MemoryKV());
  assert.equal((await route(get('/nope'), env, NOW)).status, 404);
  assert.equal((await route(get('/webhooks/polar'), env, NOW)).status, 405);
  assert.equal((await route(new Request('https://licence.test/v1/license/verify', { method: 'DELETE' }), env, NOW)).status, 405);
  assert.equal((await route(get('/v1/license/verify'), env, NOW)).status, 400);
  assert.equal((await route(post('/v1/license/verify', 'not json', {}), env, NOW)).status, 400);
});
