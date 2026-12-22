import { test } from 'node:test';
import assert from 'node:assert/strict';
import { route } from '../src/index.ts';
import { addInterval } from '../src/webhooks.ts';
import { sha256Hex } from '../src/license.ts';
import {
  ADMIN, DAY, MemoryKV, NOW, POLAR_SECRET_OLD, get, makeEnv, mockPolar, paystackEvent, paystackLegacy, paystackModern,
  polarGranted, polarHeaders, polarSub, post,
} from './helpers.ts';

async function sendPolar(env: any, ev: object, opts: { ts?: number; legacy?: boolean; secret?: string } = {}) {
  const body = JSON.stringify(ev);
  return route(post('/webhooks/polar', body, await polarHeaders(body, opts.ts ?? NOW, opts)), env, NOW);
}

async function sendPaystack(env: any, ev: object, modern = true, at = NOW) {
  const body = JSON.stringify(ev);
  return route(post('/webhooks/paystack', body, modern ? await paystackModern(body, at) : await paystackLegacy(body)), env, at);
}

async function verifyKey(env: any, key: string, now = NOW) {
  return (await route(post('/v1/license/verify', JSON.stringify({ key }), { 'content-type': 'application/json' }), env, now)).json() as Promise<any>;
}

// ------------------------------------------------------------------ Polar
test('Polar: a validly signed subscription.created records the Pro plan', async () => {
  const kv = new MemoryKV();
  const r = await sendPolar(makeEnv(kv), polarSub('subscription.created'));
  assert.equal(r.status, 200);
  const c = kv.json('cust:polar:cus_1');
  assert.equal(c.subs.sub_1.tier, 'pro');
  assert.equal(c.subs.sub_1.active, true);
  assert.equal(c.subs.sub_1.period_end, NOW + 28 * DAY);
  assert.equal(c.email, 'buyer@example.com');
  assert.equal(kv.data.get('ben:polar:ben_pro'), 'pro');
  assert.deepEqual(kv.json('email:buyer@example.com'), ['polar:cus_1']);
});

test('Polar: an older-style secret (the secret string itself as the key) also verifies', async () => {
  const kv = new MemoryKV();
  const r = await sendPolar(makeEnv(kv, { POLAR_WEBHOOK_SECRET: POLAR_SECRET_OLD }), polarSub('subscription.created'), { legacy: true, secret: POLAR_SECRET_OLD });
  assert.equal(r.status, 200);
});

test('Polar: invalid signatures are refused with 401 and change nothing', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  const ev = polarSub('subscription.created');
  const body = JSON.stringify(ev);
  const good = await polarHeaders(body, NOW);
  const cases: [string, Request][] = [
    ['wrong secret', post('/webhooks/polar', body, await polarHeaders(body, NOW, { secret: 'whsec_' + btoa('some other secret') }))],
    ['body changed after signing', post('/webhooks/polar', body.replace('"pro"', '"team"'), good)],
    ['no signature headers', post('/webhooks/polar', body, { 'content-type': 'application/json' })],
    ['timestamp ten minutes old', post('/webhooks/polar', body, await polarHeaders(body, NOW - 600))],
    ['signature for another message id', post('/webhooks/polar', body, { ...good, 'webhook-id': 'msg_other' })],
  ];
  for (const [name, req] of cases) {
    const r = await route(req, env, NOW);
    assert.equal(r.status, 401, name);
  }
  assert.equal(kv.data.size, 0);
});

test('Polar: subscription.revoked flips the key to community', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  const polar = mockPolar(() => polarGranted());
  try {
    await sendPolar(env, polarSub('subscription.created'));
    const before = await verifyKey(env, 'POLAR-KEY-1');
    assert.equal(before.valid, true);
    assert.equal(before.tier, 'pro');
    await sendPolar(env, polarSub('subscription.revoked', { status: 'canceled', modified_at: new Date(NOW * 1000).toISOString() }));
    const after = await verifyKey(env, 'POLAR-KEY-1');
    assert.deepEqual([after.valid, after.tier], [false, 'community']);
    assert.match(after.error, /ended/);
  } finally {
    polar.restore();
  }
});

test('Polar: canceled at period end keeps the plan until the paid period (plus grace) is over', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  const polar = mockPolar(() => polarGranted());
  try {
    const endsAt = new Date((NOW + 10 * DAY) * 1000).toISOString();
    await sendPolar(env, polarSub('subscription.canceled', { cancel_at_period_end: true, ends_at: endsAt }));
    const now = await verifyKey(env, 'POLAR-KEY-1');
    assert.equal(now.valid, true);
    assert.equal(now.exp, NOW + 17 * DAY);
    const later = await verifyKey(env, 'POLAR-KEY-1', NOW + 18 * DAY);
    assert.equal(later.valid, false);
  } finally {
    polar.restore();
  }
});

test('Polar: an event older than the stored state is dropped', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await sendPolar(env, polarSub('subscription.revoked', { status: 'canceled', modified_at: new Date(NOW * 1000).toISOString() }));
  const r = await sendPolar(env, polarSub('subscription.updated', { modified_at: new Date((NOW - 3600) * 1000).toISOString() }));
  assert.equal(((await r.json()) as any).result, 'ignored: older than the stored state');
  assert.equal(kv.json('cust:polar:cus_1').subs.sub_1.active, false);
});

test('Polar: products without a drgate tier are ignored', async () => {
  const kv = new MemoryKV();
  const ev = polarSub('subscription.created');
  ev.data.product = { id: 'prod_other', name: 'Something else', metadata: {}, benefits: [] } as any;
  ev.data.product_id = 'prod_other';
  const r = await sendPolar(makeEnv(kv), ev);
  assert.equal(r.status, 200);
  assert.equal(((await r.json()) as any).result, 'ignored: not a drgate plan');
  assert.equal(kv.data.size, 0);
});

// ------------------------------------------------------------------ Paystack
test('Paystack: Paystack-Signature and the older x-paystack-signature both verify', async () => {
  for (const modern of [true, false]) {
    const kv = new MemoryKV();
    const r = await sendPaystack(makeEnv(kv), paystackEvent('subscription.create', { subscription_code: 'SUB_1', status: 'active', next_payment_date: new Date((NOW + 30 * DAY) * 1000).toISOString() }), modern);
    assert.equal(r.status, 200, modern ? 'modern' : 'legacy');
    assert.equal(kv.json('cust:paystack:CUS_za1').subs.PLN_team_monthly.tier, 'team');
  }
});

test('Paystack: invalid signatures are refused with 401 and change nothing', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  const body = JSON.stringify(paystackEvent('subscription.create', { subscription_code: 'SUB_1' }));
  const cases: [string, Record<string, string>][] = [
    ['wrong signing secret', await paystackModern(body, NOW, 'whsec_not_the_secret')],
    ['wrong secret key', await paystackLegacy(body, 'sk_test_not_the_key')],
    ['stale timestamp', await paystackModern(body, NOW - 900)],
    ['no signature', { 'content-type': 'application/json' }],
  ];
  for (const [name, headers] of cases) {
    const r = await route(post('/webhooks/paystack', body, headers), env, NOW);
    assert.equal(r.status, 401, name);
  }
  const tampered = await route(post('/webhooks/paystack', body.replace('PLN_team', 'PLN_pro_'), await paystackModern(body, NOW)), env, NOW);
  assert.equal(tampered.status, 401, 'body changed after signing');
  assert.equal(kv.data.size, 0);
});

test('Paystack: subscription.create issues a licence key that the seller can look up and the buyer can activate', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await sendPaystack(env, paystackEvent('subscription.create', { subscription_code: 'SUB_1', status: 'active', next_payment_date: new Date((NOW + 30 * DAY) * 1000).toISOString() }));
  const denied = await route(get('/v1/admin/licenses?email=koper@example.co.za', { authorization: 'Bearer wrong' }), env, NOW);
  assert.equal(denied.status, 401);
  const r = await route(get('/v1/admin/licenses?email=KOPER@example.co.za', { authorization: 'Bearer ' + ADMIN }), env, NOW);
  const body = (await r.json()) as any;
  const key = body.customers[0].licence_key;
  assert.match(key, /^drk_[A-Za-z0-9_-]{32}$/);
  assert.equal(kv.json('lic:' + (await sha256Hex(key))).customer, 'CUS_za1');
  const v = await verifyKey(env, key);
  assert.deepEqual([v.valid, v.tier], [true, 'team']);
  assert.equal(v.exp, NOW + 37 * DAY);
});

test('Paystack: charge.success extends the paid period by the plan interval', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await sendPaystack(env, paystackEvent('subscription.create', { subscription_code: 'SUB_1', next_payment_date: new Date((NOW + 1 * DAY) * 1000).toISOString() }));
  await sendPaystack(env, paystackEvent('charge.success', { status: 'success', reference: 'r1', paid_at: new Date((NOW + DAY) * 1000).toISOString() }));
  assert.equal(kv.json('cust:paystack:CUS_za1').subs.PLN_team_monthly.period_end, addInterval(NOW + DAY, 'monthly'));
});

test('Paystack: not_renew keeps the plan to the period end; subscription.disable drops it to community', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await sendPaystack(env, paystackEvent('subscription.create', { subscription_code: 'SUB_1', next_payment_date: new Date((NOW + 20 * DAY) * 1000).toISOString() }));
  const key = kv.json('cust:paystack:CUS_za1').key;
  await sendPaystack(env, paystackEvent('subscription.not_renew', { subscription_code: 'SUB_1', status: 'non-renewing', next_payment_date: null }));
  const kept = await verifyKey(env, key);
  assert.deepEqual([kept.valid, kept.exp], [true, NOW + 27 * DAY]);
  await sendPaystack(env, paystackEvent('subscription.disable', { subscription_code: 'SUB_1', status: 'complete' }));
  const gone = await verifyKey(env, key);
  assert.deepEqual([gone.valid, gone.tier], [false, 'community']);
});

test('Paystack: a late charge from before a disable does not bring the plan back', async () => {
  const kv = new MemoryKV();
  const env = makeEnv(kv);
  await sendPaystack(env, paystackEvent('subscription.create', { subscription_code: 'SUB_1', next_payment_date: new Date((NOW + 20 * DAY) * 1000).toISOString() }));
  await sendPaystack(env, paystackEvent('subscription.disable', { subscription_code: 'SUB_1', status: 'cancelled' }));
  const r = await sendPaystack(env, paystackEvent('charge.success', { status: 'success', paid_at: new Date((NOW - DAY) * 1000).toISOString() }));
  assert.equal(((await r.json()) as any).result, 'ignored: older than the stored state');
  assert.equal(kv.json('cust:paystack:CUS_za1').subs.PLN_team_monthly.active, false);
});

test('addInterval follows the calendar', () => {
  const jan31 = Date.UTC(2027, 0, 31) / 1000;
  assert.equal(addInterval(jan31, 'monthly'), Date.UTC(2027, 1, 28) / 1000);
  assert.equal(addInterval(jan31, 'annually'), Date.UTC(2028, 0, 31) / 1000);
  assert.equal(addInterval(jan31, 'weekly'), jan31 + 7 * DAY);
});
