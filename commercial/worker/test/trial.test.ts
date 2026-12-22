// Free trials (Polar): a trial ends on its last day, a converted trial renews like any paid plan, and a failed payment
// keeps access only for a grace period from the first failure: the paid grace for a customer who has paid before, the
// trial's grace for a trial whose first charge failed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { route } from '../src/index.ts';
import { DAY, MemoryKV, NOW, checkToken, makeEnv, mockPolar, polarGranted, polarHeaders, polarSub, post } from './helpers.ts';

const HOUR = 3600;
const iso = (t: number) => new Date(t * 1000).toISOString();
const TRIAL_END = NOW + 7 * DAY;

async function send(env: any, ev: any, now = NOW) {
  const body = JSON.stringify(ev);
  const r = await route(post('/webhooks/polar', body, await polarHeaders(body, now)), env, now);
  assert.equal(r.status, 200, await r.text());
}

async function verify(env: any, key: string, now = NOW) {
  const r = await route(post('/v1/license/verify', JSON.stringify({ key }), { 'content-type': 'application/json' }), env, now);
  return (await r.json()) as any;
}

const trialing = (over: Record<string, any> = {}) => polarSub('subscription.created', {
  status: 'trialing', current_period_start: iso(NOW), current_period_end: iso(TRIAL_END), trial_start: iso(NOW),
  trial_end: iso(TRIAL_END), created_at: iso(NOW), modified_at: iso(NOW), ...over,
});

async function trialToken(env: any) {
  await send(env, trialing());
  const polar = mockPolar(() => polarGranted());
  try {
    return await verify(env, 'POLAR-KEY-1');
  } finally {
    polar.restore();
  }
}

test('a 7-day trial: the token runs to the end of the trial plus TRIAL_GRACE_HOURS, not the paid grace', async () => {
  const env = makeEnv(new MemoryKV());
  const first = await trialToken(env);
  assert.deepEqual([first.valid, first.tier, first.exp], [true, 'pro', TRIAL_END + 24 * HOUR]);
  assert.equal((await checkToken(first.token)).exp, TRIAL_END + 24 * HOUR);
  const renewed = await verify(env, first.token, NOW + 6 * DAY);
  assert.equal(renewed.exp, TRIAL_END + 24 * HOUR, 'renewing during the trial does not stretch it');
  const after = await verify(env, first.token, TRIAL_END + 25 * HOUR);
  assert.equal(after.valid, false);
  assert.match(after.error, /ended/);
});

test('TRIAL_GRACE_HOURS is a setting, and a trial cancelled during the trial still ends with it', async () => {
  const env = makeEnv(new MemoryKV(), { TRIAL_GRACE_HOURS: '0' });
  await send(env, trialing({ cancel_at_period_end: true, ends_at: iso(TRIAL_END) }));
  const polar = mockPolar(() => polarGranted());
  try {
    const r = await verify(env, 'POLAR-KEY-1');
    assert.deepEqual([r.valid, r.exp], [true, TRIAL_END]);
  } finally {
    polar.restore();
  }
});

test('a trial that converts renews like a paid plan', async () => {
  const env = makeEnv(new MemoryKV());
  const first = await trialToken(env);
  await send(env, polarSub('subscription.updated', {
    status: 'active', current_period_start: iso(TRIAL_END), current_period_end: iso(TRIAL_END + 30 * DAY),
    trial_start: iso(NOW), trial_end: iso(TRIAL_END), created_at: iso(NOW), modified_at: iso(TRIAL_END),
  }), TRIAL_END + 60);
  const r = await verify(env, first.token, TRIAL_END + 2 * HOUR);
  assert.deepEqual([r.valid, r.exp], [true, TRIAL_END + 37 * DAY]);
});

test('a failed first charge after a trial gets only the trial grace, counted from the first failure', async () => {
  const env = makeEnv(new MemoryKV());
  const first = await trialToken(env);
  const pastDue = (at: number) => polarSub('subscription.updated', {
    status: 'past_due', current_period_start: iso(TRIAL_END), current_period_end: iso(TRIAL_END + 30 * DAY),
    trial_start: iso(NOW), trial_end: iso(TRIAL_END), created_at: iso(NOW), modified_at: iso(at),
  });
  await send(env, pastDue(TRIAL_END), TRIAL_END);
  const r = await verify(env, first.token, TRIAL_END + HOUR);
  assert.deepEqual([r.valid, r.exp], [true, TRIAL_END + 24 * HOUR]);
  await send(env, pastDue(TRIAL_END + 3 * DAY), TRIAL_END + 3 * DAY); // a retry fails too: the clock does not restart
  const later = await verify(env, first.token, TRIAL_END + 3 * DAY + HOUR);
  assert.equal(later.valid, false);
});

test("a paying customer's failed renewal keeps the plan for GRACE_DAYS from the first failure", async () => {
  const env = makeEnv(new MemoryKV());
  await send(env, polarSub('subscription.created'));
  const polar = mockPolar(() => polarGranted());
  let token: string;
  try {
    token = (await verify(env, 'POLAR-KEY-1')).token;
  } finally {
    polar.restore();
  }
  const failed = NOW + 28 * DAY;
  await send(env, polarSub('subscription.updated', {
    status: 'past_due', current_period_start: iso(failed), current_period_end: iso(failed + 30 * DAY), modified_at: iso(failed),
  }), failed);
  const r = await verify(env, token, failed + HOUR);
  assert.deepEqual([r.valid, r.exp], [true, failed + 7 * DAY]);
});

test('trial_ended (a card-less trial that ended unpaid) is not a plan', async () => {
  const env = makeEnv(new MemoryKV());
  const first = await trialToken(env);
  await send(env, polarSub('subscription.updated', {
    status: 'trial_ended', current_period_end: iso(TRIAL_END), trial_end: iso(TRIAL_END), created_at: iso(NOW), modified_at: iso(TRIAL_END),
  }), TRIAL_END);
  const r = await verify(env, first.token, TRIAL_END + HOUR);
  assert.equal(r.valid, false);
});
