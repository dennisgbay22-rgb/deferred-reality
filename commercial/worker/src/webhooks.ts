// Payment webhooks: Polar (Standard Webhooks signatures) and Paystack (HMAC-SHA512 signatures).
// Handling is idempotent: a repeated event leaves the same state, and an event older than the stored state is dropped.
import type { CustomerRecord, Entitlement, Env, PaidTier, Provider } from './types.ts';
import {
  b64Decode, b64Encode, b64urlEncode, concat, getJSON, hex, hmac, listHas, putJSON, safeEqual, sha256Hex, str, unix,
  utf8,
} from './license.ts';

const TOLERANCE_S = 300;
const POLAR_ACTIVE = new Set(['active', 'trialing', 'past_due']);
const PAYSTACK_EVENTS = new Set(['subscription.create', 'charge.success', 'subscription.not_renew', 'subscription.disable']);

// ------------------------------------------------------------------ signatures
/** Polar signs `${webhook-id}.${webhook-timestamp}.${body}` with HMAC-SHA256 (Standard Webhooks). Secrets issued
 * since September 2026 are standard ("whsec_" + base64 key); older ones use the secret's own bytes as the key. Both
 * are tried: each is derived from the same secret. */
export async function polarSignatureOk(secret: string | undefined, h: Headers, raw: Uint8Array<ArrayBuffer>, now: number): Promise<boolean> {
  const id = h.get('webhook-id');
  const ts = h.get('webhook-timestamp');
  const sigs = h.get('webhook-signature');
  if (!secret || !id || !ts || !sigs || !/^\d{1,12}$/.test(ts) || Math.abs(now - Number(ts)) > TOLERANCE_S) return false;
  const signed = concat(utf8(`${id}.${ts}.`), raw);
  const keys = [utf8(secret)];
  if (secret.startsWith('whsec_')) {
    const k = b64Decode(secret.slice(6));
    if (k && k.length > 0) keys.push(k);
  }
  const offered = sigs.split(' ').filter((s) => s.startsWith('v1,')).map((s) => s.slice(3));
  for (const k of keys) {
    const mac = b64Encode(await hmac('SHA-256', k, signed));
    if (offered.some((o) => safeEqual(o, mac))) return true;
  }
  return false;
}

/** Paystack-Signature: t=<unix>,v1=<key id>:<hex HMAC-SHA512 of `${t}.${body}`> keyed with the webhook signing
 * secret; or the older x-paystack-signature: <hex HMAC-SHA512 of the body> keyed with the secret key. */
export async function paystackSignatureOk(env: Env, h: Headers, raw: Uint8Array<ArrayBuffer>, now: number): Promise<boolean> {
  const modern = h.get('paystack-signature');
  if (modern && env.PAYSTACK_WEBHOOK_SECRET) {
    const parts = modern.split(',').map((s) => s.trim());
    const t = parts.find((p) => p.startsWith('t='))?.slice(2);
    if (t && /^\d{1,12}$/.test(t) && Math.abs(now - Number(t)) <= TOLERANCE_S) {
      const mac = hex(await hmac('SHA-512', utf8(env.PAYSTACK_WEBHOOK_SECRET), concat(utf8(t + '.'), raw)));
      for (const p of parts) {
        if (!p.startsWith('v1=')) continue;
        const v = p.slice(3);
        if (safeEqual(v.slice(v.lastIndexOf(':') + 1).toLowerCase(), mac)) return true;
      }
    }
  }
  const legacy = h.get('x-paystack-signature');
  if (legacy && env.PAYSTACK_SECRET_KEY) {
    const mac = hex(await hmac('SHA-512', utf8(env.PAYSTACK_SECRET_KEY), raw));
    if (safeEqual(legacy.trim().toLowerCase(), mac)) return true;
  }
  return false;
}

// ------------------------------------------------------------------ shared
async function loadCustomer(env: Env, provider: Provider, customer: string, now: number): Promise<CustomerRecord> {
  return (await getJSON<CustomerRecord>(env.LICENSES_KV, `cust:${provider}:${customer}`)) || { provider, customer, subs: {}, updated: now };
}

/** email:<address> lists the customers that bought with it, for /v1/admin/licenses. */
async function indexEmail(env: Env, c: CustomerRecord): Promise<void> {
  if (!c.email) return;
  const k = 'email:' + c.email.trim().toLowerCase();
  const ids = (await getJSON<string[]>(env.LICENSES_KV, k)) || [];
  const id = `${c.provider}:${c.customer}`;
  if (!ids.includes(id)) await putJSON(env.LICENSES_KV, k, [...ids, id]);
}

async function saveCustomer(env: Env, c: CustomerRecord, now: number): Promise<void> {
  c.updated = now;
  await putJSON(env.LICENSES_KV, `cust:${c.provider}:${c.customer}`, c);
  await indexEmail(env, c);
}

// ------------------------------------------------------------------ Polar
function polarTier(env: Env, product: any, productId: string | undefined): PaidTier | null {
  const t = str(product?.metadata?.tier)?.toLowerCase();
  if (t === 'pro' || t === 'team') return t;
  const id = str(product?.id) || productId;
  if (id && listHas(env.POLAR_PRODUCT_TEAM, id)) return 'team';
  if (id && listHas(env.POLAR_PRODUCT_PRO, id)) return 'pro';
  return null;
}

export async function applyPolar(env: Env, type: string, d: any, now: number): Promise<string> {
  if (!type.startsWith('subscription.') || !d || typeof d !== 'object') return 'ignored';
  const customer = str(d.customer_id) || str(d.customer?.id);
  const subId = str(d.id);
  const tier = polarTier(env, d.product, str(d.product_id));
  if (!customer || !subId || !tier) return 'ignored: not a drgate plan';

  const c = await loadCustomer(env, 'polar', customer, now);
  const prev = c.subs[subId];
  const modified = unix(d.modified_at) ?? unix(d.created_at) ?? now;
  if (prev?.modified && modified < prev.modified) return 'ignored: older than the stored state';

  const status = str(d.status) || 'unknown';
  const periodEnd = unix(d.current_period_end);
  const endsAt = unix(d.ends_at);
  const earlier = (a: number | null, b: number | null) => (a == null ? b : b == null ? a : Math.min(a, b));
  let active = false;
  let until = periodEnd;
  let since: number | undefined;
  if (type === 'subscription.revoked') {
    active = false; // access ends now
  } else if (POLAR_ACTIVE.has(status)) {
    active = true;
    if (status === 'trialing') until = earlier(until, unix(d.trial_end)); // a free trial ends on its last day
    if (status === 'past_due') {
      // a renewal payment failed and Polar is retrying it: access runs from the first failure for the grace period
      // (a trial whose first charge failed was never paid, so it gets only the trial's grace: see graceFor)
      since = prev?.status === 'past_due' && prev.since != null ? prev.since : modified;
      until = earlier(until, since);
    }
    if (d.cancel_at_period_end && endsAt) until = earlier(until, endsAt);
  } else if (status === 'canceled') {
    until = endsAt ?? periodEnd; // canceled: paid up to the end of the period, then revoked
    active = until != null && until > now;
  }
  const e: Entitlement = { tier, active, status: type === 'subscription.revoked' ? 'revoked' : status, period_end: until, ref: subId, modified };
  if (typeof d.seats === 'number' && d.seats > 0) e.seats = d.seats;
  if (prev?.paid || status === 'active') e.paid = true;
  if (since != null) e.since = since;
  c.subs[subId] = e;
  c.email = str(d.customer?.email) || c.email;
  await saveCustomer(env, c, now);

  // remember which licence-key benefit belongs to which plan, for keys checked before any subscription event
  for (const b of Array.isArray(d.product?.benefits) ? d.product.benefits : []) {
    const id = str(b?.id);
    if (id && b?.type === 'license_keys' && (await env.LICENSES_KV.get('ben:polar:' + id)) !== tier) {
      await env.LICENSES_KV.put('ben:polar:' + id, tier);
    }
  }
  return active ? 'active' : 'inactive';
}

export async function polarWebhook(req: Request, env: Env, now: number): Promise<Response> {
  const raw = new Uint8Array(await req.arrayBuffer());
  if (!(await polarSignatureOk(env.POLAR_WEBHOOK_SECRET, req.headers, raw, now))) return reply(401, { error: 'invalid signature' });
  let ev: any;
  try {
    ev = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return reply(400, { error: 'body is not JSON' });
  }
  const result = await applyPolar(env, String(ev?.type || ''), ev?.data, now);
  return reply(200, { ok: true, result });
}

// ------------------------------------------------------------------ Paystack
function paystackTier(env: Env, planCode: string): PaidTier | null {
  if (listHas(env.PAYSTACK_PLAN_TEAM, planCode)) return 'team';
  if (listHas(env.PAYSTACK_PLAN_PRO, planCode)) return 'pro';
  return null;
}

/** Adds one billing interval to a unix time, by calendar for months and years. */
export function addInterval(t: number, interval: string): number {
  const fixed: Record<string, number> = { hourly: 3600, daily: 86400, weekly: 7 * 86400 };
  if (fixed[interval]) return t + fixed[interval];
  const months: Record<string, number> = { monthly: 1, quarterly: 3, biannually: 6, annually: 12 };
  const d = new Date(t * 1000);
  const day = d.getUTCDate();
  d.setUTCDate(1);
  d.setUTCMonth(d.getUTCMonth() + (months[interval] || 1));
  const last = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
  d.setUTCDate(Math.min(day, last));
  return Math.floor(d.getTime() / 1000);
}

/** Issues the customer's licence key (once): lic:<hash> points at the customer, and the key is kept on the customer
 * record so the seller can send it. */
async function ensureKey(env: Env, c: CustomerRecord): Promise<void> {
  if (c.key) return;
  const key = 'drk_' + b64urlEncode(crypto.getRandomValues(new Uint8Array(24)));
  await putJSON(env.LICENSES_KV, 'lic:' + (await sha256Hex(key)), { provider: c.provider, customer: c.customer, email: c.email });
  c.key = key;
}

export async function applyPaystack(env: Env, event: string, d: any, now: number): Promise<string> {
  if (!PAYSTACK_EVENTS.has(event) || !d || typeof d !== 'object') return 'ignored';
  const planCode = str(d.plan?.plan_code) || str(d.plan);
  const customer = str(d.customer?.customer_code);
  const tier = planCode ? paystackTier(env, planCode) : null;
  if (!planCode || !customer || !tier) return 'ignored: not a drgate plan';
  if (event === 'charge.success' && str(d.status) && d.status !== 'success') return 'ignored';

  const c = await loadCustomer(env, 'paystack', customer, now);
  const prev = c.subs[planCode];
  let e: Entitlement;
  if (event === 'subscription.create' || event === 'charge.success') {
    const at = event === 'charge.success' ? unix(d.paid_at) ?? unix(d.paidAt) ?? now : unix(d.createdAt) ?? unix(d.created_at) ?? now;
    if (prev && !prev.active && prev.modified && at < prev.modified) return 'ignored: older than the stored state';
    const paidTo = event === 'charge.success' ? addInterval(at, str(d.plan?.interval) || 'monthly') : unix(d.next_payment_date);
    e = {
      tier,
      active: true,
      status: 'active',
      period_end: paidTo == null ? prev?.period_end ?? null : Math.max(paidTo, prev?.active ? prev.period_end ?? 0 : 0),
      ref: str(d.subscription_code) || prev?.ref,
      modified: Math.max(at, prev?.modified ?? 0),
    };
  } else if (event === 'subscription.not_renew') {
    // cancelled by the customer: paid up to the period end, then subscription.disable follows
    e = { tier, active: true, status: 'non-renewing', period_end: prev?.period_end ?? unix(d.next_payment_date), ref: str(d.subscription_code) || prev?.ref, modified: now };
  } else {
    e = { tier, active: false, status: str(d.status) || 'disabled', period_end: prev?.period_end ?? null, ref: str(d.subscription_code) || prev?.ref, modified: now };
  }
  c.subs[planCode] = e;
  c.email = str(d.customer?.email) || c.email;
  if (e.active) await ensureKey(env, c);
  await saveCustomer(env, c, now);
  return e.active ? 'active' : 'inactive';
}

export async function paystackWebhook(req: Request, env: Env, now: number): Promise<Response> {
  const raw = new Uint8Array(await req.arrayBuffer());
  if (!(await paystackSignatureOk(env, req.headers, raw, now))) return reply(401, { error: 'invalid signature' });
  let ev: any;
  try {
    ev = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return reply(400, { error: 'body is not JSON' });
  }
  const result = await applyPaystack(env, String(ev?.event || ''), ev?.data, now);
  return reply(200, { ok: true, result });
}

export function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}
