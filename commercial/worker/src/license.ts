// dr1 tokens and the licence check behind GET|POST /v1/license/verify.
import type { CustomerRecord, Entitlement, Env, KVNamespace, KeyRecord, PaidTier, TokenPayload } from './types.ts';

export const PREFIX = 'dr1';
export const ISSUER = 'drgate-license-v1';
export const DAY = 86400;
const HOUR = 3600;
const MAX_TOKEN_DAYS = 400;
const POLAR_RECHECK_S = 3600; // a Polar key is validated with Polar again after an hour
const RANK: Record<string, number> = { community: 0, pro: 1, team: 2 };

const enc = new TextEncoder();
const dec = new TextDecoder();

// ------------------------------------------------------------------ encoding
export function utf8(s: string): Uint8Array<ArrayBuffer> {
  return enc.encode(s) as Uint8Array<ArrayBuffer>;
}

function toBinary(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

function fromBinary(s: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function b64Encode(bytes: Uint8Array): string {
  return btoa(toBinary(bytes));
}

export function b64Decode(s: string): Uint8Array<ArrayBuffer> | null {
  try {
    return fromBinary(atob(s));
  } catch {
    return null;
  }
}

export function b64urlEncode(bytes: Uint8Array): string {
  return b64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(s: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  return b64Decode(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(s: string): Uint8Array<ArrayBuffer> | null {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function concat(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export async function sha256Hex(s: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(s))));
}

export async function hmac(hash: 'SHA-256' | 'SHA-512', key: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

/** Compares two strings in time that depends only on their length. */
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// ------------------------------------------------------------------ small helpers
export function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

export function unix(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return Math.floor(v > 1e12 ? v / 1000 : v);
  if (typeof v !== 'string' || !v) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : Math.floor(t / 1000);
}

export function setting(v: string | undefined, fallback: number): number {
  const n = Number(v);
  return v !== undefined && v !== '' && Number.isFinite(n) && n >= 0 ? n : fallback;
}

export function listHas(list: string | undefined, item: string): boolean {
  return (list || '').split(',').some((x) => x.trim() !== '' && x.trim() === item);
}

export async function getJSON<T>(kv: KVNamespace, key: string): Promise<T | null> {
  const s = await kv.get(key);
  if (s == null) return null;
  try {
    return JSON.parse(s) as T;
  } catch {
    return null;
  }
}

export function putJSON(kv: KVNamespace, key: string, value: unknown): Promise<void> {
  return kv.put(key, JSON.stringify(value));
}

// ------------------------------------------------------------------ signing
export interface SigningKeys {
  priv: CryptoKey;
  pub: CryptoKey;
  pubHex: string;
}

// PKCS#8 wrapping of a raw Ed25519 seed (RFC 8410): this prefix, then the 32-byte seed.
const PKCS8_ED25519_PREFIX = fromHex('302e020100300506032b657004220420') as Uint8Array<ArrayBuffer>;
const keyCache = new Map<string, Promise<SigningKeys>>();

async function loadKeys(seed: Uint8Array): Promise<SigningKeys> {
  const der = concat(PKCS8_ED25519_PREFIX, seed);
  const priv = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
  const jwk = (await crypto.subtle.exportKey('jwk', priv)) as JsonWebKey;
  const raw = b64urlDecode(jwk.x || '');
  if (!raw || raw.length !== 32) throw new Error('could not derive the public key');
  const pub = await crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, true, ['verify']);
  return { priv, pub, pubHex: hex(raw) };
}

/** The signing keypair, or null when LICENSE_SIGNING_KEY_HEX is not a 32-byte hex seed. */
export async function signingKeys(env: Env): Promise<SigningKeys | null> {
  const seedHex = (env.LICENSE_SIGNING_KEY_HEX || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(seedHex)) return null;
  let p = keyCache.get(seedHex);
  if (!p) {
    p = loadKeys(fromHex(seedHex) as Uint8Array);
    keyCache.set(seedHex, p);
    p.catch(() => keyCache.delete(seedHex));
  }
  return p;
}

/** dr1.<base64url(payload JSON)>.<base64url(Ed25519 signature of "dr1.<base64url(payload JSON)>")> */
export async function mintToken(keys: SigningKeys, p: TokenPayload): Promise<string> {
  const payload: TokenPayload = { sub: p.sub, email: p.email, tier: p.tier, seats: p.seats, exp: p.exp, iat: p.iat, iss: p.iss };
  if (p.lkh) payload.lkh = p.lkh;
  const head = PREFIX + '.' + b64urlEncode(utf8(JSON.stringify(payload)));
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', keys.priv, utf8(head)));
  return head + '.' + b64urlEncode(sig);
}

/** The payload of a token this server signed (expired or not), or null. */
export async function readToken(keys: SigningKeys, token: string): Promise<TokenPayload | null> {
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== PREFIX) return null;
  const body = b64urlDecode(parts[1]);
  const sig = b64urlDecode(parts[2]);
  if (!body || !sig || sig.length !== 64) return null;
  if (!(await crypto.subtle.verify('Ed25519', keys.pub, sig, utf8(parts[0] + '.' + parts[1])))) return null;
  try {
    const p = JSON.parse(dec.decode(body)) as TokenPayload;
    return p && p.iss === ISSUER ? p : null;
  } catch {
    return null;
  }
}

// ------------------------------------------------------------------ entitlement
/** How long a token outlives the period it was issued for. A free trial (and a trial whose first charge failed) ends on
 * its last day, give or take TRIAL_GRACE_HOURS; a paid plan keeps GRACE_DAYS for late renewals and failed payments. */
export function graceFor(env: Env, e: Entitlement): number {
  const trial = e.status === 'trialing' || (e.status === 'past_due' && !e.paid);
  return trial ? setting(env.TRIAL_GRACE_HOURS, 24) * HOUR : setting(env.GRACE_DAYS, 7) * DAY;
}

/** The highest plan among a customer's subscriptions that are active and not past their period plus grace. */
export function bestEntitlement(c: CustomerRecord | null, now: number, graceOf: (e: Entitlement) => number): Entitlement | null {
  let top: Entitlement | null = null;
  for (const e of Object.values(c?.subs || {})) {
    if (!e.active || (e.period_end != null && e.period_end + graceOf(e) <= now)) continue;
    const later = (e.period_end ?? Infinity) > (top?.period_end ?? Infinity);
    if (!top || RANK[e.tier] > RANK[top.tier] || (RANK[e.tier] === RANK[top.tier] && later)) top = e;
  }
  return top;
}

export function seatsFor(env: Env, tier: PaidTier, e: Entitlement | null): number {
  if (e?.seats && e.seats > 0) return Math.floor(e.seats);
  return tier === 'team' ? Math.max(1, Math.floor(setting(env.TEAM_SEATS, 5))) : 1;
}

export function polarConfigured(env: Env): boolean {
  return !!(env.POLAR_ACCESS_TOKEN && env.POLAR_ORGANIZATION_ID);
}

export async function polarBenefitTier(env: Env, benefit: string | undefined): Promise<PaidTier | undefined> {
  if (!benefit) return undefined;
  if (listHas(env.POLAR_BENEFIT_TEAM, benefit)) return 'team';
  if (listHas(env.POLAR_BENEFIT_PRO, benefit)) return 'pro';
  const t = await env.LICENSES_KV.get('ben:polar:' + benefit);
  return t === 'pro' || t === 'team' ? t : undefined;
}

type PolarValidation = { kind: 'granted'; data: Record<string, any> } | { kind: 'invalid' } | { kind: 'error' };

/** Asks Polar whether a licence key is granted (POST /v1/license-keys/validate). */
export async function polarValidate(env: Env, key: string): Promise<PolarValidation> {
  const base = (env.POLAR_API_BASE || 'https://api.polar.sh').replace(/\/+$/, '');
  try {
    const r = await fetch(base + '/v1/license-keys/validate', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + env.POLAR_ACCESS_TOKEN, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ key, organization_id: env.POLAR_ORGANIZATION_ID }),
    });
    if (r.status === 404) return { kind: 'invalid' }; // unknown, revoked, disabled or expired
    if (!r.ok) return { kind: 'error' };
    const d = (await r.json()) as Record<string, any>;
    if (d && typeof d.status === 'string' && d.status !== 'granted') return { kind: 'invalid' };
    if (!d || !str(d.customer_id)) return { kind: 'error' };
    return { kind: 'granted', data: d };
  } catch {
    return { kind: 'error' };
  }
}

export interface Issued {
  status: number;
  body: Record<string, unknown>;
}

function refused(status: number, error: string): Issued {
  return { status, body: { valid: false, tier: 'community', error } };
}

/** Exchanges a licence key, or a dr1 token this server signed, for a fresh dr1 token. */
export async function issue(env: Env, presented: string, now: number): Promise<Issued> {
  const keys = await signingKeys(env);
  if (!keys) return refused(503, 'the licence server has no signing key yet');
  const kv = env.LICENSES_KV;

  let lkh: string;
  const viaToken = presented.startsWith(PREFIX + '.');
  if (viaToken) {
    const p = await readToken(keys, presented);
    if (!p || !p.lkh) return refused(200, 'this token cannot be renewed here; activate with your licence key');
    lkh = p.lkh;
  } else {
    lkh = await sha256Hex(presented);
  }

  let rec = await getJSON<KeyRecord>(kv, 'lic:' + lkh);
  const askPolar = !viaToken && (!rec || rec.provider === 'polar') && polarConfigured(env);
  if (askPolar && (!rec || !rec.checked || now - rec.checked >= POLAR_RECHECK_S)) {
    const v = await polarValidate(env, presented);
    if (v.kind === 'granted') {
      const d = v.data;
      rec = {
        provider: 'polar',
        customer: d.customer_id,
        email: str(d.customer?.email) || rec?.email,
        benefit: str(d.benefit_id),
        key_expires: unix(d.expires_at),
        tier_hint: await polarBenefitTier(env, str(d.benefit_id)),
        checked: now,
      };
      await putJSON(kv, 'lic:' + lkh, rec);
    } else if (v.kind === 'invalid') {
      if (rec && !rec.revoked) await putJSON(kv, 'lic:' + lkh, { ...rec, revoked: true, checked: now });
      return refused(200, 'unknown licence key, or it is no longer active');
    } else if (!rec) {
      return refused(503, 'the payment provider could not be reached; try again shortly');
    } // a provider error with a cached record: carry on with the cache
  }
  if (!rec || rec.revoked) return refused(200, 'unknown licence key, or it is no longer active');

  const cust = await getJSON<CustomerRecord>(kv, `cust:${rec.provider}:${rec.customer}`);
  const e = bestEntitlement(cust, now, (x) => graceFor(env, x));
  let tier: PaidTier | undefined = e?.tier;
  let base: number | null = e ? e.period_end : null;
  let grace = e ? graceFor(env, e) : 0;
  if (!e && !cust && rec.provider === 'polar' && rec.tier_hint) {
    // Polar granted the key but no subscription event has arrived yet (it usually lands within seconds): trust the
    // key's benefit for a short while only, so a trial cannot start with a long token; drgate renews it once the event
    // is in
    if (viaToken) return refused(200, 'renew with your licence key: drgate license activate YOUR-LICENCE-KEY');
    tier = rec.tier_hint;
    base = now + setting(env.PENDING_HOURS, 24) * HOUR;
    grace = 0;
  }
  if (!tier) return refused(200, cust ? 'the subscription for this key has ended' : 'no active subscription is recorded for this key yet');
  if (rec.key_expires != null) base = base == null ? rec.key_expires : Math.min(base, rec.key_expires);
  if (base == null) base = now + setting(env.FALLBACK_DAYS, 31) * DAY;
  const exp = Math.floor(Math.min(base + grace, now + MAX_TOKEN_DAYS * DAY));
  if (exp <= now) return refused(200, 'the subscription for this key has ended');

  const token = await mintToken(keys, {
    sub: `${rec.provider}:${rec.customer}`,
    email: cust?.email || rec.email || '',
    tier,
    seats: seatsFor(env, tier, e),
    exp,
    iat: Math.floor(now),
    iss: ISSUER,
    lkh,
  });
  return { status: 200, body: { valid: true, tier, exp, token } };
}
