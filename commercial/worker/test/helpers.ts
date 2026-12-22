// Test helpers: an in-memory KV, signed webhook requests and a stand-in for Polar's API.
import { readFileSync } from 'node:fs';
import type { Env, KVNamespace } from '../src/types.ts';
import { b64Decode, b64Encode, b64urlDecode, fromHex, hex, hmac, utf8 } from '../src/license.ts';

export const FIXTURE = JSON.parse(readFileSync(new URL('../../test-fixtures/license_fixture.json', import.meta.url), 'utf8'));
export const NOW = Date.UTC(2026, 11, 22, 12, 0, 0) / 1000;
export const DAY = 86400;

export const POLAR_SECRET = 'whsec_' + b64Encode(utf8('polar standard-webhooks test key, 32b'));
export const POLAR_SECRET_OLD = 'polar_whs_older_style_test_secret';
export const PAYSTACK_WHSEC = 'whsec_paystack_test_signing_secret';
export const PAYSTACK_SK = 'sk_test_paystack_secret_key';
export const ADMIN = 'admin-token-for-tests-only';

export class MemoryKV implements KVNamespace {
  data = new Map<string, string | ArrayBuffer>();
  writes = 0;
  async get(k: string): Promise<string | null>;
  async get(k: string, type: 'arrayBuffer'): Promise<ArrayBuffer | null>;
  async get(k: string, type?: 'arrayBuffer'): Promise<any> {
    if (!this.data.has(k)) return null;
    const v = this.data.get(k) as string | ArrayBuffer;
    if (type === 'arrayBuffer') return typeof v === 'string' ? new TextEncoder().encode(v).buffer : v.slice(0);
    return typeof v === 'string' ? v : new TextDecoder().decode(v);
  }
  async put(k: string, v: string | ArrayBuffer): Promise<void> {
    this.writes++;
    this.data.set(k, typeof v === 'string' ? v : v.slice(0));
  }
  async delete(k: string): Promise<void> {
    this.data.delete(k);
  }
  json(k: string): any {
    const v = this.data.get(k);
    return v == null ? null : JSON.parse(typeof v === 'string' ? v : new TextDecoder().decode(v));
  }
}

export const ADDON = JSON.parse(readFileSync(new URL('../../test-fixtures/addon_fixture.json', import.meta.url), 'utf8'));
export const ADDON_BASE = 'https://releases.test/pro';

/** Replaces fetch with a stand-in for the GitHub release that holds the published add-on. */
export function mockRelease(files: Record<string, Uint8Array | string | null>) {
  const real = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = (async (input: any) => {
    const url = typeof input === 'string' ? input : input.url;
    calls.push(url);
    const name = url.startsWith(ADDON_BASE + '/') ? url.slice(ADDON_BASE.length + 1) : null;
    const body = name ? files[name] : null;
    if (body == null) return new Response('Not Found', { status: 404 });
    return new Response(body, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = real) };
}

export const fromB64 = (s: string) => new Uint8Array(Buffer.from(s, 'base64'));

export function makeEnv(kv: MemoryKV, over: Partial<Env> = {}): Env {
  return {
    LICENSES_KV: kv,
    LICENSE_SIGNING_KEY_HEX: FIXTURE.seed_hex,
    POLAR_WEBHOOK_SECRET: POLAR_SECRET,
    POLAR_ACCESS_TOKEN: 'polar_oat_test',
    POLAR_ORGANIZATION_ID: 'org_test',
    PAYSTACK_WEBHOOK_SECRET: PAYSTACK_WHSEC,
    PAYSTACK_SECRET_KEY: PAYSTACK_SK,
    PAYSTACK_PLAN_PRO: 'PLN_pro_monthly',
    PAYSTACK_PLAN_TEAM: 'PLN_team_monthly',
    ADMIN_TOKEN: ADMIN,
    GRACE_DAYS: '7',
    ...over,
  };
}

export async function polarHeaders(body: string, ts: number, opts: { secret?: string; id?: string; legacy?: boolean } = {}) {
  const secret = opts.secret ?? POLAR_SECRET;
  const id = opts.id ?? 'msg_' + Math.abs(hashCode(body + ts));
  const key = opts.legacy ? utf8(secret) : (b64Decode(secret.slice(6)) as Uint8Array<ArrayBuffer>);
  const sig = b64Encode(await hmac('SHA-256', key, utf8(`${id}.${ts}.${body}`)));
  return { 'content-type': 'application/json', 'webhook-id': id, 'webhook-timestamp': String(ts), 'webhook-signature': `v1,${sig}` };
}

export async function paystackModern(body: string, t: number, secret = PAYSTACK_WHSEC) {
  const mac = hex(await hmac('SHA-512', utf8(secret), utf8(`${t}.${body}`)));
  return { 'content-type': 'application/json', 'paystack-signature': `t=${t},v1=whk_test01:${mac}` };
}

export async function paystackLegacy(body: string, secretKey = PAYSTACK_SK) {
  return { 'content-type': 'application/json', 'x-paystack-signature': hex(await hmac('SHA-512', utf8(secretKey), utf8(body))) };
}

function hashCode(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
  return h;
}

export function post(path: string, body: string, headers: Record<string, string>): Request {
  return new Request('https://licence.test' + path, { method: 'POST', body, headers });
}

export function get(path: string, headers: Record<string, string> = {}): Request {
  return new Request('https://licence.test' + path, { headers });
}

export function polarSub(type: string, over: Record<string, any> = {}, tier = 'pro') {
  return {
    type,
    timestamp: new Date(NOW * 1000).toISOString(),
    data: {
      id: 'sub_1',
      status: 'active',
      customer_id: 'cus_1',
      customer: { id: 'cus_1', email: 'buyer@example.com' },
      product_id: 'prod_' + tier,
      product: { id: 'prod_' + tier, name: tier, metadata: { tier }, benefits: [{ id: 'ben_' + tier, type: 'license_keys' }] },
      current_period_start: new Date((NOW - 2 * DAY) * 1000).toISOString(),
      current_period_end: new Date((NOW + 28 * DAY) * 1000).toISOString(),
      cancel_at_period_end: false,
      ends_at: null,
      created_at: new Date((NOW - 2 * DAY) * 1000).toISOString(),
      modified_at: new Date((NOW - DAY) * 1000).toISOString(),
      ...over,
    },
  };
}

export function paystackEvent(event: string, data: Record<string, any>) {
  return {
    event,
    data: {
      customer: { customer_code: 'CUS_za1', email: 'koper@example.co.za' },
      plan: { plan_code: 'PLN_team_monthly', interval: 'monthly', name: 'Team' },
      ...data,
    },
  };
}

/** Replaces fetch for Polar's validate endpoint; returns the calls made and a restore function. */
export function mockPolar(answer: (key: string) => Response | Promise<Response>) {
  const real = globalThis.fetch;
  const calls: { url: string; key: string; auth: string | null; org: string }[] = [];
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === 'string' ? input : input.url;
    if (!url.includes('/v1/license-keys/validate')) throw new Error('unexpected fetch ' + url);
    const body = JSON.parse(init?.body || '{}');
    calls.push({ url, key: body.key, auth: new Headers(init?.headers).get('authorization'), org: body.organization_id });
    return answer(body.key);
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = real) };
}

export function polarGranted(customer = 'cus_1', benefit = 'ben_pro', email = 'buyer@example.com', expires: string | null = null) {
  return new Response(
    JSON.stringify({ id: 'lk_1', organization_id: 'org_test', customer_id: customer, customer: { id: customer, email }, benefit_id: benefit, status: 'granted', expires_at: expires }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

export const notFound = () => new Response(JSON.stringify({ error: 'ResourceNotFound' }), { status: 404 });

/** Checks a dr1 token against the fixture public key and returns its payload. */
export async function checkToken(token: string, publicHex: string = FIXTURE.public_key_hex): Promise<any> {
  const [prefix, body, sig] = token.split('.');
  if (prefix !== 'dr1') throw new Error('not a dr1 token');
  const pub = await crypto.subtle.importKey('raw', fromHex(publicHex) as Uint8Array<ArrayBuffer>, { name: 'Ed25519' }, false, ['verify']);
  const ok = await crypto.subtle.verify('Ed25519', pub, b64urlDecode(sig) as Uint8Array<ArrayBuffer>, utf8(prefix + '.' + body));
  if (!ok) throw new Error('signature does not verify');
  return JSON.parse(new TextDecoder().decode(b64urlDecode(body) as Uint8Array));
}
