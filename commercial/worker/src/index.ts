// drgate licence server: a Cloudflare Worker (free plan) with Workers KV.
//
//   POST /webhooks/polar        Polar subscription events (Standard Webhooks signature)
//   POST /webhooks/paystack     Paystack subscription and charge events (HMAC-SHA512 signature)
//   GET|POST /v1/license/verify a licence key (or a dr1 token to renew) -> {valid, tier, exp, token}
//   GET  /v1/admin/licenses     ?email= : the licences bought with an address (Authorization: Bearer ADMIN_TOKEN)
//   GET  /v1/pro/manifest       the Pro add-on's signed manifest (Authorization: Bearer <a Pro or Team licence>)
//   GET  /v1/pro/download       the Pro add-on itself, with its signed manifest in headers (same authorization)
//   GET  /health                {ok, service, public_key, addon_public_key}
import type { CustomerRecord, Env, ExecutionContext } from './types.ts';
import { getJSON, hex, issue, safeEqual, signingKeys } from './license.ts';
import { paystackWebhook, polarWebhook, reply } from './webhooks.ts';
import { addonDownloadRoute, addonKey, addonManifestRoute } from './addon.ts';

const MAX_BODY = 1 << 20;

function notAllowed(allow: string): Response {
  const r = reply(405, { error: 'method not allowed' });
  r.headers.set('Allow', allow);
  return r;
}

async function health(env: Env): Promise<Response> {
  const keys = await signingKeys(env).catch(() => null);
  const ak = await addonKey(env).catch(() => null);
  return reply(200, {
    ok: true,
    service: 'drgate-license',
    public_key: keys ? keys.pubHex : null,
    addon_public_key: ak ? hex(ak.pub) : null,
    polar: !!env.POLAR_WEBHOOK_SECRET,
    paystack: !!(env.PAYSTACK_WEBHOOK_SECRET || env.PAYSTACK_SECRET_KEY),
  });
}

async function verify(req: Request, env: Env, url: URL, now: number): Promise<Response> {
  let key: string | null = null;
  if (req.method === 'GET') {
    key = url.searchParams.get('key');
  } else {
    const body = (await req.json().catch(() => null)) as { key?: unknown } | null;
    key = typeof body?.key === 'string' ? body.key : null;
  }
  key = (key || '').trim();
  if (!key || key.length > 4096) return reply(400, { valid: false, tier: 'community', error: 'pass a licence key: {"key": "..."} or ?key=' });
  const r = await issue(env, key, now);
  return reply(r.status, r.body);
}

async function adminLicenses(req: Request, env: Env, url: URL, now: number): Promise<Response> {
  const auth = req.headers.get('authorization') || '';
  if (!env.ADMIN_TOKEN || env.ADMIN_TOKEN.length < 16 || !safeEqual(auth, 'Bearer ' + env.ADMIN_TOKEN)) {
    return reply(401, { error: 'unauthorized' });
  }
  const email = (url.searchParams.get('email') || '').trim().toLowerCase();
  if (!email) return reply(400, { error: 'pass ?email=' });
  const ids = (await getJSON<string[]>(env.LICENSES_KV, 'email:' + email)) || [];
  const customers = [];
  for (const id of ids) {
    const c = await getJSON<CustomerRecord>(env.LICENSES_KV, 'cust:' + id);
    if (!c) continue;
    customers.push({
      provider: c.provider,
      customer: c.customer,
      licence_key: c.key || (c.provider === 'polar' ? 'sent by Polar' : null),
      subscriptions: Object.values(c.subs).map((e) => ({
        tier: e.tier,
        active: e.active && (e.period_end == null || e.period_end > now),
        status: e.status,
        paid_until: e.period_end == null ? null : new Date(e.period_end * 1000).toISOString(),
      })),
    });
  }
  return reply(200, { email, customers });
}

export async function route(req: Request, env: Env, now: number): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  try {
    if (Number(req.headers.get('content-length') || 0) > MAX_BODY) return reply(413, { error: 'body too large' });
    switch (path) {
      case '/health':
        return req.method === 'GET' || req.method === 'HEAD' ? await health(env) : notAllowed('GET');
      case '/webhooks/polar':
        return req.method === 'POST' ? await polarWebhook(req, env, now) : notAllowed('POST');
      case '/webhooks/paystack':
        return req.method === 'POST' ? await paystackWebhook(req, env, now) : notAllowed('POST');
      case '/v1/license/verify':
        return req.method === 'GET' || req.method === 'POST' ? await verify(req, env, url, now) : notAllowed('GET, POST');
      case '/v1/admin/licenses':
        return req.method === 'GET' ? await adminLicenses(req, env, url, now) : notAllowed('GET');
      case '/v1/pro/manifest':
        return req.method === 'GET' ? await addonManifestRoute(req, env, now) : notAllowed('GET');
      case '/v1/pro/download':
        return req.method === 'GET' ? await addonDownloadRoute(req, env, now) : notAllowed('GET');
      default:
        return reply(404, { error: 'not found' });
    }
  } catch {
    return reply(500, { error: 'internal error' });
  }
}

export default {
  fetch(req: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    return route(req, env, Math.floor(Date.now() / 1000));
  },
};
