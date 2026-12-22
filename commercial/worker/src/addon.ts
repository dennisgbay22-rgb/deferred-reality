// The Pro add-on: the paid parts of drgate, kept out of the public code. Each build is published encrypted
// (drgate-pro.json and drgate-pro.enc at ADDON_BASE_URL, the repository's addon branch); only this server holds the key that opens
// it, and it hands the archive only to holders of a valid Pro or Team licence, with a manifest signed by the licence
// key so drgate can check what it installs.
//
// drgate-pro.enc = "DRPRO1" | ephemeral X25519 public key (32) | nonce (12) | AES-256-GCM(archive), with the key
// HKDF-SHA256(X25519(add-on key, ephemeral key), salt = ephemeral || add-on public key, info = "drgate-pro add-on v1")
// and "DRPRO1" | ephemeral as associated data.
import type { AddonManifest, Env, TokenPayload } from './types.ts';
import {
  b64urlDecode, b64urlEncode, concat, fromHex, hex, readToken, signingKeys, utf8, type SigningKeys,
} from './license.ts';
import { reply } from './webhooks.ts';

const MAGIC = utf8('DRPRO1');
const INFO = utf8('drgate-pro add-on v1');
const X25519_PKCS8_PREFIX = fromHex('302e020100300506032b656e04220420') as Uint8Array<ArrayBuffer>;
const MANIFEST_TTL_S = 300;
const MAX_ADDON_BYTES = 20 * 1024 * 1024;

export async function sha256Bytes(b: Uint8Array<ArrayBuffer>): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', b)));
}

interface AddonKey {
  priv: CryptoKey;
  pub: Uint8Array<ArrayBuffer>;
}
const addonKeyCache = new Map<string, Promise<AddonKey>>();

/** The add-on key from ADDON_PRIVATE_KEY_HEX, or null when it is not set. */
export async function addonKey(env: Env): Promise<AddonKey | null> {
  const k = (env.ADDON_PRIVATE_KEY_HEX || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(k)) return null;
  let p = addonKeyCache.get(k);
  if (!p) {
    p = (async () => {
      const priv = await crypto.subtle.importKey('pkcs8', concat(X25519_PKCS8_PREFIX, fromHex(k) as Uint8Array), { name: 'X25519' }, true, ['deriveBits']);
      const jwk = (await crypto.subtle.exportKey('jwk', priv)) as JsonWebKey;
      const pub = b64urlDecode(jwk.x || '');
      if (!pub || pub.length !== 32) throw new Error('could not derive the add-on public key');
      return { priv, pub };
    })();
    addonKeyCache.set(k, p);
    p.catch(() => addonKeyCache.delete(k));
  }
  return p;
}

/** Opens a drgate-pro.enc blob, or returns null if it is not one or was not encrypted to this key. */
export async function decryptAddon(key: AddonKey, blob: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer> | null> {
  if (blob.length < MAGIC.length + 32 + 12 + 16) return null;
  for (let i = 0; i < MAGIC.length; i++) if (blob[i] !== MAGIC[i]) return null;
  const eph = blob.slice(MAGIC.length, MAGIC.length + 32);
  const nonce = blob.slice(MAGIC.length + 32, MAGIC.length + 44);
  const body = blob.slice(MAGIC.length + 44);
  try {
    const ephKey = await crypto.subtle.importKey('raw', eph, { name: 'X25519' }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: ephKey }, key.priv, 256));
    const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: concat(eph, key.pub), info: INFO }, hk, 256);
    const aes = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: concat(MAGIC, eph) }, aes, body));
  } catch {
    return null;
  }
}

function validManifest(m: any): m is AddonManifest {
  return !!m && m.name === 'drgate-pro' && typeof m.version === 'string' && /^[0-9a-f]{64}$/.test(m.sha256 || '') &&
    Number.isInteger(m.size) && m.size > 0 && m.size <= MAX_ADDON_BYTES && m.files && typeof m.files === 'object' &&
    Object.entries(m.files).every(([p, h]) => typeof p === 'string' && typeof h === 'string' && /^[0-9a-f]{64}$/.test(h));
}

let manifestCache: { base: string; at: number; bytes: Uint8Array<ArrayBuffer>; m: AddonManifest } | null = null;

export function clearAddonCache(): void {
  manifestCache = null;
}

async function fetchBytes(url: string): Promise<Uint8Array<ArrayBuffer> | null> {
  try {
    const r = await fetch(url, { headers: { 'User-Agent': 'drgate-license-server', Accept: 'application/octet-stream' } });
    if (!r.ok) return null;
    const b = new Uint8Array(await r.arrayBuffer());
    return b.length > MAX_ADDON_BYTES * 2 ? null : b;
  } catch {
    return null;
  }
}

/** The published manifest, cached for a few minutes. */
export async function publishedManifest(env: Env, now: number): Promise<{ bytes: Uint8Array<ArrayBuffer>; m: AddonManifest } | null> {
  const base = (env.ADDON_BASE_URL || '').replace(/\/+$/, '');
  if (!base) return null;
  if (manifestCache && manifestCache.base === base && now - manifestCache.at < MANIFEST_TTL_S) return manifestCache;
  const bytes = await fetchBytes(base + '/drgate-pro.json');
  if (!bytes) return null;
  let m: unknown;
  try {
    m = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
  if (!validManifest(m)) return null;
  manifestCache = { base, at: now, bytes, m };
  return manifestCache;
}

/** The decrypted archive for a manifest, from KV, or fetched, opened and checked against the manifest. */
export async function addonArchive(env: Env, m: AddonManifest): Promise<Uint8Array<ArrayBuffer> | null> {
  const cacheKey = 'addon:' + m.sha256;
  const cached = await env.LICENSES_KV.get(cacheKey, 'arrayBuffer');
  if (cached) {
    const b = new Uint8Array(cached);
    if (b.length === m.size && (await sha256Bytes(b)) === m.sha256) return b;
  }
  const key = await addonKey(env);
  const base = (env.ADDON_BASE_URL || '').replace(/\/+$/, '');
  if (!key || !base) return null;
  const blob = await fetchBytes(base + '/drgate-pro.enc');
  if (!blob) return null;
  const archive = await decryptAddon(key, blob);
  if (!archive || archive.length !== m.size || (await sha256Bytes(archive)) !== m.sha256) return null;
  await env.LICENSES_KV.put(cacheKey, archive.buffer);
  return archive;
}

/** The licence a request carries in "Authorization: Bearer dr1...", if it is valid now and covers the add-on. */
async function licensed(req: Request, env: Env, now: number): Promise<{ keys: SigningKeys; p: TokenPayload } | Response> {
  const keys = await signingKeys(env);
  if (!keys) return reply(503, { error: 'the licence server has no signing key yet' });
  const m = /^Bearer\s+(dr1\.[A-Za-z0-9_.-]+)$/.exec(req.headers.get('authorization') || '');
  if (!m) return reply(401, { error: 'send your licence: Authorization: Bearer dr1...' });
  const p = await readToken(keys, m[1]);
  if (!p) return reply(401, { error: 'not a licence this server signed' });
  if (p.tier !== 'pro' && p.tier !== 'team') return reply(403, { error: 'the add-on comes with a Pro or Team licence' });
  if (!(typeof p.exp === 'number' && p.exp > now)) return reply(403, { error: 'this licence has expired; renew it: drgate license refresh' });
  return { keys, p };
}

async function signedManifest(keys: SigningKeys, bytes: Uint8Array<ArrayBuffer>): Promise<{ manifest_b64: string; signature: string }> {
  const manifest_b64 = b64urlEncode(bytes);
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', keys.priv, utf8('drpro1.' + manifest_b64)));
  return { manifest_b64, signature: b64urlEncode(sig) };
}

/** GET /v1/pro/manifest: the latest build's manifest, signed. */
export async function addonManifestRoute(req: Request, env: Env, now: number): Promise<Response> {
  const lic = await licensed(req, env, now);
  if (lic instanceof Response) return lic;
  const pub = await publishedManifest(env, now);
  if (!pub) return reply(404, { error: 'no add-on is published yet' });
  return reply(200, { manifest: pub.m, ...(await signedManifest(lic.keys, pub.bytes)) });
}

/** GET /v1/pro/download: the latest build's archive, with its signed manifest in X-Drpro-Manifest and X-Drpro-Signature. */
export async function addonDownloadRoute(req: Request, env: Env, now: number): Promise<Response> {
  const lic = await licensed(req, env, now);
  if (lic instanceof Response) return lic;
  const pub = await publishedManifest(env, now);
  if (!pub) return reply(404, { error: 'no add-on is published yet' });
  const archive = await addonArchive(env, pub.m);
  if (!archive) return reply(503, { error: 'the add-on could not be prepared; try again shortly' });
  const s = await signedManifest(lic.keys, pub.bytes);
  return new Response(archive, {
    status: 200,
    headers: { 'Content-Type': 'application/gzip', 'Cache-Control': 'no-store', 'X-Drpro-Manifest': s.manifest_b64, 'X-Drpro-Signature': s.signature },
  });
}
