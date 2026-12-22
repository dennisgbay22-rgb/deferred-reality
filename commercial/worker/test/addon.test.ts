import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { route } from '../src/index.ts';
import { clearAddonCache } from '../src/addon.ts';
import { b64urlDecode, fromHex, utf8 } from '../src/license.ts';
import { ADDON, ADDON_BASE, DAY, FIXTURE, MemoryKV, NOW, fromB64, get, makeEnv, mockRelease } from './helpers.ts';
import { mintToken, signingKeys } from '../src/license.ts';

beforeEach(() => clearAddonCache());

const env = (kv: MemoryKV, over: Record<string, string | undefined> = {}) =>
  makeEnv(kv, { ADDON_PRIVATE_KEY_HEX: ADDON.x25519_private_hex, ADDON_BASE_URL: ADDON_BASE, ...over });

async function licence(tier: 'pro' | 'team', exp = NOW + 30 * DAY): Promise<string> {
  const keys = (await signingKeys(makeEnv(new MemoryKV())))!;
  return mintToken(keys, { sub: 'polar:cus_1', email: 'buyer@example.com', tier, seats: 1, exp, iat: NOW, iss: 'drgate-license-v1' });
}

const release = (enc = ADDON.enc_b64) => ({ 'drgate-pro.json': ADDON.manifest_json, 'drgate-pro.enc': fromB64(enc) });

async function checkSignature(manifest_b64: string, signature: string) {
  const pub = await crypto.subtle.importKey('raw', fromHex(FIXTURE.public_key_hex) as Uint8Array<ArrayBuffer>, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify('Ed25519', pub, b64urlDecode(signature) as Uint8Array<ArrayBuffer>, utf8('drpro1.' + manifest_b64));
}

test('the add-on is refused without a valid Pro or Team licence', async () => {
  const rel = mockRelease(release());
  try {
    const e = env(new MemoryKV());
    assert.equal((await route(get('/v1/pro/manifest'), e, NOW)).status, 401);
    assert.equal((await route(get('/v1/pro/download', { authorization: 'Bearer dr1.not.a-licence' }), e, NOW)).status, 401);
    const expired = await licence('pro', NOW - 1);
    const r = await route(get('/v1/pro/download', { authorization: 'Bearer ' + expired }), e, NOW);
    assert.equal(r.status, 403);
    assert.match(((await r.json()) as any).error, /expired/);
    assert.equal(rel.calls.length, 0, 'nothing is fetched for a refused request');
  } finally {
    rel.restore();
  }
});

test('the manifest comes signed by the licence key', async () => {
  const rel = mockRelease(release());
  try {
    const r = await route(get('/v1/pro/manifest', { authorization: 'Bearer ' + (await licence('team')) }), env(new MemoryKV()), NOW);
    assert.equal(r.status, 200);
    const body = (await r.json()) as any;
    assert.deepEqual(body.manifest, JSON.parse(ADDON.manifest_json));
    assert.ok(await checkSignature(body.manifest_b64, body.signature));
    assert.equal(new TextDecoder().decode(b64urlDecode(body.manifest_b64) as Uint8Array), ADDON.manifest_json);
  } finally {
    rel.restore();
  }
});

test('the download opens what build_addon.py sealed, checks it and caches it', async () => {
  const rel = mockRelease(release());
  const kv = new MemoryKV();
  try {
    const auth = { authorization: 'Bearer ' + (await licence('pro')) };
    const r = await route(get('/v1/pro/download', auth), env(kv), NOW);
    assert.equal(r.status, 200);
    const bytes = new Uint8Array(await r.arrayBuffer());
    assert.deepEqual(bytes, fromB64(ADDON.archive_b64));
    const m = JSON.parse(ADDON.manifest_json);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), m.sha256);
    assert.ok(await checkSignature(r.headers.get('x-drpro-manifest')!, r.headers.get('x-drpro-signature')!));
    assert.ok(kv.data.has('addon:' + m.sha256));
    const again = await route(get('/v1/pro/download', auth), env(kv), NOW + 60);
    assert.equal(again.status, 200);
    assert.equal(rel.calls.filter((u) => u.endsWith('.enc')).length, 1, 'the second download is served from KV');
    assert.equal(rel.calls.filter((u) => u.endsWith('.json')).length, 1, 'the manifest is cached for a few minutes');
  } finally {
    rel.restore();
  }
});

test('a build sealed to another key, or not matching its manifest, is not served', async () => {
  const auth = { authorization: 'Bearer ' + (await licence('pro')) };
  let rel = mockRelease(release(ADDON.enc_other_b64));
  try {
    const r = await route(get('/v1/pro/download', auth), env(new MemoryKV()), NOW);
    assert.equal(r.status, 503);
  } finally {
    rel.restore();
  }
  clearAddonCache();
  const m = JSON.parse(ADDON.manifest_json);
  rel = mockRelease({ 'drgate-pro.json': JSON.stringify({ ...m, sha256: '0'.repeat(64) }), 'drgate-pro.enc': fromB64(ADDON.enc_b64) });
  try {
    assert.equal((await route(get('/v1/pro/download', auth), env(new MemoryKV()), NOW)).status, 503);
  } finally {
    rel.restore();
  }
});

test('nothing published yet: 404; /health shows the add-on public key', async () => {
  const auth = { authorization: 'Bearer ' + (await licence('pro')) };
  const rel = mockRelease({});
  try {
    const r = await route(get('/v1/pro/manifest', auth), env(new MemoryKV()), NOW);
    assert.equal(r.status, 404);
    assert.match(((await r.json()) as any).error, /no add-on is published yet/);
    const h = (await (await route(get('/health'), env(new MemoryKV()), NOW)).json()) as any;
    assert.equal(h.addon_public_key, ADDON.x25519_public_hex);
  } finally {
    rel.restore();
  }
});
