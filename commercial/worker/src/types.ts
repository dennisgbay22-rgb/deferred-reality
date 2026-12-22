// Types for the licence server. The few Workers types it needs are declared here, so it builds without
// @cloudflare/workers-types.

export interface KVNamespace {
  get(key: string): Promise<string | null>;
  get(key: string, type: 'arrayBuffer'): Promise<ArrayBuffer | null>;
  put(key: string, value: string | ArrayBuffer, options?: { expirationTtl?: number }): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}

export interface Env {
  LICENSES_KV: KVNamespace;

  // Secrets: set with `npx wrangler secret put NAME`, never written in wrangler.toml or the repository.
  LICENSE_SIGNING_KEY_HEX?: string; // Ed25519 seed (32 bytes, hex) that signs dr1 tokens
  POLAR_WEBHOOK_SECRET?: string; // the endpoint secret Polar shows when the webhook is created
  POLAR_ACCESS_TOKEN?: string; // Polar organization access token with the license_keys:write scope
  PAYSTACK_WEBHOOK_SECRET?: string; // Paystack webhook signing secret (whsec_...), for the Paystack-Signature header
  PAYSTACK_SECRET_KEY?: string; // Paystack secret key (sk_...), for the older x-paystack-signature header
  ADMIN_TOKEN?: string; // bearer token for /v1/admin/licenses
  ADDON_PRIVATE_KEY_HEX?: string; // X25519 key (32 bytes, hex) that decrypts the published Pro add-on

  // Settings: [vars] in wrangler.toml.
  POLAR_API_BASE?: string; // https://api.polar.sh, or https://sandbox-api.polar.sh while testing
  POLAR_ORGANIZATION_ID?: string;
  POLAR_PRODUCT_PRO?: string; // product ids, comma separated (used when a product has no metadata tier)
  POLAR_PRODUCT_TEAM?: string;
  POLAR_BENEFIT_PRO?: string; // licence-key benefit ids, comma separated
  POLAR_BENEFIT_TEAM?: string;
  PAYSTACK_PLAN_PRO?: string; // plan codes (PLN_...), comma separated
  PAYSTACK_PLAN_TEAM?: string;
  GRACE_DAYS?: string; // a token stays valid this long after the paid period ends (default 7)
  TRIAL_GRACE_HOURS?: string; // ... and this long after a free trial ends (default 24)
  PENDING_HOURS?: string; // token life for a Polar key whose first subscription event has not arrived yet (default 24)
  FALLBACK_DAYS?: string; // token life when no period end is known yet (default 31)
  TEAM_SEATS?: string; // seats written in Team tokens (default 5)
  ADDON_BASE_URL?: string; // where drgate-pro.json and drgate-pro.enc are published (the repository's addon branch)
}

export type PaidTier = 'pro' | 'team';
export type Tier = 'community' | PaidTier;
export type Provider = 'polar' | 'paystack';

/** One paid subscription. Polar subscriptions are keyed by subscription id, Paystack ones by plan code. */
export interface Entitlement {
  tier: PaidTier;
  active: boolean; // false once revoked or disabled
  status: string; // the provider's status
  period_end: number | null; // unix seconds: paid up to here (null: not known yet)
  seats?: number;
  ref?: string; // the provider's subscription id or code
  modified?: number; // unix seconds of the newest event applied, so an older event that arrives late is dropped
  paid?: boolean; // Polar: the subscription has been paid for at least once (it was not only ever a trial)
  since?: number; // Polar: unix seconds when a renewal payment first failed (status past_due)
}

/** cust:<provider>:<customer id> */
export interface CustomerRecord {
  provider: Provider;
  customer: string;
  email?: string;
  subs: Record<string, Entitlement>;
  key?: string; // Paystack: the licence key this server issued, for the seller to send
  updated: number;
}

/** lic:<sha256 of the licence key> */
export interface KeyRecord {
  provider: Provider;
  customer: string;
  email?: string;
  benefit?: string; // Polar licence-key benefit
  key_expires?: number | null; // Polar key expiry, if the benefit sets one
  tier_hint?: PaidTier; // from the benefit, for a key validated before any subscription event arrived
  checked?: number; // when Polar last validated the key
  revoked?: boolean;
}

export interface TokenPayload {
  sub: string;
  email: string;
  tier: PaidTier;
  seats: number;
  exp: number;
  iat: number;
  iss: string;
  lkh?: string; // hash of the licence key, so the token itself can be exchanged for a fresh one
}

/** drgate-pro.json: what a published add-on build holds. sha256 and size are of the decrypted archive. */
export interface AddonManifest {
  name: string;
  version: string;
  sha256: string;
  size: number;
  min_drgate?: string;
  files: Record<string, string>; // path inside the engine folder -> sha256 of the file
  created?: string;
}
