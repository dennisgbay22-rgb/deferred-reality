# drgate licence server

A Cloudflare Worker (free plan) with Workers KV. It records subscriptions from Polar and Paystack webhooks and
exchanges licence keys for signed licences that drgate checks offline. It never handles money or bank details.

Live at <https://drgate-license.dennisgbay22.workers.dev>.

## Endpoints

| Endpoint | What it does |
|---|---|
| `POST /webhooks/polar` | Polar subscription events. Signature: Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`), HMAC-SHA256, five minutes' tolerance. 401 if it does not verify |
| `POST /webhooks/paystack` | `subscription.create`, `charge.success`, `subscription.not_renew`, `subscription.disable`. Signature: `Paystack-Signature` (HMAC-SHA512 of `t.body`, five minutes' tolerance) or the older `x-paystack-signature`. 401 if neither verifies |
| `POST /v1/license/verify` `{"key": ...}` | A licence key, or a licence this server signed (to renew it), in exchange for `{valid, tier, exp, token}`; `{valid: false, tier: "community", error}` otherwise. `GET ?key=` works too, but puts the key in the URL |
| `GET /v1/admin/licenses?email=` | The licences bought with an address, including the keys issued for Paystack buyers. Needs `Authorization: Bearer ADMIN_TOKEN` |
| `GET /v1/pro/manifest` | The published Pro add-on's manifest, signed with the licence key. Needs `Authorization: Bearer <a valid Pro or Team licence>` |
| `GET /v1/pro/download` | The add-on itself (a tar.gz), with the signed manifest in `X-Drpro-Manifest` and `X-Drpro-Signature`. Same licence check |
| `GET /health` | `{ok, service, public_key, addon_public_key, polar, paystack}` |

A licence is `dr1.<base64url(payload)>.<base64url(Ed25519 signature)>`, signed over `dr1.<base64url(payload)>`. The
payload holds `sub`, `email`, `tier`, `seats`, `exp`, `iat`, `iss` (`drgate-license-v1`) and `lkh`, a hash of the
licence key that lets the licence itself be exchanged for a fresh one. `exp` is the end of the paid period plus
`GRACE_DAYS` (7); for a free trial, the end of the trial plus `TRIAL_GRACE_HOURS` (24).

## How subscriptions are kept

- `cust:<provider>:<customer>` holds each of a customer's subscriptions (Polar's by subscription id, Paystack's by plan
  code): plan, whether it is active, and the end of the paid period. The highest active plan wins.
- A Polar subscription canceled at the period end keeps its plan until then; `subscription.revoked` ends it at once.
  A Paystack `subscription.not_renew` keeps the plan to the period end; `subscription.disable` ends it.
- Free trials (Polar's `trialing`) end on the trial's last day, plus `TRIAL_GRACE_HOURS`; renewing during a trial does
  not stretch it. A trial that converts (`active`) renews like any paid plan; `trial_ended` is not a plan.
- A failed renewal (`past_due`) keeps the plan from the first failure for `GRACE_DAYS` when the subscription has been
  paid before, and only for `TRIAL_GRACE_HOURS` when it was a trial whose first charge failed. Retries do not restart
  the clock.
- An event older than the stored state is dropped, so a late retry cannot bring an ended plan back. Handling is
  idempotent: a repeated event leaves the same state.
- `lic:<sha256 of the key>` points a licence key at its customer. Polar keys are checked with Polar's
  `POST /v1/license-keys/validate` at most once an hour; when Polar can't be reached, the last check stands. A Polar
  key checked before its first subscription event arrives gets a licence for `PENDING_HOURS` (24) only. Paystack
  keys are made here (`drk_...`) when the first payment arrives.

## The Pro add-on

The paid parts of drgate are not in the public code. They are published encrypted, as `drgate-pro.json` (the
manifest) and `drgate-pro.enc` on the repository's `addon` branch, which holds nothing else (`ADDON_BASE_URL`, read
through raw.githubusercontent.com). `drgate-pro.enc` is sealed
to this server's X25519 key (`ADDON_PRIVATE_KEY_HEX`, made inside Cloudflare): `DRPRO1`, an ephemeral public key, a
nonce, then AES-256-GCM with a key from HKDF-SHA256. The server opens it only for a valid Pro or Team licence, checks it
against the manifest, keeps the opened archive in KV (`addon:<sha256>`), and signs the manifest with the licence key so
drgate can check every file before it writes one. To publish a new build:

```bash
python3 commercial/keys/build_addon.py ../deferred-reality-pro/files --version 1.1.1   # writes dist/
git switch addon                     # the branch that holds only the sealed build
cp dist/drgate-pro.json dist/drgate-pro.enc .
git commit -am "Pro add-on 1.1.1, sealed" && git push origin addon
git switch main
```

## Develop and test

Node 22.6 or later; nothing to install for the tests.

```bash
npm test                  # webhooks, licences, routing, and drgate against this server end to end
npx -p typescript@5.9 tsc -p .     # type check
```

The end-to-end test runs a copy of drgate (Python) against this Worker over HTTP on 127.0.0.1: a Paystack purchase,
the seller's key lookup, `drgate license activate` installing the add-on from a stand-in release, a Pro command run
from the add-on, renewal, and refusal after the subscription is disabled.

## Deploy

```bash
npx wrangler kv namespace create LICENSES_KV     # once, for a new account; put the id in wrangler.toml
npx wrangler deploy
npx wrangler secret put POLAR_WEBHOOK_SECRET      # and the other secrets listed in wrangler.toml
```

`LICENSE_SIGNING_KEY_HEX` is the Ed25519 seed that signs licences. On the live server it was made inside Cloudflare and
has never been shown. For a server of your own, make one with `python3 commercial/keys/generate_keypair.py` (the seed
goes to a 0600 file outside the repository), store it with `npx wrangler secret put LICENSE_SIGNING_KEY_HEX`, and build
drgate with its public key (`--install`).

wrangler builds `src/` itself. `npm run build` writes plain JavaScript to `dist/`, for deploying through the Cloudflare
API instead.
