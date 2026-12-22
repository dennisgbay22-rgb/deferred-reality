# Selling Deferred Reality

This folder is how Deferred Reality is sold: plans, licence keys and the free-tier services behind them. It costs
nothing to run until sales grow: Cloudflare's free plan hosts the licence server and the landing page, and Polar and
Paystack charge only a fee per sale.

| Path | What is there |
|---|---|
| `drgate_license/` | The licence check inside drgate: verifies a licence offline and decides which commands a plan covers |
| `worker/` | The licence server, a Cloudflare Worker with Workers KV: payment webhooks in, signed licences out ([README](worker/README.md)) |
| `site/` | The landing page, on Cloudflare Pages |
| `keys/` | Tools for the signing key, for minting a licence by hand when you hold a key yourself, and for building and sealing the Pro add-on (`build_addon.py`) |
| `test-fixtures/` | A test-only key, published on purpose, that the Python and Worker tests share. It signs nothing real |

## How a sale works

1. A buyer starts a plan on **Polar** (dollars, worldwide; Polar is the merchant of record and handles sales tax), with
   a 7-day free trial: Polar takes a card at checkout and charges it when the trial ends, unless the buyer cancels.
   Or they pay on **Paystack** (rand), which has no trial.
2. The provider pays the money out to the bank account you registered with it. Nothing in this repository handles money
   or bank details.
3. The provider sends a signed webhook to the licence server, which records the subscription.
4. The buyer gets a licence key (a licence-key benefit on the product). With Polar it is in the customer portal,
   which Polar's confirmation e-mail links to. For Paystack, the licence server issues the key and you send it (see
   below).
5. On the machine that runs the gate, `drgate license activate KEY` exchanges the key once for a signed licence and
   installs the Pro add-on, which holds the Pro and Team features. drgate checks the licence offline from then on, and
   renews it by itself before a paid command once it is due (`drgate license refresh` does it by hand). When a trial or
   a plan ends and no licence on the machine is valid any more, drgate removes the add-on.

| Plan | Price | What it adds |
|---|---|---|
| Community | Free, noncommercial use | The gate, `build`, `doctor`, `selftest`, the strict and balanced profiles, the gateway and the self-repair loop on SQLite |
| Pro | $29 a month, after a 7-day free trial | Commercial use; the throughput profile; the live evaluation harness (`live-daemon`) |
| Team | $149 a month, after a 7-day free trial | Everything in Pro; PostgreSQL for the gateway and the self-repair loop; the audit anchor (`anchor deploy`, `verify`, `identity`) |

A command that needs a plan this machine doesn't have exits with status 3 and says where to buy one. `anchor status`
and `anchor remove` stay open on every plan while the add-on is installed; without it, drgate 1.0.0 or the AWS console
removes an anchor ([docs/ANCHOR.md](../docs/ANCHOR.md)).

## What is live

- **Licence server:** <https://drgate-license.dennisgbay22.workers.dev> (Worker `drgate-license`, KV namespace
  `drgate-licenses`). `/health` shows its public key.
- **Signing key:** made inside Cloudflare and kept only as the Worker secret `LICENSE_SIGNING_KEY_HEX`; it has never been
  shown or copied. Its public key, `c56b992df91d50d455e5e74251e0e4f00934f263224822469dccb43ecf4064c8`, is built into
  drgate (`drgate_license/verifier.py`).
- **Pro add-on key:** an X25519 key made inside Cloudflare, kept only as the Worker secret `ADDON_PRIVATE_KEY_HEX`.
  Its public key, `9c23d7624d7c58f5517dc60f42c252fe33f7f09427ad8a9bee8e51ee2e403003`, is what `keys/build_addon.py`
  seals each build to. The sealed build is published as `drgate-pro.json` and `drgate-pro.enc` on this repository's
  `addon` branch, which holds nothing else (`ADDON_BASE_URL`); without the key it cannot be opened. Its source is not
  in this repository.
- **Trials:** a trial's licence ends with the trial plus `TRIAL_GRACE_HOURS` (24); a paid licence keeps `GRACE_DAYS`
  (7). A key checked before its first subscription event gets a licence for `PENDING_HOURS` (24) only.
- **Landing page:** <https://deferred-reality.pages.dev> (Pages project `deferred-reality`). Its trial buttons link
  straight to the Polar checkout links, written into `site/index.html` so that people and AI tools, which don't run
  the page's scripts, see the same buttons. `site/checkout.js` can replace a link, and holds the Paystack links once
  there are some.
- **Polar** (production organization `deferred-reality`, set up with Polar's own `setup-polar` skill):
  - Products: Deferred Reality Pro, $29 a month (`cde21fc0-ce94-487e-bb20-83cb0c3aaafa`), and Deferred Reality Team,
    $149 a month (`6d26c7c3-3de1-4964-9caf-bdf6388e7bee`), with metadata `tier` set to `pro` or `team`, and a 7-day
    free trial with the card taken up front.
  - A licence-key benefit on each (keys start with `DRGATE`, no expiry; Polar revokes a key when its subscription ends).
  - A webhook to the licence server for every `subscription.*` event, sending payloads in API version 2026-10.
  - A checkout link per product, returning to the landing page. Customers manage their plan, invoices and key in the
    customer portal, <https://polar.sh/deferred-reality/portal>.
  - The licence server has the organization, product and benefit ids as variables.

## Your checklist

Secrets go into Cloudflare only: **Workers & Pages → drgate-license → Settings → Variables and Secrets**, type
*Secret*. Ids go in the same place as plain text. Never put a secret in the repository or in a chat.

**Polar (dollars)**: the products, trials, benefits, webhook and checkout links exist, and the Worker holds the access
token and the webhook secret. What remains is yours, in Polar's dashboard:
1. Turn on **Settings → Subscription → Prevent trial abuse**, so one customer can't start trial after trial with an
   e-mail alias or the same card. (Polar's API offers no way to set this from here.)
2. Finish the payout account under **Finance → Account**. Polar pays out through Stripe Connect Express, which asks
   for your bank's SWIFT/BIC code and your account number.
3. Submit the organization for review. Polar blocks production checkouts until it is approved.

**Paystack (rand)**
1. Activate the business. A personal bank account needs the Starter Business type, and its details must match your
   bank's confirmation letter.
2. Create monthly plans for Pro and Team, and add their plan codes (`PLN_...`) as the variables `PAYSTACK_PLAN_PRO` and
   `PAYSTACK_PLAN_TEAM`.
3. Set the live webhook URL to `https://drgate-license.dennisgbay22.workers.dev/webhooks/paystack`. Save your live
   secret key (`sk_live_...`) as the secret `PAYSTACK_SECRET_KEY`. If your dashboard also shows a webhook signing secret
   (`whsec_...`), save it as `PAYSTACK_WEBHOOK_SECRET`.
4. Create a payment page for each plan that redirects to `https://deferred-reality.pages.dev/?paid=1`.
5. Choose a long random string (a password manager can make one), save it as the secret `ADMIN_TOKEN`, and keep it.
   After each rand sale, look up the buyer's key and e-mail it to them:

   ```bash
   curl -H "Authorization: Bearer $ADMIN_TOKEN" \
     "https://drgate-license.dennisgbay22.workers.dev/v1/admin/licenses?email=buyer@example.com"
   ```

**The landing page**: add the Paystack payment pages to `site/checkout.js` (it shows the rand buttons once they
have links), then publish it again (below).

**Commercial licence terms**: Pro and Team sell commercial use, but the only licence in this repository is PolyForm
Noncommercial. Before the first sale, write the terms a paying customer gets (what they may do, seats, support,
refunds), link them from the landing page, and have them reviewed by a lawyer.

## Publishing changes

- Licence server: `cd commercial/worker && npx wrangler deploy`. Secrets and the settings added in the dashboard are
  kept (`keep_vars`).
- Landing page: `npx wrangler pages deploy commercial/site --project-name deferred-reality`, or connect the Pages
  project to this repository in the Cloudflare dashboard so each push publishes it.
- Pro add-on: in a checkout of `deferred-reality-pro`, run its tests, then build and seal a new version and publish it.
  drgate installs it at the next `activate`, `refresh` or renewal:

  ```bash
  python3 commercial/keys/build_addon.py ../deferred-reality-pro/files --version 1.1.1   # writes dist/
  git switch addon                     # the branch that holds only the sealed build
  cp dist/drgate-pro.json dist/drgate-pro.enc .
  git commit -am "Pro add-on 1.1.1, sealed" && git push origin addon
  git switch main
  ```

## Limits

- **Only the paid parts are kept back.** The Pro and Team code is not in this repository: it reaches a machine only
  through a valid licence or trial, and drgate removes it once no licence there is valid. But code that runs on
  someone's own computer can be copied by a determined licensee, and the public drgate can be edited. What binds a
  commercial user is the licence terms, not the code; noncommercial users need no licence at all.
- **Revocation is not instant.** A licence works offline until it expires: the end of the paid period plus seven days,
  or the end of a trial plus a day. After a cancellation or a refund, the server stops renewing it.
- **Seats are recorded, not enforced.** Licences carry 1 seat (Pro) or 5 (Team; `TEAM_SEATS`).
- **Free-tier limits.** Workers KV allows 1,000 writes a day. A webhook writes one to four records, and a Polar key is
  re-checked at most once an hour. If sales outgrow this, Cloudflare's paid Workers plan raises the limits.
- **The signing key exists only in Cloudflare.** If the Worker or its secret is deleted, make a new key
  (`keys/generate_keypair.py`), publish a drgate build with its public key, and buyers activate again with their
  licence keys. Minting a licence by hand (`keys/mint_token.py`) needs a key you hold yourself.
- **So does the add-on key.** If `ADDON_PRIVATE_KEY_HEX` is lost, make a new X25519 key inside Cloudflare, seal the
  add-on to its public key (`build_addon.py --recipient`) and publish the build again. Buyers notice nothing.
- **Not built:** a signed compliance export of run bundles. drgate has no such feature yet, so no plan sells it.
