# The off-host audit anchor (AWS)

## What it is

The gate's audit chain lives on its own host: a separate signer process holds the key and only appends; witnesses hold
copies and refuse to release a canonical index until the audit record is on the chain. Whoever owns the host can still
replace the signer, its log and the witnesses' copies together. The anchor puts each new head of the chain where the
host cannot reach afterwards: a CloudWatch Logs group in your AWS account.

From drgate 1.1.0 the anchor comes with the Team plan: its tools are in the Pro add-on, which
`drgate license activate` installs. Drgate 1.0.0, the release Manuscript 25 measured, still contains them.

With `anchor=cwlogs` (and `witnesses=tls`), every episode, committed or drawn after its audit, does this before
anything is released: its audit record goes onto the signer's chain, and the chain's new head (sequence, hash, previous
hash, signature, episode) is appended to the log group. In `sync` mode the release waits for AWS to accept the head
(about 150 ms from the evaluation machine); in `async` mode it does not (the head follows about 250 ms later). If AWS
cannot be reached, a `sync`, fail-`closed` gate does not open the episode, and a real and a shadowed principal get the
same reply.

## What it guarantees, and what it does not

- The gate's host never holds an AWS secret. It signs a five-minute OpenID Connect token with its own RSA key and
  exchanges it with AWS STS for one-hour credentials of role `jg25-gate`.
- `jg25-gate` may create log streams in, and append to, `/jg25/audit`, and nothing else: of 69 actions checked with
  IAM's policy simulator, it is allowed exactly `logs:CreateLogStream` and `logs:PutLogEvents`. It cannot read, delete,
  change retention, subscribe or touch anything else.
- Nothing anchored can be changed or removed by the gate's host. AWS stamps when each event arrived (ingestion time);
  the verifier orders by that, not by the timestamp the gate wrote.
- The verifier (`drgate anchor verify`) finds: a head no signer key made; two heads at one sequence number
  (equivocation); a chain rewritten or truncated after anchoring; an audit with no anchored head; a backdated event;
  a gap longer than three heartbeats.
- It does not stop a host owner from appending false heads from now on (it can replace the signer); it records them.
- It does not stop your account's administrators from deleting the log group (S3 Object Lock would; see below).
- A token is accepted by STS up to about 300 s past its expiry, so a stolen token works for about ten minutes after
  it is issued; the credentials it buys last an hour. Revoke by rotating the key (redeploy) or deleting the provider.
- A backdated event becomes readable later than a current one (144 s against 1.2 s in the evaluation): a verifier that
  reads within minutes of an attack may not yet see it; it cannot vanish.

## Deploy

On a machine with your AWS administrator credentials (boto3):

    drgate anchor deploy --oidc-dir /var/lib/jg25/oidc --conf /var/lib/jg25/anchor.json

This creates, all within the AWS free tier at a gate's volume: a CloudFront Function and distribution that serve the
issuer's discovery document and public key (no origin is ever contacted); an IAM OpenID Connect provider; roles
`jg25-gate` (append) and `jg25-reader` (read); log group `/jg25/audit` (retention ten years); and a CloudWatch alarm on
the group's incoming events that goes to ALARM when the heartbeat stops. Where your organization's policies deny
alarms, deploy goes on without it and verify still finds every silence, after the fact. Copy `/var/lib/jg25/oidc/` and
`anchor.json` to the gate's host (root-only), set `anchor` in the policy, and check:

    drgate anchor identity      # both roles' credentials, from the gate's key
    drgate anchor status

## Verify

The gate saves its signer chain (`audit_chain.json`: the signer's public key, the entries, the stream name). Then:

    drgate anchor verify --chain audit_chain.json

## Remove

    drgate anchor remove --conf /var/lib/jg25/anchor.json [--keep-logs]

`anchor status` and `anchor remove` work on every plan while the add-on is installed. Without it (for example after a
Team plan ended and drgate removed the add-on), remove an anchor with drgate 1.0.0
([releases/1.0.0](https://github.com/dennisgbay22-rgb/deferred-reality/releases/tag/1.0.0)), or in the AWS console:
delete the CloudFront distribution and function, the IAM OpenID Connect provider, the roles `jg25-gate` and
`jg25-reader`, the CloudWatch alarm and, unless you want to keep the record, the log group `/jg25/audit`.

## Stronger anchors

Where your account allows it, an S3 bucket with Object Lock in compliance mode keeps even administrators from deleting
anchored heads, and a KMS or CloudHSM key can hold the signer's key. The evaluation account's organization denied S3
bucket creation, KMS, CloudHSM and every compute service, so this release ships the CloudWatch anchor and states the
difference.
