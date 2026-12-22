# Changelog

## 1.1.0 (plans and licences)

Added:
- **Plans.** Community stays free for noncommercial use. Pro adds commercial use, the throughput profile and the live
  evaluation harness; Team adds PostgreSQL for the gateway and the self-repair loop, and the audit anchor. A command
  that needs a plan this machine doesn't have exits with status 3 and says where to get one; `anchor status` and
  `anchor remove` stay open on every plan.
- **`drgate license status`, `activate` and `refresh`.** A licence is an Ed25519-signed token, found from
  `--license`, `DRGATE_LICENSE`, `~/.config/drgate/license.key` or `/etc/drgate/license.key`, and checked offline
  (with `cryptography` when installed, otherwise the pure-Python verifier). Licence keys travel in a request body, never
  a URL, and the licence file is written 0600.
- **The Pro add-on.** The paid parts (the throughput profile, the live evaluation harness, and the audit anchor
  tools with their OpenID Connect issuer) are no longer in the public code. `drgate license activate` and `refresh`
  fetch them from the licence server, which hands them only to a valid Pro or Team licence. drgate checks the server's
  signature, the build's size and SHA-256, and every file in it before writing one; links, devices, unlisted files and
  unsafe paths are refused. When no licence on the machine is valid any more, drgate removes the files it installed
  (only unchanged ones, with their compiled copies).
- **Free trial.** Pro and Team start with a 7-day free trial. A trial's licence ends with the trial (plus
  `TRIAL_GRACE_HOURS`, 24); a paid licence keeps seven days' grace; a failed payment keeps the plan only for the grace
  period from the first failure, and a trial whose first charge failed gets only the trial's grace.
- **Automatic renewal.** Before a Pro or Team command, drgate renews a saved licence that runs out within two days, at
  most once an hour; `DRGATE_OFFLINE=1` turns it off. Community commands never contact the server.
- **The licence server** (`commercial/worker`): a Cloudflare Worker with Workers KV that takes Polar and Paystack
  webhooks (signatures verified, out-of-order events dropped), exchanges licence keys for licences, and serves the
  add-on, which it opens with an X25519 key that exists only in Cloudflare.
- **The landing page** (`commercial/site`), published on Cloudflare Pages.
- Tests: 38 for licences, the add-on, renewal and removal in `tests/test_license.py`; 35 for the Worker, including
  trials and a copy of drgate installing the add-on from the Worker end to end; a shared test-only key proves the
  Python and Worker signers agree byte for byte.

Moved to the Pro add-on: `jgd.py`, `aws25/anchor.py`, `deploy_anchor.py`, `oidc.py`, `live_bedrock.py`,
`judge_bedrock.py`, `providers.py`, the fork and shadow briefs, and `anchorcli.py`, with their tests. The gate itself is
unchanged from 1.0.0, the release Manuscript 25 measured.

## 1.0.0 (Manuscript 25: Deferred Reality, Completed)

Closed:
- **S16, the order of a directory listing.** The metadata supervisor answers every workspace `getdents64`/`getdents`
  in every world, in the order the workspace's own file system gives that view's names (a placeholder directory per
  listed directory, kept in step under a lock, its hashed index mirrored).
- **S18, others' commits reacting.** An episode a shadow's own commit would have aborted is aborted in that shadow's
  world: its files are kept as they were (the mirror's own inodes linked in, change times reported as recorded) and its
  rows deleted in the shadow's reads; it still commits in reality.
- **The rootless reflex tier and an unprivileged tracer.** Read-only actions without root run in one launcher with a
  read-only overlay and the supervisor's exact read set; `open` is emulated and the descriptor injected.

- **S19, another writer's blind rewrite** (found live in round 8). A file another writer replaced without reading it
  (`echo ... > f`) wiped a line the principal had appended in reality, while a shadow merged the rewrite line by line and
  kept the line. A shadow holding such a file now takes the writer's bytes whole (switch `shadow_blind_writes`); an
  append, or an edit by a writer that read the file (`sed -i`), still merges.
- **S20, a committed file's change time** (found live in round 8). On Linux 6.13 and later (multigrain timestamps), a
  file created in a directory whose times had just been read took a change time 0.1 to 4.5 ms after its birth; which
  directory had been read differed by world, so a shadow's committed files showed the gap and reality's did not. Every
  write through a new inode, in every world, now first gives the directory a change of its own (its mode set to itself),
  so birth and change time read one clock (switch `commit_settle_dir`; about a microsecond a file).
- **S21, row ids across worlds** (found live in round 8, across rounds). A SQLite shadow numbered reality's rows by its
  own count: one lower for each row hidden from it, one higher for each phantom row of its own. A single-row INSERT into
  a rowid-keyed table now takes its key from one counter the gate keeps for every world (the forks of one episode share
  their keys), so reality's statements replay into a shadow with reality's keys (switch `sqlite_explicit_ids`).
  PostgreSQL forks already took explicit keys.

Changed:
- **Asynchronous rebasing.** A reality commit takes one snapshot and one queue entry; a worker re-creates every holding
  shadow's copies, back to back, in commit order; a shadowed principal's own call applies its pending entries first.
  The committer's cost no longer grows with the number of shadows (0.06 ms with 500, against 51.7 ms).
- **The off-host audit anchor** (docs/ANCHOR.md).
- **The policy schema** lists every switch the gate reads (a check in the tests keeps it so).

Fixed (found while building and measuring this release):
- The schema refused every new switch, so a packaged policy could neither turn them on nor off.
- With PostgreSQL, a shadow that hid a row could not read at all: the hiding statement used a `%s` placeholder where the
  client speaks `$1`.
- With the eager refresh (PostgreSQL's policy) and asynchronous rebasing, a hidden run's line came back into the shadow's
  file in about half of all cases: the refresh merged before the worker had moved the shadow's base.
- The anchor covered only committed episodes; episodes drawn after their audit (the default) are anchored too.
- The mountinfo probe's pattern crossed a line on Linux 6.18; a race between two gates building the host mask.
- On a kernel that refuses `bpf()` (locked down), a root gate kept choosing the reflex tier, which then raised: every
  read-only shell action failed. The reflex tier now counts as available only with its tracer; the gate falls back to
  the full tier (strace tracer), and `measure` refuses politely.
- The labeller's first read of an unlabelled file set its access time in reality (found live, in the rootless fork
  game); it now reads with `O_NOATIME`.

- A shadow's database rebuild rolled back every statement when one could not replay; it now skips that one. A check
  whose replay raised a duplicate key counted as "would not abort"; it now counts as an abort in that world.
- The self-repair loop's blind-write fix returned the policy where its report expects a sentence, and the loop stopped.
- A regression experiment that asks for root's eBPF tracer can run with strace in its place (`JG_TRACER_FALLBACK=1`), on a
  kernel that refuses `bpf()` to root.

Added:
- `aws25/providers.py`: the live harness and the judges play Bedrock or, through their OpenAI-compatible APIs, Groq,
  OpenRouter, Gemini and Cerebras (name a model `PROVIDER:MODEL`); players can join a running daemon's world and play
  the fork game as well as the shadow game.
  Gemini 3 models' thought signatures are returned with their tool calls; a malformed tool call (Groq), a dropped
  connection or a 5xx is retried; reasoning text in a reply is not kept in the conversation; pacing is per model (per key
  on OpenRouter); a player whose action budget is spent is reminded to guess; older tool results are cut to fit a
  provider's per-request token limit (`keep_full`, `older_chars`).
- `judge25_analysis.py`: the 88-item judgment set scored for every judge, Claude and other vendors alike.
