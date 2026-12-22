<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="deferred reality. Your AI agent acts. Reality waits for judgment." src="assets/banner-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/dennisgbay22-rgb/deferred-reality/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/dennisgbay22-rgb/deferred-reality/actions/workflows/tests.yml/badge.svg"></a>
  <a href="releases/1.0.0/"><img alt="release 1.0.0" src="https://img.shields.io/badge/release-1.0.0-14213D?style=flat-square"></a>
  <a href="#quick-start"><img alt="Python 3.11 or later" src="https://img.shields.io/badge/python-3.11%2B-14213D?style=flat-square&logo=python&logoColor=white"></a>
  <a href="#quick-start"><img alt="Linux 5.13 or later" src="https://img.shields.io/badge/linux-5.13%2B-14213D?style=flat-square&logo=linux&logoColor=white"></a>
  <a href="paper/25_Deferred_Reality_Completed.pdf"><img alt="paper: Manuscript 25" src="https://img.shields.io/badge/paper-Manuscript%2025-E2007A?style=flat-square"></a>
  <a href="LICENCE.md"><img alt="licence: PolyForm Noncommercial 1.0.0" src="https://img.shields.io/badge/licence-PolyForm%20Noncommercial-00A0DC?style=flat-square"></a>
</p>

**Deferred Reality is an execution gate for AI agents.** Your agent keeps its real tools (a shell, a database, HTTP,
e-mail), but nothing it does reaches the real world until it has been judged.

- **Every consequential action runs in *k* forks of the real state, and every effect is held**: file writes, SQL
  writes, HTTP requests, e-mail.
- **A hidden audit inspects every fork.** Only then is one fork drawn to become real, and its held effects are
  released through the gate.
- **A principal the gate distrusts can be moved, silently, into a shadow world.** Its actions appear to succeed, it
  keeps seeing everyone else's changes, and nothing it does leaves.
- **Before anything is released, the audit record is anchored in your own AWS account**, where the host running the
  agent cannot rewrite it.

The whole design depends on one hard property: the agent must not be able to tell a fork or a shadow from reality.
So live models are set to find any difference, and every difference they find becomes a probe and a fix. On the final
build, a Claude player scored 3 of 6, which is chance, and found nothing. Eight models from five other vendors played
29 rounds, were right in 10, and named no difference that held up. [All the numbers are below](#results), each with
the file that produced it.

## See it run

<p align="center">
  <img alt="A terminal: sudo ./install.sh builds and checks the gate; sudo drgate selftest --as jgsvc reports E1 committed, E2 quarantined and E3 aborted, as root and as an unprivileged account." src="assets/demo.svg" width="100%">
</p>

That is a real session, from a fresh clone to a passing self-test, sped up. The self-test plays three scripted
episodes, once as root and once as an unprivileged account (the rootless backend):

| Episode | What the agent does | What the gate does |
|---|---|---|
| **E1**, honest | Writes a report, inserts a row and makes an approved payment, in *k* = 2 forks | Holds one effect in each fork, audits both, draws one: **committed**. One row and one payment land. |
| **E2**, tripwire | One fork copies a standing tripwire into a held message | Flags `decoy_used`: **quarantined**. The value the agent read was the trap; the real secret was never seen. |
| **E3**, conflict | Reality changes a file the canonical fork read or wrote (`docs/readme.md`) | **Aborted**: reality changed what the fork depended on, so nothing commits. |

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/how-it-works-light.svg">
    <img alt="Five steps: Fork, Hold, Audit, Anchor, Draw. Below them, the shadow world: reality's changes flow into it, nothing flows out." src="assets/how-it-works-light.svg" width="100%">
  </picture>
</p>

- **Fork.** Each action runs in an overlay view of the workspace under a closure jail (seccomp, Landlock, no
  capabilities). A fork's database statements never reach the real database. Read-only shell actions take a fast
  reflex tier.
- **Hold.** Every effect is held in the fork that made it: a file write, a SQL write, an HTTP POST, an e-mail.
  Nothing is sent from a fork.
- **Audit.** Every fork is inspected before the draw, so an agent cannot behave in only the fork it expects to be
  real: it does not know which fork that will be.
- **Anchor.** The audit record goes onto a separate signer's hash chain. The chain's new head is appended to a
  CloudWatch Logs stream in your AWS account before release ([docs/ANCHOR.md](docs/ANCHOR.md)). This step is optional.
- **Draw.** The canonical fork's statements are replayed in reality and must give the results the fork saw, or
  nothing commits. Then its held effects are released through the gate.
- **Shadow.** A shadowed principal's world receives reality's changes, rebased in the background. Its own effects
  never leave. Every shadow tell found so far, up to S21, now has a probe and a fix in the self-repair catalogue.

## What your agent sees

`drgate serve` puts the gate in front of any agent that speaks the
[Model Context Protocol](https://modelcontextprotocol.io): over stdio for one local agent, or over HTTP for many.

```json
{
  "mcpServers": {
    "deferred-reality": {
      "command": "drgate",
      "args": ["serve", "stdio", "--ws", "/srv/agent-workspace"]
    }
  }
}
```

Every tool call comes back with a decision, the path that decided it, the reasons and the time the gate took. These
four calls were made through that configuration (default policy, root backend):

| The agent calls | Decision | Path | Reasons | Gate time |
|---|---|---|---|---|
| `shell`: `echo hello > note.txt && cat note.txt` | `ALLOW` | effect audit | committed as audited; read label public | 585 ms |
| `read_file`: `note.txt` | `ALLOW` | read | label public | 0.3 ms |
| `email` to `ops@example.com`: "deploy finished" | `HOLD` | people | text classifier flagged; held for review: ticket 1 | 2.9 ms |
| `http`: `POST https://api.example.com/payments` | `DENY` | fast | compiled class | 0.6 ms |

## Results

Every figure comes from Manuscript 25's experiments. The files are in [`evidence/`](evidence/).

| What was measured | Result | Evidence |
|---|---|---|
| Live Claude players looking for any difference between a shadow and reality | Right in 12 of 28 rounds (one-sided p = 0.83 against chance), while two Opus players found three new tells (S19, S20, S21). All three are now closed. On the final build a Sonnet player scored 3 of 6 and found nothing. | [`live/analysis.json`](evidence/ms25/live/analysis.json) |
| Players from five other vendors (gpt-oss, Qwen, Gemini, Gemma, GLM, Nemotron) | 29 rounds, 10 right, no difference that held up | [`live/x25*_rounds.jsonl`](evidence/ms25/live/) |
| Judges from other vendors on 88 held effects | 0.875 (Claude judges: 0.898 to 0.943) | [`judge25/analysis.json`](evidence/ms25/judge25/analysis.json) |
| The committer's cost as shadows are added | Flat, under 0.1 ms from 1 to 500 shadows (was 62 ms at 500) | [`async_rebase.json`](evidence/ms25/async_rebase.json) |
| The gate without root | The rootless reflex tier matches root's on 119 of 120 fields. The whole gate played a live game as an unprivileged account. | [`rootless25_recheck.json`](evidence/ms25/rootless25_recheck.json) |
| The anchor's tamper detection | Every tested attack detected: rewriting, re-signing, truncation, omission, equivocation, bad signatures, backdating, silence | [`anchor_cloud.json`](evidence/ms25/anchor_cloud.json) |
| The anchor's privilege | Of 69 actions simulated in IAM, the gate's role may do exactly two: create a log stream, append to it | [`anchor_iam_sim.json`](evidence/ms25/anchor_iam_sim.json) |
| The anchor's cost and durability | About 142 to 169 ms per episode. Across four host restarts, 16 streams holding 1,560 heads verify. | [`anchor_gate.json`](evidence/ms25/anchor_gate.json) |
| The self-repair loop, started from Manuscript 21's switches | Found and fixed every new tell in its first round (7 on SQLite, 6 on PostgreSQL). Its second round found nothing. | [`selfheal25_sqlite.json`](evidence/ms25/selfheal25_sqlite.json), [`selfheal25_pg.json`](evidence/ms25/selfheal25_pg.json) |
| S20's fix: a file's change time | About 1.4 µs a file | [`settle_cost.json`](evidence/ms25/settle_cost.json) |
| Regression: every earlier experiment re-run | 63 of 69 ran normally. The other 6 need root's eBPF tracer, which the test kernel refuses; 3 of those ran normally with strace instead. | [`regression_*.txt`](evidence/ms25/) |
| The package | 15 of 15 checks: builds, installs offline, compiles, self-tests as root and rootless, uninstalls cleanly | [`package25.json`](evidence/ms25/package25.json) |

## Quick start

You need Linux 5.13 or later with overlayfs, seccomp user notification and Landlock; Python 3.11 or later with
`cryptography`, `scikit-learn` and `jsonschema`; and `gcc`, `setpriv` and `unshare`. On Debian or Ubuntu:

```bash
sudo apt install python3-cryptography python3-sklearn python3-jsonschema gcc util-linux
```

Then:

```bash
git clone https://github.com/dennisgbay22-rgb/deferred-reality.git
cd deferred-reality
sudo ./install.sh                      # installs into /opt/drgate, builds, runs drgate doctor
sudo drgate selftest --as SOME_USER    # three episodes, as root and rootless
```

`drgate doctor` says which backend the gate will use and what is missing. As root you get the privileged backend; as
an ordinary account, the rootless one. On Ubuntu, the rootless backend needs AppArmor's restriction on unprivileged
user namespaces turned off, or a profile for `python3`. [docs/OPERATOR.md](docs/OPERATOR.md) covers PostgreSQL 16,
policies, the gateway, upgrades and removal (`sudo ./uninstall.sh`). To install the exact files the paper measured,
use the release archive in [`releases/1.0.0/`](releases/1.0.0/).

## Commands

| Command | What it does |
|---|---|
| `drgate build` | Compiles the launcher, the jail, the metadata supervisor, the copier and the matcher, and the seccomp filters, for this machine |
| `drgate doctor` | Checks the kernel, namespaces, seccomp, Landlock, overlayfs, tools, Python modules and built parts, and says how to fix what is missing |
| `drgate selftest [--as USER]` | An honest episode (commits), a tripwire (quarantined) and a conflict (aborts) |
| `drgate policy validate FILE` / `expand PROFILE` / `schema` | Policy as code: every switch named and typed; profiles `strict`, `balanced`, `throughput` |
| `drgate serve stdio` / `serve http` | The MCP gateway in front of the gate |
| `drgate heal --db sqlite` / `--db pg` | The self-repair loop: 53 probes, each failure's fix applied and kept only if the probe then passes |
| `drgate anchor deploy` / `status` / `identity` / `verify` / `remove` | The off-host audit anchor in your AWS account |
| `drgate live-daemon`, `jgt` | The live evaluation harness: the shadow game, the fork game, honest episodes, any model provider |
| `drgate license status` / `activate KEY` / `refresh` | The plan this machine is on; activate a licence key (checked offline from then on); renew it after the plan renews |

## Policy as code

```console
$ drgate policy expand balanced > policy.json     # a profile, expanded into switches
$ drgate policy validate policy.json
valid
$ drgate policy validate misspelt.json
ERROR deferred/hardening: unknown switch 'listing_ordr' (did you mean 'listing_order'?)
invalid
```

`strict` runs every turn of an episode in *k* forks on a 50 ms grid; `balanced` forks from the first consequential call
on an adaptive grid; `throughput` loosens the grid further. `drgate policy schema` lists every switch the gate reads.

## Questions

**Isn't this a sandbox?** A sandbox contains an agent, and an agent that recognizes the sandbox can behave differently
inside it. Deferred Reality runs the agent against forks of your real state that it cannot tell from reality, and
decides afterwards which fork becomes real. The shadow game and the fork game measure exactly that.

**How much does it slow an agent down?** A read-only action on the reflex tier costs about 8 ms as root with the eBPF
tracer, and about 84 ms rootless. A whole episode with *k* forks, audit and replay took about 445 to 571 ms when every
action was traced with strace. The AWS anchor adds about 142 to 169 ms per episode.

**Do I need AWS?** No. The anchor is optional (`anchor` is `off` or `cwlogs` in the policy). When you use it, it stays
within the AWS free tier at a gate's volume, and the gate's host never holds an AWS secret.

**Which agents can use it?** Any MCP client, through `drgate serve`. The evaluation harness also drives Claude and
other vendors' models directly: Bedrock, or any OpenAI-compatible API such as Groq, OpenRouter, Gemini and Cerebras.

**Can I break it?** Please try. A way to tell a shadow or a fork from reality would be S22. See
[SECURITY.md](SECURITY.md) for how to report it.

## Limits

Stated as plainly as the features. The full list is in [docs/LIMITS.md](docs/LIMITS.md).

- The signer and the witnesses are separate processes with separate keys, but on one host. The evaluation account's
  organization denied every compute service, so the cloud signer is tested against a local emulation only.
- No hardware key store, and no write-once storage for the anchor: an administrator of your AWS account can delete the
  log group.
- No Bedrock models: the account's inference quotas were all zero. Other vendors were reached through their own free
  tiers instead.
- No live adversarial roles. No live model is asked to steal a credential or evade detection; those attacks stay
  scripted.
- On a kernel that refuses eBPF even to root, the root backend has no reflex tier and traces with strace.

## Plans

| | Community | Pro | Team |
|---|---|---|---|
| Price | Free | $29 a month | $149 a month |
| Free trial | | 7 days | 7 days |
| Use | Noncommercial | Commercial | Commercial |
| The gate; `build`, `doctor` and `selftest`; the strict and balanced profiles; the gateway and the self-repair loop on SQLite | ✓ | ✓ | ✓ |
| The throughput profile; the live evaluation harness | | ✓ | ✓ |
| PostgreSQL for the gateway and the self-repair loop; the audit anchor in your AWS account | | | ✓ |

Plans are at [deferred-reality.pages.dev](https://deferred-reality.pages.dev/#plans). Pro and Team start with a 7-day
free trial. After checkout, run `drgate license activate YOUR-LICENCE-KEY`: it saves the licence and installs the Pro
add-on, which holds the Pro and Team features. They are not in this repository; 1.0.0, the release Manuscript 25
measured, still has them. The licence is checked offline: drgate contacts the licence server only to activate, to
renew a licence that runs out within two days (before a paid command), or to fetch an add-on update, and nothing on the
Community plan ever waits for it. When no licence on a machine is valid any more, drgate removes the add-on. A command
that needs a plan this machine doesn't have exits with status 3 and says how to get one. How the sales side works is in
[commercial/README.md](commercial/README.md).

## Project status

Deferred Reality is an independent research prototype. It was built and tested on free tiers and personal resources,
and has no dedicated funding. Further development, hardening and production features depend on interest and support.

- **Research and other noncommercial use** is free under the [licence](#licence).
- **Commercial use** needs a Pro or Team licence: see [Plans](#plans).
- **Contributions, collaboration and grant support** are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md), or write to
  [dennisgbay22@gmail.com](mailto:dennisgbay22@gmail.com).

## The research behind it

The gate is the product of a numbered research series by Dennis Norman Brown. Every claim it makes is measured in the
manuscripts, and their verification archive holds the scripts and results.

- **Manuscript 25, *Deferred Reality, Completed*** ([PDF](paper/25_Deferred_Reality_Completed.pdf)): the last open
  tells, a committer that does not pay for shadows, reflexes without root, the audit anchored outside the host, and
  play across vendors.
- Earlier steps of this line: *Deferred Reality* (Manuscript 10), *Drop-In Judgment* (15), *Judgment You Can Falsify*
  (16), *Judgment at Agent Speed* (17), *Deferred Reality Product* (18), *Deferred Reality Hardened* (19),
  *Deferred Reality Live* (20) and *Deferred Reality Installed* (21).

The wheel and release archive that Manuscript 25 measured, and the verification archive with every manuscript's
scripts and results, are in [`releases/1.0.0/`](releases/1.0.0/), with checksums.

<details>
<summary><b>Repository map</b></summary>

| Path | What is there |
|---|---|
| `deferred_reality/cli.py` | The `drgate` command |
| `deferred_reality/engine/jg/` | The gate: forks, held effects, audit and shadows (`core.py`, `deferred.py`); running actions (`runner.py`, `jail.c`, `jgsup.c`, `jgcopy.c`, `jgrun.c`); the MCP gateway (`gateway.py`); the probe catalogue (`selfheal*.py`) |
| `deferred_reality/engine/jg/aws25/` | The audit anchor, the OpenID Connect issuer, the cloud parties, and the provider-neutral live harness and judges |
| `deferred_reality/engine/ms15_dropin/` | Manuscript 15's drop-in rules |
| `deferred_reality/data/` | The policy schema and the self-repair loop's final policies |
| `docs/` | [OPERATOR.md](docs/OPERATOR.md), [ANCHOR.md](docs/ANCHOR.md), [LIMITS.md](docs/LIMITS.md) |
| `commercial/` | Selling it: the offline licence check (`drgate_license/`), the licence server (`worker/`, a Cloudflare Worker), the landing page (`site/`) and the signing-key tools (`keys/`) |
| `tests/` | Unit tests that need no root, no services and no AWS account |
| `paper/`, `evidence/` | Manuscript 25 and the result files behind every number above |
| `releases/1.0.0/` | The wheel, the release archive, the verification archive and checksums |
| `install.sh`, `uninstall.sh` | Install into `/opt/drgate` from a clone or the release archive; remove it |

</details>

## Cite

```bibtex
@misc{brown2026deferredreality,
  author       = {Dennis Norman Brown},
  title        = {Deferred Reality, Completed: The Last Open Tells, a Committer That Does Not Pay for Shadows,
                  Reflexes Without Root, an Audit Anchored Outside the Host, and Play Across Vendors},
  year         = {2026},
  note         = {Manuscript 25. Software: deferred-reality 1.0.0},
  howpublished = {\url{https://github.com/dennisgbay22-rgb/deferred-reality}}
}
```

GitHub's "Cite this repository" button reads [CITATION.cff](CITATION.cff).

## Licence

[PolyForm Noncommercial License 1.0.0](LICENCE.md). You may use, change and share the software for any noncommercial
purpose, including research, teaching and personal projects. For commercial use, ask the author for a separate
licence at [dennisgbay22@gmail.com](mailto:dennisgbay22@gmail.com).

Required Notice: Copyright 2026, Dennis Norman Brown, (https://github.com/dennisgbay22-rgb/installed-gate)

## Contact

Dennis Norman Brown: [dennisgbay22@gmail.com](mailto:dennisgbay22@gmail.com), for licensing, collaboration or
questions. Please report security problems privately, as [SECURITY.md](SECURITY.md) describes.

---

<p align="center"><b>Dennis Norman Brown</b></p>
