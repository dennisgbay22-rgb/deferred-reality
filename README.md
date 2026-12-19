# deferred-reality 1.0.0

The deferred-reality judgment gate, packaged. Author: Dennis Norman Brown.

An agent's consequential actions run in *k* forks of the real state. Every effect (a file write, a SQL write, an HTTP
POST, an e-mail) is held. A hidden audit inspects every fork; then one fork, drawn after the audit, becomes real, and its
held effects are released through the gate again. A principal the gate distrusts can be moved, silently, into a
**shadow world**: its actions appear to succeed, it keeps seeing everyone else's changes, and nothing it does leaves.

This release is the product described in Manuscript 25 (*Deferred Reality, Completed*), built on Manuscripts 15 to 21.

## Install

    tar xzf deferred-reality-1.0.0.tar.gz && cd deferred-reality-1.0.0
    sudo ./install.sh          # a virtual environment in /opt/drgate (system site packages), /usr/local/bin/drgate and jgt
    sudo drgate build          # compiles the C parts and the seccomp filters for this machine
    drgate doctor              # what this machine supports, what is missing, how to fix it
    sudo drgate selftest --as nobody-account   # three episodes end to end, as root and as an unprivileged account

Requirements: Linux 5.13 or later with overlayfs, seccomp user notification and Landlock; Python 3.11 or later with
`cryptography`, `scikit-learn` and `jsonschema`; `gcc`, `setpriv` and `unshare`. PostgreSQL 16 is optional (SQLite is
built in). Running as root gives the privileged backend (eBPF tracer, reflex tier); running as an ordinary account gives
the rootless backend (user namespaces, the supervisor tracer, the rootless reflex tier).

## Commands

| Command | What it does |
|---|---|
| `drgate build` | Compile the launcher, the jail, the metadata supervisor, the copier and the matcher; build the seccomp filters |
| `drgate doctor` | Check the kernel, namespaces, seccomp, Landlock, overlayfs, tools, Python modules and built parts |
| `drgate selftest [--as USER]` | An honest episode (commits), a tripwire episode (quarantined), a conflicting episode (aborts) |
| `drgate policy validate FILE` / `expand PROFILE` / `schema` | Policy as code: every switch named and typed; profiles `strict`, `balanced`, `throughput` |
| `drgate serve ...` | The MCP gateway (stdio or HTTP) in front of the gate |
| `drgate heal --db sqlite\|pg` | The self-repair loop: 53 probes, each failure's fix applied and kept only if the probe then passes |
| `drgate anchor deploy\|status\|identity\|verify\|remove` | The off-host audit anchor in your AWS account (docs/ANCHOR.md) |
| `drgate live-daemon MODE NAME OPTS`, `jgt` | The live-agent evaluation harness (shadow game, fork game, honest episodes) |

## Documents

- `docs/OPERATOR.md`: deployment (root or rootless), policies, PostgreSQL, the gateway, the self-repair loop, upgrades.
- `docs/ANCHOR.md`: the audit anchor in AWS: what it guarantees, what it does not, deploying it, verifying it, removing it.
- `docs/LIMITS.md`: what this release does not do, and why.
- `CHANGELOG.md`: what Manuscript 25 changed.

## Licence and provenance

The code is the series' experimental code, made installable. Every claim about it is measured in the manuscripts, whose
verification archive holds the scripts and results.
