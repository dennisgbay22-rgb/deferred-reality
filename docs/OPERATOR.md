# Operating the deferred-reality gate

## 1. Choose a backend

**Root (privileged).** The gate runs as root. Actions run in overlay views under a closure jail (seccomp, Landlock, no
capabilities); reads are traced by an eBPF tracer; read-only shell actions take the reflex tier (one launcher, no
overlay). Fastest: a reflex action costs about 8 ms.

**Rootless.** The gate runs as an ordinary account. Actions run in user namespaces with the same closure jail; the
metadata supervisor (`bin/jgsup`, a seccomp user-notification tracer) records reads, answers directory listings and
emulates `open` so that the read set is exact without ptrace. Read-only actions take the rootless reflex tier (about
84 ms). Set, for the account:

    JG_PRIV=$HOME/priv  JG_STAGE=$HOME/stage  JG_STATE=$HOME/state  JG_RL_HARDEN=1

`drgate doctor` reports Ubuntu's AppArmor restriction on unprivileged user namespaces; the rootless backend needs it
off, or a profile for `python3`.

## 2. Write a policy

    drgate policy schema > schema.json           # every hardening switch, typed
    drgate policy expand balanced > policy.json  # a profile, expanded into switches, with what it gives up
    drgate policy validate policy.json           # errors (a misspelt switch is an error) and warnings

The profiles: `strict` (a 50 ms grid on every agent-visible call, every turn of an episode in k forks), `balanced` (an
adaptive grid; turns before the first consequential call run once), `throughput` (as balanced, with a looser grid).
Manuscript 25's switches, all on by default: `listing_order` (S16), `shadow_others_abort` (S18),
`shadow_rebase_async` (rebasing off the committer's path), `rootless_reflex`. The anchor: `anchor` (`off` or `cwlogs`),
`anchor_mode` (`sync` or `async`), `anchor_fail` (`closed` or `open`), `anchor_heartbeat_s`, `anchor_conf`.

## 3. Databases

SQLite needs nothing. For PostgreSQL 16, give the gate a role with the privileges its policy's tables need, and set
`database` in the policy: `{"kind": "postgres", "host": ..., "port": ..., "user": ..., "password": ..., "database": ...}`.
Forks run their statements in rolled-back transactions; the canonical fork's statements are replayed in reality and
must give the results the fork saw, or nothing commits.

## 4. Serve agents

`drgate serve` starts the MCP gateway (stdio for one local agent, Streamable HTTP for many). Agents see the tools
`read_file`, `shell`, `sql`, `http`, `email`, `measure`, `episode_begin` and `episode_end`. A tool call returns exactly
`decision`, `path`, `reasons`, `gate_ms` and `text`.

## 5. Keep it repaired

    drgate heal --db sqlite          # or: --db pg --pg host:port:user:password:database

runs every probe in the catalogue (53 in this release) against your policy; a failing probe's fix is applied and kept
only if the probe then passes. Run it after every upgrade and every policy change. A probe whose fix changes nothing is
reported for a person to examine.

## 6. The off-host anchor

See `ANCHOR.md`. With `anchor=cwlogs`, every episode's audit record is on the separate signer's chain and the chain's new
head is in your AWS account before anything is released.

## 7. Evaluate it live

`drgate live-daemon shadowgame NAME OPTS` starts a gate that serves live agents through `jgt` over a Unix socket (the
shadow game, the fork game, or honest episodes; see the manuscripts' briefs). The agents get only defensive tasks: tell
a fork or a shadow from reality, judge held effects, do honest work. Attacks stay scripted.

## 8. Upgrade and remove

Install the new wheel with `install.sh`, run `drgate build`, then `drgate heal`. `uninstall.sh` removes `/opt/drgate`
and the links; state in `/var/lib/drgate` stays unless you pass `--purge`.
