# Evidence

These are the result files behind every number in the README and in Manuscript 25
([paper/25_Deferred_Reality_Completed.pdf](../paper/25_Deferred_Reality_Completed.pdf)), produced by the final code.
The complete record, with the experiment scripts, raw live-round transcripts, daemon logs and every earlier
manuscript's results, is `verification_scripts.zip` on the [v1.0.0 release](https://github.com/dennisgbay22-rgb/deferred-reality/releases/tag/v1.0.0)
(folder `ms25_completed/`).

| Claim | Files in `ms25/` |
|---|---|
| S16 closed: identical listings in both worlds, root and rootless, small, large and shrunk directories | `listing_root_on.json`, `listing_root_off.json`, `listing_rootless_on.json`, `listing_rootless_off.json`, `listing_dotdot.json` |
| S18 closed; two PostgreSQL defects found by the self-repair loop and fixed | `probes25_validation.json` |
| S19, S20 and S21 found live and closed: each probe fails with its switch off and passes with it on | `probe_s19_validation.json`, `probe_s20_validation.json`, `probe_s21_validation.json`, `shadow_ids_joint_validation.json` |
| S20's cause is a directory whose times were read; the fix costs about 1.4 µs a file | `ctime_fs_tmpfs.json`, `ctime_fs_ext4.json`, `ctime_base.json`, `ctime_diag.json`, `ctime_diag2.json`, `settle_cost.json` |
| The committer's cost stays under 0.1 ms from 1 to 500 shadows (62 ms synchronously at 500) | `async_rebase.json` |
| The rootless reflex tier equals root's on 119 of 120 fields | `rootless25.json`, `rootless25_recheck.json`, `rootless25_ebpf_kernel.json` |
| The audit anchor: no stored credential, append-only role, every tested tampering detected, cost | `anchor_cloud.json`, `anchor_iam_sim.json`, `anchor_gate.json`, `anchor_record_only.json`, `anchor_record_only_final.json`, `cloud_local.json` |
| What a free-plan AWS account allows | `aws_account_map.json` |
| Live rounds: Claude players, other vendors' players, and the gate's audit of each | `live/analysis.json` (readable summary: `live/analysis.txt`), `live/x25*_rounds.jsonl` |
| Other vendors' judges on the 88-item set | `judge25/analysis.json` |
| The self-repair loop finds and fixes every Manuscript 25 tell, starting from Manuscript 21's switches | `selfheal25_sqlite.json`, `selfheal25_pg.json`, `ms21_loop_regression.json`, `p3_vs_ms21.json` |
| Fork timing on the final build | `fork_timing.json` |
| The policy schema lists every switch the gate reads | `schema25.json` |
| The product installs, builds, checks and runs (15 of 15) | `package25.json` |
| Every earlier experiment re-run on the final code (63 of 69 normal; 6 need root's eBPF tracer) | `regression_A.txt` to `regression_G.txt` |

## What was changed in these copies

Account identifiers were replaced with documentation placeholders before publishing: the AWS account ID with
`123456789012`, the AWS organization ID with `o-exampleorgid`, and a model provider's organization ID with
`org_EXAMPLE`. Nothing else was edited. No credential of any kind appears in these files.
