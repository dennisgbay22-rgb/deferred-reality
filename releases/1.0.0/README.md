# deferred-reality 1.0.0: downloads

| File | What it is |
|---|---|
| [`deferred-reality-1.0.0.tar.gz`](deferred-reality-1.0.0.tar.gz) | The release archive: source, docs, the wheel in `dist/`, and `install.sh` |
| [`deferred_reality-1.0.0-py3-none-any.whl`](deferred_reality-1.0.0-py3-none-any.whl) | The wheel on its own |
| [`verification_scripts.zip`](verification_scripts.zip) | The scripts and results of every manuscript in the series; Manuscript 25's are in `ms25_completed/` |
| [`SHA256SUMS`](SHA256SUMS) | Checksums for these files, the paper and the licence |

The wheel and the release archive are byte-identical to the ones Manuscript 25 measured (the wheel's sha256 begins
`905bb5c30e49d309`). The repository itself adds the licence file and licence metadata, so a wheel built from a clone
carries them; its code is the same.

In `verification_scripts.zip`, account identifiers were replaced with documentation placeholders (the AWS account and
organization IDs, and a model provider's organization ID), as in [`evidence/`](../../evidence/). Nothing else differs.

## Install from the release archive

```bash
tar xzf deferred-reality-1.0.0.tar.gz && cd deferred-reality-1.0.0
sudo ./install.sh
sudo drgate selftest --as SOME_USER
```

## Check the files

From the repository's top folder:

```bash
sha256sum -c releases/1.0.0/SHA256SUMS
```

Licence: [PolyForm Noncommercial 1.0.0](../../LICENCE.md).

Required Notice: Copyright 2026, Dennis Norman Brown, (https://github.com/dennisgbay22-rgb/installed-gate)
