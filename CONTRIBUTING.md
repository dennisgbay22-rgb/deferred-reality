# Contributing

Thank you for looking. A few things to know first.

## The licence

The code is under the [PolyForm Noncommercial License 1.0.0](LICENCE.md). You may use, change and share it for any
noncommercial purpose. Commercial use needs a separate licence from the author, Dennis Norman Brown
([dennisgbay22@gmail.com](mailto:dennisgbay22@gmail.com)). By sending a change, you agree that it may be distributed
under the same terms.

## Run the checks

```bash
python3 -m pip install cryptography jsonschema
python3 -m unittest discover -s tests -v          # no root, no services, no AWS account
sudo ./install.sh && sudo drgate selftest --as AN_UNPRIVILEGED_ACCOUNT
sudo drgate heal --db sqlite                      # the self-repair loop: every probe in the catalogue
```

## Where things are

- `deferred_reality/cli.py`: the `drgate` command.
- `deferred_reality/engine/jg/`: the gate. `core.py` and `deferred.py` hold forks, held effects, the audit and
  shadows; `runner.py`, `jail.c`, `jgsup.c` and `jgcopy.c` run actions; `gateway.py` is the MCP gateway; `aws25/` is
  the audit anchor and the cross-vendor harness; `selfheal*.py` is the probe catalogue.
- `docs/`: operating the gate, the anchor, and the limits.
- `paper/` and `evidence/`: the manuscript and the measurements behind every number in the README.

## What a good change looks like

- A new shadow tell comes with a probe that fails with the fix's switch off and passes with it on, like the
  probes in `selfheal25.py`.
- A number in the README or the docs comes with the result file that produced it.
- Limits are stated as plainly as features.
