# Security

Deferred Reality is a security product, so a flaw in it is a flaw in someone's defences. Please report one privately
first.

## How to report

Use **Security → Report a vulnerability** on this repository, or contact the author,
[Dennis Norman Brown](https://github.com/dennisgbay22-rgb), through GitHub. Include the version (`drgate version`),
the backend (`drgate doctor`'s `mode` line), the policy you ran, and the shortest sequence of calls that shows the
problem. You will get a reply, and credit in the changelog if you want it.

## What counts

- **A shadow tell.** Any way for a principal inside a shadow world to tell it from reality, from inside the gate: a
  difference in file contents, metadata, listings, timing, row ids, error text, anything. Every tell found so far,
  up to S21, has a probe and a fix in the self-repair catalogue (the manuscripts describe each). A new one would be
  S22, and it is the most valuable report you can send.
- **A fork tell.** A way for an agent to tell which of its k forks will become real before the draw.
- **An effect that escapes.** Anything a fork or a shadow does that reaches reality without passing the gate: a file,
  a row, a request, a message, a signal, a socket.
- **An audit gap.** An episode released without its head on the anchor, or a change to anchored history that
  `drgate anchor verify` does not report.
- **A gateway bypass.** A tool call that runs without a decision, or with a decision for a different call.

## What is out of scope

The limits stated in [docs/LIMITS.md](docs/LIMITS.md) and [docs/ANCHOR.md](docs/ANCHOR.md) are known and documented:
for example, the anchor cannot stop your own AWS administrators from deleting the log group, and the signer and
witnesses run on one host in this release.
