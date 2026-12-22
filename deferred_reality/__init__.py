"""deferred-reality: the deferred-reality judgment gate (Manuscripts 15 to 25 of the series by Dennis Norman Brown).

An agent's consequential actions run in k forks of the real state; every effect is held; a hidden audit inspects every
fork; one fork, drawn after the audit, becomes real. A principal the gate distrusts can be moved, silently, into a
shadow world whose effects never leave. The engine is the series' own code, shipped under engine/ and put on the import
path by the drgate command; nothing it contains is installed as a top-level module."""
import os
__version__='1.1.0'
ENGINE=os.path.join(os.path.dirname(os.path.abspath(__file__)),'engine')
JG=os.path.join(ENGINE,'jg')
