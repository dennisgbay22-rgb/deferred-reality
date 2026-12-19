#!/bin/sh
# Install deferred-reality into /opt/drgate (a virtual environment that uses the system's cryptography, scikit-learn
# and jsonschema) and link /usr/local/bin/drgate and /usr/local/bin/jgt (PREFIX, BINDIR, DOCDIR and STATEDIR choose
# other places). The wheel next to this script or in dist/ is used if there is one (the release archive); otherwise,
# in a clone of the repository, the wheel is built from the source tree first. Then run `drgate build` (compiles the
# C parts and filters for this machine) and `drgate doctor`. Needs root.
set -eu
PREFIX=${PREFIX:-/opt/drgate}
BINDIR=${BINDIR:-/usr/local/bin}
DOCDIR=${DOCDIR:-/usr/share/doc/deferred-reality}
STATEDIR=${STATEDIR:-/var/lib/drgate}
HERE=$(cd "$(dirname "$0")" && pwd)
WHEEL=$(ls "$HERE"/dist/deferred_reality-*.whl "$HERE"/deferred_reality-*.whl 2>/dev/null | tail -1)
[ "$(id -u)" = 0 ] || { echo "install.sh: run as root" >&2; exit 1; }
[ -n "$WHEEL" ] || [ -f "$HERE/pyproject.toml" ] || { echo "install.sh: no deferred_reality-*.whl next to this script or in dist/, and no source tree to build one from" >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3, 11)' || { echo "install.sh: Python 3.11 or later is required" >&2; exit 1; }
for m in cryptography sklearn jsonschema; do python3 -c "import $m" 2>/dev/null || echo "install.sh: warning: python3 module $m is missing (see drgate doctor)" >&2; done
for t in gcc setpriv unshare; do command -v $t >/dev/null || echo "install.sh: warning: $t not found (apt install gcc util-linux)" >&2; done
python3 -m venv --system-site-packages "$PREFIX"
if [ -z "$WHEEL" ]; then
    # A clone of the repository: build the wheel from a copy of the source tree, so the clone stays clean.
    BUILD=$(mktemp -d)
    mkdir "$BUILD/src"
    tar -C "$HERE" --exclude=./.git --exclude=./dist --exclude=./build --exclude=./paper --exclude=./evidence \
        --exclude=./assets -cf - . | tar -C "$BUILD/src" -xf -
    echo "building the wheel from the source tree"
    "$PREFIX/bin/pip" wheel -q --no-deps --no-build-isolation -w "$BUILD/dist" "$BUILD/src" >/dev/null 2>&1 \
        || "$PREFIX/bin/pip" wheel -q --no-deps -w "$BUILD/dist" "$BUILD/src" >/dev/null \
        || { echo "install.sh: could not build the wheel (pip needs setuptools 77 or later, installed or fetched from PyPI)" >&2; exit 1; }
    WHEEL=$(ls "$BUILD"/dist/deferred_reality-*.whl | tail -1)
fi
"$PREFIX/bin/pip" install --no-index --no-deps --force-reinstall "$WHEEL" >/dev/null
mkdir -p "$BINDIR" && ln -sf "$PREFIX/bin/drgate" "$BINDIR/drgate" && ln -sf "$PREFIX/bin/jgt" "$BINDIR/jgt"
mkdir -p "$DOCDIR" "$STATEDIR" && cp "$HERE"/README.md "$HERE"/CHANGELOG.md "$HERE"/LICENCE.md "$HERE"/docs/*.md "$DOCDIR"/ 2>/dev/null || true
chmod -R a+rX "$PREFIX"
echo "installed $(basename "$WHEEL") into $PREFIX"
"$BINDIR/drgate" build && chmod -R a+rX "$PREFIX"
"$BINDIR/drgate" doctor || true
echo "next: drgate selftest [--as AN_UNPRIVILEGED_ACCOUNT]"
