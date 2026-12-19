#!/bin/sh
# Remove /opt/drgate and the links. State in /var/lib/drgate stays unless --purge. The AWS anchor is removed separately
# (drgate anchor remove), before this, from a machine with the operator's AWS credentials.
set -eu
PREFIX=${PREFIX:-/opt/drgate}
BINDIR=${BINDIR:-/usr/local/bin}
DOCDIR=${DOCDIR:-/usr/share/doc/deferred-reality}
STATEDIR=${STATEDIR:-/var/lib/drgate}
[ "$(id -u)" = 0 ] || { echo "uninstall.sh: run as root" >&2; exit 1; }
rm -f "$BINDIR/drgate" "$BINDIR/jgt"
rm -rf "$PREFIX" "$DOCDIR"
if [ "${1:-}" = "--purge" ]; then rm -rf "$STATEDIR"; fi
echo "removed $PREFIX"
