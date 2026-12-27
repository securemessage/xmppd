#!/bin/sh
# SCRAM restart-window gate: auth-only and whole-service restarts with
# immediate correct-password logins (no 20 s wait). Expects temporary-auth-failure
# only during the restart/boot second, no not-authorized/account-disabled, and
# successful logins after the first seconds.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
bindir=${XMPPD_BINDIR:-$root/zig-out/bin}

for f in xmppd xmppd-core xmppd-auth xmppctl; do
    if [ ! -x "$bindir/$f" ]; then
        echo "error: $bindir/$f not found, run 'zig build' or pass XMPPD_BINDIR" >&2
        exit 2
    fi
done
if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 not found" >&2
    exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
    echo "error: openssl not found" >&2
    exit 2
fi

tmpbase=${TMPDIR:-/var/tmp}
case $tmpbase in
    /tmp|/tmp/*|"") tmpbase=/var/tmp ;;
esac
[ -d "$tmpbase" ] || tmpbase=/var/tmp

exec python3 "$here/scram-restart-window.py" --bindir "$bindir" --tmpdir "$tmpbase"
