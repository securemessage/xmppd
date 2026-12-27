#!/bin/sh
# Two-process archive coexistence lane (T197 item 1, R9 lock bug).
#
# xmppd-auth-oidc and xmppd-core run as separate processes against ONE db tree
# ({db}/auth, {db}/op LMDB, {db}/archive RocksDB). The auth daemon probes the
# archive at startup; that probe must never take archive/LOCK or provision the
# store, or core exits with error.StorageOpenFailed and the supervisor restarts
# it in a loop (the live failure in r9-oidc-lock-bug.log).
#
# Scenarios:
#   existing_archive  archive already created, auth starts first, then core
#   fresh_install     no archive yet; auth must not create or lock it, core creates it
#   core_restart      core restarts (stop + start) while auth keeps running
#   claim_blocked     a row core writes after auth started must block auto-claim
#
# claim_blocked drives a real first login with test/integration/oidc-login-helper.py:
# a mock OIDC IdP (HTTPS /token password grant, /certs RS256 JWKS) plus a raw
# OAUTHBEARER client. It logs in a fresh subject so the auto-claim succeeds, sends
# a chat stanza to lateuser@localhost so core archives it, reads the archived row
# back through MAM, then attempts lateuser's own first login. That attempt must be
# refused by the account-data probe, and a third subject with no data must still be
# claimed. Only the scenario needs python3 and openssl; without them it reports
# SKIP, otherwise the expected outcome is five passes and no skips.
#
# Expected results:
#   baseline 7e78ada: existing_archive, fresh_install, core_restart and
#   claim_blocked FAIL. The auth probe opens the archive read-write, holds
#   archive/LOCK (or creates the store on a fresh install) and core exits on
#   RocksDbOpenFailed.
#   fixed backend: all five PASS, so the summary line is passed=5 failed=0
#   skipped=0.
#
# Usage:
#   sh test/integration/oidc-archive-coexistence.sh [-b BINDIR] [scenario ...]
#
# Options / environment:
#   -b DIR, XMPPD_BINDIR  directory holding xmppd-core and xmppd-auth-oidc
#                         (default: <repo>/zig-out/bin). Point it at a baseline
#                         build's bin dir to reproduce the failure.
#   XMPP_PORT             first c2s port (default: a random free port). Each
#                         further scenario takes the next port up.
#   XMPPD_OIDC_LOGIN_HELPER  override the in-repo mock IdP login helper
#   KEEP=1                leave the scratch directory in place and print it
#   TMPDIR                scratch root; never /tmp
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)

bindir=${XMPPD_BINDIR:-$root/zig-out/bin}
scenarios=
while [ $# -gt 0 ]; do
    case $1 in
        -b) shift; bindir=${1:?-b needs a directory} ;;
        -b=*) bindir=${1#-b=} ;;
        -h|--help)
            awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
            exit 0
            ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *) scenarios="$scenarios $1" ;;
    esac
    shift
done
if [ -z "$scenarios" ]; then
    scenarios="existing_archive fresh_install core_restart claim_blocked"
fi

for f in xmppd-core xmppd-auth-oidc; do
    if [ ! -x "$bindir/$f" ]; then
        echo "error: $bindir/$f not found, run 'zig build' or pass -b BINDIR" >&2
        exit 2
    fi
done

# The claim_blocked scenario needs a mock IdP and an OAUTHBEARER client. Both live
# in this repository (oidc-login-helper.py); XMPPD_OIDC_LOGIN_HELPER overrides it.
login_helper=${XMPPD_OIDC_LOGIN_HELPER:-$here/oidc-login-helper.py}
helper_python=$(command -v python3 || true)
if [ -f "$login_helper" ] && [ -n "$helper_python" ] && command -v openssl >/dev/null 2>&1; then
    helper_has_oidc=1
else
    helper_has_oidc=
fi

run_helper() {
    "$helper_python" "$login_helper" "$@"
}

# Scratch never lives in /tmp: TMPDIR wins, /var/tmp is the portable fallback.
tmpbase=${TMPDIR:-/var/tmp}
case $tmpbase in
    /tmp|/tmp/*|"") tmpbase=/var/tmp ;;
esac
if [ ! -d "$tmpbase" ]; then
    tmpbase=/var/tmp
fi
tmp=$(mktemp -d "$tmpbase/xmppd-coexist.XXXXXX")

pick_port() {
    i=0
    while [ $i -lt 20 ]; do
        p=$(jot -r 1 20000 45000 2>/dev/null || echo $((20000 + $(date +%s) % 20000)))
        if ! nc -z 127.0.0.1 "$p" 2>/dev/null; then
            echo "$p"
            return
        fi
        i=$((i + 1))
    done
    echo "error: no free port" >&2
    exit 2
}

passed=0
failed=0
skipped=0
run_index=0
run_dir=$tmp
auth_log=$run_dir/auth.log
core_log=$run_dir/core.log
authpid=
corepid=

cleanup() {
    if [ -n "$corepid" ]; then
        kill "$corepid" 2>/dev/null || true
    fi
    if [ -n "$authpid" ]; then
        kill "$authpid" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
    if [ "${KEEP:-0}" = 1 ]; then
        echo "kept scratch: $tmp"
    else
        rm -rf "$tmp"
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
trap '' PIPE

ok() { echo "  PASS: $1"; passed=$((passed + 1)); }
bad() {
    echo "  FAIL: $1"
    failed=$((failed + 1))
    for log in "$auth_log" "$core_log"; do
        if [ -s "$log" ]; then
            echo "  --- $(basename "$log") (tail) ---" >&2
            tail -12 "$log" >&2
        fi
    done
}
skip() { echo "  SKIP: $1"; skipped=$((skipped + 1)); }

# One isolated db tree plus a shared config per scenario. Both daemons read the
# same file; the master is deliberately not involved so the start order is fixed.
new_run() {
    name=$1
    run_index=$((run_index + 1))
    run_dir="$tmp/$name"
    db="$run_dir/db"
    if [ -n "${XMPP_PORT:-}" ]; then
        port=$((XMPP_PORT + run_index - 1))
    else
        port=$(pick_port)
    fi
    # The mock IdP of claim_blocked listens on its own loopback port.
    idp_port=$(pick_port)
    while [ "$idp_port" = "$port" ]; do
        idp_port=$(pick_port)
    done
    auth_log="$run_dir/auth.log"
    core_log="$run_dir/core.log"
    authpid=
    corepid=
    mkdir -p "$db"
    cat > "$run_dir/xmppd.conf" <<EOF
[server]
hostname = localhost
bind_address = 127.0.0.1
c2s_port = $port
db_path = $db
[core]
workers = 1
[muc]
host = conference.localhost
[tls]
enabled = false
[auth]
socket = $run_dir/auth.sock
rate_limit = false
[oidc]
issuer = https://idp.invalid/
client_id = xmppd
client_secret = test-secret
token_endpoint = https://idp.invalid/token
jwks_uri = https://idp.invalid/certs
user_domain = localhost
localpart_claim = preferred_username
EOF
}

start_auth() {
    "$bindir/xmppd-auth-oidc" --config "$run_dir/xmppd.conf" > "$auth_log" 2>&1 &
    authpid=$!
    i=0
    while [ $i -lt 50 ]; do
        if [ -S "$run_dir/auth.sock" ]; then
            return 0
        fi
        if ! kill -0 "$authpid" 2>/dev/null; then
            return 1
        fi
        i=$((i + 1))
        sleep 0.2
    done
    return 1
}

# Core is up once its c2s port accepts. On a locked archive it exits before
# that, which is the baseline symptom this lane catches.
start_core() {
    "$bindir/xmppd-core" --config "$run_dir/xmppd.conf" > "$core_log" 2>&1 &
    corepid=$!
    i=0
    while [ $i -lt 75 ]; do
        if nc -z 127.0.0.1 "$port" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$corepid" 2>/dev/null; then
            return 1
        fi
        i=$((i + 1))
        sleep 0.2
    done
    return 1
}

stop_core() {
    if [ -n "$corepid" ]; then
        kill "$corepid" 2>/dev/null || true
        wait "$corepid" 2>/dev/null || true
        corepid=
    fi
}

auth_alive() {
    if [ -z "$authpid" ]; then
        return 1
    fi
    kill -0 "$authpid" 2>/dev/null
}

core_blames_lock() {
    if [ ! -f "$core_log" ]; then
        return 1
    fi
    grep -q "failed to open archive DB" "$core_log" && grep -qi "lock file" "$core_log"
}

# Seed an archive the way a running server does: let core create it once.
seed_archive() {
    if ! start_core; then
        return 1
    fi
    stop_core
    [ -d "$db/archive" ]
}

report_core_failure() {
    label=$1
    if core_blames_lock; then
        bad "$label: core exited on archive/LOCK held by the auth probe"
    else
        bad "$label: core failed to start (see log tail)"
    fi
}

run_existing_archive() {
    new_run existing_archive
    if ! seed_archive; then
        bad "existing_archive: could not seed an archive with core"
        return
    fi
    if ! start_auth; then
        bad "existing_archive: xmppd-auth-oidc did not come up on an existing archive"
        return
    fi
    if start_core; then
        ok "existing_archive: core serves while xmppd-auth-oidc holds its archive probe"
    else
        report_core_failure "existing_archive"
    fi
}

run_fresh_install() {
    new_run fresh_install
    if ! start_auth; then
        bad "fresh_install: xmppd-auth-oidc did not come up on a missing archive"
        return
    fi
    if [ -e "$db/archive" ]; then
        bad "fresh_install: the auth probe provisioned $db/archive on a fresh install"
        return
    fi
    ok "fresh_install: auth probe leaves a missing archive missing"
    if start_core; then
        if [ -d "$db/archive" ]; then
            ok "fresh_install: core provisions the archive and serves"
        else
            bad "fresh_install: core served without provisioning the archive"
        fi
    else
        report_core_failure "fresh_install"
    fi
}

run_core_restart() {
    new_run core_restart
    if ! seed_archive; then
        bad "core_restart: could not seed an archive with core"
        return
    fi
    if ! start_auth; then
        bad "core_restart: xmppd-auth-oidc did not come up on an existing archive"
        return
    fi
    if ! start_core; then
        report_core_failure "core_restart (first start)"
        return
    fi
    stop_core
    # The auth daemon keeps its probe handle open across the restart. A held
    # lock here is the production symptom: the restarted core never returns.
    if ! start_core; then
        report_core_failure "core_restart (restart)"
        return
    fi
    if auth_alive; then
        ok "core_restart: core restarts while xmppd-auth-oidc keeps running"
    else
        bad "core_restart: xmppd-auth-oidc died while core restarted"
    fi
}

run_claim_blocked() {
    new_run claim_blocked
    if [ -z "$helper_has_oidc" ]; then
        skip "claim_blocked: needs python3 and openssl for $login_helper"
        return
    fi
    # The [oidc] endpoints are read once at daemon start, so the mock IdP must be
    # configured into the file before xmppd-auth-oidc comes up.
    if ! run_helper configure --state "$run_dir/idp" --config "$run_dir/xmppd.conf" \
        --port "$idp_port"; then
        bad "claim_blocked: could not point [oidc] at the mock IdP"
        return
    fi
    if ! start_auth; then
        bad "claim_blocked: xmppd-auth-oidc did not come up on a missing archive"
        return
    fi
    if ! start_core; then
        report_core_failure "claim_blocked"
        return
    fi
    if run_helper scenario --state "$run_dir/idp" --port "$port" \
        --idp-port "$idp_port" --auth-log "$auth_log" --core-log "$core_log"; then
        ok "claim_blocked: archive data written after auth started refused the auto-claim"
    else
        bad "claim_blocked: auto-claim was not refused for a localpart holding archive data"
    fi
}

echo "=== xmppd-auth-oidc / xmppd-core archive coexistence ==="
echo "bindir:  $bindir"
echo "scratch: $tmp"

for s in $scenarios; do
    echo "--- $s ---"
    case $s in
        existing_archive) run_existing_archive ;;
        fresh_install) run_fresh_install ;;
        core_restart) run_core_restart ;;
        claim_blocked) run_claim_blocked ;;
        *) echo "error: unknown scenario $s" >&2; exit 2 ;;
    esac
    stop_core
    if [ -n "$authpid" ]; then
        kill "$authpid" 2>/dev/null || true
        wait "$authpid" 2>/dev/null || true
        authpid=
    fi
done

echo ""
echo "coexistence summary: passed=$passed failed=$failed skipped=$skipped"
if [ $failed -gt 0 ]; then
    exit 1
fi
if [ -n "${XMPP_REQUIRE_ALL:-}" ] && [ $skipped -gt 0 ]; then
    exit 1
fi
exit 0
