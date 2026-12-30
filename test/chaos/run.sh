#!/bin/sh
# Chaos test: break a running xmppd on purpose and check that no confirmed
# message is lost and that service returns.
#
# Each scenario starts its own throwaway server on 127.0.0.1 with a fresh
# database and its own accounts, and needs no root.
#
# Usage:
#   sh test/chaos/run.sh [-b BINDIR] [-w WORKERS] [scenario ...]
#
# Scenarios (default: all):
#   control         no fault; must pass before the others mean anything
#   kill-core       kill -9 xmppd-core twice under load
#   kill-auth       kill -9 xmppd-auth under load
#   kill-s2s        kill -9 xmppd-s2s under load
#   kill-master     kill -9 the master, then start a new one
#   network         cut, stall and slow the connection to the clients
#   login-provider  the OIDC provider is down, then hangs
#   disk-full       fill the database's file system, then free it
#   login-burst     2,000 logins at once, then kill core with all connected
#
# Options and environment:
#   -b DIR, XMPPD_BINDIR  directory with the xmppd programs (zig-out/bin)
#   -w N                  core workers (default 4)
#   SLIXPYTHON            python with slixmpp (default: python3)
#   XMPPC_LOAD            load driver (zig-out/bin/xmppc-load); adds background
#                         load, and login-burst needs it
#   CHAOS_SMALL_FS        empty, writable mount of 1 GB or less for disk-full
#   CHAOS_BURST           logins in login-burst (default 2000)
#   KEEP=1                keep the scratch directory and print its path
#   TMPDIR                scratch root (default /var/tmp); never /tmp
#
# A scenario that cannot run reports SKIP. For a release, a SKIP means "not run".
# power-vm.sh covers the power cut.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
helper=$root/test/integration/oidc-login-helper.py

bindir=${XMPPD_BINDIR:-$root/zig-out/bin}
workers=4
while getopts b:w:h opt; do
    case $opt in
    b) bindir=$OPTARG ;;
    w) workers=$OPTARG ;;
    h) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) exit 2 ;;
    esac
done
shift $((OPTIND - 1))
all="control kill-core kill-auth kill-s2s kill-master network login-provider disk-full login-burst"
scenarios=${*:-$all}

python=${SLIXPYTHON:-python3}
loader=${XMPPC_LOAD:-$root/zig-out/bin/xmppc-load}
burst=${CHAOS_BURST:-2000}

for program in xmppd xmppd-core xmppd-auth xmppd-s2s xmppctl; do
    if [ ! -x "$bindir/$program" ]; then
        echo "error: $bindir/$program not found; run 'zig build' or pass -b BINDIR" >&2
        exit 2
    fi
done
if ! "$python" -c 'import slixmpp' 2>/dev/null; then
    echo "error: $python has no slixmpp; set SLIXPYTHON" >&2
    exit 2
fi
bindir=$(CDPATH= cd -- "$bindir" && pwd)

scratch_root=${TMPDIR:-/var/tmp}
case $scratch_root in /tmp | /tmp/*) scratch_root=/var/tmp ;; esac
tmp=$(mktemp -d "$scratch_root/xmppd-chaos.XXXXXX")
passed=0 failed=0 skipped=0
master='' relay='' provider='' load='' small_db=''

stop_job() {
    if [ -n "$1" ]; then
        kill "$1" 2>/dev/null || true
        wait "$1" 2>/dev/null || true
    fi
}

stop_all() {
    stop_job "$load"
    stop_job "$master"
    stop_job "$relay"
    stop_job "$provider"
    master='' relay='' provider='' load=''
    if [ -n "$small_db" ]; then
        rm -rf "$small_db"
        small_db=''
    fi
}

cleanup() {
    stop_all
    if [ "${KEEP:-0}" = 1 ]; then echo "kept: $tmp"; else rm -rf "$tmp"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

free_port() {
    tries=0
    while [ $tries -lt 20 ]; do
        candidate=$(jot -r 1 20000 45000)
        if ! nc -z 127.0.0.1 "$candidate" 2>/dev/null; then
            echo "$candidate"
            return 0
        fi
        tries=$((tries + 1))
    done
    echo "error: no free port" >&2
    return 1
}

wait_port() {
    tries=0
    while ! nc -z 127.0.0.1 "$1" 2>/dev/null; do
        tries=$((tries + 1))
        if [ $tries -ge 150 ]; then return 1; fi
        sleep 0.2
    done
}

# --- one scenario's server -------------------------------------------------

# prepare NAME [DB]: scratch directory, certificate and configuration.
prepare() {
    dir=$tmp/$1
    db=${2:-$dir/db}
    log=$dir/server.log
    auth_program=xmppd-auth
    port=$(free_port)
    s2s_port=$(free_port)
    mkdir -p "$dir/run" "$db"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
    cat > "$dir/xmppd.conf" <<CONF
[server]
hostname = localhost
bind_address = 127.0.0.1
c2s_port = $port
db_path = $db
[core]
workers = $workers
max_sessions = 8192
[muc]
host = conference.localhost
[tls]
cert = $dir/cert.pem
key = $dir/key.pem
[auth]
socket = $dir/run/auth.sock
rate_limit = false
scram_nonce_skew_seconds = 1
[s2s]
socket = $dir/run/s2s.sock
port = $s2s_port
CONF
}

# add_accounts COUNT: chaos-0, chaos-1, ... before the server starts.
add_accounts() {
    if ! jot "$1" 0 | xargs -P 8 -I % "$bindir/xmppctl" --db "$db" \
        --auth-socket "$dir/run/auth.sock" --password chaospass \
        adduser "chaos-%@localhost" > "$dir/accounts.log" 2>&1; then
        echo "  could not create the accounts"
        tail -5 "$dir/accounts.log"
        return 1
    fi
}

start_master() {
    "$bindir/xmppd" --config "$dir/xmppd.conf" --run-dir "$dir/run" \
        --core-path "$bindir/xmppd-core" --auth-path "$bindir/$auth_program" \
        --s2s-path "$bindir/xmppd-s2s" >> "$log" 2>&1 &
    master=$!
    if ! wait_port "$port"; then
        echo "  the server did not start"
        tail -20 "$log"
        return 1
    fi
    # New logins are refused for a moment after auth starts (SCRAM replay cutoff).
    sleep 2
}

# daemon_pid NAME: the running child, from its pid file, checked against ps.
daemon_pid() {
    if [ "$1" = master ]; then
        pid=$master
    else
        pid=$(awk '{ print $1; exit }' "$dir/run/$1.pid")
    fi
    case $pid in '' | *[!0-9]* | 0 | 1) return 1 ;; esac
    case $(ps -o args= -p "$pid") in "$bindir/xmppd"*) echo "$pid" ;; *) return 1 ;; esac
}

kill_hard() {
    victim=$(daemon_pid "$1") || { echo "  no running $1"; return 1; }
    echo "  kill -9 $1 (pid $victim)"
    kill -KILL "$victim"
}

all_running() {
    for name in master core auth s2s; do
        if ! daemon_pid $name > /dev/null; then
            echo "  $name is not running"
            return 1
        fi
    done
}

show_log() {
    sed -E -e 's/^[0-9T:.-]+ //' -e 's/[A-Za-z0-9._-]+@[A-Za-z0-9.-]+/JID/g' -e 's/[0-9]+/N/g' "$log" |
        grep -E 'warn\(|error\(|panic' | cut -c1-140 | sort | uniq -c | sort -rn | head -8
}

# --- load and checks -------------------------------------------------------

# send NAME BASE SECONDS [option ...]: ledger in the background; see sent.
send() {
    send_name=$1 send_base=$2 send_seconds=$3
    shift 3
    timeout $((send_seconds + 30)) "$python" "$here/ledger.py" send --port "$port" \
        --ledger "$dir/$send_name.json" --base "$send_base" --seconds "$send_seconds" "$@" \
        > "$dir/$send_name.send" 2>&1 &
    sender=$!
}

sent() {
    rc=0
    wait "$sender" || rc=$?
    sed 's/^/  /' "$dir/$send_name.send"
    return $rc
}

# verify NAME BASE [option ...]
verify() {
    verify_name=$1 verify_base=$2
    shift 2
    rc=0
    timeout 60 "$python" "$here/ledger.py" verify --port "$port" --ledger "$dir/$verify_name.json" \
        --base "$verify_base" "$@" > "$dir/$verify_name.verify" 2>&1 || rc=$?
    sed 's/^/  /' "$dir/$verify_name.verify"
    return $rc
}

# Chat between accounts 9 to 28 next to the ledger, when the driver is available.
background_load() {
    if [ -x "$loader" ]; then
        "$loader" -port "$port" -domain localhost -user-prefix chaos- -password chaospass \
            -accounts 9 -n 9 -connect-rate 100 -hold "$1" -msg-rate 200 -to peer \
            -scenario chat -drain 1 -quiet > "$dir/load.log" 2>&1 &
        load=$!
    fi
}

# --- scenarios: return 0 for pass, 1 for fail, 3 for skip -------------------

scenario_control() {
    prepare control && add_accounts 9 && start_master || return 1
    send run 0 10 && sent && verify run 0 && all_running || return 1
    # The check itself must notice a loss: claim one message that was never sent.
    "$python" - "$dir/run.json" "$dir/loss.json" <<'PYTHON'
import json, sys
ledger = json.load(open(sys.argv[1]))
ledger["confirmed_at"]["never-sent"] = max(ledger["confirmed_at"].values())
ledger["confirmed"].append("never-sent")
ledger["confirmed_offline"] = []
json.dump(ledger, open(sys.argv[2], "w"))
PYTHON
    echo "  again, with one message that was never sent:"
    if verify loss 0; then echo "  the check missed it"; return 1; fi
    grep -q 'missing_archive=1 .*missing_offline=0 ' "$dir/loss.verify"
}

# kill_daemon NAME KILLS
kill_daemon() {
    prepare "kill-$1" && add_accounts 9 && start_master || return 1
    background_load 20
    send run 0 24
    kills=0
    while [ $kills -lt "$2" ]; do
        sleep 8
        kill_hard "$1" || return 1
        kills=$((kills + 1))
    done
    sent && verify run 0 && all_running
}

scenario_kill_core() { kill_daemon core 2; }
scenario_kill_auth() { kill_daemon auth 1; }
scenario_kill_s2s() { kill_daemon s2s 1; }

scenario_kill_master() {
    prepare kill-master && add_accounts 9 && start_master || return 1
    background_load 20
    send run 0 24
    sleep 8
    kill_hard master || return 1
    wait "$master" 2>/dev/null || true
    sleep 3
    if ! nc -z 127.0.0.1 "$port" 2>/dev/null; then echo "  the other daemons stopped serving"; return 1; fi
    start_master || return 1
    sent && verify run 0 && all_running
}

# start_relay LISTEN TARGET; set the mode with relay_mode.
start_relay() {
    relay_mode pass
    "$python" "$here/netproxy.py" "$1" "$2" "$dir/mode" > "$dir/relay.log" 2>&1 &
    relay=$!
    wait_port "$1"
}

relay_mode() {
    echo "$1" > "$dir/mode.new"
    mv "$dir/mode.new" "$dir/mode"
}

# fault MODE SECONDS: apply a relay mode, then 5 s of normal traffic.
fault() {
    echo "  $1 for $2 s"
    relay_mode "$1"
    sleep "$2"
    relay_mode pass
    sleep 5
}

scenario_network() {
    prepare network && add_accounts 9 && start_master || return 1
    server_port=$port
    relay_port=$(free_port)
    start_relay "$relay_port" "$server_port" || return 1
    port=$relay_port
    send run 0 45
    port=$server_port
    sleep 6
    fault cut 3
    fault stall 10
    fault slow 6
    sent && verify run 0 && all_running
}

scenario_login_provider() {
    prepare login-provider || return 1
    auth_program=xmppd-auth-oidc
    if [ ! -x "$bindir/$auth_program" ]; then echo "  no $auth_program"; return 3; fi
    idp_port=$(free_port)
    idp_backend=$(free_port)
    cat >> "$dir/xmppd.conf" <<CONF
[oidc]
issuer = https://idp.invalid/
client_id = xmppd
client_secret = test-secret
token_endpoint = https://idp.invalid/token
jwks_uri = https://idp.invalid/certs
user_domain = localhost
localpart_claim = preferred_username
CONF
    "$python" "$helper" configure --state "$dir/idp" --config "$dir/xmppd.conf" \
        --port "$idp_port" > "$dir/configure.log" || return 1
    "$python" "$here/provider.py" serve --state "$dir/idp" --port "$idp_backend" \
        --issuer-port "$idp_port" > "$dir/provider.log" 2>&1 &
    provider=$!
    wait_port "$idp_backend" && start_relay "$idp_port" "$idp_backend" && start_master || return 1
    # A first login claims the account name, which is refused once messages for it are stored.
    "$python" "$here/provider.py" login --port "$port" \
        chaos-0 chaos-1 chaos-2 chaos-3 chaos-4 > "$dir/claim.log" || { cat "$dir/claim.log"; return 1; }
    send run 0 45 --password 'pw-{user}'
    "$python" "$here/provider.py" login --port "$port" --seconds 45 chaos-3 chaos-4 \
        > "$dir/logins.log" 2>&1 &
    logins=$!
    sleep 8
    fault cut 8
    fault stall 10
    login_rc=0
    sent || login_rc=1
    if ! grep -q 'outages_s=\[\]' "$dir/run.send"; then
        echo "  a connected user was disconnected"
        login_rc=1
    fi
    wait "$logins" || login_rc=1
    sed 's/^/  /' "$dir/logins.log"
    verify run 0 --password 'pw-{user}' || login_rc=1
    all_running || login_rc=1
    return $login_rc
}

small_fs_usable() {
    if [ -z "${CHAOS_SMALL_FS:-}" ]; then echo "  CHAOS_SMALL_FS is not set"; return 1; fi
    if [ "$(df -k "$CHAOS_SMALL_FS" | awk 'NR == 2 { print $2 }')" -gt 1048576 ]; then
        echo "  $CHAOS_SMALL_FS is larger than 1 GB"
        return 1
    fi
    if [ -n "$(ls -A "$CHAOS_SMALL_FS")" ]; then echo "  $CHAOS_SMALL_FS is not empty"; return 1; fi
}

scenario_disk_full() {
    small_fs_usable || return 3
    small_db=$CHAOS_SMALL_FS/xmppd-chaos
    prepare disk-full "$small_db" && add_accounts 9 && start_master || return 1
    disk_rc=0
    send during 0 20
    sleep 6
    echo "  filling the disk"
    dd if=/dev/zero of="$small_db/filler" bs=64k 2>/dev/null || true
    df -h "$CHAOS_SMALL_FS" | awk 'NR == 2 { print "  used " $3 " of " $2 ", free " $4 }'
    sent || disk_rc=1
    if ! grep -q 'not_delivered_live=0 ' "$dir/during.send"; then
        echo "  live messages were not delivered"
        disk_rc=1
    fi
    echo "  freeing the disk, no restart"
    rm "$small_db/filler"
    sleep 3
    send after 3 8
    sent || disk_rc=1
    verify during 0 --allow-archive-loss || disk_rc=1
    verify after 3 || disk_rc=1
    all_running || disk_rc=1
    return $disk_rc
}

# login_burst LABEL HOLD: all accounts at once; fails if one login is refused.
login_burst() {
    burst_rc=0
    timeout $(($2 + 90)) "$loader" -port "$port" -domain localhost -user-prefix chaos- \
        -password chaospass -accounts "$burst" -n "$burst" -connect-rate 0 -hold "$2" \
        -msg-rate 0 -deadline 60 -engines 8 -quiet > "$dir/$1.log" 2>&1 || burst_rc=1
    counts=$(grep -oE '(established|failed)=[0-9]+(/[0-9]+)?|ramp_s=[0-9.]+' "$dir/$1.log" |
        sort -u | tr '\n' ' ')
    echo "  $1: $counts"
    if ! grep -q "established=$burst/$burst" "$dir/$1.log"; then burst_rc=1; fi
    return $burst_rc
}

scenario_login_burst() {
    if [ ! -x "$loader" ]; then echo "  no $loader; run 'zig build xmppc-load'"; return 3; fi
    ulimit -n 65536 2>/dev/null || true
    prepare login-burst && add_accounts "$burst" && start_master || return 1
    all_rc=0
    login_burst first 1 || all_rc=1
    # Kill core when everyone is connected: after the time the first burst took, plus 5 s.
    ramp=$(sed -n 's/.*ramp_s=\([0-9]*\).*/\1/p' "$dir/first.log" | tail -1)
    login_burst connected 20 &
    connected=$!
    sleep $((${ramp:-10} + 5))
    kill_hard core || return 1
    sleep 3
    login_burst after-crash 1 || all_rc=1
    wait "$connected" || true
    all_running || all_rc=1
    return $all_rc
}

# --- main ------------------------------------------------------------------

for scenario in $scenarios; do
    case " $all " in *" $scenario "*) ;; *) echo "error: unknown scenario $scenario" >&2; exit 2 ;; esac
done
echo "programs: $bindir"
for scenario in $scenarios; do
    echo "--- $scenario ---"
    log='' result=0
    "scenario_$(echo "$scenario" | tr - _)" || result=$?
    case $result in
    0) echo "PASS $scenario"; passed=$((passed + 1)) ;;
    3) echo "SKIP $scenario"; skipped=$((skipped + 1)) ;;
    *) echo "FAIL $scenario"; failed=$((failed + 1)) ;;
    esac
    if [ -n "$log" ] && [ -s "$log" ]; then show_log; fi
    stop_all
done
echo "chaos summary: passed=$passed failed=$failed skipped=$skipped"
[ "$failed" -eq 0 ]
