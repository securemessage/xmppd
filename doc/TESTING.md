# Testing xmppd

## Unit tests

```sh
zig build test
```

Runs every module's test step. Expected: all pass. `zig build test-xmppc`
runs only the lib/xmppc unit suite; `zig build xmppc-smoke` and
`zig build xmppc-load` build the live-network smoke and load binaries.
SQLite test paths are remapped to process-local physical files, including
WAL/SHM cleanup, so concurrent unit binaries can run without deleting or
opening each other's databases.

## Integration suites (slixmpp)

The Python suites in `test/integration/` require slixmpp (1.17 verified). They
target a **local throwaway instance** by default - never the shared test jail.

### Throwaway instance setup

```sh
zig build

# config: /tmp/xmppd-test.conf
#   [server]
#   hostname = localhost
#   bind_address = 127.0.0.1
#   c2s_port = 15222
#   user = <your-user>
#   db_path = /tmp/xmppd-test-db
#   [core]
#   workers = 1          # simple single-worker lane; use run-multiworker.sh
#                        # below for cross-worker coverage
#   [muc]
#   host = conference.localhost
#   [tls]                # REQUIRED for e2e-sm-resume.py (it does STARTTLS)
#   cert = /tmp/xmppd-test-cert.pem
#   key = /tmp/xmppd-test-key.pem
#   [auth]
#   rate_limit = false   # e2e suites make many connects per account/IP; the
#                        # default policy (60/account, 200/IP per 120s) trips
#                        # mid-suite. Same knob for benchmark/load runs.

# self-signed cert (suites use CERT_NONE contexts):
openssl req -x509 -newkey rsa:2048 -keyout /tmp/xmppd-test-key.pem \
    -out /tmp/xmppd-test-cert.pem -days 2 -nodes -subj '/CN=localhost'

# accounts BEFORE starting (xmppctl falls back to direct DB access when no
# auth daemon is running):
./zig-out/bin/xmppctl --db /tmp/xmppd-test-db adduser alice@localhost   --password pass1
./zig-out/bin/xmppctl --db /tmp/xmppd-test-db adduser bob@localhost     --password pass2
./zig-out/bin/xmppctl --db /tmp/xmppd-test-db adduser charlie@localhost --password pass3

# run in foreground (child paths must be absolute):
./zig-out/bin/xmppd --config /tmp/xmppd-test.conf --no-s2s \
    --core-path "$PWD/zig-out/bin/xmppd-core" \
    --auth-path "$PWD/zig-out/bin/xmppd-auth"
```

`--no-s2s` avoids colliding with any real instance on port 5269.

The `rate_limit = false` line above is load-bearing for e2e and
load/benchmark runs (the T32 harness needs it). It can equivalently come
from `--no-rate-limit` on xmppd-auth when running the daemon standalone.
Never set it on a reachable deployment - it removes brute-force protection.

### Environment overrides

All slixmpp suites honour:

| Variable | Default |
|----------|---------|
| `XMPP_HOST` | `127.0.0.1` |
| `XMPP_PORT` | `15222` |
| `XMPP_DOMAIN` | `localhost` |
| `XMPP_MUC_SERVICE` | `conference.$XMPP_DOMAIN` |
| `XMPP_ALICE_PASS` / `XMPP_BOB_PASS` / `XMPP_CHARLIE_PASS` | `pass1` / `pass2` / `pass3` |

`s2s-federation.py` and `client-interop.py` target different topologies and use
their own variables (`XMPPD_HOST`, `XMPPD_C2S_PORT`, `PROSODY_HOST`,
`PROSODY_C2S_PORT`).

### Suites and known-good results

| Suite | Result |
|-------|--------|
| `e2e-sm-resume.py` | 29/29 (XEP-0198 enable/resume/replay) |
| `e2e-chat.py` | all pass (routing, stanza forwarding) |
| `muc-test.py` | 12/12 |
| `e2e-quick-wins.py` | 12/12 |
| `e2e-mam.py` | 7/7 |
| `e2e-subscription.py` | 29/29 |
| `e2e-register-invite.py` | 6/6 (XEP-0077 invite-gated registration, T165) |

`e2e-register-invite.py` needs a *separate* instance: registration enabled
with invites **required** (do not pass `--no-require-invite` / set
`[auth] registration = true` and leave `require_invite` unset), plus an
invite created up front and passed via `XMPP_INVITE_CODE`:

```sh
./zig-out/bin/xmppctl --db /tmp/xmppd-test-db invite create --max-uses 5
# -> prints e.g. INV-XXXXXXXXXXXX
XMPP_INVITE_CODE=INV-XXXXXXXXXXXX python3 test/integration/e2e-register-invite.py
```

It uses a raw socket (STARTTLS via `ssl` module), not slixmpp - slixmpp's
xep_0077 client flow only fires when the server advertises `<register/>`
instead of SASL mechanisms, which xmppd does not do.

Notes:

- The C2S port speaks STARTTLS, not direct TLS. Suites set
  `client.enable_direct_tls = False`; without that slixmpp sends a TLS
  ClientHello first, which the server logs as `error.InvalidEntityReference`
  (T160) and drops - the reconnect then intermittently overruns test timeouts.
- slixmpp `connect()` takes `(host, port)` as two arguments. Passing a tuple
  silently leaves `custom_address` unset and the client falls back to DNS SRV,
  connecting to whatever is on port 5222.

### xmppc smoke client

`test/xmppc/smoke.zig` drives lib/xmppc end to end against the throwaway
instance (TCP, STARTTLS, SCRAM-SHA-256, bind, XEP-0198). It is not built by
`zig build`; build it on demand:

```sh
zig build xmppc-smoke
./zig-out/bin/xmppc-smoke -port 15222 -user alice@localhost -password pass1 -n 3
# -> smoke: ESTABLISHED established=3/3 ... sm_id=... reason=
```

Exit 0 when every session is established. The client uses userland TLS by
default; `-ktls` keeps kTLS armed and is only valid against a non-kTLS peer
or across a real NIC (both ends kTLS over lo0 fails: FreeBSD PR 296498).

### Multi-worker lane

`workers = 1` makes every route local - the whole cross-worker surface (room
sharding, actor messages, MPSC delivery with ABA generation validation) goes
untested, which is how T173 slipped through. `test/integration/run-multiworker.sh`
spins up a self-contained throwaway instance at N workers (default 4) on a
random free port (override with `XMPP_PORT`) and runs the given suites
(default: `muc-test.py`):

```sh
zig build
sh test/integration/run-multiworker.sh            # muc-test at workers=4
sh test/integration/run-multiworker.sh 4 muc-test.py e2e-subscription.py ...
```

Notes:

- The lane uses its own run dir (`--run-dir`), auth socket, db and cert in a
  mktemp dir, so it can coexist with other throwaway instances. The port is
  randomised because a fixed port is NOT enough: xmppd's listener uses
  SO_REUSEPORT, so two concurrently-running lane instances on the same port
  would load-split incoming connections across both servers.
- `e2e-sm-resume.py` exercises T177 cross-worker resume at workers>1: SM-IDs
  embed the owning worker id, and a `<resume/>` landing elsewhere triggers
  the state handoff (`cross-worker SM resume` lines in the server log). It
  lands randomly via SO_REUSEPORT, so a single run may or may not hit the
  cross-worker path - run it a few times and grep the server log for
  `handed off` to confirm both same- and cross-worker resumes were covered.

Known-good at workers=4 (post-T173): muc-test 12/12, e2e-quick-wins 12/12,
e2e-chat all pass, e2e-mam 7/7, e2e-subscription 29/29. Post-T177:
e2e-sm-resume 29/29 (4 consecutive runs, cross-worker handoffs of 1–5
stanzas observed in all directions across workers).

### Archive coexistence lane

The auth daemon and the core are separate processes over one db tree, and the
auth startup probe must read `{db}/archive` without taking its write lock or
creating it. If it does, `xmppd-core` exits on `error.StorageOpenFailed` and the
supervisor restart-loops it. `test/integration/oidc-archive-coexistence.sh`
starts the two daemons against a throwaway db in a mktemp dir (never `/tmp`;
`TMPDIR` selects the scratch root) and runs four scenarios: `existing_archive`,
`fresh_install`, `core_restart`, `claim_blocked`.

```sh
zig build
sh test/integration/oidc-archive-coexistence.sh                 # all scenarios
sh test/integration/oidc-archive-coexistence.sh fresh_install    # one scenario
sh test/integration/oidc-archive-coexistence.sh -b /path/to/baseline/bin
```

Notes:

- `-b`/`XMPPD_BINDIR` points the lane at any build's bin dir, so the same script
  proves a baseline binary fails: at 7e78ada all four scenarios fail, three with
  `core exited on archive/LOCK held by the auth probe` and `fresh_install` with
  the probe provisioning `{db}/archive`.
- `claim_blocked` runs the first login through
  `test/integration/oidc-login-helper.py`, a mock OIDC IdP (HTTPS `/token`
  password grant, `/certs` RS256 JWKS) plus a raw OAUTHBEARER and MAM client. It
  needs `python3` (standard library only) and `openssl`; without them the scenario
  reports SKIP, so set `XMPP_REQUIRE_ALL=1` where a SKIP must be fatal.
  `XMPPD_OIDC_LOGIN_HELPER` overrides the helper.
- The helper rewrites `[tls]` and `[oidc]` in the scenario config before the
  daemons start. It writes a self-signed pair used twice: as the IdP's HTTPS
  certificate and as core's c2s certificate, because core binds its own listener
  in this lane and that path always requires STARTTLS. The client upgrades when
  the stream advertises `<starttls/>`.
- The IdP issuer is the loopback literal `127.0.0.1`, not a name: xmppd's HTTP
  client resolves URL hosts itself and does not read `/etc/hosts`, so a name
  would put the host resolver and its search list on the lane's critical path.
- A fixed run of the lane reports `coexistence summary: passed=5 failed=0
  skipped=0`.
- Exit code is 0 when no scenario failed; the summary line prints the counts.

## Chaos test

`test/chaos/` breaks a running server on purpose and checks that service returns
and that no confirmed message is lost. A message counts as confirmed once the
server answered a ping sent after it on the same stream. `ledger.py` sends the
messages, records them, and later compares both archives and the offline
messages with that record.

```sh
zig build -Dop-storage=lmdb -Darchive-storage=rocksdb
zig build xmppc-load
SLIXPYTHON=/path/to/python sh test/chaos/run.sh              # all scenarios
SLIXPYTHON=/path/to/python sh test/chaos/run.sh kill-core    # one scenario
sh test/chaos/run.sh -h                                      # scenarios and options
```

`-b DIR` runs other programs, for example those from a release package. Each
scenario starts its own server on free loopback ports with a fresh database, so
scenarios can run side by side. None of them needs root.

| Scenario | Fault |
|---|---|
| `control` | none; also proves that the check notices a missing message |
| `kill-core`, `kill-auth`, `kill-s2s`, `kill-master` | `kill -9` under load |
| `network` | connections cut, stalled, slowed |
| `login-provider` | OIDC provider down, then hanging |
| `disk-full` | the database's file system fills up, then has space again |
| `login-burst` | 2,000 logins at once, then core killed with all connected |

`disk-full` needs a small file system of its own, for example:

```sh
mount -t tmpfs -o size=300m,uid=$(id -u) tmpfs /path/to/empty/dir      # as root
CHAOS_SMALL_FS=/path/to/empty/dir sh test/chaos/run.sh disk-full
```

Messages sent while the disk is full are missing from the archive. The scenario
prints how many and does not fail for them. It does fail for a lost offline
message.

`login-burst` fails if a single login is refused. Find the reason in the server
log (`KEEP=1` keeps it).

`power-vm.sh` covers the power cut. It runs the packaged xmppd in a throwaway
bhyve VM on a host-only network, switches the VM off under load and boots it
again. It needs root and a FreeBSD root tree with the package and a matching
kernel:

```sh
export CHAOS_VM_DIR=/path/to/scratch
sh test/chaos/power-vm.sh build /path/to/root/tree
sh test/chaos/power-vm.sh run 3
sh test/chaos/power-vm.sh clean
```

The archive is not synced on every write, so a power cut may remove its last
seconds. The script prints how much is missing and fails if anything else is.

Not scripted yet: network faults between two servers.

## Interop (SINT)

`smack-sint-server-extensions` follows DNS SRV records (`dnsResolver=javax`).
`/var/unbound/conf.d/s2s-test.conf` on freebsd-dev1 maps
`_xmpp-client._tcp.xmppd.test` to port 15222, so SINT can run against a
throwaway instance. SINT skips stream-management tests when
`accountRegistration` is disabled - run the auth daemon with
`--enable-registration --no-require-invite` (or the `[auth]` equivalents) for
the full XEP-0198 suite.
