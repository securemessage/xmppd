# xmppd Architecture

## Overview

xmppd is a multi-process XMPP server inspired by Postfix's design
philosophy: one package, one config, one service - complexity is
internal. FreeBSD only (kqueue, `SO_REUSEPORT_LB`, `LOCAL_PEERCRED`).

## Process model

```
                +----------------------------+
                |       xmppd (master)       |
                |  event loop, supervisors,  |
                |  fd passing, signals       |
                +--+-----------+-----------+-+
                   |           |           |
        +----------+  +--------+  +---------+
        |             |                 |
+-------+-------+ +---+---------+ +-------+--------+
|  xmppd-core   | | xmppd-auth  | |   xmppd-s2s    |
|  N workers on | |    or       | |  federation,   |
|  lib/net loop | |xmppd-auth-  | |  DANE, dialback|
|               | |  oidc       | |                |
+-------+-------+ +-------------+ +----------------+
        |  auth.sock (IPC)  s2s.sock (IPC)
```

| Process | Role | Privilege |
|---------|------|-----------|
| `xmppd` | Master. Binds the c2s and s2s listeners while privileged, spawns the children with the fds remapped to 3.., watches them on its own kqueue loop, escalates shutdown to SIGKILL on a deadline, reaps orphans by identity check, writes `{run_dir}/xmppd.pid`. | root; children run as `[server] user` |
| `xmppd-core` | Hot path. c2s sessions, TLS, XML, stanza routing, presence, MUC, IQ dispatch, storage. | unprivileged |
| `xmppd-auth` | SASL SCRAM-SHA-256 + PLAIN, rate limiting, lockout, registration, password change. | unprivileged |
| `xmppd-auth-oidc` | Alternative auth daemon. OAUTHBEARER (JWT) + PLAIN via IdP delegation; same IPC contract as xmppd-auth. | unprivileged |
| `xmppd-s2s` | Federation. Outbound and inbound s2s, STARTTLS, DANE, SASL EXTERNAL, dialback. | unprivileged |
| `xmppctl` | Admin CLI. Talks to the auth daemon over IPC when it is up, else opens the DB directly. | operator |

### The master

`src/master/` splits into `main.zig` (argument/config resolution,
privilege-drop decision, listener setup), `runtime.zig` (the
single-threaded kqueue loop: readiness pipes per child, respawn, timed
SIGKILL escalation, SIGHUP forwarding only to children that declare
`forward_hup`), `supervisor.zig` (per-child spawn/exec/fd contract) and
`procinfo.zig` (identity checks for orphan cleanup). No NSS lookups or
pid-file I/O happen on the runtime loop.

## lib/net: the shared event-loop substrate (ADR-8)

All daemons build on `lib/net` (`lib/net/net.zig`), a FreeBSD-only
substrate:

- `loop.zig` - `Loop`: one kqueue per thread; all interest changes stage
  in a `ChangeList` and land in a single `kevent()` per iteration.
  Timers are deadlines (`TimerWheel`), never I/O drivers. Signals arrive
  as `EVFILT_SIGNAL` events.
- `conn.zig` - `Transport` (plain or `Tls`), `Inbox`, `Outbox`, kTLS
  policy and probes. `want_*` retries present the identical (ptr, len)
  the Outbox pin keeps.
- `frame.zig` - `FrameReader`/`FrameWriter`: the length-prefixed framing
  every IPC peer shares (drains to EAGAIN, oversize header is a protocol
  error).
- `token.zig` + `slotmap.zig` - `Token` is a `packed struct(u64)` of
  `index: u32, gen: u24, kind: u8`; `SlotMap` issues generational tokens
  so a stale handle can never address a reused slot.
- `wake.zig` - `Wake` (coalescing `EVFILT_USER`) and `Broadcast`
  (cross-loop fan-out).
- `bind.zig` - `bindTcp`/`bindUnix` and the accept-draining `Listener`.

Only `Token` values, detached fds, `*Wake` and `*Broadcast` may cross
threads; everything else is owned by its loop thread.

## xmppd-core

### Worker model

The master creates one c2s socket per worker (`SO_REUSEPORT`) and execs
xmppd-core once; `src/core/main.zig` spawns one thread per inherited
listen fd (the last runs on the main thread). Each worker owns an
independent `Server` (`src/core/worker/worker.zig`): its own kqueue
loop, connection table, sessions, `RoomRegistry` and counters.
`[core] workers` sets the count (auto = CPUs, cap 64); `[core]
max_sessions` is divided evenly across workers.

Storage backends open once on the main thread and are shared by all
workers; the backend implementations are thread-safe. A single archive
writer thread (`archive_queue.zig`) owns all MAM writes: workers enqueue
bounded deep-copy jobs so a compaction stall never blocks a loop.
Per-worker counters dump on SIGUSR1.

TLS uses one process-wide OpenSSL `SSL_CTX` and the bounded handshake
pool in `lib/net/handshake_pool.zig` (F7). Worker loops never execute
`SSL_do_handshake` in production: after `<proceed/>` drains, an admitted
handshake moves the fd and TLS object to a pool job, one lane thread
drives the handshake from fd readiness, and a completion returns both
to the originating worker behind a generation-checked session token.
`[tls] handshake_threads`, `handshake_concurrency`, `handshake_queue`
and `handshake_timeout_ms` bound the pool. When C2S admission is full
(`PoolBusy`), new STARTTLS sessions defer in a per-worker FIFO bounded
by the worker's session quota, without read or write interest, and wait
in order until there is room or their `handshake_timeout_ms`
deadline passes; other admission errors and terminal pool failures
close only that session. Successful completions log cipher and kTLS
TX/RX engagement once.

### Module layout (ADR-12)

```
src/core/
  worker/{loop,metrics,worker,scram_exchange}.zig
                                     per-worker Server, loop, counters,
                                     parked SCRAM exchanges
  c2s/{session,lifecycle,sm,sm_handoff,sm_state,sm_wheel,sm_drain_exec}.zig
                                     connection FSM, XEP-0198, expiry wheel,
                                     off-loop drain executor
  stanza/{writer,facts}.zig          StanzaWriter serializer, ingress
                                     prepared-JID facts (F6)
  routing/{address,router,deliver,routed_payload}.zig
  xworker/{envelope,ring}.zig        cross-worker delivery (see below)
  presence/{broadcast,handler,subscription}.zig
  muc/{actor,fanout,handler,mailbox,registry}.zig
  iq/{dispatch,carbons}.zig          namespace-dispatched IQ handlers
  session_map.zig  caps.zig  subscription_cache.zig  token_kinds.zig
  connection.zig  listener.zig  archive_queue.zig
```

### The Outbox and the end-of-iteration flush (ADR-2)

Session writes never `send()` directly. Stanzas serialize into the
connection's `Outbox` (a ring with a heap spill for overflow), the
connection is marked dirty, and `Server` drains every dirty outbox in
one pass at the end of the loop iteration (`flushDirtyOutboxes`). A
stalled connection stops consuming reads (backpressure) instead of
growing memory; a bounded queue protects the spill.

### SessionMap v2 and generational tokens

`src/core/session_map.zig` is the single JID-keyed routing table. Keys
are normalized once before locking: the domain is ASCII-lowercased and
both full-JID and bare-JID hashes are precomputed. Each shard owns one
full-JID map of `*SessionEntry` plus one bare-JID index of pointers to
those same entries, so presence updates mutate one object and nothing is
kept in sync by hand. Shard count scales with the worker count; a
single-worker build has one shard and skips lock acquisition.

Fan-out uses the copy-out API `collectBound`/`collectAvailable` with a
caller buffer sized to `[core] max_resources_per_account`. The locked
section only copies routing entries; serialization, delivery and logging
run after release. `SessionEntry` carries the owning worker and a
generational slot token. Every cross-worker delivery validates that token
before dispatch, so a delivery that arrives after disconnect and slot
reuse is dropped instead of reaching the wrong session (ABA protection,
ADR-4). `Stream` caches its formatted bound full and bare JID strings at
bind, so hot paths do not reformat them.

### Stream management (XEP-0198)

`src/core/c2s/sm*.zig` implements enable, ack, resume and cross-worker
handoff. Unacked stanzas are refcounted `xworker` blob references rather
than per-recipient copies. Transport references end with ring or mailbox
delivery; SM retention is charged to the holding session's
`[core] sm_max_unacked_bytes` bound (default 4 MiB) in addition to the
256-entry count bound. A refused push fails only that session.

Resume replays through the session Outbox without re-tracking stanzas.
Detached sessions sit in a per-worker 512-slot timing wheel with one
one-shot timer at the next deadline; there is no periodic scan. On
teardown or expiry the unacked queue drains under the offline-or-bounce
policy: eligible messages are offered to offline storage, errors/results
and groupchat are counted drops, and other stanzas bounce
`service-unavailable` to the sender. Offline writes run through the
bounded `sm_drain_exec` writer thread; parked queues drain in bounded
chunks and all outcomes are exported in the SIGUSR1 counters.

### Cross-worker delivery (xworker)

`xworker/ring.zig` gives each worker a bounded MPSC ring of descriptors
(ADR-3). Producers serialize a stanza once into a refcounted blob of at
most 128 KiB, reserve a slot by CAS, write the descriptor and publish a
release flag; on the `wake_pending` edge they write one byte to the
target's pipe, so a burst costs one wakeup per drain cycle.
`xworker/envelope.zig` defines the actor vocabulary (`SessionBound`,
`SessionClosed`, stanza deliveries, MUC moves) and its wire codec, with at
most 4080 bytes per encoded message; actors exchange these messages only,
never pointers to each other's state. Oversized payloads
are counted in `cross_worker_drops` and the M1 dump exports all
drop counters.

### MUC

Each worker owns a `RoomRegistry` sharded by `roomOwner(room_jid,
worker_count)`; a room's state changes only on its owning worker, with
mailbox delivery for the rest. Occupant fan-out yields after every
`fan_out_batch_size` occupants per tick so large rooms cannot
starve the loop. Persistent rooms write through `RoomStore`; transient
rooms live in memory only.

### Presence and IQ

`presence/` handles broadcast, probes and subscriptions (including the
`pending_sub` store); `iq/dispatch.zig` routes on the query namespace to
the handlers (roster, MAM, PEP, vCard, blocking, register, disco, last,
carbons).

## IPC

Core talks to auth on `[auth] socket` and to s2s on `[s2s] socket`, both
Unix domain sockets with the shared framing: `u32le length | u8 tag |
fields`, read and written through lib/net `FrameReader`/`FrameWriter`.
Auth tags: auth_request 0x01, auth_success 0x03, auth_failure 0x04,
register 0x06/0x07, password change 0x08/0x09, account delete 0x0A/0x0B,
mechanism_list 0x0C, auth_abort 0x0D, scram_params_request 0x0E,
scram_params 0x0F, scram_verify 0x13, scram_stale 0x14. S2S tags:
s2s_deliver 0x10, s2s_inbound 0x11, s2s_delivery_failed 0x12,
s2s_worker_hello 0x15. Tags 0x02 and 0x05 are unassigned.

## Auth daemons

`xmppd-auth` runs `src/auth/lane_runner.zig`: lane 0 owns the IPC
listener, signals and crypto-completion routing, while every lane owns its
accepted clients, generations, intake backpressure at 768/256 KiB
watermarks and coalesced flush. Accepted fds are assigned round robin;
crypto completions return to the lane that submitted the job. The lane
count follows `[core] workers` (or CPU count when workers are automatic),
clamped to 1..64, and the one-lane case uses the same code path.

`src/auth/runner.zig` remains the shared single-loop runner used by
`xmppd-auth-oidc`. Per-daemon `Hooks` own the store, the worker-pool drain
and message interception; the OIDC daemon parks IdP-bound requests in
`intercept` and answers them from `onPoolWake`.

`src/auth/` splits into `mech/` (SASL mechanisms), `account.zig`,
`policy.zig`, `rate_limiter.zig` (bounded hash tables, temporary and
permanent lockout), `crypto_pool.zig` (PBKDF2 derivation off the loop,
default 4 threads), `handler.zig` and `metrics.zig`; the account store is
`src/store/user_store.zig`.
`xmppd-auth-oidc` adds `oidc.zig`/`oidc_main.zig`: JWT validation against
the IdP JWKS and `(iss, sub)` account binding in `oidc_identity_store`.
PLAIN/OAUTHBEARER requests are admitted once, copied into a bounded
pending table and queued to the IdP pool. The pool's worker kqueues are
created and registered synchronously before threads spawn; each worker
consumes one persistent pipe ticket per job, so a worker that has not yet
entered `kevent` still sees readiness and shutdown is the pipe EOF. The
blocking HTTP exchange runs only on pool workers. Completions wake the
auth loop, which validates lane generations and replays the verdict
through the handler. Pool threads, outstanding requests and deadlines are
the `[oidc] idp_*` keys; per-account and per-IP in-flight caps refuse
excess work with temporary-auth-failure. Passwords and secrets are copied
for the lifetime of the job and zeroed before release. The OIDC daemon
offers no SCRAM, because the IdP does not expose the key material for it.

## s2s and DANE-first TLS

`src/s2s/` (`main`, `connector`, `session`, `stream`, `dialback`) runs
the same lib/net loop for both directions. Outbound TLS handshakes run on
the same bounded handshake pool as core c2s, governed by the same `[tls]
handshake_*` keys; inbound handshakes are driven inline on the s2s loop. A
pool admission refusal is a transient backoff, not a target failure. Name
resolution goes through the shared async resolver `lib/dns/async.zig` with
a bounded cache and serve-stale (ADR-13). Outbound trust is decided per
target:

- Usable TLSA records arm DANE before the TLS handshake through the
  shared `dane` package (a `build.zig.zon` dependency). When at least
  one usable record exists, DANE is mandatory: if none of those records
  matches, the handshake fails the target.
- A published RRset whose records are all unusable takes the separate
  PKIX path against the system CA store and reference identifiers. No
  DANE verdict is recorded on that path, so the connection does not use
  SASL EXTERNAL; dialback still decides whether the XMPP peer is
  authenticated.
- Successful TLSA absence (NXDOMAIN/NODATA) is not a PKIX fallback in
  the merged implementation. The outbound connection upgrades with the
  ordinary client context, which sets `SSL_VERIFY_NONE`; the peer is
  then authenticated by dialback. **Warning:** this is a security gap
  relative to certificate-authenticated federation. TLS encrypts the
  channel but does not authenticate the peer certificate on this path,
  and the resolver does not establish DNSSEC-authenticated absence.
  Operators should publish TLSA records where possible and must not
  treat TLSA absence as CA validation.
- A failed TLSA lookup is a temporary failure of that target, retried
  with backoff (5/15/45 s, 120 s queue lifetime) instead of bouncing
  queued stanzas.

Inbound s2s verifies DANE after the handshake because the peer domain is
known only from the stream. Verified DANE permits SASL EXTERNAL; absent
or failed DANE leaves dialback only. TLS context comes from `lib/tls`
(`ssl.zig`/`tls.zig`), which probes and logs kTLS engagement after the
handshake.

## lib/xmppc

`lib/xmppc` is the reusable client core used by the load driver and
smoke client. One engine owns one kqueue loop and many sessions behind
generational handles; callbacks and session state stay on the engine
thread. Foreign threads use bounded command mailboxes (`startSession`,
`postStanza`, `stopSession`) with separate data and control node budgets,
so a data burst cannot consume teardown capacity. Session configuration,
parser payloads, failure reasons and send buffers have explicit ownership
rules; payload slices in events are callback-lifetime only. The public
surface is `lib/xmppc/xmppc.zig`; server code does not import it and it
does not import `src/`.

## Storage

Storage is a library linked into each binary, not a daemon. Two
independent roles, each bound to a backend at build time
(`-Dop-storage`, `-Darchive-storage`; LMDB, RocksDB or SQLite):
operational (`{db}/op`) and archive (`{db}/archive`); the auth daemons
open `{db}/auth` on the operational backend. Domain stores
(`UserStore`, `RosterStore`, `OfflineStore`, `VCardStore`,
`ArchiveStore`, `RoomStore`, `BlockStore`, `PepStore`, `LockStore`,
`InviteStore`, `OidcIdentityStore`, `LastActivityStore`) are comptime
parameterized over the backend trait in `src/store/backend.zig`.
See `doc/STORAGE_DESIGN.md` for the data model.

## Configuration

All daemons share one INI file and one schema
(`src/config/schema.zig`, ADR-9): a `Sections` struct whose field
initializers are the only defaults, plus a `file_spec` table that gives
each key its section, aliases, `in_file` flag and help text. Every
daemon loads the full table through the `lib/conf` loader with its own
CLI table (`MasterLoader`, `CoreLoader`, `S2sLoader`, `AuthLoader`,
`OidcLoader`, `CtlLoader`), so one file serves all of them; a key or
section the schema does not name, a bad value or a malformed line is a
startup error with a `file:line` diagnostic. The legacy
`src/config/parser.zig` remains only for its test suite.

Precedence is default < file < forwarded < CLI, tracked per field as
provenance (`conf.Source`). The master resolves the file and its own
flags, then serializes the effective values once into a sealed
anonymous fd (`conf.ConfFd`) that `xmppd-core`, `xmppd-s2s`,
`xmppd-auth` and `xmppd-auth-oidc` inherit through the `pass_fds`
remap, named on their argv as `--conf-fd N`. Child argv then carries
only fd remap slots (`--listen-fd`, `--conf-fd`); a child started by
hand reads `--config` directly. On SIGHUP the master reloads the file,
rebuilds the fd, then forwards the signal, so a respawned child sees
fresh values and no supervised child re-reads the file.

`doc/CONFIGURATION.md` is rendered from the same schema
(`zig build docs-config`), so the documented keys, defaults and
`--help` output cannot drift from the loader.

## Security model

- STARTTLS mandatory for c2s authentication; TLS 1.3 on both c2s and
  s2s; kTLS offloads the record layer on FreeBSD (see AGENTS.md rules).
- DANE-first verification on s2s: usable TLSA records authenticate the
  peer, and a published but unusable RRset takes the PKIX path. When
  TLSA is absent the TLS peer certificate is not CA-verified; dialback
  is the authentication mechanism. Treat that absence path as a security
  gap, not as a PKIX fallback.
- Auth is a separate process: SCRAM-SHA-256 plus channel binding
  plumbing (XEP-0440, not negotiated), rate limiting per account and per
  IP, temporary and permanent lockout.
- OIDC accounts bind to `(iss, sub)`, never to mutable claims.
- Registration is gated by invitation codes.
- Privilege separation: master runs as root and every child drops to the
  configured user; children inherit only the fds they need.

## Failure accounting

No silent drops on the data path: cross-worker overflows, offline
failures, oversize payloads and IPC backpressure are counted on
atomics exported by the per-worker SIGUSR1 dump.

## Scale model

Answers to the scale litmus test for the code as it stands. Two of them do
not pass: item 1 (a single-loop s2s) and item 7 (no cross-host scale-out)
are recorded as they are and need an owner decision, not a description.

1. **Execution model.** Hybrid. The master supervises one `xmppd-core`
   with one event loop per core (a thread per worker, each with its own
   `SO_REUSEPORT_LB` listener), one `xmppd-auth` (or `xmppd-auth-oidc`)
   with one loop per lane, and one `xmppd-s2s` with a single loop. The s2s
   loop is the one single-loop component; X1 moves it onto lib/net
   `Conn`/`Loop` ownership, not onto several loops.
2. **Hot path.** Per worker: its own kqueue, connection table, session
   slots, MUC registry, outbox rings and counter block. Shared: the
   `SessionMap` (sharded; the lock is held only for the routing copy-out),
   the cross-worker MPSC rings (one atomic reservation per envelope), the
   store backends and the process allocator.
3. **Shared resources.** MAM writes go through one archive writer thread
   behind a bounded ring, SM drain work through `sm_drain_exec`, TLS
   handshakes through the bounded handshake pool, auth PBKDF2 through the
   crypto pool. Operational store writes (roster, vCard, PEP, block list,
   room configuration) still run inline on the worker loop; the planned
   operational writer thread is what removes that.
4. **What blocks a loop.** Nothing in the socket path: reads drain to
   EAGAIN, writes are attempted before write interest is armed, DNS is
   asynchronous. What still runs on a loop: operational store commits
   (item 3), the inbound s2s TLS handshakes and the inbound s2s DANE chain
   verification, and the master's `fork()` plus pid-file write on a respawn
   (measured p50 570 us).
5. **Connection economics.** A c2s session owns a 16 KiB stanza buffer, a
   16 KiB outbox ring with on-demand spill behind a 1 MiB fail-closed cap,
   and one session slot; `[core] max_sessions` bounds the table and is
   divided across workers. s2s bounds inbound sessions at 256 and
   outbound domains at 128, with a 4 MiB pending-stanza byte bound per
   domain.
6. **Many requests per connection.** XMPP multiplexes stanzas on one
   stream: the reader parses every complete item a read delivered and the
   replies coalesce in the end-of-iteration outbox flush.
7. **Beyond one host.** Nothing in the design assumes a single machine,
   and nothing shards either: the stores are local files and the session
   map is per process, so a second host is a second independent
   deployment rather than a scale-out.
8. **Expensive operations.** TLS handshakes, PBKDF2 and IdP HTTP are
   priced and bounded (`[tls] handshake_*`, `[auth] crypto_threads`,
   `[oidc] idp_*`). When c2s handshake admission is full, each worker
   parks STARTTLS sessions in a FIFO bounded by its session quota,
   without read or write interest. Shared lane capacity and completion
   wakes drive bounded retries. The configured handshake timeout bounds
   eligibility for admission, and the pool starts a separate handshake
   budget when it accepts the job.
9. **Overload.** Every queue is bounded: the outbox (1 MiB, fail-closed),
   the cross-worker ring (slots and blob bytes), the SM unacked queue (count
   and bytes), the s2s pending queue (count and bytes), the archive ring
   and the IPC backlog (4 MiB with intake backpressure). Past capacity
   the peer gets an explicit error or the session fails; every drop is
   counted and exported by the SIGUSR1 dump.
10. **Measured.** `xmppc-load` is the load driver; the v0.9.1 baseline
    numbers are in doc/T197_QUALITY_SWEEP.md at tag v0.9.1.
