# Design decisions

Comments in the code cite these decisions by number (ADR-2, for example). Each
entry gives the decision, the main reason and what the code does today.
`ARCHITECTURE.md` describes the result in detail.

The full records, with the alternatives and measurements of the time, are in
`doc/T197_QUALITY_SWEEP.md` at tag `v0.9.1`.

| ADR | Decision | State |
|-----|----------|-------|
| 1 | Handle XML one complete stanza at a time | Partly built |
| 2 | One outbox per connection, flushed at the end of each loop iteration | Built |
| 3 | Bounded rings and shared payloads between workers | Built |
| 4 | Generational tokens and one sharded session map | Built |
| 5 | Dedicated storage writer threads | Partly built |
| 6 | SCRAM in one round trip to the auth daemon | Built |
| 7 | libc allocator in release builds | Built |
| 8 | One event-loop library for all daemons | Built |
| 9 | One typed configuration schema | Built |
| 10 | Logging off the event loop, counters per worker | Partly built |
| 11 | One TLS context per process and a handshake pool | Built |
| 12 | Split of the core into modules | Built |
| 13 | DNS failures are temporary, with retry and cache | Built |

## ADR-1: Stanza-at-a-time XML

Consumers should receive a complete, validated stanza instead of a series of
XML events, and forward its original bytes. This removes parser state from each
session and a class of escaping errors. There is no compatibility layer: each
consumer switches in one change.

Today `lib/xmppc` hands out complete stanzas and inbound s2s forwards the
original bytes. The c2s path in the core still handles single XML events.

## ADR-2: Outbox and end-of-iteration flush

Every connection writes through a bounded `Outbox`. Connections with new output
are flushed once per loop iteration, and write interest is armed only after a
write would block. Over the limit the session fails; nothing is dropped
silently. A pending TLS write is always retried with the same pointer and
length.

## ADR-3: Messages between workers

Workers exchange envelopes through bounded rings and never share pointers to
session state. A stanza is serialized once into a reference-counted payload,
which its recipients and the queues of unacknowledged XEP-0198 stanzas share.
Wakeups are combined, so a burst costs one. Messages that cannot be handed over
are counted.

## ADR-4: Generational tokens and SessionMap

A handle carries the slot index and a generation, so an old handle never
reaches a new connection in the same slot. JIDs are normalized and hashed once,
outside the lock. The session map is sharded by bare JID, and lookups copy
routing entries out instead of working under the lock.

## ADR-5: Storage writer threads

Database commits should not run on an event loop. A writer thread takes work
from a bounded queue and commits it in groups. LMDB commits are fully synced;
`MDB_NOMETASYNC` is not used.

Today the message archive has such a thread. Operational writes such as rosters
and room settings still run on the worker's loop.

## ADR-6: SCRAM in one round trip

The core builds the first server message from cached public parameters and sends
the auth daemon one verify request. The daemon keeps no state per exchange.
`StoredKey` and `ServerKey` never leave it: moving them into the core would let
a break-in there impersonate the server and its users.

## ADR-7: Allocator

Debug builds use the checking allocator, release builds the libc allocator
(jemalloc), chosen with `-Dallocator`. The Zig `smp_allocator` was not chosen
because large session objects would go to `mmap` each time.

## ADR-8: lib/net

One library holds the kqueue loop, tokens, wakeups, timers, transport, IPC
framing and listeners for every daemon. The kTLS rules in `AGENTS.md` are
enforced there. Timers are deadlines and never drive I/O. The details are in
`lib/net/DESIGN.md`.

## ADR-9: Typed configuration

Defaults exist only in the schema. The order is default, file, command line, and
the source of each value is recorded. An unknown key or a bad value is an error
with file and line. The master passes the resolved settings to its children.

## ADR-10: Logging and metrics

Event loops should not wait for log output: a logger thread should write it.
Each worker keeps its own counters, including one for every reason to drop
something.

Today the counters exist and are written to the log on `SIGUSR1`. Log lines are
still written by the thread that creates them, and there is no socket for
reading the counters.

## ADR-11: TLS context and handshake pool

All workers of a process share one `SSL_CTX`, so a session ticket works on every
worker. Handshakes run on their own threads, each with its own kqueue, because
their CPU cost would stall established sessions. Rejected: a handshake budget on
the event loop, and OpenSSL's asynchronous mode.

The core and outbound s2s use the pool. Inbound s2s handshakes still run on the
s2s loop.

## ADR-12: Core modules

The core is split by task: `worker/`, `c2s/`, `stanza/`, `routing/`, `xworker/`,
`presence/`, `muc/` and `iq/`.

## ADR-13: DNS failures

A failed lookup is not the same as "no record". It is a temporary failure of
that target: the queue for the domain is kept and retried after 5, 15 and 45
seconds, for at most 120 seconds. Permanent failures are answered at once. The
cache honors TTLs, never stores failures, and serves an expired answer for up to
one day only when a refresh fails (RFC 8767). `ARCHITECTURE.md` describes how a
peer is authenticated in each case.

## Work item names in comments

Some comments and test names use the short names of the 0.9.1 work items. Their
design notes are in `doc/` at tag `v0.9.1`.

| Name | Subject |
|------|---------|
| A5 | SCRAM in one round trip (ADR-6) |
| C2 | Outbox in the core (ADR-2) |
| C4 | Messages between workers (ADR-3) |
| C6 | Session map (ADR-4) |
| C11 | XEP-0198 replay and expiry |
| F7 | TLS handshake pool (ADR-11) |
| X1 | s2s on `lib/net` |
