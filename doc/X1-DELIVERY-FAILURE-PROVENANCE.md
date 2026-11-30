# X1: delivery-failure provenance and routing

## Scope

Implement the T409 requirement that every outbound federation delivery failure is reported once, only to the core worker that originated the stanza. This slice is intentionally small because most reconnect, resume, purge and bounded-queue mechanics are already in master.

In scope:

- Add a core-to-s2s worker hello message carrying `worker_id` on connect and reconnect.
- Maintain a current worker-to-IPC-lane map in `xmppd-s2s`.
- Stamp queued stanzas with their originating worker and route immediate/deferred failures only to that worker.
- Use one outbound teardown path for EOF, protocol/write failure and failed-conn replacement so queued stanzas are answered instead of silently dropped.
- Count lost failure notices when the originating lane is absent or cannot be armed.
- Focused protocol, worker and s2s routing/teardown tests.

Out of scope and X2/T276 boundary: DNS target selection, SRV/TLSA resolution, resolver caching, async DNS scheduling and dialback remain outside this slice. X1's boundary here is outbound delivery provenance after the core worker has chosen a remote domain and before any resolver work is performed. Inbound stream handling, lib/net Transport/Outbox migration, stanza-reader raw forwarding, T334 truncation work and federation transport policy are also outside this slice.

## Scale litmus

1. Final execution model: xmppd uses multiple core worker threads/processes plus the federation daemon event loop. This slice does not centralize new work or change that model.
2. Event-loop I/O: IPC and federation sockets remain event-driven; timers drive reconnect deadlines only.
3. Blocking work: this slice adds no blocking work. DNS and TLS handshakes remain outside the slice and off the new provenance path.
4. CPU-bound work: none is added.
5. Shared mutable state: worker-to-lane state is owned exclusively by the s2s event loop; no cross-thread lock is introduced.
6. Backpressure: existing bounded stanza and per-lane byte queues remain the only buffers; no unbounded queue is added.
7. Failure isolation: a dead worker lane causes only that worker's notices to be lost and counted, not unrelated lanes.
8. Observability: invalid/missing hello, duplicate lane displacement, queue overflow and lost delivery notices are logged or counted.
9. Scale ceiling: unchanged; the existing federation loop remains the owner of federation state.
10. Upgrade/interoperability: both sides are built together; the hello is mandatory for lanes that originate stanzas. A delivery lane without hello is a protocol violation and is closed.

## Wire contract

`s2s_worker_hello { worker_id }` is the first core-to-s2s message after every successful IPC connect or reconnect. A later valid hello moves the worker identity to that lane; the displaced older lane is closed to prevent ambiguous routing. Closing a lane clears mappings only if that lane is still current. `delivery_failed` remains the s2s-to-core message shape.

## s2s behavior

`xmppd-s2s` accepts a stanza only after the lane's hello. Each queued stanza stores a copy of `origin_worker`. Immediate failures and terminal queue/send failures invoke one targeted notice. If the current lane for `origin_worker` no longer exists, or the notice cannot be queued/armed, increment `delivery_failure_notice_losses`. Worker reconnects intentionally repair routing: failures generated after reconnect reach the replacement lane.

## Core behavior

`configureS2s` sends hello immediately after initial connect. `tryS2sReconnect` sends it after the reconnected fd is registered and before arming normal reconnect machinery. If hello cannot be queued, the lane is closed/purged and the reconnect timer is armed rather than leaving a half-authenticated lane.
