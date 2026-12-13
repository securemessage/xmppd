# X1: inbound s2s reads on lib/net Inbox

## Scope

Move the inbound federation session's read data path from its private fixed linear buffer to the shared lib/net `Inbox` and `Transport` pair. This is the inbound read half of the T409 socket transport migration and follows the inbound write migration in `X1-INBOUND-OUTBOX.md`.

In scope:

- Allocate one stable 8 KiB inbox per inbound session and let lib/net own unread-byte tracking plus deferred compaction.
- Receive plaintext and TLS application data through `net.Transport`; TLS input remains exclusively on `SSL_read`, including on a kTLS-RX socket.
- Preserve parser slice stability through a dispatch pass. Compaction happens only before the next transport drain, never while the XML reader is consuming a slice.
- Distinguish a TLS read that needs writable progress from ordinary read starvation. Readable dispatch records that dependency and arms one-shot writable readiness; writable dispatch re-drives the read before outbox work.
- Keep the post-SASL receive budget, read-blocked write resume, T250 plaintext-after-`proceed` rejection, and DANE-deferred buffered input behavior unchanged.
- Regression coverage for the writable dependency at the session layer and for the daemon's writable interest arming.

Out of scope: outbound connection reads, lib/net `Conn` event ownership, lib/net `Loop` adoption, purge-on-close listener ownership, resolver behavior, stanza parsing policy, and federation transport policy. The outbound transport copy and daemon kqueue dispatch remain unchanged in this slice.

## Scale litmus

1. Final execution model: xmppd keeps multi-worker core processing plus the federation daemon event loop. This slice does not centralize new work.
2. Event-loop I/O: all production reads remain edge-driven through kqueue. No select, poll, sleep loop or timer drives socket data.
3. Blocking work: none is added. TLS and DNS behavior are unchanged.
4. CPU-bound work: input copying is bounded by the 8 KiB per-session inbox and the existing one-receive dispatch budget.
5. Shared mutable state: inbox state is owned by one inbound session on the s2s loop.
6. Backpressure: unread peer input remains bounded by the fixed inbox. Oversize or unparseable input keeps the existing stream-error behavior.
7. Failure isolation: a transport error closes only the affected inbound session.
8. Observability: existing TLS version, cipher and kTLS mode logging is unchanged. The retry state makes a cross-direction TLS dependency explicit instead of hiding it as read starvation.
9. Scale ceiling: memory per inbound session remains fixed rather than determined by peer input timing.
10. Upgrade/interoperability: no wire protocol change. Only local buffering, ownership and retry classification change.

## Read contract

The retired linear buffer compacted before every socket read. That made buffer movement part of the data path and hid the important distinction between bytes consumed by the parser and bytes still owned by the transport. `net.Inbox` makes the cursor explicit: `consume` only advances the parser cursor, while `drain` compacts once before reading.

The daemon still performs at most one transport read for a normal readable dispatch. The post-SASL restart state receives the bounded extra receive established by the inbound outbox slice. This slice deliberately does not widen the read budget; larger fairness and re-drive semantics belong with lib/net `Conn` adoption.

## TLS retry contract

OpenSSL can report `SSL_ERROR_WANT_WRITE` from `SSL_read` when read progress first requires output progress, including renegotiation or handshake-like internal state transitions. The old inbound path mapped that result to `WouldBlock`, which armed the wrong readiness direction and could strand the session.

`Transport.read` now preserves the distinction. `S2sSession.recv` returns `error.ReadWantWrite`, readable dispatch stores `read_retry = .write` and arms a one-shot writable edge, and writable dispatch clears the state before one bounded read re-drive. If the dependency remains, read dispatch has already re-armed the edge; if it clears, the same writable pass may continue handshake or outbox work.

The pending read's priority holds at the common flush boundary, not only in writable dispatch. `S2sSession.flushWriteNow` is the one path that puts outbox bytes on the transport, and it reports `read_retry` without an attempt while `read_retry == .write`. An asynchronous producer (a dialback verdict answering on the original inbound session) therefore queues its answer and leaves it for the writable pass that re-drives the read; that pass owns the writable edge, so `armInboundWriteRetry` stages nothing extra.

That writable pass is also the only path that invokes the receive driver for a pending read. Ordinary readable dispatch returns at the top of `handleInboundReadable` while `read_retry == .write`, and the wait holds read interest off: `armInboundReadRetry` stages `EV_DISABLE` next to the one-shot writable edge, and writable dispatch stages `EV_ENABLE` once the re-drive no longer needs output. The gate reads live state, so a readable event already in the same batch is held too, in either order relative to the writable one. Without the hold, a level-triggered read edge would wake the loop on every pass for a read that cannot run. Both changes repeat the session's dispatch tag (`INBOUND_UDATA_BASE + slot`): FreeBSD rewrites an existing knote's udata on every change to it, so a tag-less toggle would leave the read filter delivering 0 and the session unroutable.

This does not change the write-side rule: a write blocked on read progress is resumed only after readable input drains. TLS writes continue to use the lib/net exact pinned retry contract, and no raw socket read or write bypasses TLS.
