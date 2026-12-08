# X1: inbound s2s writes on lib/net Outbox

## Scope

Move the inbound federation session's write data path from its private fixed 16 KiB linear buffer to the shared lib/net `Outbox` and `Transport` pair. This is the inbound half of the T409 socket-write migration and mirrors the outbound contract established in `X1-OUTBOUND-OUTBOX.md`.

In scope:

- Allocate one stable 16 KiB outbox ring per inbound session and let lib/net manage bounded spill behind it.
- Send stream opens, features, STARTTLS, SASL, dialback and stream-error bytes through `net.Outbox` plus `net.Transport`.
- Keep the exact TLS retry contract in lib/net: a stalled `SSL_write` retry presents the identical ring pointer and length, and bytes queued behind the retry never join it.
- Preserve the T250 STARTTLS upgrade rule: the TLS upgrade runs only after every plaintext byte, including a partially flushed `<proceed/>`, has left the outbox.
- Treat outbox byte-cap overflow as fail-closed. Protocol writes that cannot enter the outbox close the affected inbound session rather than leaving the peer with a state mismatch.
- Resume a read-blocked TLS write only from readable dispatch. Writable dispatch neither retries nor busy-arms that write.
- Regression coverage for ring-space reuse after a partial flush, read-blocked TLS writes, outbox-cap teardown and existing large-response paths.

Out of scope: inbound read buffering, migration to lib/net `Conn` event ownership, lib/net `Loop` adoption, resolver behavior, inbound stanza parsing and federation transport policy. The inbound read buffer and the daemon's existing kqueue dispatch remain unchanged in this slice.

## Scale litmus

1. Final execution model: xmppd keeps multi-worker core processing plus the federation daemon event loop. This slice does not centralize new work.
2. Event-loop I/O: all production writes remain edge-driven through kqueue. No select, poll, sleep loop or timer drives socket data.
3. Blocking work: none is added. TLS handshake behavior and DNS behavior are unchanged.
4. CPU-bound work: copying into the outbox is bounded by the 1 MiB per-connection byte cap.
5. Shared mutable state: outbox state is owned by one inbound session on the s2s loop. The counter block is threadlocal only so tests on other threads cannot race loop-owned counters.
6. Backpressure: inbound control bytes are bounded by ring plus spill, with a 1 MiB fail-closed cap.
7. Failure isolation: outbox overflow closes only the affected inbound session.
8. Observability: lib/net counters count fail-closed outbox events. Existing TLS version, cipher and kTLS mode logging is unchanged.
9. Scale ceiling: memory per inbound session is bounded rather than determined by peer drain behavior.
10. Upgrade/interoperability: no wire protocol change. Only local buffering and ownership change.

## Buffering contract

The retired linear buffer never reused space at its front after a partial flush, so one full buffer could reject bytes even after most of it had reached the kernel. `net.Outbox` is a ring: flushed space is reusable immediately, and larger bursts move through the bounded spill in wire order. Append is atomic: either all presented bytes are accepted or none are.

## TLS contract

`tls_conn` is now the lib/net `Tls` wrapper. The embedded `SslConn` remains the handshake, DANE and channel-security object; the data path goes through `Transport.tls` so every write is `SSL_write`. No raw socket write bypasses TLS. kTLS RX remains read only through `SSL_read`; this slice does not change the read path.

A TLS write that returns `want_read` latches `write_retry = .read`. Writable events do not retry it. After readable input has been drained, the inbound readable handler calls `resumeReadBlockedWrite`, which is the only path that lifts the gate. Bytes queued behind the pinned retry remain behind it.

The post-SASL stream restart gets one bounded extra receive because the success `SSL_write` can consume input internally. When no restart is buffered, the handler returns to kqueue rather than re-entering itself; a stalled success write uses the same read-resume or writable-arm path as every other outbox byte.

## Failure contract

The fail-closed cap is 1 MiB per inbound session, counting ring plus spill. When `Outbox.append` reaches the cap or allocation fails, the session is closed through the normal inbound teardown path. This is deliberate: a missing stream header, feature set, SASL outcome, dialback verdict or stream error would otherwise leave the peer waiting on a stream state the daemon no longer shares.
