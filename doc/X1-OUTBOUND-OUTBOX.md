# X1: outbound s2s writes on lib/net Outbox

## Scope

Move the outbound federation connection's write data path from its private fixed 16 KiB buffer to the shared lib/net `Outbox` and `Transport` pair. This is the outbound half of the T409 lib/net migration.

In scope:

- Allocate one stable 16 KiB outbox ring per outbound connection and let lib/net manage bounded spill behind it.
- Send stream opens, STARTTLS/SASL/dialback protocol bytes and stanza bytes through `net.Outbox` plus `net.Transport`.
- Keep the exact TLS retry contract in lib/net: a stalled `SSL_write` retry presents the identical ring pointer and length, and bytes queued behind the retry never join it.
- Preserve per-stanza delivery provenance above the byte-oriented outbox with logical write positions. A stanza completion is retired only after its final byte leaves the outbox.
- Treat outbox byte-cap overflow as fail-closed. Teardown answers every accepted write completion and every still-pending stanza to its originating worker.
- Retire the artificial 16 KiB per-stanza outbound write cap. The IPC payload cap remains the outer stanza bound.
- Regression coverage for a stanza larger than the inline ring, stalled TLS writes, writable-edge resume, oversize stanzas and outbox-full dialback teardown.

Out of scope: inbound s2s socket buffering, migration to lib/net `Conn` event ownership, lib/net `Loop` adoption, resolver behavior, DNS target selection and federation transport policy. The outbound read buffer and the daemon's existing kqueue dispatch remain unchanged in this slice.

## Scale litmus

1. Final execution model: xmppd keeps multi-worker core processing plus the federation daemon event loop. This slice does not centralize new work.
2. Event-loop I/O: all writes remain edge-driven through kqueue. No select, poll, sleep loop or timer drives socket data.
3. Blocking work: none is added. TLS handshake pooling and DNS behavior are unchanged.
4. CPU-bound work: copying into the outbox is bounded by the 1 MiB per-connection byte cap.
5. Shared mutable state: outbox state is owned by one outbound connection on the s2s loop. The counter block is threadlocal only so tests on other threads cannot race loop-owned counters.
6. Backpressure: outbound bytes are bounded by ring plus spill, with a 1 MiB fail-closed cap. The pre-establishment stanza queue remains bounded by count.
7. Failure isolation: outbox overflow closes only the affected federation connection and answers the stanzas it carried.
8. Observability: lib/net counters count fail-closed outbox events. Existing TLS version, cipher and kTLS mode logging is unchanged.
9. Scale ceiling: memory per outbound connection is bounded rather than determined by peer drain behavior.
10. Upgrade/interoperability: no wire protocol change. Only local buffering and ownership change.

## Provenance contract

lib/net `Outbox` tracks bytes, not stanza boundaries. `OutboundConnection` therefore keeps a logical `write_stream_pos` for every accepted byte and derives the flushed position from the bytes still owned by the outbox. `write_stanzas` entries retain copies of the origin worker, source JID, destination JID and stanza end position. Teardown pops those entries before pending-queue entries so failure ordering matches wire order.

## TLS contract

`tls_conn` is now the lib/net `Tls` wrapper. The embedded `SslConn` remains the handshake, DANE and channel-security object; the data path goes through `Transport.tls` so every write is `SSL_write`. No raw socket write bypasses TLS. kTLS RX remains read only through `SSL_read`; this slice does not change the read path.

## Failure contract

`Outbox.append` is atomic: either all presented bytes are accepted or none are. When the byte cap or allocation failure makes append fail closed, the connection is failed and closed through the single outbound teardown path. That path emits one delivery-failed notice per unfinished stanza to its originating worker and then releases the outbox, TLS object, fd, resolver state and targets.
