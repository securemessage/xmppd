# X1: inbound raw stanza forwarding

## Scope

Implement the T409 stanza-reader slice for inbound federation: a stanza that has been authenticated and validated is forwarded to xmppd-core from its exact wire bytes instead of being reconstructed one child event at a time.

In scope:

- Optional raw top-level-item capture in `lib/xml`'s streaming scanner/reader.
- Raw forwarding for inbound s2s `message`, `presence` and `iq` stanzas.
- Preserve the existing ingress semantics for `from=` and `to=`: validation still uses the parsed attributes, and local JIDs are still canonicalized before IPC routing.
- Keep extracted stanzas XML-self-contained when a non-stream extension prefix was inherited from the enclosing stream.
- Remove the fixed 16 KiB child accumulator from the inbound forwarding path; stanzas up to the existing authenticated item cap are forwarded whole.
- Focused reader and s2s IPC forwarding tests, including split input, exact bytes, inherited prefixes, entities, self-closing stanzas and a stanza larger than 16 KiB.

Out of scope: outbound stanza delivery, lib/net Transport/Outbox/Loop migration, DNS target selection, SRV/TLSA resolution, resolver caching, async DNS scheduling, dialback behavior and federation transport policy. Those remain later X1 slices or X2/T276-owned seams. In particular this slice makes no resolver or TLS handshake change.

## Scale litmus

1. Final execution model: xmppd keeps its multi-worker core plus the federation daemon event loop. This slice does not centralize work or change that model.
2. Event-loop I/O: capture is driven only by bytes already consumed through the non-blocking XML read path. No select, poll, sleep loop or timer is added.
3. Blocking work: none. Raw capture copies bytes already in memory; it does not perform socket, file, DNS, crypto or TLS work.
4. CPU-bound work: copying is bounded by the existing per-item byte cap.
5. Shared mutable state: capture state is owned by one connection's reader on the s2s loop. No cross-thread state or lock is introduced.
6. Backpressure: the reader's existing item byte and memory caps bound capture. IPC intake backpressure is unchanged.
7. Failure isolation: malformed or oversized input closes only the offending federation session.
8. Observability: existing parse/policy-violation logs remain; a missing capture is an internal invariant failure and is not silently forwarded.
9. Scale ceiling: per-connection memory no longer includes the fixed 16 KiB accumulator; raw capture is bounded by the same authenticated item cap and is included in reader memory accounting.
10. Upgrade/interoperability: both sides of IPC are built together. The wire message shape is unchanged; only the fidelity of `stanza_xml` improves.

## Capture contract

The scanner can optionally capture one top-level stream child. Capture starts at the `<` read at stream depth 1, includes every byte through the matching close or self-close, and excludes inter-stanza whitespace. A stream-close tag is never exposed as a stanza. The exposed slice is borrowed capture storage and is valid only until the next top-level item starts or the reader resets; the s2s dispatch path uses it synchronously while encoding the IPC frame.

## Forwarding contract

Raw forwarding is not a license to emit an XML fragment whose namespace prefixes are unbound. When a stanza uses a prefix declared only on the enclosing stream, the root start tag gains that prefix binding. The `stream` prefix itself is not injected because stream-namespace elements are not stanza content. Prefixes already declared on the stanza root are not duplicated.

Address handling is unchanged. The parsed `from=` and `to=` values drive validation and IPC fields. If ingress preparation changes either local JID, only that root attribute value is replaced with its escaped canonical form. Root attribute order, unknown attributes, quote style, entity spelling and all child bytes otherwise remain exactly as received.

## Failure contract

The XML item cap remains the outer bound. Input beyond it is a policy violation before capture can grow without limit. The former accumulator overflow path is retired because the accumulator itself is retired; a legal stanza up to `max_item_bytes_authenticated` must either forward whole or fail the stream visibly, never truncate silently.
