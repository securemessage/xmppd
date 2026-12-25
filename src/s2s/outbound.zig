//! # Outbound lane: federation connection event handlers
//!
//! Readable and writable dispatch for outbound connections: target connect
//! completion, STARTTLS with DANE through the handshake pool, SASL EXTERNAL,
//! stanza writes with delivery provenance, and the failure paths that answer
//! queued stanzas to their originating workers.

const std = @import("std");
const posix = std.posix;
const protocol = @import("ipc_protocol");
const event_loop_mod = @import("event_loop");
const EventLoop = event_loop_mod.EventLoop;
const ChangeList = event_loop_mod.ChangeList;
const xml = @import("xml");
const XmlReader = xml.Reader;
const XmlEvent = xml.Event;
const ssl = @import("ssl");
const SslContext = ssl.SslContext;
const SslConn = ssl.SslConn;
const dns = @import("dns");
const dns_async = @import("dns_async");
const test_support = @import("test_support");
const connector_mod = @import("connector.zig");
const OutboundConnection = connector_mod.OutboundConnection;
const dialback = @import("dialback.zig");
const handshake_pool_mod = @import("handshake_pool");
const tc = @cImport({
    @cInclude("openssl/ssl.h");
});

const log = std.log.scoped(.@"xmppd-s2s");

const daemon_mod = @import("daemon.zig");
const handleDbVerifyResponse = @import("dialback_verify.zig").handleDbVerifyResponse;
const sendDbVerifyOnCallback = @import("dialback_verify.zig").sendDbVerifyOnCallback;
const drainPeer = @import("inbound.zig").drainPeer;
const TestTlsLink = @import("testrig.zig").TestTlsLink;
const drainTlsPeer = @import("testrig.zig").drainTlsPeer;
const initTestTlsContextsFrom = @import("testrig.zig").initTestTlsContextsFrom;
const installTrustFileCtx = @import("testrig.zig").installTrustFileCtx;
const makeS2sTestTcpPair = @import("testrig.zig").makeS2sTestTcpPair;
const makeTestServerRoleTlsLink = @import("testrig.zig").makeTestServerRoleTlsLink;
const makeTestTlsLink = @import("testrig.zig").makeTestTlsLink;
const moveRawTlsFlight = @import("testrig.zig").moveRawTlsFlight;
const silentListener = @import("testrig.zig").silentListener;
const FlushOutboundResult = daemon_mod.FlushOutboundResult;
const MAX_OUTBOUND_CONNS = daemon_mod.MAX_OUTBOUND_CONNS;
const OUTBOUND_UDATA_BASE = daemon_mod.OUTBOUND_UDATA_BASE;
const PoisonOnFreeAllocator = daemon_mod.PoisonOnFreeAllocator;
const S2sDaemon = daemon_mod.S2sDaemon;
const convertTlsaRecords = daemon_mod.convertTlsaRecords;
const expectDeliveryFailedSequence = daemon_mod.expectDeliveryFailedSequence;
const expectSingleDeliveryFailed = daemon_mod.expectSingleDeliveryFailed;
const makeBufferOnlyClient = daemon_mod.makeBufferOnlyClient;
const makeBufferOnlyClientAt = daemon_mod.makeBufferOnlyClientAt;

/// Arm the direction that can advance the outbound byte cursor. A TLS
/// retry blocked on read progress is the exception: read dispatch resumes
/// it explicitly, so writable interest would only spin.
pub fn armOutboundWriteRetry(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection, op: []const u8) bool {
    if (conn.write_retry == .read) return true;
    batch.addWriteOnce(conn.fd, daemon.outboundUdata(slot)) catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", op);
        return false;
    };
    return true;
}

/// Readable progress is what a read-blocked TLS write was waiting for.
/// Resume it after input has been drained, then continue the same bounded
/// write work a writable edge would have performed.
fn resumeReadBlockedOutboundWrite(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection) FlushOutboundResult {
    _ = conn.resumeReadBlockedWrite() catch {
        conn.fail("write-failed");
        daemon.closeOutbound(batch, slot);
        return .closed;
    };
    if (conn.write_retry == .read) return .alive;
    if (conn.hasUnsentVerify() and conn.canSendDbVerify() and
        !sendDbVerifyOnCallback(daemon, batch, conn))
    {
        daemon.closeOutbound(batch, slot);
        return .closed;
    }
    if (conn.state == .established and !conn.hasPendingWrite() and conn.pendingCount() > 0) {
        return daemon.flushOutboundStanzas(batch, conn);
    }
    if ((conn.hasPendingWrite() or conn.hasUnsentVerify()) and
        !armOutboundWriteRetry(daemon, batch, slot, conn, "readable write re-arm"))
    {
        return .closed;
    }
    return .alive;
}

/// Handle a writable event on an outbound connection. The first writable
/// event completes TCP connect; later events drive bounded outbox writes.
pub fn handleOutboundWritable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
    if (slot >= MAX_OUTBOUND_CONNS) return;
    const conn = daemon.outbound[slot] orelse return;
    if (conn.tls_pool_inflight) return;

    switch (conn.state) {
        .connecting => {
            // TCP connect completed — check for errors
            var err_opt: c_int = 0;
            var optlen: posix.socklen_t = @sizeOf(c_int);
            const rc = std.c.getsockopt(conn.fd, posix.SOL.SOCKET, posix.SO.ERROR, std.mem.asBytes(&err_opt), &optlen);
            if (rc != 0 or err_opt != 0) {
                log.warn("outbound TCP connect to {s}:{d} failed for {s}; trying next target", .{ conn.targetHost(), conn.target_port, conn.remote_domain });
                // Through the shared advance, never connectNextTarget
                // directly: the lifecycle-cap guard decides whether a
                // replacement target may open at all.
                daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
                return;
            }

            daemon.clearConnectDeadline(batch, conn);
            log.info("outbound TCP connected to {s}:{d}", .{ conn.targetHost(), conn.target_port });
            conn.tcpConnected();

            // The negotiation deadline takes over from the connect
            // deadline: everything up to establishment is now bounded.
            if (!daemon.armNegotiationDeadline(batch, conn)) return;

            if (conn.is_direct_tls) {
                // Direct TLS — start handshake immediately
                startOutboundTls(daemon, batch, slot, conn);
            } else {
                // STARTTLS path: send stream open first through the outbox
                var buf: [2048]u8 = undefined;
                const stream_open = conn.buildStreamOpen(&buf) catch {
                    failOutboundWritePath(daemon, batch, conn, "internal-error", "stream-open build");
                    return;
                };
                conn.queueWrite(stream_open) catch {
                    conn.fail("write-failed");
                    daemon.closeOutbound(batch, slot);
                    return;
                };
                _ = conn.flushWrite() catch {
                    conn.fail("write-failed");
                    daemon.closeOutbound(batch, slot);
                    return;
                };
                // Wait for remote stream open + features. The connect
                // deadline is already gone, so losing this arm strands the
                // conn and every stanza queued behind the stream restart.
                batch.addRead(conn.fd, daemon.outboundUdata(slot)) catch {
                    failOutboundReadPath(daemon, batch, conn, "stream-open read arm");
                    return;
                };
                if (conn.hasPendingWrite() and
                    !armOutboundWriteRetry(daemon, batch, slot, conn, "stream-open write arm")) return;
            }
        },
        .tls_handshake => {
            // TLS handshake wants to write
            continueOutboundTls(daemon, batch, slot, conn);
        },
        else => {
            // Flush pending outbox bytes. The shared driver keeps a
            // read-blocked TLS retry untouched here; only readable progress
            // can advance it.
            _ = conn.flushWrite() catch {
                conn.fail("write-failed");
                daemon.closeOutbound(batch, slot);
                return;
            };
            if (conn.write_retry == .read) return;
            // db:verify stanzas registered before the post-TLS features go
            // out on this writable edge; earlier the key would travel in
            // cleartext.
            if (conn.hasUnsentVerify() and conn.canSendDbVerify() and
                !sendDbVerifyOnCallback(daemon, batch, conn))
            {
                daemon.closeOutbound(batch, slot);
                return;
            }
            // T275: resume a kept stanza tail on the writable edge
            // even when no new stanza arrives; an idle link stranded it.
            if (conn.state == .established and !conn.hasPendingWrite() and conn.pendingCount() > 0) {
                if (daemon.flushOutboundStanzas(batch, conn) == .closed) return;
            }
            if (conn.hasPendingWrite() and
                !armOutboundWriteRetry(daemon, batch, slot, conn, "writable re-arm")) return;
        },
    }
}

/// Handle a readable event on an outbound connection.
pub fn handleOutboundReadable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
    if (slot >= MAX_OUTBOUND_CONNS) return;
    const conn = daemon.outbound[slot] orelse return;
    if (conn.tls_pool_inflight) return;

    if (conn.isTlsHandshaking()) {
        continueOutboundTls(daemon, batch, slot, conn);
        return;
    }

    const n = conn.recv() catch |err| {
        switch (err) {
            error.WouldBlock => {
                if (conn.write_retry == .read) {
                    _ = resumeReadBlockedOutboundWrite(daemon, batch, slot, conn);
                }
                return;
            },
            else => {
                conn.fail("read-failed");
                daemon.closeOutbound(batch, slot);
                return;
            },
        }
    };
    if (n == 0) {
        log.info("outbound connection to {s} closed by peer", .{conn.remote_domain});
        daemon.closeOutbound(batch, slot);
        return;
    }

    // Parse XML from the persistent read buffer
    const reader = daemon.outbound_readers[slot] orelse return;
    const data = conn.readableSlice();
    var pos: usize = 0;

    while (true) {
        // Pre-auth cap until the stream is established, then the federation
        // cap; derived per item so an auth completed mid-read applies at once.
        reader.setMaxItemBytes(if (conn.isEstablished())
            xml.max_item_bytes_authenticated
        else
            xml.max_item_bytes_pre_auth);
        const event = reader.next(data, &pos) catch {
            conn.fail("xml-parse-error");
            daemon.closeOutbound(batch, slot);
            return;
        };
        if (event == null) break;

        // Meaningful progress refreshes the negotiation deadline: a step
        // that moves either state machine forward. WouldBlock reads,
        // whitespace and elements the negotiation ignores move nothing and
        // never refresh, so a silent or padding peer expires on schedule.
        const state_before = conn.state;
        const stream_before = conn.stream.state;
        const gen_before = daemon.outbound_gens[slot];
        processOutboundEvent(daemon, batch, slot, conn, reader, event.?);

        // Connection may have been closed
        if (daemon.outbound[slot] == null) return;
        // The attempt may have been torn down instead: a success guard
        // firing past the cap aborts the fd, resets this reader and the
        // cursors, and backs the queue off or advances the target. The
        // bytes past this event belong to the dead attempt: parsing them
        // with the reset reader can only corrupt the state the teardown
        // just established, so the pump stops at the generation change.
        if (daemon.outbound_gens[slot] != gen_before) return;
        if (conn.state != state_before or conn.stream.state != stream_before) {
            if (!daemon.touchNegotiationDeadline(batch, conn)) return;
        }

        // After STARTTLS, stop processing pre-TLS buffer (T250).
        if (conn.isTlsHandshaking()) break;
    }

    // Mark consumed bytes
    if (pos > 0) conn.consume(pos);

    // STARTTLS read-ahead hygiene (T250): plaintext past <proceed/> means
    // the remote spoke before we started TLS: protocol violation, close.
    if (conn.isTlsHandshaking() and conn.read_start < conn.read_end) {
        log.warn("outbound to {s}: {d} plaintext bytes after <proceed/>: policy violation, closing", .{ conn.remote_domain, conn.read_end - conn.read_start });
        conn.fail("policy-violation");
        daemon.closeOutbound(batch, slot);
        return;
    }

    // Input has been consumed; this is where a pinned TLS retry waiting
    // for that input is explicitly resumed.
    if (conn.write_retry == .read) {
        _ = resumeReadBlockedOutboundWrite(daemon, batch, slot, conn);
        return;
    }
    if (conn.hasPendingWrite() and
        !armOutboundWriteRetry(daemon, batch, slot, conn, "readable write arm")) return;
}

/// Fail an outbound conn whose protocol write or write-arm cannot be
/// completed. Without the writable edge the conn would otherwise look alive
/// while every queued stanza stranded behind it.
fn failOutboundWritePath(daemon: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8, op: []const u8) void {
    log.warn("outbound {s}: {s} failed; closing the conn", .{ conn.remote_domain, op });
    conn.fail(reason);
    daemon.closeOutboundConn(batch, conn);
}

/// A lost read arm is terminal in the same way as a lost write arm: no
/// later event can restart the stream exchange, so close while the conn's
/// queued and half-written stanzas can still be answered.
fn failOutboundReadPath(daemon: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, op: []const u8) void {
    log.warn("outbound {s}: {s} failed; closing the conn", .{ conn.remote_domain, op });
    conn.fail("read-failed");
    daemon.closeOutboundConn(batch, conn);
}

/// Process a single XML event from a remote server on an outbound connection.
pub fn processOutboundEvent(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    reader: *XmlReader,
    event: XmlEvent,
) void {
    switch (event) {
        .stream_open => |elem| {
            // Extract remote stream ID and from
            var from: []const u8 = "";
            var id: []const u8 = "";
            for (elem.attributes) |attr| {
                if (std.mem.eql(u8, attr.local_name, "from")) from = attr.value;
                if (std.mem.eql(u8, attr.local_name, "id")) id = attr.value;
            }
            conn.handleRemoteStreamOpen(from, id);
        },
        .element_start => |elem| processOutboundElementStart(
            daemon,
            batch,
            slot,
            conn,
            reader,
            elem,
        ),
        .element_end => |name| processOutboundElementEnd(daemon, batch, slot, conn, name),
        .stream_close => {
            log.info("outbound stream closed by {s}", .{conn.remote_domain});
            daemon.closeOutbound(batch, slot);
        },
        .xml_declaration => {},
        .text => {},
    }
}

/// The element_start branch of processOutboundEvent: content inside a
/// peer error verdict is swallowed, then the TLS, SASL and dialback
/// openings are dispatched by element.
fn processOutboundElementStart(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    reader: *XmlReader,
    elem: xml.Element,
) void {
    // Inside a peer's type='error' verdict everything up to its
    // close is swallowed; the only content of interest is the
    // stanza error condition inside the <error/> child.
    if (conn.db_error_depth > 0) {
        if (conn.db_error_depth == 1 and std.mem.eql(u8, elem.local_name, "error")) {
            conn.db_error_depth = 2;
        } else if (conn.db_error_depth == 2) {
            const n = @min(elem.local_name.len, conn.db_error_cond_buf.len);
            @memcpy(conn.db_error_cond_buf[0..n], elem.local_name[0..n]);
            conn.db_error_cond_len = n;
            conn.db_error_depth = 3;
        }
        return;
    }
    // A features element inside the open block is a child of it, never a
    // new answer: a self-closing one completes nothing, and a paired one
    // nests the depth so its close cannot complete the block early.
    const is_features = std.mem.eql(u8, elem.local_name, "features") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.streams);
    if (is_features and conn.featuresCloseName() != null) {
        if (!elem.self_closing) {
            if (std.mem.eql(u8, elem.name, conn.featuresCloseName().?)) conn.features_depth +|= 1;
        }
    } else if (is_features and elem.self_closing) {
        // A self-closing <stream:features/> carries the whole feature
        // answer: the reader reports only its start for that spelling, so
        // the end-of-features decision must run here or it never runs at
        // all. This is the normal post-SASL restart response of a peer
        // with nothing left to negotiate, and the gate that completes
        // establishment lives in the features-end path.
        handleOutboundFeaturesEnd(daemon, batch, slot, conn);
        return;
    } else if (is_features) {
        // A paired features block opens here: the close is matched by the
        // captured qname rather than a fixed prefix, because the peer may
        // bind the streams namespace to anything.
        conn.openFeaturesBlock(elem.name);
    }
    // <starttls> features
    if (std.mem.eql(u8, elem.namespace_uri, xml.ns.tls)) {
        if (std.mem.eql(u8, elem.local_name, "proceed")) {
            handleOutboundStarttlsProceed(daemon, batch, slot, conn, reader);
        }
    }
    // <stream:features> children
    else if (std.mem.eql(u8, elem.local_name, "mechanisms") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.sasl))
    {
        // Will parse mechanisms from child elements
    } else if (std.mem.eql(u8, elem.local_name, "mechanism") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.sasl))
    {
        // Individual mechanism — text content in next event
    } else if (std.mem.eql(u8, elem.local_name, "starttls") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.tls))
    {
        // Remote offers STARTTLS
    } else if (std.mem.eql(u8, elem.local_name, "success") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.sasl))
    {
        handleOutboundSaslSuccess(daemon, batch, slot, conn, reader);
    } else if (std.mem.eql(u8, elem.local_name, "failure") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.sasl))
    {
        handleOutboundSaslFailure(daemon, batch, slot, conn);
    }
    // Handle dialback result response: <db:result type='valid'/>
    else if (std.mem.eql(u8, elem.local_name, "result") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
    {
        handleOutboundDbResult(daemon, batch, slot, conn, elem);
    }
    // Handle db:verify response (dialback callback path)
    else if (std.mem.eql(u8, elem.local_name, "verify") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
    {
        processOutboundDbVerify(daemon, batch, slot, conn, elem);
    }
}

/// A <proceed/> answers our STARTTLS request: reset the parser and move
/// the connection into the TLS handshake, unless plaintext is still
/// queued behind it.
fn handleOutboundStarttlsProceed(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    reader: *XmlReader,
) void {
    // Only an answered <starttls/> may proceed; a peer that
    // sends it unsolicited is trying to skip negotiation.
    if (conn.state != .starttls_negotiation or conn.tls_conn != null) {
        log.warn("outbound {s}: unsolicited STARTTLS proceed (state={s}); failing the stream", .{ conn.remote_domain, @tagName(conn.state) });
        conn.fail("unsolicited-starttls-proceed");
        daemon.closeOutbound(batch, slot);
        return;
    }
    log.info("outbound STARTTLS proceed from {s}", .{conn.remote_domain});
    reader.reset();
    if (conn.handleStarttlsProceed()) {
        startOutboundTls(daemon, batch, slot, conn);
    } else {
        // Pending local bytes at <proceed/>: they were queued
        // after <starttls/>, so sending them now would push
        // plaintext into the TLS record layer. Close (T250).
        log.warn("outbound {s}: plaintext queued after <starttls/> at <proceed/>", .{conn.remote_domain});
        daemon.closeOutbound(batch, slot);
    }
}

/// A SASL success answers our post-TLS <auth/>: the stream restarts and
/// the connection negotiates its established features.
fn handleOutboundSaslSuccess(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    reader: *XmlReader,
) void {
    // A SASL outcome is only meaningful after TLS and our
    // <auth/>; accepting one earlier marks a cleartext conn
    // established and lets keys and stanzas out unprotected.
    if (!conn.canAcceptSaslOutcome()) {
        log.warn("outbound {s}: unsolicited SASL success (state={s}, tls={any}); failing the stream", .{ conn.remote_domain, @tagName(conn.state), conn.tls_conn != null });
        conn.fail("unsolicited-sasl-success");
        daemon.closeOutbound(batch, slot);
        return;
    }
    // Elapsed caps win here too: a success that lands past either
    // lifecycle cap must not start the post-auth round trip for a dead
    // queue. The attempt cap is independent of the queue clock: a conn
    // opened as a dialback callback ages before its first stanza.
    if (S2sDaemon.outboundLifecycleExpired(conn, daemon.now_ms())) {
        log.warn("outbound {s}: SASL success arrived past the lifecycle cap", .{conn.remote_domain});
        // The same failover the deadline path would have run had the
        // expiry been dispatched first: a young queue tries the remaining
        // targets rather than backing off behind a slow peer's answer.
        daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
        return;
    }
    log.info("outbound SASL success from {s}", .{conn.remote_domain});
    conn.handleAuthSuccess();
    // The negotiation deadline stays armed across the restart: the conn
    // still owes a stream open, and a peer that never answers the restart
    // must not leave the pending queue without a bound. The deadline is
    // disarmed when the post-auth features complete the negotiation.

    // Stream restart after SASL — must open new stream
    reader.reset();
    var rst_buf: [2048]u8 = undefined;
    const stream_open = conn.buildStreamOpen(&rst_buf) catch {
        failOutboundWritePath(daemon, batch, conn, "internal-error", "stream restart build");
        return;
    };
    conn.queueWrite(stream_open) catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "stream restart queue");
        return;
    };
    _ = conn.flushWrite() catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "stream restart write");
        return;
    };
}

/// A SASL failure after our <auth/> ends the connection.
fn handleOutboundSaslFailure(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
) void {
    if (!conn.canAcceptSaslOutcome()) {
        log.warn("outbound {s}: unsolicited SASL failure (state={s}, tls={any}); failing the stream", .{ conn.remote_domain, @tagName(conn.state), conn.tls_conn != null });
        conn.fail("unsolicited-sasl-failure");
        daemon.closeOutbound(batch, slot);
        return;
    }
    log.warn("outbound SASL failure from {s}", .{conn.remote_domain});
    conn.handleAuthFailure();
    daemon.closeOutbound(batch, slot);
}

/// A typed db:result verdict: it either completes a callback exchange
/// (XEP-0185), rules on the key this connection submitted, or names no
/// exchange of ours at all.
fn handleOutboundDbResult(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    elem: xml.Element,
) void {
    var result_type: []const u8 = "";
    var r_id: []const u8 = "";
    var r_from: []const u8 = "";
    var r_to: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "type")) result_type = attr.value;
        if (std.mem.eql(u8, attr.local_name, "id")) r_id = attr.value;
        if (std.mem.eql(u8, attr.local_name, "from")) r_from = attr.value;
        if (std.mem.eql(u8, attr.local_name, "to")) r_to = attr.value;
    }
    // XEP-0185: the verdict on our db:verify is a typed db:result
    // echoing the id. Complete the matching callback entry only.
    // A db:result that answers no exchange we sent is a peer
    // claiming an auth outcome out of state: fail the stream.
    if (result_type.len == 0) {
        log.warn("dialback: db:result without type from {s}; failing the stream", .{conn.remote_domain});
        conn.fail("unexpected-db-result");
        daemon.closeOutbound(batch, slot);
        return;
    }
    const is_error = std.mem.eql(u8, result_type, "error");
    if (conn.findPendingVerify(r_id, r_from, r_to)) |idx| {
        log.info("dialback callback: db:result verdict type={s} from {s}", .{ result_type, conn.remote_domain });
        if (is_error) {
            // XEP-0220 2.5: a Step-3 error is non-fatal; the
            // submitter is answered remote-server-not-found.
            if (!elem.self_closing) conn.armDbErrorCapture();
            handleDbVerifyResponse(daemon, batch, conn, idx, .error_not_found);
        } else {
            handleDbVerifyResponse(daemon, batch, conn, idx, if (std.mem.eql(u8, result_type, "valid")) .valid else .invalid);
        }
        // A conn whose assertion errored is kept only for the
        // exchanges it still carries; once they drain it goes.
        if (conn.db_assertion_errored and !conn.hasPendingVerify()) daemon.closeOutbound(batch, slot);
        return;
    }
    // The verdict on the dialback key this connection sent:
    // it authenticates the connection only while that
    // exchange is outstanding.
    if (conn.takePendingAssertion(r_from, r_to)) {
        answerDbAssertionVerdict(daemon, batch, slot, conn, elem, result_type, is_error);
        return;
    }
    if (is_error) {
        // An error verdict that names no exchange of ours is
        // still non-fatal (XEP-0220 2.5); drop it, keep the
        // stream, and capture its condition for the log.
        if (!elem.self_closing) conn.armDbErrorCapture();
        log.warn("dialback: unmatched db:result error verdict from {s} (id={s} from={s} to={s}); ignored", .{ conn.remote_domain, r_id, r_from, r_to });
        return;
    }
    log.warn("dialback: unmatched db:result verdict type={s} from {s} (id={s} from={s} to={s}); failing the stream", .{ result_type, conn.remote_domain, r_id, r_from, r_to });
    conn.fail("unmatched-db-result");
    daemon.closeOutbound(batch, slot);
}

/// The verdict on the dialback key this connection submitted: valid
/// authenticates and flushes, error bounces only this pair's queue
/// (XEP-0220 2.5), anything else fails authentication.
fn answerDbAssertionVerdict(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    elem: xml.Element,
    result_type: []const u8,
    is_error: bool,
) void {
    if (std.mem.eql(u8, result_type, "valid")) {
        // The same elapsed-cap check as the SASL success path: a verdict
        // that arrives past either lifecycle cap must not drain it.
        if (S2sDaemon.outboundLifecycleExpired(conn, daemon.now_ms())) {
            log.warn("outbound {s}: dialback verdict arrived past the lifecycle cap", .{conn.remote_domain});
            // Success and expiry must not depend on which readiness the
            // loop dispatched first: the queue-guarded target advance is
            // the expiry path's own failover.
            daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
            return;
        }
        log.info("outbound dialback verified by {s}", .{conn.remote_domain});
        conn.handleAuthSuccess();
        // Dialback has no post-auth restart: the verdict itself completes
        // establishment.
        conn.post_auth_complete = true;
        daemon.clearNegotiationDeadline(batch, conn);
        _ = daemon.flushOutboundStanzas(batch, conn);
    } else if (is_error) {
        // XEP-0220 2.5: non-fatal for the stream; only this
        // domain pair's queued stanzas bounce, and the conn
        // stays up for any other exchanges it carries.
        if (!elem.self_closing) conn.armDbErrorCapture();
        conn.db_assertion_errored = true;
        log.warn("outbound dialback errored by {s}; bouncing the pair's queue", .{conn.remote_domain});
        for (conn.pending_stanzas.items) |*stanza| {
            daemon.sendDeliveryFailed(batch, stanza.origin_worker, stanza.from_jid, stanza.to_jid, "remote-server-timeout");
            stanza.deinit(daemon.allocator);
        }
        conn.pending_stanzas.clearRetainingCapacity();
        conn.queue_started_ms = 0;
        if (!conn.hasPendingVerify()) daemon.closeOutbound(batch, slot);
    } else {
        log.warn("outbound dialback rejected by {s}: type={s}", .{ conn.remote_domain, result_type });
        conn.handleAuthFailure();
        daemon.closeOutbound(batch, slot);
    }
}

/// A typed db:verify verdict on the callback path: correlate by id,
/// from and to before acting (S2), and drop what names no exchange.
fn processOutboundDbVerify(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    elem: xml.Element,
) void {
    var verify_type: []const u8 = "";
    var v_id: []const u8 = "";
    var v_from: []const u8 = "";
    var v_to: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "type")) verify_type = attr.value;
        if (std.mem.eql(u8, attr.local_name, "id")) v_id = attr.value;
        if (std.mem.eql(u8, attr.local_name, "from")) v_from = attr.value;
        if (std.mem.eql(u8, attr.local_name, "to")) v_to = attr.value;
    }
    if (verify_type.len == 0) return;
    // Correlate by id/from/to before acting (S2): a verdict
    // that names no pending exchange is ignored.
    const idx = conn.findPendingVerify(v_id, v_from, v_to) orelse {
        log.warn("dialback callback: unmatched db:verify verdict from {s} (id={s} from={s} to={s}); ignored", .{ conn.remote_domain, v_id, v_from, v_to });
        return;
    };
    log.info("dialback callback: db:verify response type={s} from {s}", .{ verify_type, conn.remote_domain });
    if (std.mem.eql(u8, verify_type, "error")) {
        // XEP-0220 2.5: a Step-3 error is non-fatal; the
        // submitter is answered remote-server-not-found.
        if (!elem.self_closing) conn.armDbErrorCapture();
        handleDbVerifyResponse(daemon, batch, conn, idx, .error_not_found);
    } else {
        handleDbVerifyResponse(daemon, batch, conn, idx, if (std.mem.eql(u8, verify_type, "valid")) .valid else .invalid);
    }
    // A conn whose assertion errored is kept only for the
    // exchanges it still carries; once they drain it goes.
    if (conn.db_assertion_errored and !conn.hasPendingVerify()) daemon.closeOutbound(batch, slot);
}

/// The element_end branch of processOutboundEvent: a closing peer error
/// verdict logs its captured condition, and the end of stream features
/// decides the next negotiation step.
fn processOutboundElementEnd(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    name: []const u8,
) void {
    // A peer's type='error' verdict is closing: log the captured
    // condition and resume normal event handling. Any other close
    // inside one is swallowed content.
    if (conn.db_error_depth > 0) {
        if (std.mem.eql(u8, name, "result") or std.mem.eql(u8, name, "db:result") or
            std.mem.eql(u8, name, "verify") or std.mem.eql(u8, name, "db:verify"))
        {
            if (conn.dbErrorCond().len > 0) {
                log.info("dialback: peer error condition '{s}' from {s}", .{ conn.dbErrorCond(), conn.remote_domain });
            }
            conn.db_error_depth = 0;
        }
        return;
    }
    // End of the open features block, whatever prefix the peer bound the
    // streams namespace to: the close matches the qname captured at its
    // start, never a fixed spelling.
    if (conn.featuresCloseName()) |close_name| {
        if (std.mem.eql(u8, name, close_name)) {
            if (conn.features_depth > 0) {
                conn.features_depth -= 1;
            } else {
                conn.features_qname_len = 0;
                handleOutboundFeaturesEnd(daemon, batch, slot, conn);
            }
        }
    }
}

/// The stream features answer tells the connection what to negotiate
/// next: flush when established, send a pending db:verify after TLS,
/// then act on what the FSM decides.
fn handleOutboundFeaturesEnd(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
) void {
    // Post-auth features: connection is established, flush queued stanzas
    if (conn.state == .established) {
        // Elapsed caps win over success: a conn at either lifecycle cap is
        // undeliverable even when the peer answers in the same batch, so
        // the attempt fails instead of draining late.
        if (S2sDaemon.outboundLifecycleExpired(conn, daemon.now_ms())) {
            log.warn("outbound {s}: post-auth features arrived past the lifecycle cap", .{conn.remote_domain});
            // The expiry-first ordering advances through the remaining
            // targets for a young queue; readiness-first must not strand
            // them behind a backoff instead.
            daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
            return;
        }
        log.info("outbound S2S to {s} fully established", .{conn.remote_domain});
        // The post-auth stream negotiation is complete: the deadline that
        // bounded it since connect is disarmed only now, so a peer that
        // stalls the restart never leaves the queue without a bound.
        conn.post_auth_complete = true;
        daemon.clearNegotiationDeadline(batch, conn);
        _ = daemon.flushOutboundStanzas(batch, conn);
        return;
    }

    // Dialback callback: after TLS+features, send db:verify
    // instead of auth. Pre-TLS features must fall through to
    // STARTTLS first: the key never travels in cleartext.
    if (conn.hasPendingVerify() and conn.canSendDbVerify()) {
        if (!sendDbVerifyOnCallback(daemon, batch, conn)) {
            daemon.closeOutbound(batch, slot);
            return;
        }
        // The callback rides this stream, and a stream that also
        // carries queued stanzas still has to authenticate for
        // them: without the features step below the conn never
        // reaches .established and those stanzas stay queued
        // until the peer goes away (XEP-0220 2.2).
        if (conn.pendingCount() == 0) return;
    }

    const action = conn.handleRemoteFeatures(
        conn.stream.dane_verified,
        !conn.stream.dane_verified,
    );
    switch (action) {
        .send_starttls => sendOutboundStarttls(daemon, batch, conn),
        .send_sasl_external => sendOutboundSaslExternal(daemon, batch, conn),
        .begin_dialback => sendOutboundDialbackKey(daemon, batch, slot, conn),
        .none => {},
    }
}

/// Build, queue and flush the <starttls/> negotiation request.
fn sendOutboundStarttls(daemon: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
    var act_buf: [256]u8 = undefined;
    const starttls = conn.buildStarttls(&act_buf) catch {
        failOutboundWritePath(daemon, batch, conn, "internal-error", "STARTTLS build");
        return;
    };
    conn.queueWrite(starttls) catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "STARTTLS queue");
        return;
    };
    _ = conn.flushWrite() catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "STARTTLS write");
        return;
    };
}

/// Build, queue and flush the SASL EXTERNAL <auth/> element.
fn sendOutboundSaslExternal(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    conn: *OutboundConnection,
) void {
    var act_buf: [512]u8 = undefined;
    const ext = conn.buildSaslExternal(&act_buf) catch {
        failOutboundWritePath(daemon, batch, conn, "internal-error", "SASL EXTERNAL build");
        return;
    };
    conn.queueWrite(ext) catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "SASL EXTERNAL queue");
        return;
    };
    conn.sasl_auth_sent = true;
    _ = conn.flushWrite() catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "SASL EXTERNAL write");
        return;
    };
}

/// Compute the dialback key over the peer's stream id and send it as a
/// db:result. The key is authentication material: it never travels
/// before TLS, whatever the FSM says.
fn sendOutboundDialbackKey(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
) void {
    if (conn.tls_conn == null) {
        log.warn("outbound {s}: dialback key requested before TLS; failing the stream", .{conn.remote_domain});
        conn.fail("dialback-key-before-tls");
        daemon.closeOutbound(batch, slot);
        return;
    }
    const stream_id = conn.getRemoteStreamId();
    if (stream_id.len == 0) {
        // Without the peer's stream id the key cannot be
        // bound to this stream: fail the attempt instead of
        // leaving the queue behind an auth that never ends.
        log.err("outbound dialback for {s}: no remote stream ID", .{conn.remote_domain});
        failOutboundWritePath(daemon, batch, conn, "internal-error", "dialback stream id");
        return;
    }
    const key_hex = dialback.computeKeyHex(
        &daemon.dialback_secret,
        conn.remote_domain,
        conn.local_domain,
        stream_id,
    );
    var db_buf: [512]u8 = undefined;
    const db_result = dialback.buildDbResult(
        &db_buf,
        conn.local_domain,
        conn.remote_domain,
        &key_hex,
    ) catch {
        failOutboundWritePath(daemon, batch, conn, "internal-error", "dialback key build");
        return;
    };
    conn.queueWrite(db_result) catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "dialback key queue");
        return;
    };
    _ = conn.flushWrite() catch {
        failOutboundWritePath(daemon, batch, conn, "write-failed", "dialback key write");
        return;
    };
    conn.db_assertion_pending = true;
    log.info("outbound dialback key sent to {s}", .{conn.remote_domain});
}

/// Verify against traditional trust anchors with the module's identifiers,
/// then drop the DANE state: nothing asserts DANE for this peer, so the
/// post-handshake record reads as no-records (dialback decides). Shared by
/// the published-but-unusable RRset path and the path where OpenSSL
/// rejected every record the module's filter kept. Returns false when the
/// fallback could not be applied; the connection is then failed and closed.
fn applyOutboundPkixFallback(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    slot: usize,
    conn: *OutboundConnection,
    tls_conn: *SslConn,
    state: *ssl.DaneState,
) bool {
    tls_conn.applyPkixFallback(state) catch {
        log.err("outbound {s}: cannot apply the PKIX fallback", .{conn.remote_domain});
        conn.fail("dane-arm-failed");
        daemon.closeOutbound(batch, slot);
        return false;
    };
    conn.dropDaneState();
    return true;
}

/// Start an outbound TLS handshake using the client context.
///
/// The TLSA outcome is already known from the async resolution (the target
/// carries its records and status), so the context is chosen before the SSL
/// object exists: with usable records the handshake itself verifies through
/// DANE and fails closed, so there is no post-handshake window in which an
/// unverified peer could be spoken to.
fn startOutboundTls(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection) void {
    const arm = armOutboundDane(daemon, conn);
    switch (arm) {
        .armed, .pkix => {},
        // A target whose lookup failed, or whose state could not be built,
        // is not a peer we may speak to unverified (ADR-13): move on to the
        // next target, and fail the initiation as temporary once they run
        // out. A transient allocation failure is retried the same way.
        .temporary_failure => {
            conn.dropDaneState();
            daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
            return;
        },
        .permanent_failure => {
            conn.dropDaneState();
            daemon.advanceOrFailOutbound(batch, conn, "remote-server-not-found", .permanent);
            return;
        },
        .none => {
            const ctx = daemon.tls_client_ctx orelse {
                conn.fail("no-client-tls-context");
                daemon.closeOutbound(batch, slot);
                return;
            };
            conn.upgradeToTls(ctx) catch {
                conn.fail("tls-init-failed");
                daemon.closeOutbound(batch, slot);
                return;
            };
        },
    }
    if (arm != .none) {
        const use_dane = arm == .armed;
        const ctx = if (use_dane)
            daneClientCtx(daemon) orelse {
                conn.fail("no-dane-tls-context");
                daemon.closeOutbound(batch, slot);
                return;
            }
        else
            pkixClientCtx(daemon) orelse {
                conn.fail("no-client-tls-context");
                daemon.closeOutbound(batch, slot);
                return;
            };
        conn.upgradeToTls(ctx) catch {
            conn.fail("tls-init-failed");
            daemon.closeOutbound(batch, slot);
            return;
        };
        const state = if (conn.dane_state) |*s| s else unreachable;
        const tls = if (conn.tls_conn) |*t| t else {
            conn.fail("tls-init-failed");
            daemon.closeOutbound(batch, slot);
            return;
        };
        if (use_dane) {
            // DANE must be armed before the first handshake step;
            // SSL_dane_enable afterwards cannot influence this handshake.
            conn.dane_prepared = tls.conn.prepareDane(state) catch {
                log.err("outbound {s}: cannot arm DANE", .{conn.remote_domain});
                conn.fail("dane-arm-failed");
                daemon.closeOutbound(batch, slot);
                return;
            };
            if (conn.dane_prepared == .no_usable_records) {
                // The module's filter kept records OpenSSL then rejected
                // (its full-data parse is stricter), so no TLSA assertion
                // is armed and the handshake can only verify against
                // traditional trust anchors: exactly the PKIX fallback the
                // core-unusable path below applies. Treat it the same, or
                // the plain-CA outcome would be recorded as a DANE peer.
                if (!applyOutboundPkixFallback(daemon, batch, slot, conn, &tls.conn, state)) return;
            }
        } else {
            // Published but unusable RRset: PKIX against the system store,
            // with the module's identifiers so a subject CN never matches.
            if (!applyOutboundPkixFallback(daemon, batch, slot, conn, &tls.conn, state)) return;
        }
    }

    conn.state = .tls_handshake;
    submitOutboundTls(daemon, batch, slot, conn);
}

/// The DANE-verifying client context built at startup. Returns a copy of the
/// context handle: the daemon owns the pointer and frees it at deinit.
fn daneClientCtx(daemon: *S2sDaemon) ?SslContext {
    return daemon.tls_client_ctx_dane;
}

/// The PKIX-verifying client context built at startup.
fn pkixClientCtx(daemon: *S2sDaemon) ?SslContext {
    return daemon.tls_client_ctx_ca;
}

/// Outcome of trying to arm DANE for an outbound connection before its
/// handshake.
pub const OutboundDaneArm = enum {
    /// At least one usable record survived: the handshake verifies via DANE.
    armed,
    /// No usable record survived for a target that published an RRset: the
    /// module's PKIX fallback applies, so peer trust is the system store.
    pkix,
    /// Nothing to assert: no records, or a lab seam. Dialback decides.
    none,
    /// Building the state failed for a reason that will not clear by
    /// retrying the same target: an oversized or malformed RRset.
    permanent_failure,
    /// Building the state failed transiently (allocation): the target may
    /// still succeed on a later attempt.
    temporary_failure,
};

/// Query the peer's TLSA records and build the connection's DANE state.
///
/// The status word from the async resolution is authoritative (ADR-13): a
/// failed lookup is a temporary failure of that target and never proof of
/// absence. A usable record set arms DANE; a set whose records are all
/// unusable falls back to PKIX; nothing at all leaves the stream to dialback.
pub fn armOutboundDane(daemon: *S2sDaemon, conn: *OutboundConnection) OutboundDaneArm {
    // Test seam (T277 regression): the forced verdict stands in for the
    // handshake result, so no live lookup and no DANE context is used.
    if (daemon.dane_verdict_override != null) return .none;

    const target = conn.curTarget() orelse return .none;
    switch (target.tlsa_status) {
        // Never fall back to dialback for a peer that publishes usable
        // records: its identity would then rest on DNS alone.
        .lookup_failed => {
            log.warn("outbound {s}: TLSA lookup failed for {s} (temporary)", .{ conn.remote_domain, target.host });
            return .temporary_failure;
        },
        .absent => {
            log.info("no TLSA records for {s} — will use dialback", .{target.host});
            return .none;
        },
        .present => {},
    }
    const tlsa_records = target.tlsa;
    if (tlsa_records.len == 0) return .none;

    // RFC 7673 section 4: the service domain and the SRV target it resolved
    // to are both valid reference identifiers. The first entry is also the
    // SNI value, so the service domain leads.
    var names_buf: [2][]const u8 = undefined;
    var names_len: usize = 0;
    names_buf[names_len] = conn.remote_domain;
    names_len += 1;
    if (!std.mem.eql(u8, target.host, conn.remote_domain)) {
        names_buf[names_len] = target.host;
        names_len += 1;
    }

    // Pass the whole RRset: the module owns the per-set cap and rejects an
    // oversized set, so a matching record is never dropped here.
    const records = convertTlsaRecords(daemon.allocator, tlsa_records) catch {
        log.warn("outbound {s}: cannot allocate {d} TLSA records", .{ conn.remote_domain, tlsa_records.len });
        return .temporary_failure;
    };
    defer daemon.allocator.free(records);

    conn.dane_state = ssl.initDane(daemon.allocator, .{ .names = names_buf[0..names_len] }, records) catch |err| {
        log.warn("outbound {s}: cannot build DANE state: {}", .{ conn.remote_domain, err });
        return switch (err) {
            error.OutOfMemory => .temporary_failure,
            else => .permanent_failure,
        };
    };
    const state = if (conn.dane_state) |*s| s else return .permanent_failure;
    return switch (state.mode()) {
        .dane => .armed,
        .pkix => .pkix,
    };
}

fn outboundHandshakeToken(slot: usize, gen: u32) usize {
    return (@as(usize, gen) << 32) | slot;
}

fn decodeOutboundHandshakeToken(token: usize) struct { slot: usize, gen: u32 } {
    return .{
        .slot = token & 0xffff_ffff,
        .gen = @intCast(token >> 32),
    };
}

/// Hand the outbound fd and TLS object to the F7 pool. Unit rigs without a
/// configured pool keep the direct driver as a test seam; production never
/// drives an OpenSSL handshake on the s2s event loop.
fn submitOutboundTls(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection) void {
    const pool = daemon.handshake_pool orelse {
        continueOutboundTls(daemon, batch, slot, conn);
        return;
    };

    // Remove this daemon's knotes before another thread owns the fd. With the
    // production loop present the deletes are committed now, not left staged
    // where a same-batch completion close and fd reuse could retarget them.
    batch.purgeFd(conn.fd);
    if (daemon.event_loop) |loop| {
        loop.removeFd(conn.fd, .read) catch {
            conn.fail("tls-detach-failed");
            daemon.closeOutbound(batch, slot);
            return;
        };
        loop.removeFd(conn.fd, .write) catch {
            conn.fail("tls-detach-failed");
            daemon.closeOutbound(batch, slot);
            return;
        };
    } else {
        batch.removeRead(conn.fd) catch {
            conn.fail("tls-detach-failed");
            daemon.closeOutbound(batch, slot);
            return;
        };
        batch.removeWrite(conn.fd) catch {
            conn.fail("tls-detach-failed");
            daemon.closeOutbound(batch, slot);
            return;
        };
    }

    const released = conn.releaseTlsForPool() orelse {
        conn.fail("tls-pool-release-failed");
        daemon.closeOutbound(batch, slot);
        return;
    };
    pool.submit(.{
        .worker_id = 0,
        .token_udata = outboundHandshakeToken(slot, daemon.outbound_gens[slot]),
        .fd = released.fd,
        .tls = released.tls,
    }) catch |err| {
        conn.restoreTlsFromPool(released.fd, released.tls);
        switch (err) {
            // A full pool is transient backpressure, not proof that the
            // remote target is bad: preserve the domain queue and retry on
            // the ADR-13 backoff schedule.
            error.PoolBusy, error.SystemResources, error.OutOfMemory => {
                log.warn("outbound TLS handoff for {s} delayed: {s}", .{ conn.remote_domain, @errorName(err) });
                daemon.failOutboundAttempt(batch, conn, "internal-error");
            },
            error.PoolStopped, error.Unexpected => {
                log.err("outbound TLS handoff for {s} refused: {s}", .{ conn.remote_domain, @errorName(err) });
                conn.fail("tls-pool-submit-failed");
                daemon.failOutboundInitiation(batch, conn, "internal-error");
            },
        }
    };
}

fn destroyOutboundHandshakeCompletion(batch: *ChangeList, comp: *handshake_pool_mod.Completion) void {
    if (comp.fd >= 0) batch.purgeFd(comp.fd);
    comp.tls.conn.deinit();
    if (comp.fd >= 0) posix.close(comp.fd);
    comp.fd = -1;
}

/// Drain the F7 completion endpoint and apply generation-checked results.
pub fn handleOutboundHandshakeCompletions(daemon: *S2sDaemon, batch: *ChangeList) void {
    const pool = daemon.handshake_pool orelse return;
    var buf: [128]u8 = undefined;
    while (true) {
        // A closed write end reads 0 forever: stop on EOF as well as on error.
        const n = posix.read(pool.completionFd(0), &buf) catch break;
        if (n == 0) break;
    }

    while (pool.popCompletion(0)) |comp_in| {
        var comp = comp_in;
        const decoded = decodeOutboundHandshakeToken(comp.token_udata);
        const live = decoded.slot < MAX_OUTBOUND_CONNS and
            daemon.outbound_gens[decoded.slot] == decoded.gen and
            daemon.outbound[decoded.slot] != null and
            daemon.outbound[decoded.slot].?.tls_pool_inflight;
        if (!live) {
            destroyOutboundHandshakeCompletion(batch, &comp);
            continue;
        }

        const slot = decoded.slot;
        const conn = daemon.outbound[slot].?;
        const status: handshake_pool_mod.CompletionStatus = if (comp.fd < 0 and comp.status == .success) .local_failed else comp.status;
        if (status != .success) {
            const dane_rejected = status == .verification_failed and confirmedOutboundDaneRejection(conn, &comp.tls.conn);
            if (dane_rejected) logDaneHandshakeFailureTls(conn, &comp.tls.conn);
            switch (status) {
                .timed_out => log.warn("outbound TLS handshake timed out for {s}", .{conn.remote_domain}),
                .local_failed => log.warn("outbound TLS handshake pool failed locally for {s}", .{conn.remote_domain}),
                .handshake_failed => log.warn("outbound TLS handshake failed for {s}", .{conn.remote_domain}),
                .verification_failed => log.warn("outbound TLS certificate verification failed for {s}", .{conn.remote_domain}),
                .verification_inconclusive => log.warn("outbound TLS certificate verification inconclusive for {s}", .{conn.remote_domain}),
                .success => unreachable,
            }
            destroyOutboundHandshakeCompletion(batch, &comp);
            conn.failTlsPoolHandoff();
            // A conn the lifecycle cap already bounced never advances or
            // retries: its queue is answered and only teardown remains.
            if (conn.queue_expired_inflight) {
                conn.queue_expired_inflight = false;
                daemon.failOutboundInitiation(batch, conn, "remote-server-timeout");
                continue;
            }
            switch (status) {
                .timed_out => {
                    // A stalled peer is this target's temporary failure, exactly
                    // like the connect deadline: try the next target before the
                    // domain enters backoff. Its DANE state belongs to the dead
                    // attempt and must not leak into that next target.
                    conn.dropDaneState();
                    daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
                },
                .local_failed => daemon.failOutboundAttempt(batch, conn, "internal-error"),
                .handshake_failed, .verification_failed, .verification_inconclusive => {
                    if (dane_rejected) {
                        // Verification ran and positively rejected the TLSA-armed
                        // peer: permanent (ADR-13), so queued stanzas bounce at once.
                        daemon.failOutboundInitiation(batch, conn, "remote-server-not-found");
                    } else {
                        // EOF, alerts, protocol/network failures and local or
                        // inconclusive verifier errors prove nothing about DANE.
                        // Try the next target, or back off when the target list
                        // is exhausted, without delivering on the unverified conn.
                        conn.dropDaneState();
                        daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
                    }
                },
                .success => unreachable,
            }
            continue;
        }

        // A conn the lifecycle cap already bounced while the pool owned
        // it must not establish: fd and TLS are owned again, so the
        // ordinary teardown applies.
        if (conn.queue_expired_inflight) {
            conn.queue_expired_inflight = false;
            conn.adoptTlsFromPool(comp.fd, comp.tls);
            daemon.failOutboundInitiation(batch, conn, "remote-server-timeout");
            continue;
        }
        conn.adoptTlsFromPool(comp.fd, comp.tls);
        completeOutboundTls(daemon, batch, slot, conn);
    }
}

/// Continue a non-blocking outbound TLS handshake.
fn continueOutboundTls(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection) void {
    const complete = conn.continueHandshake() catch {
        const dane_rejected = if (conn.tls_conn) |*tls| confirmedOutboundDaneRejection(conn, &tls.conn) else false;
        if (dane_rejected) {
            if (conn.tls_conn) |*tls| logDaneHandshakeFailureTls(conn, &tls.conn);
            log.warn("outbound TLS certificate verification failed for {s}", .{conn.remote_domain});
            // Verification ran and rejected the TLSA-armed peer: permanent
            // (ADR-13), so the queued stanzas bounce at once.
            daemon.failOutboundInitiation(batch, conn, "remote-server-not-found");
        } else {
            log.warn("outbound TLS handshake failed for {s}", .{conn.remote_domain});
            // EOF, alerts and protocol/network failures prove nothing about
            // DANE. Advance or retry without delivering on this connection.
            conn.dropDaneState();
            daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
        }
        return;
    };

    if (complete) {
        completeOutboundTls(daemon, batch, slot, conn);
    } else {
        // Re-arm the appropriate kqueue filter for next handshake step
        if (conn.tls_state) |state| {
            switch (state) {
                // A lost arm strands the handshake with no interest and no
                // deadline: fail the attempt instead (the queue survives and
                // the next target or retry picks it up).
                .handshake_want_read => batch.addRead(conn.fd, daemon.outboundUdata(slot)) catch {
                    daemon.outbound_kevent_closes += 1;
                    log.warn("outbound {s}: kevent read arm failed mid-handshake; failing the attempt", .{conn.remote_domain});
                    daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
                },
                // One-shot: same persistent-write spin trap as the inbound
                // hold (S10).
                .handshake_want_write => batch.addWriteOnce(conn.fd, daemon.outboundUdata(slot)) catch {
                    daemon.outbound_kevent_closes += 1;
                    log.warn("outbound {s}: kevent write arm failed mid-handshake; failing the attempt", .{conn.remote_domain});
                    daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
                },
                .established => {},
            }
        }
    }
}

/// Finish an outbound TLS handshake after the TLS object is owned by the
/// connection again. Shared by the test-only direct driver and the F7 pool
/// completion path.
fn completeOutboundTls(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection) void {
    // Q11: offload fallback is silent, so engagement, version and cipher
    // are logged once per handshake (tokens: ktls, ktls-tx, ktls-rx, sw).
    if (conn.tls_conn) |*tls| {
        const sc = &tls.conn;
        const mode: []const u8 = if (sc.ktlsSend() and sc.ktlsRecv()) "ktls" else if (sc.ktlsSend()) "ktls-tx" else if (sc.ktlsRecv()) "ktls-rx" else "sw";
        log.info("outbound TLS handshake complete for {s} version={s} cipher={s} mode={s}", .{ conn.remote_domain, sc.versionName(), sc.cipherName(), mode });
    } else {
        log.info("outbound TLS handshake complete for {s} mode=none", .{conn.remote_domain});
    }
    conn.tlsHandshakeComplete();

    // The completed handshake is negotiation progress, and the conn now
    // leaves the pool handoff behind: the deadline is re-armed mandatory.
    // This is also the recovery point for a re-arm the deadline fire
    // could not stage during the handoff; a conn that cannot arm here
    // fails the attempt rather than continuing with no deadline.
    if (!daemon.touchNegotiationDeadline(batch, conn)) return;

    // Reset XML reader for post-TLS stream restart.
    if (daemon.outbound_readers[slot]) |reader| reader.reset();
    // Invariant per T250: no plaintext may outlive <proceed/>
    // (leftovers are rejected with policy-violation); zero for safety.
    conn.read_start = 0;
    conn.read_end = 0;

    // DANE verification. This may closeOutbound (frees conn and clears
    // the slot): read the slot table afterwards, never the possibly-freed
    // pointer (T277).
    recordOutboundDane(daemon, batch, slot, conn);

    // If DANE failed, connection was closed; a temporary failure put
    // the conn in backoff and it holds no fd either (ADR-13).
    const live = daemon.outbound[slot] orelse return;
    if (live.fd < 0) return;

    // Send post-TLS stream open.
    var buf: [2048]u8 = undefined;
    const stream_open = conn.buildStreamOpen(&buf) catch {
        failOutboundWritePath(daemon, batch, conn, "internal-error", "post-TLS stream-open build");
        return;
    };
    conn.queueWrite(stream_open) catch {
        conn.fail("write-failed");
        daemon.closeOutbound(batch, slot);
        return;
    };
    _ = conn.flushWrite() catch {
        conn.fail("write-failed");
        daemon.closeOutbound(batch, slot);
        return;
    };

    // Wait for remote stream open + features. The pooled handshake path
    // explicitly removed this read filter before another thread owned the
    // fd, so failing to restore it here must be terminal for the conn.
    batch.addRead(conn.fd, daemon.outboundUdata(slot)) catch {
        failOutboundReadPath(daemon, batch, conn, "post-TLS stream-open read arm");
        return;
    };
    if (conn.hasPendingWrite() and
        !armOutboundWriteRetry(daemon, batch, slot, conn, "post-TLS stream-open write arm")) return;
}

/// Whether certificate verification positively rejected a handshake that had
/// usable TLSA records armed. The direct path and the F7 pool both consume
/// the shared X509 verifier classifier: local, unknown and backend-inconsistent
/// states are inconclusive and must stay on the retry path rather than bounce
/// as a DANE mismatch.
fn confirmedOutboundDaneRejection(conn: *const OutboundConnection, tls: *SslConn) bool {
    // TLSA records decide the verdict whenever prepare() accepted any,
    // whether pure DANE usages (.dane) or a set holding a PKIX usage
    // (.dane_pkix). .no_usable_records means the handshake ran the PKIX
    // fallback instead, where a rejection is not a DANE mismatch.
    const tlsa_decides = conn.dane_prepared == .dane or conn.dane_prepared == .dane_pkix;
    if (conn.dane_state == null or !tlsa_decides) return false;
    return tls.certificateVerification() == .peer_rejected;
}

/// Log why a DANE handshake was rejected. OpenSSL leaves the verification
/// result on the SSL after a failed handshake, so the named verifier code survives.
fn logDaneHandshakeFailureTls(conn: *OutboundConnection, tls: *SslConn) void {
    const raw = tls.verifyResult();
    const name = if (ssl.x509_verify.entryForResult(raw)) |entry| entry.name else "UNKNOWN";
    log.warn("DANE rejected outbound handshake to {s}: {s}({d})", .{
        conn.remote_domain,
        name,
        raw,
    });
}

/// Read the handshake's verification state and set the connection's DANE
/// result. Nothing reaches the wire before this runs: the handshake already
/// failed if a TLSA record did not match.
fn recordOutboundDane(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection) void {
    // Test seam: a forced verdict stands in for the handshake result
    // (T277 regression rig); production leaves it null.
    if (daemon.dane_verdict_override) |verdict| {
        conn.setDaneResult(verdict);
        if (conn.isFailed()) {
            daemon.closeOutbound(batch, slot);
        }
        return;
    }

    // The connected target carries its own TLSA result, fetched during
    // resolution (X2b): no DNS runs at handshake time. A lookup_failed
    // target never reaches this point (the connect iterator skips it).
    const target = conn.curTarget() orelse {
        conn.setDaneResult(.no_records);
        return;
    };
    switch (target.tlsa_status) {
        .lookup_failed => {
            // Temporary (ADR-13): the queue survives for a backoff retry.
            daemon.failOutboundAttempt(batch, conn, "remote-server-timeout");
            return;
        },
        .absent => {
            log.info("no TLSA records for {s}:{d} — will use dialback", .{ target.host, conn.target_port });
            conn.setDaneResult(.no_records);
            return;
        },
        .present => {},
    }

    const state = if (conn.dane_state) |*s| s else {
        conn.setDaneResult(.no_records);
        return;
    };
    const tls = if (conn.tls_conn) |*t| t else {
        conn.setDaneResult(.no_records);
        return;
    };

    const status: connector_mod.DaneStatus = switch (tls.conn.daneVerdict(conn.dane_prepared, state).outcome) {
        .verified => .verified,
        .no_usable_records => .no_records,
        .failed => blk: {
            logDaneHandshakeFailureTls(conn, &tls.conn);
            break :blk .failed;
        },
    };
    log.info("DANE result for {s}: {s}", .{
        conn.remote_domain,
        switch (status) {
            .verified => "verified",
            .no_records => "no-records",
            .failed => "FAILED",
            .pending => "pending",
        },
    });
    conn.setDaneResult(status);
    if (conn.isFailed()) {
        // DANE rejected the peer: permanent (ADR-13), so the queued
        // stanzas bounce remote-server-not-found at once.
        daemon.failOutboundInitiation(batch, conn, "remote-server-not-found");
    }
}

test "S2sDaemon: outbox bytes resume on the writable edge of an idle link" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();

    const conn = link.conn;
    conn.handleAuthSuccess();
    conn.post_auth_complete = true; // the dance this test skips ends here
    daemon.outbound[0] = conn; // writable-edge dispatch finds it by slot

    const pad = try alloc.alloc(u8, 9000);
    defer alloc.free(pad);
    @memset(pad, 'x');
    const big = try std.fmt.allocPrint(alloc, "<message to='b@them.example'><body>{s}</body></message>", .{pad});
    defer alloc.free(big);

    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>small</body></message>");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", big);
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", big);

    // A tiny kernel send buffer leaves bytes in the outbox after the first
    // flush. They, not an application-side stanza tail, are what the
    // writable edge must resume.
    const sndbuf: c_int = 2048;
    try posix.setsockopt(conn.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));

    var scratch: [64]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    _ = daemon.flushOutboundStanzas(&cl, conn);
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
    try std.testing.expect(conn.hasPendingWrite());
    try std.testing.expectEqual(@as(usize, 1), cl.count());
    const ev = cl.slice()[0];
    try std.testing.expect(ev.filter == std.c.EVFILT.WRITE);
    try std.testing.expect(ev.flags & std.c.EV.ONESHOT != 0);
    try std.testing.expectEqual(@as(@TypeOf(ev.ident), @intCast(conn.fd)), ev.ident);
    try std.testing.expectEqual(@as(@TypeOf(ev.udata), daemon.outboundUdata(0)), ev.udata);

    var received = try std.ArrayList(u8).initCapacity(alloc, 24 * 1024);
    defer received.deinit(alloc);
    var rounds: usize = 0;
    while (daemon.outbound[0] == conn and conn.hasPendingWrite() and rounds < 16) : (rounds += 1) {
        var sink: [4096]u8 = undefined;
        const n = drainTlsPeer(&link.peer, &sink);
        try received.appendSlice(alloc, sink[0..n]);
        handleOutboundWritable(&daemon, &cl, 0);
    }
    try std.testing.expect(daemon.outbound[0] == conn);
    try std.testing.expect(!conn.hasPendingWrite());
    var tail_buf: [8192]u8 = undefined;
    const tail_n = drainTlsPeer(&link.peer, &tail_buf);
    try received.appendSlice(alloc, tail_buf[0..tail_n]);
    try std.testing.expect(std.mem.indexOf(u8, received.items, "b@them.example") != null);
}

test "S2sDaemon: writable tail teardown is terminal for writable dispatch" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;
    conn.handleAuthSuccess();
    conn.post_auth_complete = true; // the dance this test skips ends here
    daemon.outbound[0] = conn;

    // A small kernel send buffer makes the first TLS flush stall with bytes
    // still in the userspace outbox; flushOutboundStanzas must arm the
    // writable edge that resumes them.
    const sndbuf: c_int = 1024;
    try posix.setsockopt(conn.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    const pad = try alloc.alloc(u8, 9000);
    defer alloc.free(pad);
    @memset(pad, 'x');
    const big = try std.fmt.allocPrint(alloc, "<message to='b@them.example'><body>{s}</body></message>", .{pad});
    defer alloc.free(big);
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message><body>small</body></message>");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", big);
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", big);

    // The full changelist rejects the re-arm. Closing the conn must be the
    // terminal operation: the writable dispatcher may not even ask the old
    // pointer whether bytes remain (observed here as a closed-fd stage).
    var scratch: [0]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    handleOutboundWritable(&daemon, &cl, 0);

    try std.testing.expect(daemon.outbound[0] == null);
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
    try std.testing.expectEqual(@as(u64, 0), cl.closed_fd_skips);
}

test "S2sDaemon: a read-blocked TLS write waits for readable progress" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClientAt(&daemon, alloc, 0);
    daemon.ipc_slot_workers[0] = 0;
    daemon.worker_ipc_slots[0] = 0;

    var link = try makeTestServerRoleTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;
    conn.handleAuthSuccess();
    conn.post_auth_complete = true; // the dance this test skips ends here
    daemon.outbound[0] = conn;
    const reader = try alloc.create(XmlReader);
    reader.* = XmlReader.init(alloc);
    daemon.outbound_readers[0] = reader;
    defer {
        if (daemon.outbound_readers[0]) |r| {
            r.deinit();
            alloc.destroy(r);
            daemon.outbound_readers[0] = null;
        }
    }

    // The established client SSL is put back into accept state only as a
    // deterministic WANT_READ shape, matching lib/net's event-state rig.
    // Both ends otherwise remain userland TLS on loopback (PR 296498).
    tc.SSL_set_accept_state(@ptrCast(conn.tls_conn.?.conn.ssl));
    try conn.queueWrite("pinned-by-tls");
    try std.testing.expect((try conn.flushWrite()) == .want_read);
    try std.testing.expect(conn.hasPendingWrite());

    // Writable readiness is the wrong direction for this retry: dispatching
    // it must not re-arm another writable turn while the pinned write is
    // waiting for TLS input.
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const attempts_before_writable = conn.write_flush_attempts;
    handleOutboundWritable(&daemon, &cl, 0);
    try std.testing.expectEqual(attempts_before_writable, conn.write_flush_attempts);
    try std.testing.expectEqual(@as(usize, 0), cl.count());
    try std.testing.expect(daemon.outbound[0] == conn);

    // New local work may append behind the pinned write, but it is not
    // readable progress: submitting it must not retry the pin.
    const attempts_before_producer = conn.write_flush_attempts;
    daemon.handleCoreMessage(&cl, 0, .{ .s2s_deliver = .{
        .from_jid = "a@us.example",
        .to_jid = "b@them.example",
        .stanza_xml = "<message><body>producer</body></message>",
    } });
    try std.testing.expectEqual(attempts_before_producer, conn.write_flush_attempts);
    try std.testing.expect(conn.hasPendingWrite());
    try std.testing.expect(daemon.outbound[0] == conn);

    // Feed the accept-state machine a real client flight through a raw
    // relay. After the handshake input is consumed, readable dispatch must
    // explicitly resume the pinned write rather than stop at receive work.
    const relay_fds = try makeS2sTestTcpPair();
    defer posix.close(relay_fds[0]);
    defer posix.close(relay_fds[1]);
    var relay_client = try SslConn.initClient(daemon.tls_client_ctx.?, relay_fds[0], "localhost");
    defer relay_client.deinit();
    _ = relay_client.doHandshake() catch {};
    try std.testing.expect((try moveRawTlsFlight(relay_fds[1], link.peer_fd)) > 0);

    const attempts_before_read = conn.write_flush_attempts;
    cl.reset();
    handleOutboundReadable(&daemon, &cl, 0);
    try std.testing.expect(daemon.outbound[0] == conn);
    try std.testing.expectEqual(attempts_before_read + 1, conn.write_flush_attempts);
}

test "S2sDaemon: teardown reports only stanzas the write cursor did not finish" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClientAt(&daemon, alloc, 0);
    makeBufferOnlyClientAt(&daemon, alloc, 1);
    daemon.ipc_slot_workers[0] = 0;
    daemon.worker_ipc_slots[0] = 0;
    daemon.ipc_slot_workers[1] = 1;
    daemon.worker_ipc_slots[1] = 1;

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;
    conn.handleAuthSuccess();
    conn.post_auth_complete = true; // the dance this test skips ends here
    daemon.outbound[0] = conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try conn.queueStanza(alloc, 0, "written@us.example", "b@them.example", "<message><body>written</body></message>");
    _ = daemon.flushOutboundStanzas(&cl, conn);
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
    try std.testing.expect(!conn.hasPendingWrite());
    var wire: [2048]u8 = undefined;
    try std.testing.expect(drainTlsPeer(&link.peer, &wire) > 0);

    // The prefix is complete. A small kernel send buffer stalls the next
    // TLS write with two suffix stanzas in the userspace buffer; teardown
    // still owes each unfinished suffix exactly one failure notice.
    const sndbuf: c_int = 1024;
    try posix.setsockopt(conn.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    const pad = try alloc.alloc(u8, 9000);
    defer alloc.free(pad);
    @memset(pad, 'x');
    const big = try std.fmt.allocPrint(alloc, "<message to='b@them.example'><body>{s}</body></message>", .{pad});
    defer alloc.free(big);
    try conn.queueStanza(alloc, 1, "unsent1@us.example", "b@them.example", big);
    try conn.queueStanza(alloc, 0, "unsent0@us.example", "b@them.example", "<message><body>zero</body></message>");
    _ = daemon.flushOutboundStanzas(&cl, conn);
    try std.testing.expect(conn.hasPendingWrite());
    daemon.closeOutboundConn(&cl, conn);

    try std.testing.expect(daemon.outbound[0] == null);
    try expectSingleDeliveryFailed(
        daemon.ipc.clients[0].unsentBytes(),
        "remote-server-timeout",
        "unsent0@us.example",
        "b@them.example",
    );
    try expectSingleDeliveryFailed(
        daemon.ipc.clients[1].unsentBytes(),
        "remote-server-timeout",
        "unsent1@us.example",
        "b@them.example",
    );
}

test "S2sDaemon: outbox-full teardown commits a promoted pending prefix" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClient(&daemon, alloc);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;
    conn.handleAuthSuccess();
    conn.post_auth_complete = true; // the dance this test skips ends here
    daemon.outbound[0] = conn;

    // Sixteen maximum-size stanzas exactly fill the 1 MiB outbox because
    // promotion copies without flushing. The seventeenth hits the
    // fail-closed cap after that nonempty promoted prefix, and the
    // eighteenth is still entirely queue-owned.
    const stanza_count = 18;
    const wire = try alloc.alloc(u8, protocol.MAX_PAYLOAD_SIZE);
    defer alloc.free(wire);
    @memset(wire, 'x');
    var from_storage: [stanza_count][32]u8 = undefined;
    var expected_froms: [stanza_count][]const u8 = undefined;
    for (0..stanza_count) |i| {
        expected_froms[i] = try std.fmt.bufPrint(&from_storage[i], "w{d}@us.example", .{i});
        try conn.queueStanza(alloc, 0, expected_froms[i], "b@them.example", wire);
    }

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expectEqual(FlushOutboundResult.closed, daemon.flushOutboundStanzas(&cl, conn));

    try std.testing.expect(daemon.outbound[0] == null);
    try expectDeliveryFailedSequence(
        daemon.ipc.clients[0].unsentBytes(),
        "write-failed",
        expected_froms[0..],
        "b@them.example",
    );
}

test "S2sDaemon: initial stream-open read-arm failure closes the outbound conn" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const t = try makeTestCleartextConn(&daemon, "them.example");
    defer posix.close(t.peer_fd);
    daemon.outbound[0] = t.conn;

    // The stream-open write drains, then the first read arm has no slot in
    // the changelist. The connect deadline was already cleared, so losing
    // this arm would strand the conn permanently.
    var scratch: [0]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    handleOutboundWritable(&daemon, &cl, 0);

    try std.testing.expect(daemon.outbound[0] == null);
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: post-TLS stream-open read-arm failure closes the outbound conn" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    daemon.outbound[0] = link.conn;

    // completeOutboundTls is also the pooled-handshake completion path. Its
    // read arm is mandatory because the pool handoff explicitly removed the
    // filter while another thread owned the fd.
    var scratch: [0]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    completeOutboundTls(&daemon, &cl, 0, link.conn);

    try std.testing.expect(daemon.outbound[0] == null);
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: handshake completion re-arms the negotiation deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    daemon.outbound[0] = link.conn;

    // An armed conn comes back from the pool handoff: the completion is
    // negotiation progress and the recovery point for a re-arm the
    // deadline fire could not stage during the handoff, so the conn must
    // leave completion still timed.
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, link.conn));
    cl.reset();
    completeOutboundTls(&daemon, &cl, 0, link.conn);

    try std.testing.expect(daemon.outbound[0] == link.conn);
    try std.testing.expect(link.conn.negotiation_ident != 0);
    var saw_rearm = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == link.conn.negotiation_ident and
            ev.flags & std.c.EV.ADD != 0) saw_rearm = true;
    }
    try std.testing.expect(saw_rearm);
}

test "S2sDaemon: handshake completion re-arm failure fails the attempt" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    daemon.outbound[0] = link.conn;

    // The completed conn must not continue untimed: when the mandatory
    // completion re-arm cannot stage, the attempt fails instead of the
    // conn holding its slot with no deadline. The re-arm failure is the
    // first staging inside the completion, so its counter increment is
    // the failure's own signature; a conn that continued past it would
    // die later in the post-TLS arms without the increment.
    var scratch0: [16]posix.Kevent = undefined;
    var arm_cl = ChangeList.init(&scratch0);
    try std.testing.expect(daemon.armNegotiationDeadline(&arm_cl, link.conn));
    const closes_before = daemon.outbound_kevent_closes;
    var scratch: [0]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    completeOutboundTls(&daemon, &cl, 0, link.conn);

    try std.testing.expectEqual(closes_before + 1, daemon.outbound_kevent_closes);
    try std.testing.expect(daemon.outbound[0] == null or
        link.conn.retry_ident != 0 or link.conn.state == .failed);
}

/// Outcome of a driven outbound handshake: the connection (whose DANE state
/// stays owned by the pool), whether the handshake finished, and the verdict
/// read before that state is torn down.
const TestDaneResult = struct {
    conn: *OutboundConnection,
    completed: bool,
    verdict: ?ssl.DaneVerdict,
};

/// Drive a real outbound handshake with DANE armed from `records`, the way
/// `startOutboundTls` does after its TLSA lookup. Returns whether the
/// handshake completed; on completion the caller reads the DANE result.
///
/// The records come from the test, not from DNS, so the TLSA lookup itself is
/// out of scope here; everything downstream of it (arming, the in-handshake
/// verification, the verdict) is the production path. `cert_dir` holds the
/// cert and key the loopback peer presents, so a test can build its TLSA
/// record from the exact certificate the peer will send.
pub fn runTestDaneHandshake(
    daemon: *S2sDaemon,
    cert_dir: std.fs.Dir,
    records: []const ssl.DaneRecord,
) !TestDaneResult {
    return runTestDaneHandshakeNamed(daemon, cert_dir, &.{"us.example"}, records);
}

/// Give a test connection the target X2b would have adopted from a
/// resolution: the TLSA records the test supplied, marked `.present`, so
/// `curTarget().tlsa_status` reads as a peer that published an RRset.
pub fn adoptTestTarget(conn: *OutboundConnection, records: []const ssl.DaneRecord) !void {
    return adoptTestTargetNamed(conn, "localhost", 5269, records);
}

/// As `adoptTestTarget`, with the SRV target host and port spelled out: a
/// DANE-TA match runs the name check, so the target name decides whether the
/// reference identifier set can accept the peer.
fn adoptTestTargetNamed(conn: *OutboundConnection, host: []const u8, port: u16, records: []const ssl.DaneRecord) !void {
    const alloc = conn.alloc;
    const tlsa = try alloc.alloc(dns.TlsaRecord, records.len);
    for (records, 0..) |r, i| {
        tlsa[i] = .{
            .usage = r.usage,
            .selector = r.selector,
            .matching_type = r.matching_type,
            .association_data = try alloc.dupe(u8, r.data),
        };
    }
    const targets = try alloc.alloc(dns_async.Target, 1);
    targets[0] = .{
        .addr = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, port),
        .host = try alloc.dupe(u8, host),
        .tlsa = tlsa,
        .tlsa_status = .present,
        .is_direct_tls = true,
    };
    conn.adoptTargets(targets);
}

/// As `runTestDaneHandshake`, with the reference identifiers spelled out so a
/// test can name the peer certificate's own name (a DANE-TA match runs the
/// name check, RFC 7671 section 5.1, unlike DANE-EE).
fn runTestDaneHandshakeNamed(
    daemon: *S2sDaemon,
    cert_dir: std.fs.Dir,
    names: []const []const u8,
    records: []const ssl.DaneRecord,
) !TestDaneResult {
    const alloc = daemon.allocator;
    try initTestTlsContextsFrom(daemon, cert_dir);

    const fds = try makeS2sTestTcpPair();
    errdefer posix.close(fds[0]);
    errdefer posix.close(fds[1]);
    var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0];
    conn.target_port = 5269;
    try adoptTestTarget(conn, records);
    conn.tls_conn = .{ .conn = try SslConn.initClient(daemon.tls_client_ctx_dane.?, fds[0], "localhost") };

    // DANE is armed from the connection's own state so there is exactly one
    // owner of the arena: the connection frees it at deinit.
    conn.dane_state = try ssl.initDane(alloc, .{ .names = names }, records);
    conn.dane_prepared = try conn.tls_conn.?.conn.prepareDane(&conn.dane_state.?);

    var completed = false;
    var peer_done = false;
    var failed = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (!completed and !failed and std.time.milliTimestamp() < deadline) {
        // Drive the peer first: the client's next step is usually a read the
        // peer must satisfy.
        if (!peer_done) {
            peer_done = (peer.doHandshake() catch {
                failed = true;
                break;
            }) == .complete;
        }
        completed = conn.continueHandshake() catch {
            failed = true;
            break;
        };
    }
    // Read the verdict while the state is still alive: after a failed
    // handshake it carries the named reason, and after a successful one it
    // is what the production path records.
    const verdict: ?ssl.DaneVerdict = if (conn.tls_conn) |*tls| tls.conn.daneVerdict(conn.dane_prepared, &conn.dane_state.?) else null;
    return .{ .conn = conn, .completed = completed, .verdict = verdict };
}

test "S2sDaemon: outbound DANE accepts a handshake matching the TLSA record" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // DANE-EE, Full selector: the association data is the certificate itself.
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 0,
        .data = leaf_der,
    }};
    const result = try runTestDaneHandshake(&daemon, tmp.dir, &tlsa);
    try std.testing.expect(result.completed);
    // A completed DANE handshake names the record that authenticated the peer.
    try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Usage.dane_ee, result.verdict.?.matched.?.usage);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.outbound[0] = result.conn;
    recordOutboundDane(&daemon, &cl, 0, result.conn);
    try std.testing.expect(daemon.outbound[0] != null);
    try std.testing.expectEqual(connector_mod.DaneStatus.verified, result.conn.dane_status);
}

test "S2sDaemon: startOutboundTls arms DANE from the adopted target" {
    // Drives the real production entry point, not the rig: the arm decision,
    // the context choice and the pre-handshake `prepareDane` are all inside
    // startOutboundTls, so a regression that skips any of them shows up here
    // as a handshake that completes without a DANE verdict.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);
    var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0];
    conn.target_port = 5269;
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 0,
        .data = leaf_der,
    }};
    try adoptTestTarget(conn, &tlsa);
    daemon.outbound[0] = conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // A fresh conn is in .connecting: the STARTTLS path flips it to TLS.
    startOutboundTls(&daemon, &cl, 0, conn);
    // A failed arm closes the slot and frees the conn, so read the table
    // before dereferencing anything (T277).
    try std.testing.expect(daemon.outbound[0] == conn);
    try std.testing.expect(conn.dane_state != null);
    try std.testing.expectEqual(connector_mod.DaneStatus.pending, conn.dane_status);

    // Drive both ends until the handshake settles. `startOutboundTls` has
    // already run the first step, so the loop starts from there.
    var peer_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (!peer_done and conn.tls_state != .established and !conn.isFailed() and std.time.milliTimestamp() < deadline) {
        if (!peer_done) {
            peer_done = (peer.doHandshake() catch break) == .complete;
        }
        if (conn.tls_state != .established and !conn.isFailed()) {
            // Each continue is one simulated event-loop dispatch: the real
            // loop submits the batch before the next event.
            cl.reset();
            continueOutboundTls(&daemon, &cl, 0, conn);
            // The dispatch can close and free the conn; the slot is the only
            // safe proof of life before the next dereference.
            try std.testing.expect(daemon.outbound[0] == conn);
        }
    }
    if (conn.isFailed()) std.debug.print("startOutboundTls rig failed: {s}\n", .{conn.error_msg});
    try std.testing.expect(conn.tls_state == .established);
    try std.testing.expectEqual(connector_mod.DaneStatus.verified, conn.dane_status);
}

test "S2sDaemon: startOutboundTls refuses a peer the TLSA record does not match" {
    // The negative half of the production-path test above, and the only way
    // to tell the DANE context from the plain one: a `VERIFY_NONE` client
    // context completes this handshake, so a regression that picks it shows
    // up as a completed handshake instead of a refusal.
    //
    // The handshake is driven through `conn.continueHandshake` rather than
    // `continueOutboundTls`: the latter closes and frees the conn on failure.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);
    var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0];
    conn.target_port = 5269;
    // Well-formed but wrong digest: the peer is not the one the record names.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(leaf_der, &digest, .{});
    digest[0] ^= 0xFF;
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &digest,
    }};
    try adoptTestTarget(conn, &tlsa);
    daemon.outbound[0] = conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    startOutboundTls(&daemon, &cl, 0, conn);
    try std.testing.expect(daemon.outbound[0] == conn);
    try std.testing.expect(conn.dane_state != null);

    var peer_done = false;
    var refused = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (!peer_done and !refused and std.time.milliTimestamp() < deadline) {
        if (!peer_done) {
            peer_done = (peer.doHandshake() catch break) == .complete;
        }
        _ = conn.continueHandshake() catch {
            refused = true;
            break;
        };
    }
    try std.testing.expect(refused);
    try std.testing.expect(conn.tls_state != .established);
}

/// An SPKI the module's usability filter accepts (the algorithm OID parses)
/// but SSL_dane_tlsa_add rejects (the EC key material does not decode): the
/// mode()/Prepared divergence the arming path must survive.
const openssl_rejected_spki = [_]u8{
    0x30, 0x14, 0x30, 0x0e, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x03, 0x2a, 0x03, 0x04, 0x03, 0x02, 0x00, 0x04,
};

test "S2sDaemon: a TLSA set OpenSSL cannot load records no-records, never a DANE peer" {
    // Drives the real production entry point: armOutboundDane accepts the
    // fixture record (mode .dane), prepareDane then accepts none of it, and
    // the handshake completes against the fixture CA through traditional
    // anchors alone. The completion is what makes the pin non-vacuous: had
    // OpenSSL accepted the record, verification would fail no_match against
    // the peer's real key, so `established` itself proves the divergence
    // fired on this build.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    // The store anchors the chain, so the PKIX fallback handshake completes:
    // exactly the configuration where the plain-CA outcome must not be
    // recorded as a DANE verification.
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .client_dane);
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);
    var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0];
    conn.target_port = 5269;
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 1,
        .matching_type = 0,
        .data = &openssl_rejected_spki,
    }};
    try adoptTestTarget(conn, &tlsa);
    daemon.outbound[0] = conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    startOutboundTls(&daemon, &cl, 0, conn);
    try std.testing.expect(daemon.outbound[0] == conn);

    var peer_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (!peer_done and conn.tls_state != .established and !conn.isFailed() and
        std.time.milliTimestamp() < deadline)
    {
        if (!peer_done) {
            peer_done = (peer.doHandshake() catch break) == .complete;
        }
        if (conn.tls_state != .established and !conn.isFailed()) {
            cl.reset();
            continueOutboundTls(&daemon, &cl, 0, conn);
            try std.testing.expect(daemon.outbound[0] == conn);
        }
    }
    if (conn.isFailed()) std.debug.print("no-usable-records rig failed: {s}\n", .{conn.error_msg});
    try std.testing.expect(conn.tls_state == .established);
    // The pin: dialback still decides this peer. `.verified` here would mean
    // SASL EXTERNAL offered and dialback disabled on a plain-CA handshake.
    try std.testing.expectEqual(connector_mod.DaneStatus.no_records, conn.dane_status);
    try std.testing.expect(conn.dane_state == null);
}

test "S2sDaemon: outbound DANE refuses a TLSA digest that fits no certificate" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // Well-formed but wrong: a usable SHA-256 record over different bytes.
    // An unusable record would only exercise the fallback path.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(leaf_der, &digest, .{});
    digest[0] ^= 0xFF;

    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &digest,
    }};
    const result = try runTestDaneHandshake(&daemon, tmp.dir, &tlsa);
    try std.testing.expect(!result.completed);
    try std.testing.expectEqual(ssl.DaneVerdict{ .outcome = .failed, .failure = .no_match }, result.verdict.?);
}

test "S2sDaemon: outbound DANE admits a DANE-TA record for the issuing CA" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // TLSA 2 0 0: DANE-TA over the full CA cert. The peer presents
    // [leaf, CA], so the anchor sits at depth 1. Unlike DANE-EE, a DANE-TA
    // match still runs the name check (RFC 7671 section 5.1), so the
    // reference identifier has to be the leaf's own name.
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 2,
        .selector = 0,
        .matching_type = 0,
        .data = ca_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(result.completed);
    try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Usage.dane_ta, result.verdict.?.matched.?.usage);
}

test "S2sDaemon: outbound DANE admits a PKIX-TA record when the store anchors the chain" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    // Usage 0 constrains a public trust anchor: the chain must also validate
    // to the context's store, so the fixture CA is loaded into it. Like
    // DANE-TA, a PKIX-TA match still runs the name check.
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .client_dane);

    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 0,
        .selector = 0,
        .matching_type = 0,
        .data = ca_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(result.completed);
    try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Usage.pkix_ta, result.verdict.?.matched.?.usage);
}

test "S2sDaemon: outbound DANE admits a PKIX-EE record when the store anchors the chain" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "leaf.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .client_dane);

    // Usage 1 pins the end-entity certificate itself; the chain above it
    // must still validate to the store.
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 1,
        .selector = 0,
        .matching_type = 0,
        .data = leaf_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(result.completed);
    try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Usage.pkix_ee, result.verdict.?.matched.?.usage);
}

test "S2sDaemon: outbound DANE refuses a PKIX usage no store can anchor" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    // No installTrustFileCtx: the DANE context's store is empty, the state a
    // host without CA certificates is in. The record itself is correct, yet
    // the chain cannot validate to a store that holds nothing, so the
    // handshake fails closed instead of passing on the TLSA bytes alone.
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 0,
        .selector = 0,
        .matching_type = 0,
        .data = ca_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(!result.completed);
    try std.testing.expectEqual(ssl.Outcome.failed, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Failure.pkix_failed, result.verdict.?.failure.?);
}

test "S2sDaemon: outbound DANE refuses a PKIX usage the loaded store does not anchor" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);
    var other = std.testing.tmpDir(.{});
    defer other.cleanup();
    try test_support.genDaneTaRig(alloc, other.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    // The store is not empty: it holds a perfectly good CA, just not the
    // one that signed this peer. The TLSA record is correct, yet the chain
    // is untrusted under the public anchors the context actually has.
    try installTrustFileCtx(&daemon, other.dir, "ca.pem", .client_dane);

    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 0,
        .selector = 0,
        .matching_type = 0,
        .data = ca_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(!result.completed);
    try std.testing.expectEqual(ssl.Outcome.failed, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Failure.pkix_failed, result.verdict.?.failure.?);
}

test "S2sDaemon: outbound DANE refuses a PKIX-EE record over the wrong certificate" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .client_dane);

    // The chain validates to the store, but usage 1 pins the leaf and the
    // association data is the CA's certificate: nothing about the leaf can
    // satisfy it.
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 1,
        .selector = 0,
        .matching_type = 0,
        .data = ca_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(!result.completed);
    try std.testing.expectEqual(ssl.Outcome.failed, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Failure.no_match, result.verdict.?.failure.?);
}

test "S2sDaemon: outbound DANE admits a DANE-TA record with the store loaded" {
    // The production matrix pin: every other usage-2/3 test keeps the store
    // empty, but production loads it. A DANE-TA record must still verify as
    // DANE then, never fall through to the plain-CA path.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .client_dane);

    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 2,
        .selector = 0,
        .matching_type = 0,
        .data = ca_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(result.completed);
    try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Usage.dane_ta, result.verdict.?.matched.?.usage);
}

test "S2sDaemon: outbound DANE admits a DANE-EE record with the store loaded" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "leaf.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .client_dane);

    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 0,
        .data = leaf_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(result.completed);
    try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Usage.dane_ee, result.verdict.?.matched.?.usage);
}

test "S2sDaemon: outbound DANE verifies through the good record when a malformed one rides along" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // The resolver carries wire garbage as the usage-255 placeholder. The
    // verifier's record set counts it toward the published total but never
    // matches it, so the handshake authenticates through the real record
    // exactly as if the garbage had never been on the wire.
    const tlsa = [_]ssl.DaneRecord{
        .{ .usage = 255, .selector = 255, .matching_type = 255, .data = "" },
        .{ .usage = 3, .selector = 0, .matching_type = 0, .data = leaf_der },
    };
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(result.completed);
    try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Usage.dane_ee, result.verdict.?.matched.?.usage);
    try std.testing.expectEqual(@as(u16, 1), result.verdict.?.matched.?.record_index);
}

test "S2sDaemon: outbound DANE refuses a forged anchor (case 6)" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genForgedAnchorRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // The record names the real CA and is usable, so the only way to pass
    // is for the chain to validate: the attacker leaf claims the real CA as
    // its issuer but is signed by another key, so the signature check fails.
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 2,
        .selector = 0,
        .matching_type = 0,
        .data = ca_der,
    }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"localhost"}, &tlsa);
    try std.testing.expect(!result.completed);
    // A matching anchor whose chain fails is a signature failure, never a
    // silent fallback to traditional anchors.
    try std.testing.expectEqual(ssl.Outcome.failed, result.verdict.?.outcome);
    try std.testing.expectEqual(ssl.Failure.signature_invalid, result.verdict.?.failure.?);
}

test "S2sDaemon: a DANE-TA record never authenticates the leaf" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // A DANE-TA record names an anchor above the leaf. The peer presents a
    // self-signed leaf only, so nothing sits above it to match.
    const tlsa = [_]ssl.DaneRecord{.{
        .usage = 2,
        .selector = 0,
        .matching_type = 0,
        .data = leaf_der,
    }};
    const result = try runTestDaneHandshake(&daemon, tmp.dir, &tlsa);
    try std.testing.expect(!result.completed);
    // The record is usable but matches nothing in the presented chain; that
    // is a plain no-match, never a silent fallback to traditional anchors.
    try std.testing.expectEqual(ssl.DaneVerdict{ .outcome = .failed, .failure = .no_match }, result.verdict.?);
}

test "S2sDaemon: outbound DANE-TA accepts a leaf named only for the SRV target" {
    // RFC 7673 section 4: the SRV target is a reference identifier in its
    // own right. The peer's leaf names only that target, so the handshake
    // can pass only if the production path hands both names to the module.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRigNamed(alloc, tmp.dir, "srv.them.example");

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);
    var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0];
    conn.target_port = 5269;
    const tlsa = [_]ssl.DaneRecord{.{ .usage = 2, .selector = 0, .matching_type = 0, .data = ca_der }};
    try adoptTestTargetNamed(conn, "srv.them.example", 5269, &tlsa);
    daemon.outbound[0] = conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    startOutboundTls(&daemon, &cl, 0, conn);
    try std.testing.expect(daemon.outbound[0] == conn);
    try std.testing.expect(conn.dane_state != null);
    try std.testing.expectEqual(@as(usize, 2), conn.dane_state.?.names.len);

    var peer_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (!peer_done and std.time.milliTimestamp() < deadline) {
        if (daemon.outbound[0] != conn) break;
        if (conn.tls_state == .established or conn.isFailed()) break;
        if (!peer_done) {
            peer_done = (peer.doHandshake() catch break) == .complete;
        }
        if (daemon.outbound[0] == conn and conn.tls_state != .established and !conn.isFailed()) {
            // Each continue is one simulated event-loop dispatch: the real
            // loop submits the batch before the next event.
            cl.reset();
            continueOutboundTls(&daemon, &cl, 0, conn);
        }
    }
    try std.testing.expect(daemon.outbound[0] == conn);
    if (conn.isFailed()) std.debug.print("SRV-target rig failed: {s}\n", .{conn.error_msg});
    try std.testing.expect(conn.tls_state == .established);
    try std.testing.expectEqual(connector_mod.DaneStatus.verified, conn.dane_status);
}

test "S2sDaemon: DANE-TA refuses a leaf whose name no identifier covers" {
    // Same rig, one name short: the leaf is valid for the SRV target and
    // the lookup names only the service domain, so the name check fails.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRigNamed(alloc, tmp.dir, "srv.them.example");

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const tlsa = [_]ssl.DaneRecord{.{ .usage = 2, .selector = 0, .matching_type = 0, .data = ca_der }};
    const result = try runTestDaneHandshakeNamed(&daemon, tmp.dir, &.{"them.example"}, &tlsa);
    try std.testing.expect(!result.completed);
    try std.testing.expectEqual(ssl.Outcome.failed, result.verdict.?.outcome);
}

test "S2sDaemon: armOutboundDane decides from the target's TLSA status" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // A failed lookup is a temporary failure of that target: never a
    // dialback fallback (ADR-13).
    {
        const conn = try daemon.pool.getOrCreate("us.example", "them.example");
        conn.adoptTargets((try fabricateResolution(alloc, &.{.{
            .addr = "127.0.0.1",
            .status = .lookup_failed,
        }})).targets);
        conn.alloc.free(conn.targets[0].host);
        conn.targets[0].host = try alloc.dupe(u8, "them.example");
        try std.testing.expectEqual(OutboundDaneArm.temporary_failure, armOutboundDane(&daemon, conn));
        try std.testing.expect(conn.dane_state == null);
    }
    // Absent (NXDOMAIN/NODATA) permits dialback.
    {
        const conn = try daemon.pool.getOrCreate("us.example", "absent.example");
        conn.adoptTargets((try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1" }})).targets);
        try std.testing.expectEqual(OutboundDaneArm.none, armOutboundDane(&daemon, conn));
    }
}

test "S2sDaemon: an RRset with no usable record arms PKIX, not DANE" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    // SHA-256 with 31 bytes is unusable, so nothing survives filtering.
    var short_hash: [31]u8 = undefined;
    @memset(&short_hash, 0x5a);
    const records = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &short_hash,
    }};
    try adoptTestTarget(conn, &records);

    try std.testing.expectEqual(OutboundDaneArm.pkix, armOutboundDane(&daemon, conn));
    // The state stays so the caller can install the identifiers; its mode is
    // what told us to take the PKIX path.
    try std.testing.expectEqual(ssl.DaneMode.pkix, conn.dane_state.?.mode());
}

test "S2sDaemon: an all-malformed RRset arms PKIX, not DANE" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    // The resolver's malformed placeholder: usage 255 survives transport
    // but never the module's usability filter, so the set modes .pkix and
    // the target takes the fallback rather than a lookup-failure retry.
    const records = [_]ssl.DaneRecord{.{
        .usage = 255,
        .selector = 255,
        .matching_type = 255,
        .data = "",
    }};
    try adoptTestTarget(conn, &records);

    try std.testing.expectEqual(OutboundDaneArm.pkix, armOutboundDane(&daemon, conn));
    try std.testing.expectEqual(ssl.DaneMode.pkix, conn.dane_state.?.mode());
}

test "S2sDaemon: an unusable RRset's PKIX fallback verifies against the loaded store" {
    // The production .pkix arm end to end: a core-unusable RRset arms PKIX
    // in startOutboundTls, which picks tls_client_ctx_ca, so the handshake
    // verifies through whatever that context's store holds. The positive
    // half loads the fixture CA into it and must establish; the negative
    // half keeps the store empty and must be refused. The pair pins both
    // directions: dropping the store load fails the positive, while a
    // regression that picks the VERIFY_NONE plain context completes the
    // negative instead of refusing it.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const records = [_]ssl.DaneRecord{.{
        .usage = 255,
        .selector = 255,
        .matching_type = 255,
        .data = "",
    }};

    // Positive: the fixture CA anchors the chain through the loaded store.
    {
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();
        try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .client_ca);
        try initTestTlsContextsFrom(&daemon, tmp.dir);

        const fds = try makeS2sTestTcpPair();
        defer posix.close(fds[1]);
        var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
        defer {
            peer.shutdown();
            peer.deinit();
        }

        const conn = try daemon.pool.getOrCreate("us.example", "them.example");
        conn.fd = fds[0];
        conn.target_port = 5269;
        try adoptTestTarget(conn, &records);
        daemon.outbound[0] = conn;

        var scratch: [8]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        startOutboundTls(&daemon, &cl, 0, conn);
        try std.testing.expect(daemon.outbound[0] == conn);

        var peer_done = false;
        const deadline = std.time.milliTimestamp() + 5000;
        while (!peer_done and conn.tls_state != .established and !conn.isFailed() and
            std.time.milliTimestamp() < deadline)
        {
            if (!peer_done) {
                peer_done = (peer.doHandshake() catch break) == .complete;
            }
            if (conn.tls_state != .established and !conn.isFailed()) {
                cl.reset();
                continueOutboundTls(&daemon, &cl, 0, conn);
                try std.testing.expect(daemon.outbound[0] == conn);
            }
        }
        if (conn.isFailed()) std.debug.print("pkix-fallback rig failed: {s}\n", .{conn.error_msg});
        try std.testing.expect(conn.tls_state == .established);
        // Plain-CA completion is not a DANE peer: dialback still decides.
        try std.testing.expectEqual(connector_mod.DaneStatus.no_records, conn.dane_status);
        try std.testing.expect(conn.dane_state == null);
    }

    // Negative: the same rig with the store empty cannot anchor the chain.
    // Driven through conn.continueHandshake rather than continueOutboundTls:
    // the latter closes and frees the conn on failure.
    {
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();
        try initTestTlsContextsFrom(&daemon, tmp.dir);

        const fds = try makeS2sTestTcpPair();
        defer posix.close(fds[1]);
        var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
        defer {
            peer.shutdown();
            peer.deinit();
        }

        const conn = try daemon.pool.getOrCreate("us.example", "them.example");
        conn.fd = fds[0];
        conn.target_port = 5269;
        try adoptTestTarget(conn, &records);
        daemon.outbound[0] = conn;

        var scratch: [8]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        startOutboundTls(&daemon, &cl, 0, conn);
        try std.testing.expect(daemon.outbound[0] == conn);

        var peer_done = false;
        var refused = false;
        const deadline = std.time.milliTimestamp() + 5000;
        while (!peer_done and !refused and std.time.milliTimestamp() < deadline) {
            if (!peer_done) {
                peer_done = (peer.doHandshake() catch break) == .complete;
            }
            _ = conn.continueHandshake() catch {
                refused = true;
                break;
            };
        }
        try std.testing.expect(refused);
        try std.testing.expect(conn.tls_state != .established);
    }
}

test "S2sDaemon: a malformed placeholder never blocks the parseable record's DANE arm" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("peer-cert", &digest, .{});
    const records = [_]ssl.DaneRecord{
        .{ .usage = 3, .selector = 0, .matching_type = 1, .data = &digest },
        .{ .usage = 255, .selector = 255, .matching_type = 255, .data = "" },
    };
    try adoptTestTarget(conn, &records);

    // The good record survives filtering and decides: DANE is armed.
    try std.testing.expectEqual(OutboundDaneArm.armed, armOutboundDane(&daemon, conn));
    try std.testing.expectEqual(ssl.DaneMode.dane, conn.dane_state.?.mode());
}

test "S2sDaemon: a matching record past the 64-record cap is never truncated" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");

    // 65 usable records: the module rejects the set instead of dropping the
    // last one, which could be the only match. A permanent failure means no
    // unverified handshake and no dialback.
    const n = ssl.dane_max_records + 1;
    const records = try alloc.alloc(ssl.DaneRecord, n);
    defer alloc.free(records);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("no-such-cert", &digest, .{});
    for (records) |*r| r.* = .{ .usage = 3, .selector = 0, .matching_type = 1, .data = &digest };
    try adoptTestTarget(conn, records);

    try std.testing.expectEqual(OutboundDaneArm.permanent_failure, armOutboundDane(&daemon, conn));
    try std.testing.expect(conn.dane_state == null);
}

test "S2sDaemon: a DANE-failed outbound conn is never read after teardown (T277)" {
    // Poison-on-free makes any post-closeOutbound read of the conn visible.
    // The caller must consult the slot table (daemon.outbound[slot]), never
    // the conn pointer recordOutboundDane may have freed. The verdict
    // override is the test seam; everything else is the real
    // handshake-complete path.
    var pf = PoisonOnFreeAllocator{ .inner = std.heap.c_allocator };
    const alloc = pf.allocator();
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer {
        daemon.deinit();
        pf.releaseQuarantine();
    }

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);
    const base = try tmp.dir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(std.testing.allocator, "{s}/cert.pem", .{base}, 0);
    defer std.testing.allocator.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(std.testing.allocator, "{s}/key.pem", .{base}, 0);
    defer std.testing.allocator.free(key_path);

    // kTLS stays off on both ends: two kTLS peers over lo0 hit FreeBSD
    // PR 296498 (EBADMSG). This rig is entirely userland TLS.
    var server_ctx = try SslContext.initServer(cert_path, key_path);
    defer server_ctx.deinit();
    server_ctx.disableKtls();
    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();

    const fds = try makeS2sTestTcpPair();
    var peer = try SslConn.init(server_ctx, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
        posix.close(fds[1]);
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0]; // conn.deinit closes it via closeOutbound below
    conn.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, fds[0], "localhost") };
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;

    const reader = try alloc.create(XmlReader);
    reader.* = XmlReader.init(alloc);
    daemon.outbound_readers[7] = reader; // closeOutbound frees it
    daemon.outbound[7] = conn;

    // Complete the handshake on both ends, then run the real post-handshake
    // path with the DANE verdict forced to failed.
    var c_done = false;
    var p_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while ((!c_done or !p_done) and std.time.milliTimestamp() < deadline) {
        if (!c_done) c_done = try conn.continueHandshake();
        if (!p_done) p_done = (try peer.doHandshake()) == .complete;
    }
    try std.testing.expect(c_done and p_done);
    try std.testing.expect(conn.tls_state == .established);

    daemon.dane_verdict_override = .failed;
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    continueOutboundTls(&daemon, &cl, 7, conn);

    // Teardown went through the slot table, and the conn chunk was freed
    // poison-filled. The fill is checked inside the poisoning allocator
    // while it still owns the bytes: reading a chunk after the real free
    // is undefined. The free-time snapshot is the live object, not the
    // fill read back: freeFn copies the prefix before it poisons (D9).
    try std.testing.expect(daemon.outbound[7] == null);
    try std.testing.expect(pf.biggest_freed_len >= @sizeOf(OutboundConnection));
    try std.testing.expect(!std.mem.allEqual(u8, &pf.freed_prefix, 0xA5));
    try pf.checkQuarantine();
}

test "S2sDaemon: outbound TLS handshake completes through the F7 pool" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 2,
        .queue_per_thread = 4,
        .timeout_ms = 5000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_path);
    var server_ctx = try SslContext.initServer(cert_path, key_path);
    defer server_ctx.deinit();
    server_ctx.disableKtls();

    const fds = try makeS2sTestTcpPair();
    var peer = try SslConn.init(server_ctx, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
        posix.close(fds[1]);
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0];
    conn.tls_conn = .{ .conn = try SslConn.initClient(daemon.tls_client_ctx.?, fds[0], "localhost") };
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;

    const slot: usize = 5;
    const reader = try alloc.create(XmlReader);
    reader.* = XmlReader.init(alloc);
    daemon.outbound_readers[slot] = reader;
    daemon.outbound[slot] = conn;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expect(conn.tls_pool_inflight);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(conn.tls_conn == null);

    var peer_done = false;
    var completion_ready = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (std.time.milliTimestamp() < deadline) {
        if (!peer_done) peer_done = (try peer.doHandshake()) == .complete;
        if (!completion_ready) completion_ready = handshakePoolCompletionLen(&pool) != 0;
        if (completion_ready and peer_done) break;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(peer_done);
    try std.testing.expect(completion_ready);

    handleOutboundHandshakeCompletions(&daemon, &cl);
    try std.testing.expect(!conn.tls_pool_inflight);
    try std.testing.expectEqual(fds[0], conn.fd);
    try std.testing.expect(conn.tls_conn != null);
    try std.testing.expect(conn.tls_state == .established);
    try std.testing.expect(daemon.outbound[slot] == conn);

    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

var test_outbound_now_ms = std.atomic.Value(i64).init(0);

fn testOutboundNowMs() i64 {
    return test_outbound_now_ms.load(.monotonic);
}

test "S2sDaemon: the post-proceed refresh never tears down a pool-owned attempt" {
    // The review's exact interleaving: the readable pass handles
    // <proceed/>, the handoff moves fd and TLS into the pool, and the
    // same pass's state-transition refresh runs with the queue lifetime
    // already passed. The touch must defer to the completion instead of
    // resetting attempt state the pool owns; the completion then applies
    // the expired bound and the conn fails instead of delivering.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = testOutboundNowMs;
    test_outbound_now_ms.store(1_000_000, .monotonic);

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 2,
        .queue_per_thread = 4,
        .timeout_ms = 5000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_path);
    var server_ctx = try SslContext.initServer(cert_path, key_path);
    defer server_ctx.deinit();
    server_ctx.disableKtls();

    const fds = try makeS2sTestTcpPair();
    var peer = try SslConn.init(server_ctx, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
        posix.close(fds[1]);
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message><body>held</body></message>");
    conn.queue_started_ms = daemon.now_ms();
    conn.fd = fds[0];
    conn.state = .starttls_negotiation;
    conn.stream.state = .features_auth;

    const slot: usize = 5;
    const reader = try alloc.create(XmlReader);
    reader.* = XmlReader.init(alloc);
    daemon.outbound_readers[slot] = reader;
    daemon.outbound[slot] = conn;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const neg_ident = conn.negotiation_ident;

    // The proceed handoff moves fd and TLS into the pool.
    var attrs = [_]xml.Attribute{};
    const proceed = xml.Element{
        .name = "proceed",
        .prefix = "",
        .local_name = "proceed",
        .namespace_uri = xml.ns.tls,
        .attributes = &attrs,
        .self_closing = true,
    };
    processOutboundEvent(&daemon, &cl, slot, conn, reader, .{ .element_start = proceed });
    try std.testing.expect(conn.tls_pool_inflight);
    try std.testing.expect(conn.state == .tls_handshake);

    // The same pass's state-transition refresh, with the queue lifetime
    // already passed: a no-op under the handoff, never a teardown.
    test_outbound_now_ms.store(1_000_000 + 121_000, .monotonic);
    try std.testing.expect(daemon.touchNegotiationDeadline(&cl, conn));
    try std.testing.expect(conn.tls_pool_inflight);
    try std.testing.expectEqual(neg_ident, conn.negotiation_ident);
    try std.testing.expect(conn.state == .tls_handshake);
    try std.testing.expect(daemon.outbound[slot] == conn);

    // The handshake completes; the completion's mandatory re-arm is the
    // point where the expired bound applies, and the conn fails the
    // initiation instead of continuing with a dead queue.
    var peer_done = false;
    var completion_ready = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (std.time.milliTimestamp() < deadline) {
        if (!peer_done) peer_done = (try peer.doHandshake()) == .complete;
        if (!completion_ready) completion_ready = handshakePoolCompletionLen(&pool) != 0;
        if (completion_ready and peer_done) break;
        try std.Thread.yield();
    }
    try std.testing.expect(peer_done);
    try std.testing.expect(completion_ready);

    makeBufferOnlyClient(&daemon, alloc);
    cl.reset();
    handleOutboundHandshakeCompletions(&daemon, &cl);
    // The completion applied the expired bound: the initiation failure
    // destroyed the conn, so only the tables may be consulted now.
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
    try std.testing.expect(daemon.outbound[slot] == null);
}

fn handshakePoolCompletionLen(pool: *handshake_pool_mod.Pool) usize {
    const ep = &pool.endpoints[0];
    ep.mutex.lock();
    defer ep.mutex.unlock();
    return ep.len;
}

fn waitHandshakePoolCompletion(pool: *handshake_pool_mod.Pool, timeout_ms: i64) bool {
    const deadline = std.time.milliTimestamp() + timeout_ms;
    while (std.time.milliTimestamp() < deadline) {
        if (handshakePoolCompletionLen(pool) != 0) return true;
        std.Thread.yield() catch {};
    }
    return false;
}

fn waitHandshakePoolActive(pool: *handshake_pool_mod.Pool, count: usize, timeout_ms: i64) bool {
    const deadline = std.time.milliTimestamp() + timeout_ms;
    while (std.time.milliTimestamp() < deadline) {
        if (pool.lanes[0].active_count.load(.acquire) == count) return true;
        std.Thread.yield() catch {};
    }
    return false;
}

fn occupyTestHandshakePool(pool: *handshake_pool_mod.Pool, ctx: SslContext, token: usize) !posix.fd_t {
    const fds = try makeS2sTestTcpPair();
    var tls = SslConn.initClient(ctx, fds[0], "localhost") catch |err| {
        posix.close(fds[0]);
        posix.close(fds[1]);
        return err;
    };
    pool.submit(.{
        .worker_id = 0,
        .token_udata = token,
        .fd = fds[0],
        .tls = .{ .conn = tls },
    }) catch |err| {
        tls.deinit();
        posix.close(fds[0]);
        posix.close(fds[1]);
        return err;
    };
    return fds[1];
}

test "S2sDaemon: a full handshake pool backs off instead of closing the outbound connection" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 5000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();

    const server_fd1 = try occupyTestHandshakePool(&pool, client_ctx, 1);
    defer posix.close(server_fd1);
    // The first handoff must leave the admission queue before the second is
    // submitted. Otherwise the test depends on the lane thread winning a
    // scheduling race rather than on the intended active-plus-queue shape.
    try std.testing.expect(waitHandshakePoolActive(&pool, 1, 1000));
    const server_fd2 = try occupyTestHandshakePool(&pool, client_ctx, 2);
    defer posix.close(server_fd2);

    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);
    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "juliet@us.example", "romeo@them.example", "<message><body>held</body></message>");
    conn.fd = fds[0];
    conn.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, fds[0], "localhost") };
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;

    const slot: usize = 5;
    daemon.outbound[slot] = conn;
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);

    try std.testing.expect(!conn.tls_pool_inflight);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(conn.tls_conn == null);
    try std.testing.expect(conn.state == .connecting);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expectEqual(@as(usize, 1), conn.pending_stanzas.items.len);
    try std.testing.expectEqualStrings("<message><body>held</body></message>", conn.pending_stanzas.items[0].xml);
    try std.testing.expect(daemon.outbound[slot] == conn);

    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

test "S2sDaemon: pooled outbound TLS timeout retries as a temporary target failure" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 2,
        .queue_per_thread = 4,
        .timeout_ms = 20,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();

    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = fds[0];
    conn.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, fds[0], "localhost") };
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;

    const slot: usize = 6;
    daemon.outbound[slot] = conn;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expect(conn.tls_pool_inflight);

    // The raw server end never answers the ClientHello. The pool deadline,
    // not the s2s loop, must end the handoff.
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
    handleOutboundHandshakeCompletions(&daemon, &cl);

    try std.testing.expect(!conn.tls_pool_inflight);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(conn.tls_conn == null);
    try std.testing.expect(conn.tls_state == null);
    try std.testing.expect(conn.state == .connecting);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expectEqual(@as(usize, 0), handshakePoolCompletionLen(&pool));

    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

test "S2sDaemon: pooled TLS timeout resets transport state before the second target connects" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 2,
        .queue_per_thread = 4,
        .timeout_ms = 20,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();

    const listener = try silentListener(false);
    defer posix.close(listener.fd);

    const first_fds = try makeS2sTestTcpPair();
    defer posix.close(first_fds[1]);

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "juliet@us.example", "romeo@them.example", "<message><body>held</body></message>");
    const targets = try alloc.alloc(dns_async.Target, 2);
    targets[0] = .{
        .addr = try std.net.Address.parseIp("127.0.0.1", 1),
        .host = try alloc.dupe(u8, "first.example"),
        .tlsa = &.{},
        .tlsa_status = .absent,
        .is_direct_tls = false,
    };
    targets[1] = .{
        .addr = try std.net.Address.parseIp("127.0.0.1", listener.port),
        .host = try alloc.dupe(u8, "second.example"),
        .tlsa = &.{},
        .tlsa_status = .absent,
        .is_direct_tls = false,
    };
    conn.adoptTargets(targets);
    conn.next_idx = 1;
    conn.fd = first_fds[0];
    conn.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, first_fds[0], "localhost") };
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;

    const slot: usize = 8;
    daemon.outbound[slot] = conn;
    var scratch: [32]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expect(conn.tls_pool_inflight);

    // The first server end never answers the ClientHello. Once the real
    // pooled timeout fires, the next target must start as a fresh TCP attempt.
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
    handleOutboundHandshakeCompletions(&daemon, &cl);

    try std.testing.expect(!conn.tls_pool_inflight);
    try std.testing.expect(conn.state == .connecting);
    try std.testing.expect(conn.tls_conn == null);
    try std.testing.expect(conn.tls_state == null);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expectEqual(@as(usize, 2), conn.next_idx);
    try std.testing.expectEqual(@as(u16, listener.port), conn.target_port);
    try std.testing.expect(conn.retry_ident == 0);
    try std.testing.expectEqual(@as(usize, 1), conn.pending_stanzas.items.len);

    var pfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);
    handleOutboundWritable(&daemon, &cl, slot);
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expect(conn.state == .stream_open);
    try std.testing.expectEqual(@as(usize, 1), conn.pending_stanzas.items.len);

    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

const PooledDaneAttempt = struct {
    conn: *OutboundConnection,
    fds: [2]posix.fd_t,
};

/// A DANE-armed outbound TLS attempt in the shape production submits to the
/// F7 pool. The target list is already consumed (next_idx = 1), so a
/// temporary per-target failure enters ADR-13 backoff instead of silently
/// retrying the same target inside the test fixture.
fn makePooledDaneAttempt(daemon: *S2sDaemon, records: []const ssl.DaneRecord, stanza_xml: []const u8) !PooledDaneAttempt {
    const alloc = daemon.allocator;
    const fds = try makeS2sTestTcpPair();
    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "juliet@us.example", "romeo@them.example", stanza_xml);
    try adoptTestTarget(conn, records);
    conn.next_idx = 1;
    conn.fd = fds[0];
    conn.tls_conn = .{ .conn = try SslConn.initClient(daemon.tls_client_ctx_dane.?, fds[0], "localhost") };
    conn.dane_state = try ssl.initDane(alloc, .{ .names = &.{"them.example"} }, records);
    conn.dane_prepared = try conn.tls_conn.?.conn.prepareDane(&conn.dane_state.?);
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;
    return .{ .conn = conn, .fds = fds };
}

/// Close the peer end of a test pair and wait for the conn end to report
/// readable. Loopback close processing is not synchronous: without the
/// wait the next handshake step can still hit EAGAIN instead of the EOF
/// the close must deliver, and the outcome becomes a kernel-scheduling
/// race. Production never has this problem because the event loop only
/// calls the handler once the fd reports readable, and EOF is exactly
/// that condition; the wait reproduces it here.
fn closePeerForEof(fds: [2]posix.fd_t) !void {
    posix.close(fds[1]);
    var pfd = [1]posix.pollfd{.{ .fd = fds[0], .events = std.c.POLL.IN, .revents = 0 }};
    if (try posix.poll(&pfd, 2000) == 0) return error.PeerCloseNotVisible;
}

fn expectPooledDaneTransportBackoff(daemon: *S2sDaemon, conn: *OutboundConnection, slot: usize, stanza_xml: []const u8) !void {
    try std.testing.expect(!conn.tls_pool_inflight);
    try std.testing.expect(conn.state == .connecting);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expect(!conn.isFailed());
    try std.testing.expect(conn.dane_state == null);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expectEqual(@as(usize, 1), conn.pending_stanzas.items.len);
    try std.testing.expectEqualStrings(stanza_xml, conn.pending_stanzas.items[0].xml);
    const client = &daemon.ipc.clients[0];
    try std.testing.expect((try protocol.parseFrame(client.unsentBytes())) == null);
}

fn expectDaneVerifierBounce(daemon: *S2sDaemon, slot: usize) !void {
    try std.testing.expect(daemon.outbound[slot] == null);
    const client = &daemon.ipc.clients[0];
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("remote-server-not-found", notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("juliet@us.example", notice.s2s_delivery_failed.from_jid);
    try std.testing.expectEqualStrings("romeo@them.example", notice.s2s_delivery_failed.to_jid);
}

test "S2sDaemon: F7 local failure with DANE armed retries as transient internal error" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &digest, .{});
    const records = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &digest,
    }};

    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);
    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "juliet@us.example", "romeo@them.example", "<message><body>held</body></message>");
    conn.fd = fds[0];
    conn.tls_conn = .{ .conn = try SslConn.initClient(daemon.tls_client_ctx_dane.?, fds[0], "localhost") };
    conn.dane_state = try ssl.initDane(alloc, .{ .names = &.{"them.example"} }, &records);
    conn.dane_prepared = try conn.tls_conn.?.conn.prepareDane(&conn.dane_state.?);
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;

    const slot: usize = 9;
    daemon.outbound[slot] = conn;
    var scratch: [32]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expect(conn.tls_pool_inflight);
    try std.testing.expect(waitHandshakePoolActive(&pool, 1, 1000));

    pool.lanes[0].test_wait_error.store(true, .release);
    pool.lanes[0].loop.waker().notify() catch {};
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
    handleOutboundHandshakeCompletions(&daemon, &cl);

    try std.testing.expect(!conn.tls_pool_inflight);
    try std.testing.expect(conn.state == .connecting);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expect(!conn.isFailed());
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expectEqual(@as(usize, 1), conn.pending_stanzas.items.len);
    try std.testing.expectEqualStrings("<message><body>held</body></message>", conn.pending_stanzas.items[0].xml);

    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

test "S2sDaemon: pooled DANE-armed TLS EOF retries without bouncing" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var dane_ctx = try SslContext.initClientDane();
    dane_ctx.disableKtls();
    daemon.tls_client_ctx_dane = dane_ctx;
    makeBufferOnlyClient(&daemon, alloc);

    var wrong_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
    const records = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &wrong_digest,
    }};
    const stanza_xml = "<message><body>held-eof</body></message>";
    const attempt = try makePooledDaneAttempt(&daemon, &records, stanza_xml);
    const conn = attempt.conn;

    const slot: usize = 12;
    daemon.outbound[slot] = conn;
    var scratch: [32]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expect(conn.tls_pool_inflight);

    posix.close(attempt.fds[1]);
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
    handleOutboundHandshakeCompletions(&daemon, &cl);

    try expectPooledDaneTransportBackoff(&daemon, conn, slot, stanza_xml);
    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

test "S2sDaemon: pooled DANE-armed local verifier errors retry without bouncing" {
    const injected = [_]c_long{
        ssl.x509_v_err_unspecified,
        ssl.x509_v_err_out_of_mem,
        ssl.x509_v_err_unable_to_get_crl,
        ssl.x509_v_err_invalid_call,
        ssl.x509_v_err_store_lookup,
        ssl.x509_v_err_ocsp_verify_failed,
    };
    for (injected) |verify_code| {
        const alloc = std.testing.allocator;
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();

        var pool: handshake_pool_mod.Pool = undefined;
        try pool.init(alloc, .{
            .workers = 1,
            .threads = 1,
            .active_per_thread = 1,
            .queue_per_thread = 1,
            .timeout_ms = 2000,
        });
        defer pool.deinit();
        try pool.start();
        daemon.handshake_pool = &pool;

        var dane_ctx = try SslContext.initClientDane();
        dane_ctx.disableKtls();
        daemon.tls_client_ctx_dane = dane_ctx;
        makeBufferOnlyClient(&daemon, alloc);

        var wrong_digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
        const records = [_]ssl.DaneRecord{.{
            .usage = 3,
            .selector = 0,
            .matching_type = 1,
            .data = &wrong_digest,
        }};
        const stanza_xml = "<message><body>held-local-verify</body></message>";
        const attempt = try makePooledDaneAttempt(&daemon, &records, stanza_xml);
        const conn = attempt.conn;
        conn.tls_conn.?.conn.setVerifyResultForTest(verify_code);

        const slot: usize = 14;
        daemon.outbound[slot] = conn;
        var scratch: [32]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        submitOutboundTls(&daemon, &cl, slot, conn);
        try std.testing.expect(conn.tls_pool_inflight);

        // EOF ends the handshake, but the forced nonzero result models OpenSSL
        // copying a local or inconclusive verifier state onto the SSL. That
        // state is not evidence of a TLSA mismatch, so the stanza is held.
        posix.close(attempt.fds[1]);
        try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
        handleOutboundHandshakeCompletions(&daemon, &cl);

        try expectPooledDaneTransportBackoff(&daemon, conn, slot, stanza_xml);
        daemon.closeOutbound(&cl, slot);
        try std.testing.expect(daemon.outbound[slot] == null);
    }
}

test "S2sDaemon: direct DANE-armed local verifier errors retry without bouncing" {
    const injected = [_]c_long{
        ssl.x509_v_err_unspecified,
        ssl.x509_v_err_out_of_mem,
        ssl.x509_v_err_unable_to_get_crl,
        ssl.x509_v_err_invalid_call,
        ssl.x509_v_err_store_lookup,
        ssl.x509_v_err_ocsp_verify_failed,
    };
    for (injected) |verify_code| {
        const alloc = std.testing.allocator;
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();

        var dane_ctx = try SslContext.initClientDane();
        dane_ctx.disableKtls();
        daemon.tls_client_ctx_dane = dane_ctx;
        makeBufferOnlyClient(&daemon, alloc);

        var wrong_digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
        const records = [_]ssl.DaneRecord{.{
            .usage = 3,
            .selector = 0,
            .matching_type = 1,
            .data = &wrong_digest,
        }};
        const stanza_xml = "<message><body>held-direct-local-verify</body></message>";
        const attempt = try makePooledDaneAttempt(&daemon, &records, stanza_xml);
        const conn = attempt.conn;
        conn.tls_conn.?.conn.setVerifyResultForTest(verify_code);

        const slot: usize = 15;
        daemon.outbound[slot] = conn;
        var scratch: [32]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        try closePeerForEof(attempt.fds);
        continueOutboundTls(&daemon, &cl, slot, conn);

        try expectPooledDaneTransportBackoff(&daemon, conn, slot, stanza_xml);
        daemon.closeOutbound(&cl, slot);
        try std.testing.expect(daemon.outbound[slot] == null);
    }
}

test "S2sDaemon: direct DANE-armed peer verifier rejections bounce permanently" {
    const injected = [_]c_long{
        ssl.x509_v_err_dane_no_match,
        ssl.x509_v_err_cert_has_expired,
        ssl.x509_v_err_unable_to_get_issuer_cert_locally,
        ssl.x509_v_err_cert_revoked,
        ssl.x509_v_err_hostname_mismatch,
    };
    for (injected) |verify_code| {
        const alloc = std.testing.allocator;
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();

        var dane_ctx = try SslContext.initClientDane();
        dane_ctx.disableKtls();
        daemon.tls_client_ctx_dane = dane_ctx;
        makeBufferOnlyClient(&daemon, alloc);

        var wrong_digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
        const records = [_]ssl.DaneRecord{.{
            .usage = 3,
            .selector = 0,
            .matching_type = 1,
            .data = &wrong_digest,
        }};
        const attempt = try makePooledDaneAttempt(&daemon, &records, "<message><body>bounce-direct-verify</body></message>");
        const conn = attempt.conn;
        conn.tls_conn.?.conn.setVerifyResultForTest(verify_code);

        const slot: usize = 16;
        daemon.outbound[slot] = conn;
        var scratch: [32]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        try closePeerForEof(attempt.fds);
        continueOutboundTls(&daemon, &cl, slot, conn);

        try expectDaneVerifierBounce(&daemon, slot);
    }
}

test "S2sDaemon: pooled DANE-armed peer verifier rejections bounce permanently" {
    const injected = [_]c_long{
        ssl.x509_v_err_dane_no_match,
        ssl.x509_v_err_cert_has_expired,
        ssl.x509_v_err_unable_to_get_issuer_cert_locally,
        ssl.x509_v_err_cert_revoked,
        ssl.x509_v_err_hostname_mismatch,
    };
    for (injected) |verify_code| {
        const alloc = std.testing.allocator;
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();

        var pool: handshake_pool_mod.Pool = undefined;
        try pool.init(alloc, .{
            .workers = 1,
            .threads = 1,
            .active_per_thread = 1,
            .queue_per_thread = 1,
            .timeout_ms = 2000,
        });
        defer pool.deinit();
        try pool.start();
        daemon.handshake_pool = &pool;

        var dane_ctx = try SslContext.initClientDane();
        dane_ctx.disableKtls();
        daemon.tls_client_ctx_dane = dane_ctx;
        makeBufferOnlyClient(&daemon, alloc);

        var wrong_digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
        const records = [_]ssl.DaneRecord{.{
            .usage = 3,
            .selector = 0,
            .matching_type = 1,
            .data = &wrong_digest,
        }};
        const attempt = try makePooledDaneAttempt(&daemon, &records, "<message><body>bounce-pooled-verify</body></message>");
        const conn = attempt.conn;
        conn.tls_conn.?.conn.setVerifyResultForTest(verify_code);

        const slot: usize = 17;
        daemon.outbound[slot] = conn;
        var scratch: [32]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        submitOutboundTls(&daemon, &cl, slot, conn);
        try std.testing.expect(conn.tls_pool_inflight);

        posix.close(attempt.fds[1]);
        try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
        handleOutboundHandshakeCompletions(&daemon, &cl);

        try expectDaneVerifierBounce(&daemon, slot);
    }
}

test "S2sDaemon: pooled PKIX-usage-armed peer verifier rejection bounces permanently" {
    // A PKIX usage (0/1) in the RRset makes prepare() report .dane_pkix;
    // TLSA records decide the verdict exactly as with pure DANE usages, so
    // a positive verifier rejection is a permanent failure, never a retry.
    const injected = [_]c_long{
        ssl.x509_v_err_dane_no_match,
        ssl.x509_v_err_unable_to_get_issuer_cert_locally,
    };
    for (injected) |verify_code| {
        const alloc = std.testing.allocator;
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();

        var pool: handshake_pool_mod.Pool = undefined;
        try pool.init(alloc, .{
            .workers = 1,
            .threads = 1,
            .active_per_thread = 1,
            .queue_per_thread = 1,
            .timeout_ms = 2000,
        });
        defer pool.deinit();
        try pool.start();
        daemon.handshake_pool = &pool;

        var dane_ctx = try SslContext.initClientDane();
        dane_ctx.disableKtls();
        daemon.tls_client_ctx_dane = dane_ctx;
        makeBufferOnlyClient(&daemon, alloc);

        var wrong_digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
        const records = [_]ssl.DaneRecord{.{
            .usage = 0,
            .selector = 0,
            .matching_type = 1,
            .data = &wrong_digest,
        }};
        const attempt = try makePooledDaneAttempt(&daemon, &records, "<message><body>bounce-pooled-pkix-usage</body></message>");
        const conn = attempt.conn;
        try std.testing.expectEqual(ssl.DanePrepared.dane_pkix, conn.dane_prepared);
        conn.tls_conn.?.conn.setVerifyResultForTest(verify_code);

        const slot: usize = 18;
        daemon.outbound[slot] = conn;
        var scratch: [32]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        submitOutboundTls(&daemon, &cl, slot, conn);
        try std.testing.expect(conn.tls_pool_inflight);

        posix.close(attempt.fds[1]);
        try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
        handleOutboundHandshakeCompletions(&daemon, &cl);

        try expectDaneVerifierBounce(&daemon, slot);
    }
}

test "S2sDaemon: pooled DANE-armed TLS alert retries without bouncing" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var dane_ctx = try SslContext.initClientDane();
    dane_ctx.disableKtls();
    daemon.tls_client_ctx_dane = dane_ctx;
    makeBufferOnlyClient(&daemon, alloc);

    var wrong_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
    const records = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &wrong_digest,
    }};
    const stanza_xml = "<message><body>held-alert</body></message>";
    const attempt = try makePooledDaneAttempt(&daemon, &records, stanza_xml);
    defer posix.close(attempt.fds[1]);
    const conn = attempt.conn;

    const slot: usize = 13;
    daemon.outbound[slot] = conn;
    var scratch: [32]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expect(conn.tls_pool_inflight);

    // TLS alert record: fatal handshake_failure(40). It is a protocol failure
    // before certificate verification, not a TLSA mismatch.
    const alert = [_]u8{ 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
    try std.testing.expectEqual(alert.len, try posix.write(attempt.fds[1], &alert));
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
    handleOutboundHandshakeCompletions(&daemon, &cl);

    try expectPooledDaneTransportBackoff(&daemon, conn, slot, stanza_xml);
    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

test "S2sDaemon: pooled production-path DANE mismatch stays permanent" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);
    try initTestTlsContextsFrom(&daemon, tmp.dir);
    makeBufferOnlyClient(&daemon, alloc);

    var wrong_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("not-the-peer-cert", &wrong_digest, .{});
    const records = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &wrong_digest,
    }};

    const fds = try makeS2sTestTcpPair();
    var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
        posix.close(fds[1]);
    }

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "juliet@us.example", "romeo@them.example", "<message><body>bounce</body></message>");
    conn.fd = fds[0];
    try adoptTestTarget(conn, &records);
    conn.tls_conn = .{ .conn = try SslConn.initClient(daemon.tls_client_ctx_dane.?, fds[0], "localhost") };
    conn.dane_state = try ssl.initDane(alloc, .{ .names = &.{"them.example"} }, &records);
    conn.dane_prepared = try conn.tls_conn.?.conn.prepareDane(&conn.dane_state.?);
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;

    const slot: usize = 10;
    daemon.outbound[slot] = conn;
    var scratch: [32]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expect(conn.tls_pool_inflight);

    var peer_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (!waitHandshakePoolCompletion(&pool, 1) and std.time.milliTimestamp() < deadline) {
        if (!peer_done) {
            peer_done = (peer.doHandshake() catch {
                peer_done = true;
                continue;
            }) == .complete;
        }
        std.Thread.yield() catch {};
    }
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 1000));
    handleOutboundHandshakeCompletions(&daemon, &cl);

    // A real OpenSSL/DANE rejection is permanent: the initiation and conn are
    // retired and the queued stanza bounces instead of entering the transient
    // retry path used for EOF, alerts and local F7 failure.
    try std.testing.expect(daemon.outbound[slot] == null);
    try std.testing.expectEqual(@as(usize, 0), handshakePoolCompletionLen(&pool));
    const client = &daemon.ipc.clients[0];
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("remote-server-not-found", notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("juliet@us.example", notice.s2s_delivery_failed.from_jid);
    try std.testing.expectEqualStrings("romeo@them.example", notice.s2s_delivery_failed.to_jid);
}

test "S2sDaemon: owner-loop handoff survives failure completion fd reuse" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    var loop = try EventLoop.init(alloc, 16);
    defer loop.deinit();
    daemon.event_loop = &loop;

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();

    const fds = try makeS2sTestTcpPair();
    const old_fd = fds[0];
    try loop.addFd(old_fd, .write, 1234);
    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    conn.fd = old_fd;
    conn.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, old_fd, "localhost") };
    conn.tls_state = .handshake_want_read;
    conn.state = .tls_handshake;
    const slot: usize = 11;
    daemon.outbound[slot] = conn;

    var scratch: [32]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, conn);
    try std.testing.expectEqual(@as(usize, 0), cl.slice().len);
    try std.testing.expectEqual(@as(usize, 0), (try loop.submitAndPoll(&.{}, 10)).len);

    posix.close(fds[1]);
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 2000));
    handleOutboundHandshakeCompletions(&daemon, &cl);
    // EOF before certificate verification is transient now: the conn backs
    // off, but the failed handoff still closed the old fd exactly once.
    try std.testing.expect(daemon.outbound[slot] == conn);

    const replacement = try makeS2sTestTcpPair();
    defer posix.close(replacement[1]);
    defer posix.close(replacement[0]);
    try std.testing.expectEqual(old_fd, replacement[0]);
    try loop.addFd(replacement[0], .read, 4321);
    _ = try loop.submitAndPoll(cl.slice(), 0);
    _ = try posix.write(replacement[1], "x");
    const events = try loop.submitAndPoll(&.{}, 100);
    var saw_replacement = false;
    for (events) |ev| switch (ev) {
        .fd_readable => |e| {
            if (e.udata == 4321) saw_replacement = true;
        },
        else => {},
    };
    try std.testing.expect(saw_replacement);

    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

test "S2sDaemon: stale pooled TLS completion cannot adopt a reused outbound slot" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(alloc, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 2,
        .queue_per_thread = 4,
        .timeout_ms = 5000,
    });
    defer pool.deinit();
    try pool.start();
    daemon.handshake_pool = &pool;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);
    try initTestTlsContextsFrom(&daemon, tmp.dir);

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_path);
    var server_ctx = try SslContext.initServer(cert_path, key_path);
    defer server_ctx.deinit();
    server_ctx.disableKtls();

    const fds = try makeS2sTestTcpPair();
    var peer = try SslConn.init(server_ctx, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
        posix.close(fds[1]);
    }

    const first = try daemon.pool.getOrCreate("us.example", "them.example");
    first.fd = fds[0];
    first.tls_conn = .{ .conn = try SslConn.initClient(daemon.tls_client_ctx.?, fds[0], "localhost") };
    first.tls_state = .handshake_want_read;
    first.state = .tls_handshake;

    const slot: usize = 7;
    daemon.outbound[slot] = first;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    submitOutboundTls(&daemon, &cl, slot, first);
    try std.testing.expect(first.tls_pool_inflight);
    const first_gen = daemon.outbound_gens[slot];

    // The owner can go away while the lane owns the fd. closeOutbound must
    // not close the handoff objects; it only retires the slot generation.
    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
    try std.testing.expect(daemon.outbound_gens[slot] != first_gen);

    var peer_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (std.time.milliTimestamp() < deadline) {
        if (!peer_done) peer_done = (try peer.doHandshake()) == .complete;
        if (peer_done and waitHandshakePoolCompletion(&pool, 1)) break;
        std.Thread.yield() catch {};
    }
    try std.testing.expect(peer_done);
    try std.testing.expect(waitHandshakePoolCompletion(&pool, 1000));

    // Reuse the slot before the completion is consumed. The old generation
    // must make the completion inert even though a conn occupies the slot.
    const replacement = try daemon.pool.getOrCreate("us.example", "them.example");
    daemon.outbound[slot] = replacement;
    handleOutboundHandshakeCompletions(&daemon, &cl);

    try std.testing.expect(!replacement.tls_pool_inflight);
    try std.testing.expectEqual(@as(posix.fd_t, -1), replacement.fd);
    try std.testing.expect(replacement.tls_conn == null);
    try std.testing.expect(daemon.outbound[slot] == replacement);
    try std.testing.expectEqual(@as(usize, 0), handshakePoolCompletionLen(&pool));

    daemon.closeOutbound(&cl, slot);
    try std.testing.expect(daemon.outbound[slot] == null);
}

/// A connected outbound conn with no TLS layer, for the pre-STARTTLS
/// downgrade tests.
pub fn makeTestCleartextConn(daemon: *S2sDaemon, origin: []const u8) !struct { conn: *OutboundConnection, peer_fd: posix.fd_t } {
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.SocketPairFailed;
    errdefer posix.close(fds[1]);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, origin);
    conn.fd = fds[0]; // owned by the conn now; pool.deinit closes it
    return .{ .conn = conn, .peer_fd = fds[1] };
}

/// Feed a paired features close the way the wire really delivers it: the
/// block opens first so its close matches the captured qname. Tests use
/// this wherever a bare element_end would bypass the capture the reader
/// now requires.
pub fn feedFeaturesEnd(
    daemon: *S2sDaemon,
    cl: *ChangeList,
    conn: *OutboundConnection,
    reader: *XmlReader,
) void {
    conn.openFeaturesBlock("stream:features");
    processOutboundEvent(daemon, cl, 0, conn, reader, .{ .element_end = "stream:features" });
}

fn feedSaslOutcome(daemon: *S2sDaemon, conn: *OutboundConnection, cl: *ChangeList, reader: *XmlReader, name: []const u8) void {
    var attrs = [_]xml.Attribute{};
    const elem = xml.Element{
        .name = name,
        .prefix = "",
        .local_name = name,
        .namespace_uri = xml.ns.sasl,
        .attributes = &attrs,
        .self_closing = true,
    };
    processOutboundEvent(daemon, cl, 0, conn, reader, .{ .element_start = elem });
}

test "S2sDaemon: an unsolicited SASL success before STARTTLS fails the stream and writes nothing" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const t = try makeTestCleartextConn(&daemon, "them.example");
    defer posix.close(t.peer_fd);
    t.conn.state = .stream_open;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    feedSaslOutcome(&daemon, t.conn, &cl, &reader, "success");

    // A cleartext peer cannot authenticate the link: no stream restart, no
    // stanza flush, no established state.
    try std.testing.expect(t.conn.isFailed());
    try std.testing.expectEqualStrings("unsolicited-sasl-success", t.conn.error_msg);
    try std.testing.expect(!t.conn.isEstablished());
    try std.testing.expect(!t.conn.stream.authenticated);
    var wire: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(t.peer_fd, &wire));
}

test "S2sDaemon: a SASL outcome is refused until our auth request went out" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;
    conn.state = .authenticating;
    conn.stream.state = .authenticating;
    try std.testing.expect(!conn.sasl_auth_sent);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(conn.isFailed());
    try std.testing.expectEqualStrings("unsolicited-sasl-success", conn.error_msg);
    var wire: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainTlsPeer(&link.peer, &wire));
}

test "S2sDaemon: a SASL success after our auth request establishes the stream" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    // Post-TLS features with DANE verified select SASL EXTERNAL: the
    // <auth/> goes out and the outcome becomes acceptable.
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    try std.testing.expect(conn.sasl_auth_sent);
    try std.testing.expectEqual(connector_mod.OutboundState.authenticating, conn.state);

    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(conn.isEstablished());
    try std.testing.expect(conn.stream.authenticated);

    var wire: [1024]u8 = undefined;
    const sent = wire[0..drainTlsPeer(&link.peer, &wire)];
    try std.testing.expect(std.mem.indexOf(u8, sent, "<auth") != null);
    try std.testing.expect(std.mem.indexOf(u8, sent, "<stream:stream") != null);
}

test "S2sDaemon: establishment disarms the outbound negotiation deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    // Rig conns skip the connect completion that would arm the deadline;
    // arm it directly so the disarm at establishment is observable.
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    try std.testing.expect(conn.negotiation_ident != 0);

    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    try std.testing.expect(conn.sasl_auth_sent);
    // Negotiating: the deadline is still armed through the auth exchange.
    try std.testing.expect(conn.negotiation_ident != 0);

    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(conn.isEstablished());
    // SASL success is not the end of negotiation: the conn still owes the
    // post-auth stream restart, so the deadline stays armed and a stalled
    // restart cannot leave the queue without a bound.
    try std.testing.expect(conn.negotiation_ident != 0);

    // The post-auth features complete the negotiation: only then is the
    // deadline disarmed.
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);
}

/// Drive wire bytes through a real reader the way handleOutboundReadable
/// does: events come from the byte stream, never synthesized, so the test
/// sees exactly what production sees for the same peer response.
fn feedWireBytes(
    daemon: *S2sDaemon,
    cl: *ChangeList,
    conn: *OutboundConnection,
    reader: *XmlReader,
    bytes: []const u8,
) void {
    var pos: usize = 0;
    while (reader.next(bytes, &pos) catch null) |event| {
        processOutboundEvent(daemon, cl, 0, conn, reader, event);
    }
}

test "S2sDaemon: the receiver's empty post-auth features complete establishment" {
    // The receiving daemon answers the post-SASL restart with the
    // self-closing <stream:features/> (daemon.zig queueWrite in the SASL
    // success path). The reader reports only element_start for that
    // spelling, so a completion gate that waits for element_end never
    // opens: the conn authenticated, the watchdog eventually fires, and
    // xmppd-to-xmppd SASL federation fails every time. Drive the actual
    // wire response through the reader.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(conn.isEstablished());
    try std.testing.expect(!conn.post_auth_complete);
    try std.testing.expect(conn.negotiation_ident != 0);

    // The post-auth restart and the receiver's actual empty feature answer,
    // byte for byte.
    feedWireBytes(&daemon, &cl, conn, &reader, "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams'" ++
        " xmlns:db='jabber:server:dialback'" ++
        " from='them.example' to='us.example' version='1.0' id='sid-9'>" ++
        "<stream:features/>");

    try std.testing.expect(conn.post_auth_complete);
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);
    // The queued stanza drained the moment the gate opened.
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
    var wire: [4096]u8 = undefined;
    const got = wire[0..drainTlsPeer(&link.peer, &wire)];
    try std.testing.expect(std.mem.indexOf(u8, got, "<body>x</body>") != null);
}

test "S2sDaemon: post-auth features past the target negotiation cap fail with a young queue" {
    // The two lifecycle clocks are independent: a conn opened as a
    // dialback callback carries a negotiation stamp older than its first
    // queued stanza. Success at the boundary must test both clocks, or
    // the young queue flushes on a negotiation that already outlived its
    // own cap and the watchdog that would have bounded it is disarmed.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    // Both clocks young at the SASL success: it passes its own guard and
    // the restart round trip begins.
    conn.queue_started_ms = daemon.now_ms();
    conn.negotiation_started_ms = daemon.now_ms();
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(!conn.post_auth_complete);

    // The negotiation outlives its cap while the restart answer is in
    // flight: the features completion is the guard that must catch it,
    // not the SASL one, or this test proves nothing about its own name.
    // Only the negotiation stamp moves: the two lifecycle clocks are
    // independent and the queue must stay young, or the bounce destroys
    // the conn instead of proving the guard's own failure path.
    conn.negotiation_started_ms = daemon.now_ms() - daemon_mod.NEGOTIATION_CAP_MS - 1;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    try std.testing.expect(!conn.post_auth_complete);
    // The stanza never drained: the attempt fails instead of flushing.
    var wire: [4096]u8 = undefined;
    const got = wire[0..drainTlsPeer(&link.peer, &wire)];
    try std.testing.expect(std.mem.indexOf(u8, got, "<body>x</body>") == null);
}

test "S2sDaemon: SASL success past the target negotiation cap starts no restart" {
    // The watchdog event order reversed: the success readiness lands in
    // the same batch the cap elapses, before the deadline dispatch. The
    // cap must win at the SASL boundary too, or the restart round trip
    // begins for a negotiation the watchdog can no longer bound.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    conn.queue_started_ms = daemon.now_ms();
    conn.negotiation_started_ms = daemon.now_ms() - daemon_mod.NEGOTIATION_CAP_MS - 1;
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);

    // Baseline drain: everything the conn wrote before the verdict leaves
    // the wire, so what remains after it is only what the verdict caused.
    var pre: [4096]u8 = undefined;
    _ = drainTlsPeer(&link.peer, &pre);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");

    // No restart stream was written: the verdict's own proof is the
    // absence of a stream open after it, not of stanza bytes the restart
    // never carries anyway.
    var wire: [4096]u8 = undefined;
    const got = wire[0..drainTlsPeer(&link.peer, &wire)];
    try std.testing.expect(std.mem.indexOf(u8, got, "<stream:stream") == null);
    try std.testing.expect(!conn.post_auth_complete);
}

test "S2sDaemon: post-auth features complete under any streams prefix" {
    // The close of a paired features block matches the qname captured at
    // its start: a peer binding the streams namespace to x rather than
    // stream is legal XML, and its close must complete the negotiation.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    conn.queue_started_ms = daemon.now_ms();
    conn.negotiation_started_ms = daemon.now_ms();
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(!conn.post_auth_complete);

    // The restart answer binds the streams namespace to x and pairs its
    // features with that prefix, byte for byte legal XML.
    feedWireBytes(&daemon, &cl, conn, &reader, "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams'" ++
        " xmlns:x='http://etherx.jabber.org/streams'" ++
        " xmlns:db='jabber:server:dialback'" ++
        " from='them.example' to='us.example' version='1.0' id='sid-9'>" ++
        "<x:features></x:features>");

    try std.testing.expect(conn.post_auth_complete);
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
}

test "S2sDaemon: a nested features element completes nothing early" {
    // Non-conformant but parseable input: a features element inside the
    // open block is a child. Its own close, self-closing spelling or
    // paired, must not run the completion before the outer block ends.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    conn.queue_started_ms = daemon.now_ms();
    conn.negotiation_started_ms = daemon.now_ms();
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(!conn.post_auth_complete);

    // Self-closing nested inside the outer paired block: no completion.
    feedWireBytes(&daemon, &cl, conn, &reader, "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams'" ++
        " xmlns:db='jabber:server:dialback'" ++
        " from='them.example' to='us.example' version='1.0' id='sid-9'>" ++
        "<stream:features><stream:features/>");
    try std.testing.expect(!conn.post_auth_complete);

    // The nested paired close decrements the depth: still no completion.
    feedWireBytes(&daemon, &cl, conn, &reader, "<stream:features></stream:features>");
    try std.testing.expect(!conn.post_auth_complete);

    // The outer close completes exactly once.
    feedWireBytes(&daemon, &cl, conn, &reader, "</stream:features>");
    try std.testing.expect(conn.post_auth_complete);
}

test "S2sDaemon: the read pump discards trailing bytes of a torn-down attempt" {
    // Driven through the pump itself: the features completion and the
    // trailing junk share one recv. The completion fires the expired-cap
    // guard, which aborts the fd and resets the reader; the junk after it
    // belongs to the dead attempt and must never parse, or a reset-reader
    // parse error would close the queue the guard just backed off.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;
    daemon.outbound[0] = conn;
    const reader = try alloc.create(XmlReader);
    reader.* = XmlReader.init(alloc);
    daemon.outbound_readers[0] = reader;
    defer {
        if (daemon.outbound_readers[0]) |r| {
            r.deinit();
            alloc.destroy(r);
            daemon.outbound_readers[0] = null;
        }
    }

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    conn.queue_started_ms = daemon.now_ms();
    conn.negotiation_started_ms = daemon.now_ms() - daemon_mod.NEGOTIATION_CAP_MS - 1;
    conn.stream.dane_verified = true;
    conn.handleAuthSuccess();

    // One flight: the post-auth stream, the empty features answer that
    // completes it, and junk no fresh reader accepts as a stream open.
    const flight = "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams'" ++
        " xmlns:db='jabber:server:dialback'" ++
        " from='them.example' to='us.example' version='1.0' id='sid-9'>" ++
        "<stream:features/>" ++
        "<x></y>";
    _ = try link.peer.write(flight);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    handleOutboundReadable(&daemon, &cl, 0);

    // The guard tore the attempt down and the pump stopped there: the
    // conn lives on in backoff with its queue, never destroyed by the
    // trailing junk, and never advanced to flushing it either.
    try std.testing.expect(daemon.outbound[0] == conn);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());
    try std.testing.expect(conn.retry_ident != 0 or conn.next_idx >= conn.targets.len);
    try std.testing.expect(!conn.post_auth_complete);
}

test "S2sDaemon: a success guard past the negotiation cap advances to the next target" {
    // The negotiation cap bounds one attempt, not the queue: a young queue
    // with targets left owes the next target its attempt, not a bounce.
    // The guard routes through advanceOrFailOutbound, so the success that
    // arrives expired starts target two rather than ending the initiation.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    conn.queue_started_ms = daemon.now_ms();
    conn.negotiation_started_ms = daemon.now_ms() - daemon_mod.NEGOTIATION_CAP_MS - 1;

    // Two targets, the first in flight: the expired success abandons it
    // and the second owes the queue its attempt.
    conn.adoptTargets((try fabricateResolution(alloc, &.{
        .{ .addr = "127.0.0.1", .port = 9 },
        .{ .addr = "127.0.0.1", .port = 9 },
    })).targets);
    for (conn.targets) |*t| {
        alloc.free(t.host);
        t.host = try alloc.dupe(u8, "them.example");
    }
    conn.next_idx = 1;

    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");

    // The queue survived with its stanza, the initiation did not bounce,
    // and the second target is the one now being attempted.
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());
    try std.testing.expect(!conn.queue_expired_inflight);
    try std.testing.expectEqual(@as(usize, 2), conn.next_idx);
    try std.testing.expect(conn.state == .connecting);
}

test "S2sDaemon: post-auth features past the queue cap fail instead of flushing" {
    // Readiness order must not decide the outcome: the success answer and
    // the elapsed cap are both true in the same batch, and the cap wins.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    conn.queue_started_ms = daemon.now_ms();
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    try std.testing.expect(conn.isEstablished());

    // The restart stalls past the queue lifetime; the features answer
    // landing now must not drain a dead queue.
    daemon_mod.test_now_ms.store(1_000_000 + 121_000, .monotonic);
    cl.reset();
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    // The dead queue bounces the whole initiation: the conn leaves the
    // pool instead of completing or advancing.
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: SASL success past the queue cap never starts the restart" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = daemon_mod.testNowMs;
    daemon_mod.test_now_ms.store(1_000_000, .monotonic);

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    try conn.queueStanza(
        alloc,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    conn.queue_started_ms = daemon.now_ms();
    conn.stream.dane_verified = true;
    conn.stream.state = .features_auth;
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    try std.testing.expect(conn.sasl_auth_sent);

    daemon_mod.test_now_ms.store(1_000_000 + 121_000, .monotonic);
    feedSaslOutcome(&daemon, conn, &cl, &reader, "success");
    // Same cap rule at the auth boundary: no restart begins for a dead
    // queue, and the initiation is answered.
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: an unsolicited SASL failure and STARTTLS proceed fail the stream" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    const f1 = try makeTestCleartextConn(&daemon, "one.example");
    defer posix.close(f1.peer_fd);
    f1.conn.state = .stream_open;
    feedSaslOutcome(&daemon, f1.conn, &cl, &reader, "failure");
    try std.testing.expect(f1.conn.isFailed());
    try std.testing.expectEqualStrings("unsolicited-sasl-failure", f1.conn.error_msg);

    const f2 = try makeTestCleartextConn(&daemon, "two.example");
    defer posix.close(f2.peer_fd);
    f2.conn.state = .stream_open;
    var attrs = [_]xml.Attribute{};
    const proceed = xml.Element{
        .name = "proceed",
        .prefix = "",
        .local_name = "proceed",
        .namespace_uri = xml.ns.tls,
        .attributes = &attrs,
        .self_closing = true,
    };
    processOutboundEvent(&daemon, &cl, 0, f2.conn, &reader, .{ .element_start = proceed });
    try std.testing.expect(f2.conn.isFailed());
    try std.testing.expectEqualStrings("unsolicited-starttls-proceed", f2.conn.error_msg);
    try std.testing.expect(!f2.conn.isTlsHandshaking());
}

/// A connected, TLS-protected outbound connection, still unauthenticated:
/// the test drives the dialback exchange directly, so no DNS happens. The
/// conn fd is owned by the pool (daemon.deinit closes it).
pub fn makeTestOutboundConn(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
    return makeTestTlsLink(daemon, origin);
}

const TargetSpec = struct {
    addr: []const u8,
    port: u16 = 5269,
    status: dns_async.TlsaStatus = .absent,
    direct_tls: bool = false,
};

/// A fabricated resolver answer with the given targets. Slices and hosts
/// are allocator-owned like a wire answer, so deliverResolution runs the
/// real adoption and connect iteration without live DNS.
pub fn fabricateResolution(
    alloc: std.mem.Allocator,
    specs: []const TargetSpec,
) !dns_async.Resolution {
    const targets = try alloc.alloc(dns_async.Target, specs.len);
    for (specs, 0..) |s, i| {
        targets[i] = .{
            .addr = try std.net.Address.parseIp(s.addr, s.port),
            .host = try alloc.dupe(u8, s.addr),
            .tlsa = &.{},
            .tlsa_status = s.status,
            .is_direct_tls = s.direct_tls,
        };
    }
    return .{ .targets = targets };
}
