//! # Dialback verification lane: XEP-0220 callback exchanges
//!
//! Handles the verification half of server dialback: opening callback
//! connections for received db:result keys, sending db:verify on them,
//! answering verdicts on the original inbound stream, and correlating
//! verdicts that arrive on our own outbound connections.

const std = @import("std");
const posix = std.posix;
const protocol = @import("ipc_protocol");
const event_loop_mod = @import("event_loop");
const ChangeList = event_loop_mod.ChangeList;
const xml = @import("xml");
const XmlReader = xml.Reader;
const connector_mod = @import("connector.zig");
const OutboundConnection = connector_mod.OutboundConnection;
const session_mod = @import("session.zig");
const S2sSession = session_mod.S2sSession;
const dialback = @import("dialback.zig");

const log = std.log.scoped(.@"xmppd-s2s");

const daemon_mod = @import("daemon.zig");
const armInboundWriteRetry = @import("inbound.zig").armInboundWriteRetry;
const drainPeer = @import("inbound.zig").drainPeer;
const fillInboundOutboxForTest = @import("inbound.zig").fillInboundOutboxForTest;
const makeTestInbound = @import("inbound.zig").makeTestInbound;
const processInboundEvent = @import("inbound.zig").processInboundEvent;
const sendStreamError = @import("inbound.zig").sendStreamError;
const fabricateResolution = @import("outbound.zig").fabricateResolution;
const feedFeaturesEnd = @import("outbound.zig").feedFeaturesEnd;
const handleOutboundReadable = @import("outbound.zig").handleOutboundReadable;
const handleOutboundWritable = @import("outbound.zig").handleOutboundWritable;
const makeTestCleartextConn = @import("outbound.zig").makeTestCleartextConn;
const makeTestOutboundConn = @import("outbound.zig").makeTestOutboundConn;
const processOutboundEvent = @import("outbound.zig").processOutboundEvent;
const TestTlsLink = @import("testrig.zig").TestTlsLink;
const attachTestTls = @import("testrig.zig").attachTestTls;
const drainTlsPeer = @import("testrig.zig").drainTlsPeer;
const makeS2sTestTcpPair = @import("testrig.zig").makeS2sTestTcpPair;
const makeTestTlsLink = @import("testrig.zig").makeTestTlsLink;
const silentListener = @import("testrig.zig").silentListener;
const testAttr = @import("testrig.zig").testAttr;
const waitFdReadable = @import("testrig.zig").waitFdReadable;
const DbVerdict = daemon_mod.DbVerdict;
const OUTBOUND_UDATA_BASE = daemon_mod.OUTBOUND_UDATA_BASE;
const S2sDaemon = daemon_mod.S2sDaemon;
const expectInitiationFailure = daemon_mod.expectInitiationFailure;
const makeBufferOnlyClient = daemon_mod.makeBufferOnlyClient;

/// Initiate a dialback verification callback: open an outbound connection to
/// the origin domain and send db:verify with the received key.
pub fn initiateDialbackCallback(daemon: *S2sDaemon, batch: *ChangeList, session: *S2sSession) void {
    const origin = session.getDbResultFrom();
    const key = session.getDbResultKey();
    const stream_id = session.getStreamId();

    if (origin.len == 0 or key.len == 0) {
        log.warn("dialback callback: missing origin or key", .{});
        return;
    }
    // S2: the db:result to= must be a host we serve (the local domain or
    // the MUC host); an unserved target would be verified on our account.
    const target = session.getDbResultTo();
    if (!daemon.servesHost(target)) {
        log.warn("dialback callback: db:result to={s} is not a served host ({s})", .{ target, daemon.local_domain });
        sendStreamError(session, .invalid_from);
        _ = session.flushWrite() catch {};
        daemon.closeInbound(batch, session.id);
        return;
    }
    // S1: the captured key re-enters an outbound stream verbatim; only a
    // HMAC hex shape can ever be legitimate (entity-decoded markup in a
    // db:result is rejected, not forwarded).
    if (!dialback.isValidKeyHex(key)) {
        log.warn("dialback callback: invalid key shape from {s} ({d} bytes); answering type=invalid", .{ origin, key.len });
        answerDbResultInvalid(daemon, batch, session, target, origin);
        return;
    }

    log.info("initiating dialback callback to {s} for stream {s}", .{ origin, stream_id });

    // The submission is validated and the callback real: only now is it
    // progress worth renewing the inbound lifecycle deadline for.
    if (!daemon.touchInboundDeadline(batch, session)) return;

    // Store the dialback state on the inbound session
    session.inbound_dialback.receiveResult(origin, stream_id, key);

    // Get or create an outbound connection to the origin domain. A failed
    // predecessor is torn down through the stanza-answering path first.
    const conn = daemon.getOrCreateOutbound(batch, origin) catch {
        log.warn("dialback callback: failed to create outbound connection to {s}; answering type=invalid", .{origin});
        answerDbResultInvalid(daemon, batch, session, target, origin);
        return;
    };

    // A conn marked past the lifecycle cap in the pool's hands discards
    // every exchange at completion: a verify registered now would time
    // out for a verdict that can never arrive, so the exchange is refused
    // here exactly as a stanza delivery is.
    if (conn.queue_expired_inflight) {
        log.warn("dialback callback: conn to {s} is past the lifecycle cap; answering type=invalid", .{origin});
        answerDbResultInvalid(daemon, batch, session, target, origin);
        return;
    }

    // Register the callback keyed by (stream id, origin) with the slot
    // generation: each concurrent db:result for the same origin keeps its
    // own pending verify (S2).
    if (conn.addPendingVerify(session.id, daemon.inbound_gens[session.id], stream_id, origin, target, key) == null) {
        log.warn("dialback callback: pending-verify table full for {s}; answering type=invalid", .{origin});
        answerDbResultInvalid(daemon, batch, session, target, origin);
        return;
    }

    if (conn.canSendDbVerify()) {
        // Post-TLS auth phase already reached: send db:verify immediately
        if (!sendDbVerifyOnCallback(daemon, batch, conn)) {
            if (daemon.findOutboundSlot(conn)) |slot| daemon.closeOutbound(batch, slot);
        }
    } else if (conn.state == .connecting and conn.fd < 0 and conn.dns_key == 0 and conn.retry_ident == 0) {
        // New connection: initiate DNS + TCP connect. A conn in backoff
        // only registers the exchange: its deadline starts the retry.
        daemon.initiateOutbound(batch, conn, origin);
    }
    // else: connection is in progress; db:verify goes out at the post-TLS
    // features edge
}

/// Send db:verify stanzas for every registered callback that has not been
/// sent yet on this outbound connection. Returns false when the write or
/// fail-closed outbox fails: the caller tears the conn down, so every
/// exchange receives its terminal verdict instead of waiting for one that
/// can no longer arrive. Verifies registered before the post-TLS edge
/// stay unsent until that edge.
pub fn sendDbVerifyOnCallback(daemon: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) bool {
    for (&conn.db_pending, 0..) |*p, idx| {
        if (!p.in_use or p.verify_sent) continue;
        const key = p.key();
        const sid = p.streamId();
        if (key.len == 0 or sid.len == 0) {
            // An exchange without key or stream id can never produce a
            // db:verify; leaving it would spin the writable re-arm.
            log.warn("dialback callback: exchange without key or stream id; answering error", .{});
            handleDbVerifyResponse(daemon, batch, conn, idx, .error_timeout);
            continue;
        }

        var buf: [512]u8 = undefined;
        const verify_xml = dialback.buildDbVerify(
            &buf,
            if (p.target().len > 0) p.target() else daemon.local_domain,
            conn.remote_domain,
            sid,
            key,
        ) catch {
            // Unbuildable exchange: answered error and cleared like a
            // write failure. An unsent entry would stay forever and re-arm
            // the one-shot write on every edge.
            log.warn("dialback callback: db:verify for stream {s} cannot be built; answering error", .{sid});
            handleDbVerifyResponse(daemon, batch, conn, idx, .error_timeout);
            continue;
        };

        conn.queueWrite(verify_xml) catch {
            // Outbox fullness is fail-closed in lib/net, not transient
            // fixed-buffer pressure. The caller tears down the conn and
            // every exchange receives its terminal error verdict.
            log.warn("dialback callback: outbox full for stream {s}; failing the conn", .{sid});
            conn.fail("write-failed");
            return false;
        };
        p.verify_sent = true;
        log.info("dialback callback: sent db:verify to {s} for stream {s}", .{ conn.remote_domain, sid });
    }
    if (conn.hasPendingWrite()) {
        _ = conn.flushWrite() catch {
            log.warn("dialback callback: db:verify write to {s} failed; answering pending exchanges error", .{conn.remote_domain});
            for (0..conn.db_pending.len) |idx| {
                if (conn.db_pending[idx].in_use) handleDbVerifyResponse(daemon, batch, conn, idx, .error_timeout);
            }
            conn.fail("write-failed");
            return false;
        };
    }
    // Buffered bytes resume from the direction their retry needs. A
    // read-blocked TLS write is resumed by read dispatch instead.
    if ((conn.hasPendingWrite() or conn.hasUnsentVerify()) and conn.write_retry != .read) {
        if (daemon.findOutboundSlot(conn)) |slot| {
            batch.addWriteOnce(conn.fd, daemon.outboundUdata(slot)) catch {
                // Nothing is armed: the queued verifies would never go
                // out. Fail the exchanges instead of losing them.
                log.warn("dialback callback: cannot arm the writable edge for {s}; answering pending exchanges error", .{conn.remote_domain});
                for (0..conn.db_pending.len) |i| {
                    if (conn.db_pending[i].in_use) handleDbVerifyResponse(daemon, batch, conn, i, .error_timeout);
                }
                conn.fail("write-failed");
                return false;
            };
        }
    }
    return true;
}

/// Answer a db:result submission with type=invalid. A response that cannot
/// be built or queued fails the inbound session instead, so the submitter
/// is never left waiting for a verdict (C6).
pub fn answerDbResultInvalid(daemon: *S2sDaemon, batch: *ChangeList, session: *S2sSession, target: []const u8, origin: []const u8) void {
    var resp_buf: [512]u8 = undefined;
    const resp = dialback.buildDbResultResponse(&resp_buf, target, origin, false) catch {
        failDbResultAnswer(daemon, batch, session, session.id, origin);
        return;
    };
    session.queueWrite(resp) catch {
        failDbResultAnswer(daemon, batch, session, session.id, origin);
        return;
    };
    _ = session.flushWrite() catch {
        failDbResultAnswer(daemon, batch, session, session.id, origin);
        return;
    };
    if (session.hasPendingWrite() and
        !armInboundWriteRetry(daemon, batch, session.id, session, "db:result write arm")) return;
}

/// A db:result submission must always be answered: when the answer cannot
/// be built or queued, fail and close the submitting stream instead of
/// leaving the peer waiting for a verdict forever (C6).
fn failDbResultAnswer(daemon: *S2sDaemon, batch: *ChangeList, session: *S2sSession, slot: usize, origin: []const u8) void {
    log.warn("dialback callback: cannot answer the db:result verdict for {s}; failing inbound session {d}", .{ origin, slot });
    // Flush first to make room for the stream error when the queue was
    // what failed.
    _ = session.flushWrite() catch {};
    sendStreamError(session, .internal_server_error);
    _ = session.flushWrite() catch {};
    daemon.closeInbound(batch, slot);
}

/// Handle a db:verify verdict that matched a pending callback entry.
/// Answers db:result on the original inbound session, addressed to the
/// verified origin, and only while the slot still holds the session that
/// submitted the key (generation check) (S2).
pub fn handleDbVerifyResponse(daemon: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, idx: usize, verdict: DbVerdict) void {
    const pending = &conn.db_pending[idx];
    const inbound_slot = pending.inbound_slot;
    const gen = pending.inbound_gen;
    // Copy the origin and served target out before the entry is cleared.
    var origin_buf: [256]u8 = undefined;
    const origin_len = pending.origin_len;
    @memcpy(origin_buf[0..origin_len], pending.origin_buf[0..origin_len]);
    const origin = origin_buf[0..origin_len];
    var target_buf: [256]u8 = undefined;
    const target_len = pending.target_len;
    @memcpy(target_buf[0..target_len], pending.target_buf[0..target_len]);
    const target = target_buf[0..target_len];
    conn.clearPendingVerify(idx);

    const session = daemon.getInbound(inbound_slot) orelse {
        log.warn("dialback callback: inbound session {d} gone", .{inbound_slot});
        return;
    };
    if (daemon.inbound_gens[inbound_slot] != gen) {
        log.warn("dialback callback: inbound slot {d} was reused since the db:result; discarding verdict for {s}", .{ inbound_slot, origin });
        return;
    }

    // A verdict returned ahead of the session's timer event in the same
    // batch must not authenticate a peer whose lifecycle has already
    // ended: the cap check the expiry would run happens here instead.
    if (!session.stream.authenticated and session.deadline_ident != 0 and
        daemon.inboundLifecycleRemainingMs(batch, session) == null) return;

    // S2: bind the authenticated identity to the VERIFIED origin, not to
    // whatever the header claimed at stream open. The record happens BEFORE
    // the answer: a full domain set means the verdict cannot be honored and
    // the answer must be invalid, never a valid the session will not accept.
    var accepted = verdict == .valid;
    if (verdict == .valid and !session.addAuthenticatedDomain(origin)) accepted = false;

    // Send db:result response on the original inbound connection, from the
    // host the db:result named and to the verified origin (not the
    // header-claimed remote domain).
    var resp_buf: [512]u8 = undefined;
    const from_host = if (target.len > 0) target else daemon.local_domain;
    const resp = switch (verdict) {
        .valid, .invalid => dialback.buildDbResultResponse(&resp_buf, from_host, origin, accepted),
        .error_not_found => dialback.buildDbResultError(&resp_buf, from_host, origin, "remote-server-not-found"),
        .error_timeout => dialback.buildDbResultError(&resp_buf, from_host, origin, "remote-server-timeout"),
    } catch {
        failDbResultAnswer(daemon, batch, session, inbound_slot, origin);
        return;
    };

    session.queueWrite(resp) catch {
        failDbResultAnswer(daemon, batch, session, inbound_slot, origin);
        return;
    };
    _ = session.flushWrite() catch {
        failDbResultAnswer(daemon, batch, session, inbound_slot, origin);
        return;
    };
    if (session.hasPendingWrite() and
        !armInboundWriteRetry(daemon, batch, inbound_slot, session, "db:result verdict write arm")) return;

    if (accepted) {
        session.inbound_dialback.setValid();
        session.stream.setAuthenticated();
        daemon.clearInboundDeadline(batch, session);
        log.info("dialback callback: {s} verified, inbound session {d} authenticated", .{ origin, inbound_slot });
    } else {
        session.inbound_dialback.setInvalid();
        log.warn("dialback callback: {s} rejected ({s}) for inbound session {d}", .{ origin, @tagName(verdict), inbound_slot });
    }
}

test "S2sDaemon: a dialback callback that cannot open its conn answers the submission" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const alloc = failing.allocator();
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    const key = "abababababababababababababababababababababababababababababababab";
    in1.session.startDbResult("them.example", "us.example");
    @memcpy(in1.session.db_result_key_buf[0..key.len], key);
    in1.session.db_result_key_len = key.len;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // The next allocation is the pool's connection object: fail it.
    failing.fail_index = failing.alloc_index;
    initiateDialbackCallback(&daemon, &cl, in1.session);

    // The submission is answered invalid instead of waiting for a verdict
    // that no connection will ever produce.
    if (daemon.getInbound(1)) |s| _ = try s.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='invalid'") != null);
    try std.testing.expect(daemon.getInbound(1) != null);
}

test "S2sDaemon: a callback for a capped conn answers invalid instead of registering" {
    // The conn is marked past the pool lifecycle cap: its completion
    // discards every exchange, so a verify registered now would wait on a
    // verdict that can never arrive. The submission is refused exactly
    // like a stanza delivery to the same conn.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    conn.queue_expired_inflight = true;
    defer conn.queue_expired_inflight = false;

    const key = "abababababababababababababababababababababababababababababababab";
    in1.session.startDbResult("them.example", "us.example");
    @memcpy(in1.session.db_result_key_buf[0..key.len], key);
    in1.session.db_result_key_len = key.len;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    initiateDialbackCallback(&daemon, &cl, in1.session);

    if (daemon.getInbound(1)) |s| _ = try s.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='invalid'") != null);
    // Nothing registered: the pending table stays empty.
    try std.testing.expectEqual(@as(usize, 0), conn.pendingVerifyCount());
}

test "S2sDaemon: a full pending-verify table answers the submission invalid" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // The callback reuses the pooled conn to the origin: fill every
    // pending-verify slot with other exchanges first.
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var n: usize = 0;
    while (n < conn.db_pending.len) : (n += 1) {
        var sid_buf: [32]u8 = undefined;
        const sid = try std.fmt.bufPrint(&sid_buf, "filler-{d}", .{n});
        try std.testing.expect(conn.addPendingVerify(9, 0, sid, "other.example", "us.example", "aaaa") != null);
    }
    try std.testing.expect(conn.addPendingVerify(9, 0, "overflow", "other.example", "us.example", "aaaa") == null);

    const key = "abababababababababababababababababababababababababababababababab";
    in1.session.startDbResult("them.example", "us.example");
    @memcpy(in1.session.db_result_key_buf[0..key.len], key);
    in1.session.db_result_key_len = key.len;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    initiateDialbackCallback(&daemon, &cl, in1.session);

    // No exchange can be registered, so the submission is answered invalid
    // instead of waiting for a verdict that no slot can carry.
    if (daemon.getInbound(1)) |s| _ = try s.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='invalid'") != null);
    try std.testing.expect(daemon.getInbound(1) != null);
}

/// Two inbound sessions plus one pooled outbound conn carrying a pending
/// dialback exchange. The submission is on slot 1; slot 2 must stay silent.
pub fn makeVerifyRig(alloc: std.mem.Allocator, daemon: *S2sDaemon, origin: []const u8) !struct {
    submitter: *S2sSession,
    submitter_peer: posix.fd_t,
    other_peer: posix.fd_t,
    conn: *OutboundConnection,
} {
    const in1 = try makeTestInbound(alloc, daemon, 1);
    errdefer posix.close(in1.peer_fd);
    const in2 = try makeTestInbound(alloc, daemon, 2);
    errdefer posix.close(in2.peer_fd);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, origin);
    if (conn.addPendingVerify(1, daemon.inbound_gens[1], "sid-1", origin, daemon.local_domain, "aaaa") == null)
        return error.PendingVerifyNotRegistered;
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>x</body></message>");

    return .{
        .submitter = in1.session,
        .submitter_peer = in1.peer_fd,
        .other_peer = in2.peer_fd,
        .conn = conn,
    };
}

test "S2sDaemon: an exhausted outbound slot table answers the pending verify with a dialback error" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    // Every outbound slot is taken: the loopback connect succeeds but the
    // conn cannot be registered, so initiation fails after the connect.
    var taken: OutboundConnection = undefined;
    for (&daemon.outbound) |*slot| slot.* = &taken;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // A live listener keeps the connect in flight; a dead port can refuse
    // inside connect(2) and exhaust the list for the wrong reason.
    const live = try silentListener(false);
    defer posix.close(live.fd);
    daemon.deliverResolution(&cl, rig.conn, .resolved, try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1", .port = live.port }}));

    try expectInitiationFailure(&daemon, rig, "to='them.example'", "outbound-slots-exhausted", "remote-server-timeout");
    // The failed conn leaves the pool so the next delivery starts fresh.
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

/// Feed a db:result key submission through processInboundEvent the way the
/// reader loop would (element_start, text, element_end). Every event can
/// close and free the session, so each one reaches it and its reader
/// through the slot table (B5).
pub fn submitDbResult(daemon: *S2sDaemon, session: *S2sSession, cl: *ChangeList, from: []const u8, to: []const u8, key: []const u8) void {
    const slot = session.id;
    // These rigs exercise the dialback machinery as a post-TLS peer would:
    // the TLS-boundary gate refuses dialback elements that arrive before
    // STARTTLS, so the submission starts from the post-TLS auth state the
    // production flow reaches only through the upgrade. Rigs that already
    // placed the stream further along keep their state.
    if (session.stream.isPreTls()) session.stream.state = .features_auth;
    var attrs = [_]xml.Attribute{ testAttr("from", from), testAttr("to", to) };
    const elem = xml.Element{
        .name = "db:result",
        .prefix = "db",
        .local_name = "result",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = false,
    };
    const s1 = daemon.getInbound(slot) orelse return;
    processInboundEvent(daemon, s1, daemon.readers[slot].?, .{ .element_start = elem }, cl);
    const s2 = daemon.getInbound(slot) orelse return;
    processInboundEvent(daemon, s2, daemon.readers[slot].?, .{ .text = key }, cl);
    const s3 = daemon.getInbound(slot) orelse return;
    processInboundEvent(daemon, s3, daemon.readers[slot].?, .{ .element_end = "db:result" }, cl);
}

/// Feed a db:verify verdict through processOutboundEvent on a callback conn.
pub fn feedVerifyVerdict(daemon: *S2sDaemon, conn: *OutboundConnection, cl: *ChangeList, reader: *XmlReader, verdict: []const u8, id: []const u8, from: []const u8, to: []const u8) void {
    var attrs = [_]xml.Attribute{ testAttr("type", verdict), testAttr("id", id), testAttr("from", from), testAttr("to", to) };
    const elem = xml.Element{
        .name = "db:verify",
        .prefix = "db",
        .local_name = "verify",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = true,
    };
    processOutboundEvent(daemon, cl, 0, conn, reader, .{ .element_start = elem });
}

// --- DANE handshake rigs: real TLS over loopback ---------------------

/// An established callback connection over TLS: db:verify is written to
/// the returned peer instead of the network, so no DNS happens.
pub fn makeTestCallbackConn(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
    var link = try makeTestTlsLink(daemon, origin);
    link.conn.handleAuthSuccess(); // skip the protocol dance
    return link;
}

test "S2sDaemon: a db:result verdict for a verify that never went out authenticates nothing" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // A cleartext callback conn cannot send the verify (no TLS), so a
    // matching verdict must not stand in for one.
    const t = try makeTestCleartextConn(&daemon, "them.example");
    defer posix.close(t.peer_fd);
    daemon.outbound[0] = t.conn; // the failure tears it out of the slot

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "abababababababababababababababababababababababababababababababab";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expect(t.conn.hasUnsentVerify());
    try std.testing.expectEqual(@as(usize, 1), t.conn.pendingVerifyCount());
    try std.testing.expect(daemon.getInbound(1) != null);
    const sid = try alloc.dupe(u8, daemon.getInbound(1).?.getStreamId());
    defer alloc.free(sid);

    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    var attrs = [_]xml.Attribute{ testAttr("type", "valid"), testAttr("id", sid), testAttr("from", "them.example"), testAttr("to", "us.example") };
    const elem = xml.Element{
        .name = "db:result",
        .prefix = "db",
        .local_name = "result",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = true,
    };
    processOutboundEvent(&daemon, &cl, 0, t.conn, &reader, .{ .element_start = elem });

    // The unsent exchange is answered with a dialback error and the
    // stream fails; the inbound session never becomes authenticated.
    try std.testing.expect(daemon.outbound[0] == null);
    const session = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    try std.testing.expect(!session.isAuthenticatedDomain("them.example"));
    _ = try session.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "remote-server-timeout") != null);
}

test "S2sDaemon: a dialback key is never sent before TLS" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // A peer that advertises auth features before STARTTLS must not make
    // us put the dialback key on a cleartext link.
    const t = try makeTestCleartextConn(&daemon, "them.example");
    defer posix.close(t.peer_fd);
    t.conn.state = .stream_open;
    t.conn.stream.state = .features_auth;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedFeaturesEnd(&daemon, &cl, t.conn, &reader);

    try std.testing.expect(t.conn.isFailed());
    try std.testing.expectEqualStrings("dialback-key-before-tls", t.conn.error_msg);
    try std.testing.expect(!t.conn.db_assertion_pending);
    var wire: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(t.peer_fd, &wire));
}

test "S2sDaemon: a cleartext db:result verdict cannot answer our dialback key" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const t = try makeTestCleartextConn(&daemon, "them.example");
    defer posix.close(t.peer_fd);
    t.conn.db_assertion_pending = true; // key marked sent, but no TLS

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedDbResultVerdict(&daemon, t.conn, &cl, &reader, "valid", "them.example", "us.example");

    try std.testing.expect(!t.conn.isEstablished());
    try std.testing.expect(!t.conn.stream.authenticated);
    try std.testing.expect(t.conn.isFailed());
    try std.testing.expectEqualStrings("unmatched-db-result", t.conn.error_msg);
}

test "S2sDaemon: a db:result without a type fails the stream" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var ob = try makeTestOutboundConn(&daemon, "them.example");
    defer ob.deinit();
    // Mark the key outstanding: an untyped verdict must still not answer it.
    ob.conn.db_assertion_pending = true;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    var attrs = [_]xml.Attribute{ testAttr("from", "them.example"), testAttr("to", "us.example") };
    const elem = xml.Element{
        .name = "db:result",
        .prefix = "db",
        .local_name = "result",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = true,
    };
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_start = elem });

    try std.testing.expect(ob.conn.isFailed());
    try std.testing.expectEqualStrings("unexpected-db-result", ob.conn.error_msg);
    try std.testing.expect(!ob.conn.isEstablished());
    try std.testing.expect(!ob.conn.stream.authenticated);
}

test "S2sDaemon: stanzas are never flushed on a cleartext outbound conn" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const t = try makeTestCleartextConn(&daemon, "them.example");
    defer posix.close(t.peer_fd);
    t.conn.handleAuthSuccess(); // established state without a TLS layer

    try t.conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>secret</body></message>");

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    _ = daemon.flushOutboundStanzas(&cl, t.conn);

    try std.testing.expectEqual(@as(usize, 1), t.conn.pendingCount());
    var wire: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(t.peer_fd, &wire));
}

test "S2sDaemon: dialback verdicts correlate by stream id and origin" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    const in2 = try makeTestInbound(alloc, &daemon, 2);
    defer posix.close(in2.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    const key1 = "1111111111111111111111111111111111111111111111111111111111111111";
    const key2 = "2222222222222222222222222222222222222222222222222222222222222222";
    // Two sessions claim the same origin; the second submission must not
    // overwrite the first one's callback state.
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key1);
    submitDbResult(&daemon, in2.session, &cl, "them.example", "us.example", key2);
    try std.testing.expectEqual(@as(usize, 2), cb.conn.pendingVerifyCount());

    // One db:verify per pending entry, each naming its own stream id.
    var vbuf: [2048]u8 = undefined;
    const verifies = vbuf[0..drainTlsPeer(&cb.peer, &vbuf)];
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, verifies, "<db:verify"));
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(daemon.getInbound(2) != null);
    try std.testing.expect(std.mem.indexOf(u8, verifies, daemon.getInbound(1).?.getStreamId()) != null);
    try std.testing.expect(std.mem.indexOf(u8, verifies, daemon.getInbound(2).?.getStreamId()) != null);

    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    // A verdict naming no pending entry authenticates nobody. The verdict
    // handling may close and free a session: everything after it reaches
    // the sessions through the slot table, never the rig pointers (B5).
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", "no-such-stream", "them.example", "us.example");
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(daemon.getInbound(2) != null);
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
    try std.testing.expect(!daemon.getInbound(2).?.isAuthenticatedDomain("them.example"));

    // Right id, wrong from=: still no match.
    try std.testing.expect(daemon.getInbound(2) != null);
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(2).?.getStreamId(), "other.example", "us.example");
    try std.testing.expect(daemon.getInbound(2) != null);
    try std.testing.expect(!daemon.getInbound(2).?.isAuthenticatedDomain("them.example"));

    // Right id/from/to for session 2: only session 2 authenticates.
    try std.testing.expect(daemon.getInbound(2) != null);
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(2).?.getStreamId(), "them.example", "us.example");
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(daemon.getInbound(2) != null);
    try std.testing.expect(daemon.getInbound(2).?.isAuthenticatedDomain("them.example"));
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));

    // The db:result answer goes to session 2, addressed to the verified
    // origin; session 1's socket stays silent. The rig has no kqueue, so
    // flush the queued write like handleInboundWritable would.
    try std.testing.expect(daemon.getInbound(2) != null);
    _ = try daemon.getInbound(2).?.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in2.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "to='them.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='valid'") != null);
    try std.testing.expectEqual(@as(usize, 0), drainPeer(in1.peer_fd, &rbuf));

    // Session 1's entry survived the other verdict and still resolves.
    try std.testing.expect(daemon.getInbound(1) != null);
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "invalid", daemon.getInbound(1).?.getStreamId(), "them.example", "us.example");
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
    try std.testing.expect(daemon.getInbound(1).?.inbound_dialback.isFailed());
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());
}

test "S2sDaemon: authentication disarms the inbound lifecycle deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));
    try std.testing.expect(in1.session.deadline_ident != 0);

    const key = "1111111111111111111111111111111111111111111111111111111111111111";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expectEqual(@as(usize, 1), cb.conn.pendingVerifyCount());
    // Pre-authentication progress re-armed the deadline; it is still armed.
    try std.testing.expect(in1.session.deadline_ident != 0);

    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    try std.testing.expect(daemon.getInbound(1) != null);
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(1).?.getStreamId(), "them.example", "us.example");
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
    try std.testing.expectEqual(@as(usize, 0), daemon.getInbound(1).?.deadline_ident);
}

test "S2sDaemon: dialback verdict for a reused inbound slot is discarded" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    const key = "3333333333333333333333333333333333333333333333333333333333333333";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expect(daemon.getInbound(1) != null);
    const old_sid = try alloc.dupe(u8, daemon.getInbound(1).?.getStreamId());
    defer alloc.free(old_sid);

    // The submitter disconnects; its slot is reused by a different peer.
    daemon.closeInbound(&cl, 1);
    posix.close(in1.peer_fd);
    const in2 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in2.peer_fd);

    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    // The stale verdict must not land on the new occupant of slot 1.
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", old_sid, "them.example", "us.example");
    // The stale verdict may close the new occupant: reach it through the
    // slot table.
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
    try std.testing.expect(!daemon.getInbound(1).?.isEstablished());
    var rbuf: [512]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(in2.peer_fd, &rbuf));
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());
}

test "S2sDaemon: inbound close releases its pending dialback entries" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    daemon.outbound[0] = cb.conn;

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    const key = "7777777777777777777777777777777777777777777777777777777777777777";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expectEqual(@as(usize, 1), cb.conn.pendingVerifyCount());

    // The submitter goes away before any verdict arrives: its entries must
    // not occupy one of the callback's 8 pending slots until the callback
    // itself tears down. The established callback conn is unaffected.
    daemon.closeInbound(&cl, 1);
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());
    try std.testing.expect(cb.conn.isEstablished());

    // A verdict arriving later matches nothing and is discarded.
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", "dead-sid", "them.example", "us.example");
    try std.testing.expect(cb.conn.isEstablished());
}

test "S2sDaemon: inbound close releases pending verifies on unslotted pool conns" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // The callback conn lives only in the pool map, the way a conn with
    // async DNS still pending does: it holds no outbound slot. The close
    // must still find its pending entries.
    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    try std.testing.expect(daemon.pool.connections.get("them.example") == cb.conn);
    try std.testing.expect(daemon.findOutboundSlot(cb.conn) == null);

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    const key = "8888888888888888888888888888888888888888888888888888888888888888";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expectEqual(@as(usize, 1), cb.conn.pendingVerifyCount());

    daemon.closeInbound(&cl, 1);
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());
    try std.testing.expect(cb.conn.isEstablished());
}

test "S2sDaemon: a verdict past the lifecycle cap closes instead of authenticating" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));
    try std.testing.expect(in1.session.deadline_ident != 0);

    const key = "9999999999999999999999999999999999999999999999999999999999999999";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expectEqual(@as(usize, 1), cb.conn.pendingVerifyCount());

    // The verdict is returned in the batch ahead of the session's timer
    // event, but the lifecycle cap has already passed: authenticating
    // here would clear the timer the expiry never gets to deliver.
    in1.session.deadline_started_ms = daemon.now_ms() - 121_000;

    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(1).?.getStreamId(), "them.example", "us.example");
    try std.testing.expect(daemon.getInbound(1) == null);
}

/// Feed a typed db:result verdict through processOutboundEvent: the answer
/// either to our own dialback key (from/to echo) or, with an id, to our
/// db:verify.
fn feedDbResultVerdict(daemon: *S2sDaemon, conn: *OutboundConnection, cl: *ChangeList, reader: *XmlReader, verdict: []const u8, from: []const u8, to: []const u8) void {
    var attrs = [_]xml.Attribute{ testAttr("type", verdict), testAttr("from", from), testAttr("to", to) };
    const elem = xml.Element{
        .name = "db:result",
        .prefix = "db",
        .local_name = "result",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = true,
    };
    processOutboundEvent(daemon, cl, 0, conn, reader, .{ .element_start = elem });
}

test "S2sDaemon: a typed db:result verdict with no dialback key sent authenticates nothing" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var ob = try makeTestOutboundConn(&daemon, "them.example");
    defer ob.deinit();

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    // This connection never asserted a dialback key: no verdict, echoed
    // from/to or bare, may stand in for one.
    feedDbResultVerdict(&daemon, ob.conn, &cl, &reader, "valid", "them.example", "us.example");
    try std.testing.expect(!ob.conn.isEstablished());
    feedDbResultVerdict(&daemon, ob.conn, &cl, &reader, "valid", "", "");
    try std.testing.expect(!ob.conn.isEstablished());
    try std.testing.expect(!ob.conn.stream.authenticated);
    try std.testing.expect(!ob.conn.db_assertion_pending);
}

test "S2sDaemon: a typed db:result verdict answers the dialback key this connection sent" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var ob = try makeTestOutboundConn(&daemon, "them.example");
    defer ob.deinit();

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    // Post-TLS stream restart: the features reply picks dialback (no DANE)
    // and sends our key over this connection.
    ob.conn.stream.state = .awaiting_stream_open_tls;
    ob.conn.handleRemoteStreamOpen("them.example", "streamid-77");
    feedFeaturesEnd(&daemon, &cl, ob.conn, &reader);
    try std.testing.expect(ob.conn.db_assertion_pending);

    var kbuf: [1024]u8 = undefined;
    const key_xml = kbuf[0..drainTlsPeer(&ob.peer, &kbuf)];
    try std.testing.expect(std.mem.indexOf(u8, key_xml, "<db:result") != null);
    try std.testing.expect(std.mem.indexOf(u8, key_xml, "from='us.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, key_xml, "to='them.example'") != null);

    // The verdict answering that key authenticates the connection and
    // completes the exchange.
    feedDbResultVerdict(&daemon, ob.conn, &cl, &reader, "valid", "them.example", "us.example");
    try std.testing.expect(ob.conn.isEstablished());
    try std.testing.expect(!ob.conn.db_assertion_pending);

    // The completed exchange stays complete: a replayed verdict is not a
    // second exchange to answer.
    feedDbResultVerdict(&daemon, ob.conn, &cl, &reader, "valid", "them.example", "us.example");
    try std.testing.expect(!ob.conn.db_assertion_pending);
}

test "S2sDaemon: a db:verify error verdict answers the submission remote-server-not-found" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    daemon.outbound[0] = cb.conn;

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "6666666666666666666666666666666666666666666666666666666666666666";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expect(daemon.getInbound(1) != null);
    const sid = try alloc.dupe(u8, daemon.getInbound(1).?.getStreamId());
    defer alloc.free(sid);

    var wire: [2048]u8 = undefined;
    const sent = wire[0..drainTlsPeer(&cb.peer, &wire)];
    try std.testing.expect(std.mem.indexOf(u8, sent, "<db:verify") != null);

    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "error", sid, "them.example", "us.example");

    // XEP-0220 2.5: a Step-3 error is non-fatal — the conn, the stream and
    // the inbound session all stay up; the submission is answered with a
    // remote-server-not-found dialback error.
    try std.testing.expect(daemon.outbound[0] == cb.conn);
    try std.testing.expect(!cb.conn.isFailed());
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());

    _ = try daemon.getInbound(1).?.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "remote-server-not-found") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "to='them.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "from='us.example'") != null);
}

test "S2sDaemon: a db:result error verdict on our key bounces only that pair" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var ob = try makeTestOutboundConn(&daemon, "them.example");
    defer ob.deinit();
    daemon.outbound[0] = ob.conn;
    makeBufferOnlyClient(&daemon, alloc);

    // Drive the dialback assertion: post-TLS features pick dialback and
    // our key goes out on this conn.
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    ob.conn.stream.state = .awaiting_stream_open_tls;
    ob.conn.handleRemoteStreamOpen("them.example", "streamid-88");
    feedFeaturesEnd(&daemon, &cl, ob.conn, &reader);
    try std.testing.expect(ob.conn.db_assertion_pending);
    try ob.conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>x</body></message>");

    // An inbound session's pending verify multiplexes on the same conn:
    // the other domain pair that must survive the error verdict.
    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    const pv = ob.conn.addPendingVerify(1, daemon.inbound_gens[1], "sid-1", "peer.example", "us.example", "aaaa") orelse return error.TestUnexpectedResult;
    ob.conn.db_pending[pv].verify_sent = true;

    var kbuf: [1024]u8 = undefined;
    _ = kbuf[0..drainTlsPeer(&ob.peer, &kbuf)];

    feedDbResultVerdict(&daemon, ob.conn, &cl, &reader, "error", "them.example", "us.example");

    // XEP-0220 2.5: non-fatal. The pair is dead and its queue bounced, but
    // the conn stays up for the surviving exchange.
    try std.testing.expect(daemon.outbound[0] == ob.conn);
    try std.testing.expect(ob.conn.db_assertion_errored);
    try std.testing.expect(!ob.conn.db_assertion_pending);
    try std.testing.expectEqual(@as(usize, 0), ob.conn.pendingCount());
    try std.testing.expect(ob.conn.hasPendingVerify());

    const client = &daemon.ipc.clients[0];
    const first_len = client.unsentBytes().len;
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("remote-server-timeout", notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("a@us.example", notice.s2s_delivery_failed.from_jid);
    try std.testing.expectEqualStrings("b@them.example", notice.s2s_delivery_failed.to_jid);

    // New stanzas for the dead pair bounce at once, never queue.
    daemon.handleDelivery(&cl, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>y</body></message>");
    const frame2 = (try protocol.parseFrame(client.unsentBytes()[first_len..])) orelse return error.NoDeliveryFailedNotice;
    const notice2 = try protocol.decode(frame2.payload);
    try std.testing.expectEqualStrings("remote-server-timeout", notice2.s2s_delivery_failed.error_type);
    try std.testing.expectEqual(@as(usize, 0), ob.conn.pendingCount());

    // The surviving exchange still resolves; draining it closes the conn.
    feedVerifyVerdict(&daemon, ob.conn, &cl, &reader, "valid", "sid-1", "peer.example", "us.example");
    try std.testing.expect(daemon.outbound[0] == null);
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(daemon.getInbound(1).?.isAuthenticatedDomain("peer.example"));
}

test "S2sDaemon: a db:result error verdict with nothing left closes the conn" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var ob = try makeTestOutboundConn(&daemon, "them.example");
    defer ob.deinit();
    daemon.outbound[0] = ob.conn;
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    ob.conn.db_assertion_pending = true;
    try ob.conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>x</body></message>");

    feedDbResultVerdict(&daemon, ob.conn, &cl, &reader, "error", "them.example", "us.example");

    // No surviving exchange: the stream closes after the queue bounces.
    try std.testing.expect(daemon.outbound[0] == null);
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
    const client = &daemon.ipc.clients[0];
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("remote-server-timeout", notice.s2s_delivery_failed.error_type);
}

test "S2sDaemon: a dialback error verdict's condition is captured" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var ob = try makeTestOutboundConn(&daemon, "them.example");
    defer ob.deinit();
    daemon.outbound[0] = ob.conn;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    ob.conn.db_assertion_pending = true;
    // Keep the conn alive past the verdict: a pending exchange holds it.
    try std.testing.expect(ob.conn.addPendingVerify(1, daemon.inbound_gens[1], "sid-1", "peer.example", "us.example", "aaaa") != null);

    // Feed a non-self-closing db:result type='error' with an <error/> child.
    var attrs = [_]xml.Attribute{ testAttr("type", "error"), testAttr("from", "them.example"), testAttr("to", "us.example") };
    const result_elem = xml.Element{
        .name = "db:result",
        .prefix = "db",
        .local_name = "result",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = false,
    };
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_start = result_elem });
    try std.testing.expectEqual(@as(u8, 1), ob.conn.db_error_depth);

    var no_attrs = [_]xml.Attribute{};
    const err_elem = xml.Element{
        .name = "error",
        .prefix = "",
        .local_name = "error",
        .namespace_uri = "jabber:server",
        .attributes = &no_attrs,
        .self_closing = false,
    };
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_start = err_elem });
    try std.testing.expectEqual(@as(u8, 2), ob.conn.db_error_depth);

    const cond_elem = xml.Element{
        .name = "item-not-found",
        .prefix = "",
        .local_name = "item-not-found",
        .namespace_uri = "urn:ietf:params:xml:ns:xmpp-stanzas",
        .attributes = &no_attrs,
        .self_closing = true,
    };
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_start = cond_elem });
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_end = "item-not-found" });
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_end = "error" });
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_end = "db:result" });

    try std.testing.expectEqualStrings("item-not-found", ob.conn.dbErrorCond());
    try std.testing.expectEqual(@as(u8, 0), ob.conn.db_error_depth);
    try std.testing.expect(daemon.outbound[0] == ob.conn);
    try std.testing.expect(ob.conn.db_assertion_errored);
}

test "S2sDaemon: an unmatched db:result error verdict is dropped, not fatal" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var ob = try makeTestOutboundConn(&daemon, "them.example");
    defer ob.deinit();
    daemon.outbound[0] = ob.conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var reader = XmlReader.init(alloc);
    defer reader.deinit();

    // No assertion pending, no exchange: an error verdict still must not
    // fail the stream (XEP-0220 2.5).
    feedDbResultVerdict(&daemon, ob.conn, &cl, &reader, "error", "them.example", "us.example");
    try std.testing.expect(daemon.outbound[0] == ob.conn);
    try std.testing.expect(!ob.conn.isFailed());
}

test "S2sDaemon: a failed db:verify write answers the exchange with a dialback error" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // The callback connection is dead before its db:verify can go out: the
    // write fails, and the exchange is answered instead of leaving the
    // submitting stream to wait for a verdict that can never arrive.
    posix.close(cb.conn.fd);
    cb.conn.fd = -1;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "4444444444444444444444444444444444444444444444444444444444444444";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);

    try std.testing.expect(cb.conn.isFailed());
    try std.testing.expectEqualStrings("write-failed", cb.conn.error_msg);
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());
    // The failed exchange may close and free the submitting stream: reach
    // it through the slot table, never the rig pointer (B5).
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));

    // The submitting stream is told verification errored.
    _ = try daemon.getInbound(1).?.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "remote-server-timeout") != null);
}

test "S2sDaemon: a failed db:verify write tears the outbound conn out of its slot" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    daemon.outbound[0] = cb.conn;

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    posix.close(cb.conn.fd);
    cb.conn.fd = -1;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "abababababababababababababababababababababababababababababababab";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);

    // The conn failed AND left its slot: a stale pointer there would be
    // freed by the next getOrCreate and read again by the next dispatch.
    try std.testing.expect(daemon.outbound[0] == null);

    const session = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    _ = try session.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "remote-server-timeout") != null);
}

test "S2sDaemon: a full changelist fails the pending exchanges instead of losing them" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    daemon.outbound[0] = cb.conn;

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // Leave ordinary outbox bytes undrained with a tiny kernel send buffer.
    // The verify itself fits the bounded outbox; the writable edge is needed
    // for transport backpressure rather than for byte-cap admission.
    const sndbuf: c_int = 2048;
    try posix.setsockopt(cb.conn.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var filler: [8192]u8 = undefined;
    @memset(&filler, 'x');
    try cb.conn.queueWrite(&filler);

    // Fill the changelist too: the writable edge cannot be armed, and the
    // exchange must fail loudly instead of waiting for an edge that never
    // gets staged.
    var scratch: [2]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.addRead(9001, 0);
    try cl.addRead(9002, 0);

    const key = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);

    // The exchange is answered and the conn leaves its slot.
    try std.testing.expect(daemon.outbound[0] == null);
    const session = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    _ = try session.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "remote-server-timeout") != null);
    try std.testing.expect(!session.isAuthenticatedDomain("them.example"));
}

test "S2sDaemon: outbox-full db:verify closes the conn and answers the submission" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    daemon.outbound[0] = cb.conn;

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // Fill the bounded outbox. Unlike the retired fixed buffer, this is a
    // fail-closed condition: a verify must not wait for capacity that the
    // transport owner has already declared terminal.
    var filler: [8192]u8 = undefined;
    @memset(&filler, 'x');
    while (true) cb.conn.queueWrite(&filler) catch break;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "5555555555555555555555555555555555555555555555555555555555555555";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);

    try std.testing.expect(daemon.outbound[0] == null);
    const session = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    _ = try session.flushWrite();
    var rbuf: [2048]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "remote-server-timeout") != null);
}

test "S2sDaemon: a db:verify registered while connecting stays off the wire until the post-TLS features" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // Callback conn with no protocol state yet: connecting, no TLS, no
    // stream, no features.
    const fds = try makeS2sTestTcpPair();
    defer posix.close(fds[1]);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    conn.fd = fds[0]; // owned by the conn now; pool.deinit closes it
    daemon.outbound[0] = conn;
    try std.testing.expectEqual(connector_mod.OutboundState.connecting, conn.state);

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "7777777777777777777777777777777777777777777777777777777777777777";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);
    try std.testing.expect(conn.hasUnsentVerify());
    try std.testing.expectEqual(@as(usize, 1), conn.pendingVerifyCount());

    var wire: [32768]u8 = undefined;
    var total: usize = 0;

    // Registered while connecting: nothing may be written yet. The key
    // would travel in cleartext.
    total += drainPeer(fds[1], wire[total..]);

    // TCP completes and the stream opens in the clear. The writable edge
    // here must not carry the verify either.
    conn.tcpConnected();
    handleOutboundWritable(&daemon, &cl, 0);
    total += drainPeer(fds[1], wire[total..]);
    try std.testing.expectEqual(@as(usize, 0), total);
    try std.testing.expect(conn.hasUnsentVerify());

    // Pre-TLS features: still no verify. STARTTLS is offered instead, so
    // the exchange is not stalled waiting for an edge that never comes.
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    total += drainPeer(fds[1], wire[total..]);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..total], "<starttls") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..total], "<db:verify") == null);
    try std.testing.expect(conn.hasUnsentVerify());

    // The STARTTLS handshake completes; the post-TLS stream restart reaches
    // the auth phase and the features edge sends the verify.
    var peer = try attachTestTls(&daemon, conn, fds[1]);
    defer {
        peer.shutdown();
        peer.deinit();
    }
    conn.tlsHandshakeComplete();
    conn.setDaneResult(.no_records);
    conn.handleRemoteStreamOpen("them.example", "remote-sid-1");
    try std.testing.expectEqual(connector_mod.OutboundState.authenticating, conn.state);
    feedFeaturesEnd(&daemon, &cl, conn, &reader);
    total += drainTlsPeer(&peer, wire[total..]);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..total], "<db:verify") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..total], key) != null);
    try std.testing.expect(!conn.hasUnsentVerify());
}

test "S2sDaemon: a callback conn torn down with pending exchanges answers them with a dialback error" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    daemon.outbound[0] = cb.conn;

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "8888888888888888888888888888888888888888888888888888888888888888";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);

    var wire: [4096]u8 = undefined;
    const sent = wire[0..drainTlsPeer(&cb.peer, &wire)];
    try std.testing.expect(std.mem.indexOf(u8, sent, "<db:verify") != null);
    try std.testing.expectEqual(@as(usize, 1), cb.conn.pendingVerifyCount());

    // The peer goes away while the verdict is still in flight: the conn is
    // torn down and the exchange must be answered, not left waiting. The
    // FIN reaches conn.fd asynchronously, and a stray post-handshake TLS
    // record can precede it: production's kqueue refires while the socket
    // stays readable, so drive one handler per event until the slot clears.
    posix.close(cb.peer_fd);
    cb.peer_fd = -1;
    var drives: usize = 0;
    while (daemon.outbound[0] != null and drives < 8) : (drives += 1) {
        try std.testing.expect(try waitFdReadable(cb.conn.fd, 5000));
        handleOutboundReadable(&daemon, &cl, 0);
    }
    try std.testing.expect(daemon.outbound[0] == null);

    const session = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    _ = try session.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "remote-server-timeout") != null);
    try std.testing.expect(!session.isAuthenticatedDomain("them.example"));
}

test "S2sDaemon: an exchange whose db:verify and error answer cannot be built fails the stream" {
    // A long served host and a long origin overflow the fixed db:verify
    // buffer: the exchange can never be sent, and must die immediately
    // instead of spinning the writable re-arm forever. Its dialback error
    // answer overflows the response buffer too, so the stream fails.
    var host_buf: [225]u8 = undefined;
    @memset(host_buf[0..220], 'a');
    @memcpy(host_buf[220..], ".test");
    const long_host = host_buf[0..];
    var origin_buf: [185]u8 = undefined;
    @memset(origin_buf[0..180], 'b');
    @memcpy(origin_buf[180..], ".test");
    const long_origin = origin_buf[0..];

    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, long_host);
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, long_origin);
    defer cb.deinit();
    daemon.outbound[0] = cb.conn;

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "9999999999999999999999999999999999999999999999999999999999999999";
    submitDbResult(&daemon, in1.session, &cl, long_origin, long_host, key);

    // The entry is cleared and the session failed: nothing waits and
    // nothing re-arms.
    try std.testing.expect(!cb.conn.hasUnsentVerify());
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());
    try std.testing.expect(daemon.getInbound(1) == null);
}

test "S2sDaemon: a db:result verdict whose answer cannot be built fails the inbound stream" {
    // Origin and target at the buffer limit overflow the fixed db:result
    // response buffer too: the verdict can never be answered, and the peer
    // must not be left waiting for it forever (C6).
    var host_buf: [256]u8 = undefined;
    @memset(host_buf[0..251], 'a');
    @memcpy(host_buf[251..], ".test");
    const long_host = host_buf[0..];
    var origin_buf: [256]u8 = undefined;
    @memset(origin_buf[0..251], 'b');
    @memcpy(origin_buf[251..], ".test");
    const long_origin = origin_buf[0..];

    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, long_host);
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, long_origin);
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "9999999999999999999999999999999999999999999999999999999999999999";
    submitDbResult(&daemon, in1.session, &cl, long_origin, long_host, key);

    // The submitting stream is failed and closed instead of stalling.
    try std.testing.expect(daemon.getInbound(1) == null);
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "internal-server-error") != null);
}

test "S2sDaemon: an invalid-key rejection whose answer cannot be built fails the submitting stream" {
    // The same failure class at the invalid-key path: a huge origin and
    // target overflow the rejection's answer buffer too, and the peer
    // must not be left waiting for it forever (C6).
    var host_buf: [256]u8 = undefined;
    @memset(host_buf[0..251], 'a');
    @memcpy(host_buf[251..], ".test");
    const long_host = host_buf[0..];
    var origin_buf: [256]u8 = undefined;
    @memset(origin_buf[0..251], 'b');
    @memcpy(origin_buf[251..], ".test");
    const long_origin = origin_buf[0..];

    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, long_host);
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // Not 64 lowercase hex: the submission is rejected before any
    // callback exists.
    submitDbResult(&daemon, in1.session, &cl, long_origin, long_host, "zz");

    try std.testing.expect(daemon.getInbound(1) == null);
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "internal-server-error") != null);
}

test "S2sDaemon: a db:result verdict whose answer cannot be queued fails the inbound stream" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "8888888888888888888888888888888888888888888888888888888888888888";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);

    // Fill the inbound outbox to its byte cap: the verdict answer fails closed.
    try std.testing.expect(daemon.getInbound(1) != null);
    try fillInboundOutboxForTest(alloc, daemon.getInbound(1).?);

    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(1).?.getStreamId(), "them.example", "us.example");

    // The submitting stream is failed and closed instead of stalling.
    try std.testing.expect(daemon.getInbound(1) == null);
}
