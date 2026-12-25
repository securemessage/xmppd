//! # Inbound lane: federation session event handlers
//!
//! Readable and writable dispatch for accepted inbound sessions: stream
//! negotiation, STARTTLS and SASL, inbound DANE verification, stanza
//! validation and raw forwarding to core over IPC, plus the stream-error
//! and retry machinery those paths share.

const std = @import("std");
const posix = std.posix;
const ipc_server_mod = @import("ipc_server");
const protocol = @import("ipc_protocol");
const event_loop_mod = @import("event_loop");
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
const session_mod = @import("session.zig");
const S2sSession = session_mod.S2sSession;
const stream_mod = @import("stream.zig");
const S2sStreamAction = stream_mod.S2sStreamAction;
const StreamError = stream_mod.StreamError;
const dialback = @import("dialback.zig");
const xmpp = @import("xmpp");
const tc = @cImport({
    @cInclude("openssl/ssl.h");
});

const log = std.log.scoped(.@"xmppd-s2s");

const daemon_mod = @import("daemon.zig");
const answerDbResultInvalid = @import("dialback_verify.zig").answerDbResultInvalid;
const feedVerifyVerdict = @import("dialback_verify.zig").feedVerifyVerdict;
const initiateDialbackCallback = @import("dialback_verify.zig").initiateDialbackCallback;
const makeTestCallbackConn = @import("dialback_verify.zig").makeTestCallbackConn;
const submitDbResult = @import("dialback_verify.zig").submitDbResult;
const OutboundDaneArm = @import("outbound.zig").OutboundDaneArm;
const adoptTestTarget = @import("outbound.zig").adoptTestTarget;
const armOutboundDane = @import("outbound.zig").armOutboundDane;
const runTestDaneHandshake = @import("outbound.zig").runTestDaneHandshake;
const completeTestTlsHandshake = @import("testrig.zig").completeTestTlsHandshake;
const drainTlsPeer = @import("testrig.zig").drainTlsPeer;
const ensureTestTlsContexts = @import("testrig.zig").ensureTestTlsContexts;
const initTestPeerCtx = @import("testrig.zig").initTestPeerCtx;
const initTestTlsContextsFrom = @import("testrig.zig").initTestTlsContextsFrom;
const installTrustFileCtx = @import("testrig.zig").installTrustFileCtx;
const makeS2sTestTcpPair = @import("testrig.zig").makeS2sTestTcpPair;
const moveRawTlsFlight = @import("testrig.zig").moveRawTlsFlight;
const nsFixtureSocket = @import("testrig.zig").nsFixtureSocket;
const testAttr = @import("testrig.zig").testAttr;
const testStreamOpenElem = @import("testrig.zig").testStreamOpenElem;
const waitFdEvent = @import("testrig.zig").waitFdEvent;
const IPC_CLIENT_UDATA_BASE = daemon_mod.IPC_CLIENT_UDATA_BASE;
const PoisonOnFreeAllocator = daemon_mod.PoisonOnFreeAllocator;
const S2sDaemon = daemon_mod.S2sDaemon;
const convertTlsaRecords = daemon_mod.convertTlsaRecords;

pub fn handleInboundReadable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
    const session = daemon.getInbound(slot) orelse return;

    // A read that needs writable progress belongs to the writable pass, which
    // clears the state and re-drives this function. Retrying it here would run
    // the receive driver on the wrong readiness direction and stage another
    // writable arm; the gate reads live state, so it also holds for a readable
    // event already in this batch, before or after the writable one.
    if (session.read_retry == .write) return;

    // If TLS handshake is in progress, drive it instead of parsing XML
    if (session.isTlsHandshaking()) {
        continueTlsHandshake(daemon, batch, slot, session);
        return;
    }

    // An inbound DANE lookup in flight defers all stream work: the peer
    // cannot lawfully send anything before our features go out, and the
    // completion re-enters this function to drain (X2b).
    if (session.dane_lookup_pending) return;

    const reader = daemon.readers[slot] orelse return;

    // Bytes left buffered by a mid-read DANE defer drain before any new
    // socket data (X2b): the lookup's completion re-enters here and a
    // WouldBlock recv must not strand them. The bounded post-SASL receive
    // budget drains bytes SSL_write may have consumed internally with the
    // success write; exhausting it returns the session to kqueue instead
    // of recursively chasing an absent restart.
    var recv_attempts: u8 = 0;
    var post_auth_recv_limit: ?u8 = null;
    while (true) {
        // T250: plaintext bytes on the wire while a <proceed/> is parked
        // behind a partial flush are a protocol error, parsed or not.
        if (session.tls_upgrade_pending and session.readableSlice().len > 0) {
            log.warn("inbound S2S id={d}: {d} plaintext bytes while TLS upgrade pending: stream policy-violation", .{ slot, session.readableSlice().len });
            sendStreamError(session, .policy_violation);
            _ = session.flushWrite() catch {};
            daemon.closeInbound(batch, slot);
            return;
        }

        // Parse XML from the read buffer and drive the S2S stream FSM
        const data = session.readableSlice();
        var pos: usize = 0;
        var want_recv = data.len == 0;

        while (!want_recv) {
            // The item cap follows the stream's authentication state, checked
            // before each item so a stanza that arrives in the same read as the
            // auth that permits it is still accepted (H6).
            reader.setMaxItemBytes(if (session.stream.isEstablished())
                xml.max_item_bytes_authenticated
            else
                xml.max_item_bytes_pre_auth);
            const event = reader.next(data, &pos) catch |err| {
                log.warn("inbound S2S id={d} XML parse error: {}", .{ slot, err });
                closeInboundWithStreamError(daemon, batch, slot, stream_mod.streamErrorForXmlError(err));
                return;
            };
            if (event == null) {
                want_recv = true;
                break;
            }

            processInboundEvent(daemon, session, reader, event.?, batch);

            // Session may have been closed by processInboundEvent
            if (daemon.getInbound(slot) == null) return;

            // After STARTTLS, stop processing pre-TLS buffer: also when the
            // upgrade merely pends behind a partially-flushed <proceed/> (T250).
            if (session.isTlsHandshaking() or session.tls_upgrade_pending) break;
            // A DANE lookup that just started defers the rest of this read:
            // the unparsed tail stays buffered for the completion (X2b).
            if (session.dane_lookup_pending) break;
        }

        // Mark consumed bytes
        if (pos > 0) session.consume(pos);

        // STARTTLS read-ahead hygiene (T250): plaintext bytes beyond <proceed/>
        // mean the peer spoke before receiving it; they are a protocol error,
        // never silently discarded at handshake completion.
        if ((session.isTlsHandshaking() or session.tls_upgrade_pending) and session.readableSlice().len > 0) {
            log.warn("inbound S2S id={d}: {d} plaintext bytes after <proceed/>: stream policy-violation", .{ slot, session.readableSlice().len });
            sendStreamError(session, .policy_violation);
            _ = session.flushWrite() catch {};
            daemon.closeInbound(batch, slot);
            return;
        }

        // A lookup or handshake that started mid-read leaves the tail for
        // the completion. When this call already used its receive attempt,
        // a parked <proceed/> breaks here instead; the next readable event
        // starts with an empty slice and recvs, so plaintext arriving while
        // pending still trips the T250 check above.
        if (session.isTlsHandshaking() or session.dane_lookup_pending) break;

        // Entering the post-SASL restart wait grants exactly one receive
        // after the success write. If that write already happened before
        // this dispatch's first receive, the limit is the next attempt; if
        // the auth itself arrived in this dispatch, it is one beyond the
        // attempt that carried it.
        if (session.stream.state == .awaiting_stream_open_tls and
            session.stream.authenticated and
            post_auth_recv_limit == null)
        {
            post_auth_recv_limit = recv_attempts + 1;
        }
        const recv_limit = post_auth_recv_limit orelse 1;
        if (!want_recv or recv_attempts >= recv_limit) break;
        recv_attempts += 1;
        const n = session.recv() catch |err| {
            if (err == error.WouldBlock) break;
            if (err == error.ReadWantWrite) {
                session.read_retry = .write;
                _ = armInboundReadRetry(daemon, batch, slot, session);
                return;
            }
            daemon.closeInbound(batch, slot);
            return;
        };
        if (n == 0) {
            daemon.closeInbound(batch, slot);
            return;
        }
    }

    // Input has been consumed; this is where a pinned TLS retry waiting
    // for that input is explicitly resumed. Otherwise arm the writable
    // edge for bytes whose retry needs output progress.
    if (session.write_retry == .read) {
        resumeReadBlockedInboundWrite(daemon, batch, slot, session);
        return;
    }
    if (session.hasPendingWrite()) {
        _ = armInboundWriteRetry(daemon, batch, slot, session, "readable write arm");
    }
}

/// Continue a non-blocking TLS handshake for an inbound session.
fn continueTlsHandshake(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, session: *S2sSession) void {
    const state_before = session.tls_state;
    const complete = session.continueHandshake() catch {
        log.err("inbound S2S id={d} TLS handshake failed", .{slot});
        daemon.closeInbound(batch, slot);
        return;
    };
    // Handshake progress refreshes the lifecycle deadline: a completion or
    // a wait-state change means a full flight was exchanged. A step that
    // returns to the same wait state consumed nothing the peer can pad
    // with, and a stalled handshake produces no events at all.
    if ((complete or session.tls_state != state_before) and
        !daemon.touchInboundDeadline(batch, session)) return;

    if (complete) {
        // Q11: offload fallback is silent, so engagement, version and cipher
        // are logged once per handshake (tokens: ktls, ktls-tx, ktls-rx, sw).
        if (session.tls_conn) |*tls| {
            const sc = &tls.conn;
            const mode: []const u8 = if (sc.ktlsSend() and sc.ktlsRecv()) "ktls" else if (sc.ktlsSend()) "ktls-tx" else if (sc.ktlsRecv()) "ktls-rx" else "sw";
            log.info("inbound S2S id={d} TLS handshake complete version={s} cipher={s} mode={s}", .{ slot, sc.versionName(), sc.cipherName(), mode });
        } else {
            log.info("inbound S2S id={d} TLS handshake complete mode=none", .{slot});
        }
        // Notify the stream FSM that TLS is established
        session.stream.tlsEstablished();
        // Reset XML reader for stream restart after STARTTLS
        if (daemon.readers[slot]) |reader| reader.reset();
        // Invariant: no plaintext can outlive <proceed/> (T250 rejects any
        // leftover with policy-violation); the zeroing stays as a start
        // state guard.
        session.resetReadBuffer();

        // OpenSSL may have buffered application data internally during
        // the handshake (client pipelines Finished + new stream open).
        // kqueue won't fire for data already consumed from the socket.
        // Try reading immediately to drain any buffered TLS app data.
        handleInboundReadable(daemon, batch, slot);

        // If the session is still alive, ensure kqueue re-arms
        if (daemon.getInbound(slot) != null) {
            // A lost read arm leaves a live session with no interest and no
            // deadline: close it and count the loss (L5).
            batch.addRead(session.fd, daemon.inboundUdata(slot)) catch {
                daemon.inbound_kevent_closes += 1;
                log.warn("inbound S2S id={d}: kevent read arm failed after the handshake; closing session", .{slot});
                daemon.closeInbound(batch, slot);
                return;
            };
        }
    } else {
        // Re-arm the appropriate kqueue filter
        if (session.tls_state) |state| {
            switch (state) {
                .handshake_want_read => batch.addRead(session.fd, daemon.inboundUdata(slot)) catch {
                    daemon.inbound_kevent_closes += 1;
                    log.warn("inbound S2S id={d}: kevent read arm failed mid-handshake; closing session", .{slot});
                    daemon.closeInbound(batch, slot);
                },
                // One-shot: a writable idle TLS socket is ALWAYS writable;
                // a persistent arm would spin kevent at 100% CPU (S10).
                .handshake_want_write => batch.addWriteOnce(session.fd, daemon.inboundUdata(slot)) catch {
                    daemon.inbound_kevent_closes += 1;
                    log.warn("inbound S2S id={d}: kevent write arm failed mid-handshake; closing session", .{slot});
                    daemon.closeInbound(batch, slot);
                },
                .established => {},
            }
        }
    }
}

/// Process a single XML event for an inbound S2S session.
pub fn processInboundEvent(daemon: *S2sDaemon, session: *S2sSession, reader: *XmlReader, event: XmlEvent, batch: *ChangeList) void {
    // A stream open is always meaningful progress and refreshes the
    // lifecycle deadline here. Element progress is counted at the
    // handling site inside processInboundElementStart instead: an
    // element that merely borrows a negotiation namespace without being
    // the accepted protocol vocabulary never renews the deadline. The
    // touch is a no-op once authenticated, so established sessions are
    // never re-armed.
    if (event == .stream_open and !daemon.touchInboundDeadline(batch, session)) return;
    switch (event) {
        .stream_open => |elem| processInboundStreamOpen(daemon, session, elem, batch),
        .element_start => |elem| processInboundElementStart(daemon, session, reader, elem, batch),
        .stream_close => {
            _ = session.stream.handleClose();
            // Send closing </stream:stream>
            session.queueWrite("</stream:stream>") catch {
                failInboundQueueWrite(daemon, session, batch, "stream close");
                return;
            };
        },
        .xml_declaration => {},
        .element_end => |name| {
            // The root close dispatches the complete raw capture; child close
            // events only prove the captured bytes are well-formed.
            if (session.stanza_active) {
                if (reader.depth <= 1) dispatchInboundStanza(daemon, session, reader, batch);
                return;
            }
            // db:result close — key text is fully captured, initiate callback
            if (session.db_result_pending and
                (std.mem.eql(u8, name, "result") or std.mem.eql(u8, name, "db:result")))
            {
                session.db_result_pending = false;
                initiateDialbackCallback(daemon, batch, session);
                return;
            }
            // A verify close with the capture still pending answered
            // nothing: key text would have arrived before the close and
            // answered through the text path, so what is left is an empty
            // or abandoned verify. db:verify carries no children, so no
            // other close can interpose, and the capture must not survive
            // to be completed by text that belongs to a later item.
            if (session.db_verify_pending) {
                session.db_verify_pending = false;
                return;
            }
        },
        .text => |text_content| processInboundText(daemon, session, text_content, batch),
    }
}

/// The stream_open branch of processInboundEvent: validate the peer's
/// identity claims, run the stream FSM, and answer with the features tail
/// once any DANE lookup the answer depends on is armed.
fn processInboundStreamOpen(
    daemon: *S2sDaemon,
    session: *S2sSession,
    elem: xml.Element,
    batch: *ChangeList,
) void {
    const session_id = session.id;
    // Extract 'from' and 'to' attributes
    var from: []const u8 = "";
    var to: []const u8 = "";
    var version: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "from")) from = attr.value;
        if (std.mem.eql(u8, attr.local_name, "to")) to = attr.value;
        if (std.mem.eql(u8, attr.local_name, "version")) version = attr.value;
    }

    // S2: the peer may never re-identify on a restart. Post-auth the
    // header from= must already be authenticated; pre-auth (post-TLS)
    // it must not change from the pinned origin.
    if (!session.stream_open_seen) {
        session.stream_open_seen = true;
        session.setRemoteDomain(from);
    } else {
        // A restart begins a new stream, so our header from the previous
        // one does not cover it: an error must open this one first.
        session.stream_header_sent = false;
        if (!session.restartFromAllowed(from)) {
            log.warn("inbound S2S id={d} stream restart with unauthenticated from={s} (peer pinned {s})", .{ session.id, from, session.getRemoteDomain() });
            sendStreamError(session, .invalid_from);
            _ = session.flushWrite() catch {};
            daemon.closeInbound(batch, session.id);
            return;
        } else if (session.auth_domain_count > 0) {
            // Authenticated domain may differ from the first open
            // (dialback multiplexing); the tracked identity follows it.
            session.setRemoteDomain(from);
        }
    }
    // The header to= selects which served host this stream addresses;
    // replies echo it as their from= (S2). An unserved host
    // fails the stream.
    if (to.len > 0) {
        if (!daemon.servesHost(to)) {
            log.warn("inbound S2S id={d} stream addressed to unserved host {s}", .{ session.id, to });
            sendStreamError(session, .host_unknown);
            _ = session.flushWrite() catch {};
            daemon.closeInbound(batch, session.id);
            return;
        }
        session.setServedHost(to);
    }
    const action = session.stream.handleStreamOpen(from, to, version);
    executeAction(daemon, session, action, batch);
    const live_session = daemon.getInbound(session_id) orelse return;

    // After post-TLS stream open, start the async DANE chain on the
    // peer cert (X2b). While it runs the features defer: the SASL
    // EXTERNAL advertisement depends on the result.
    var dane_pending = false;
    if (live_session.stream.state == .features_auth and live_session.tls_conn != null and from.len > 0) {
        dane_pending = performInboundDane(daemon, batch, live_session, from);
    }

    if (!dane_pending) daemon.sendInboundFeaturesTail(batch, live_session);
}

fn inboundAttr(elem: xml.Element, name: []const u8) []const u8 {
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, name)) return attr.value;
    }
    return "";
}

/// The element_start branch of processInboundEvent: stanza detection on
/// established streams, then the starttls, SASL and dialback openings.
fn processInboundElementStart(
    daemon: *S2sDaemon,
    session: *S2sSession,
    reader: *XmlReader,
    elem: xml.Element,
    batch: *ChangeList,
) void {
    // STARTTLS is advertised as required: before the upgrade completes,
    // the only legitimate element is the STARTTLS request itself. Anything
    // else (dialback, SASL or a stanza) is a plaintext attempt to skip
    // the TLS boundary, and the stream dies before it can authenticate or
    // progress: a plaintext db:result key submission otherwise drove the
    // callback exchange and authenticated the peer without any TLS.
    if (session.stream.isPreTls()) {
        const is_starttls = std.mem.eql(u8, elem.namespace_uri, xml.ns.tls) and
            std.mem.eql(u8, elem.local_name, "starttls");
        if (!is_starttls) {
            log.warn("inbound S2S id={d}: plaintext {s} element before STARTTLS; failing the stream", .{ session.id, elem.local_name });
            closeInboundWithStreamError(daemon, batch, session.id, .policy_violation);
            return;
        }
    }

    // Child structure is still parsed and validated; raw capture owns
    // the bytes that will be forwarded.
    if (session.stanza_active) return;

    // On established sessions, detect stanza elements and start accumulation
    if (session.stream.isEstablished()) {
        if (std.mem.eql(u8, elem.local_name, "message") or
            std.mem.eql(u8, elem.local_name, "presence") or
            std.mem.eql(u8, elem.local_name, "iq"))
        {
            session.startStanza(elem);
            if (elem.self_closing) {
                dispatchInboundStanza(daemon, session, reader, batch);
            }
            return;
        }
    }

    // Handle STARTTLS request
    if (std.mem.eql(u8, elem.namespace_uri, xml.ns.tls) and
        std.mem.eql(u8, elem.local_name, "starttls"))
    {
        if (!daemon.touchInboundDeadline(batch, session)) return;
        const action = session.stream.handleStarttls();
        executeAction(daemon, session, action, batch);
    }
    // Handle SASL auth
    else if (std.mem.eql(u8, elem.namespace_uri, xml.ns.sasl) and
        std.mem.eql(u8, elem.local_name, "auth"))
    {
        // No progress touch here: only an accepted auth attempt renews the
        // deadline, and the acceptance point is inside the handler.
        handleInboundSaslAuth(daemon, session, reader, elem, batch);
    }
    // Handle dialback verify callback: <db:verify from='...' to='...' id='...'>KEY</db:verify>
    else if (std.mem.eql(u8, elem.local_name, "verify") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
    {
        // No progress touch at the bare element: an empty verify never
        // carries key text, never reaches the answer, and must not renew
        // the pre-auth deadline. The touch lives at the answer instead.
        session.startDbVerify(
            inboundAttr(elem, "from"),
            inboundAttr(elem, "to"),
            inboundAttr(elem, "id"),
        );
    }
    // Handle inbound dialback result (remote initiates dialback to us)
    else if (std.mem.eql(u8, elem.local_name, "result") and
        std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
    {
        // Check if this is a result with type (response) or without (key submission)
        const result_type = inboundAttr(elem, "type");
        const db_from = inboundAttr(elem, "from");
        const db_to = inboundAttr(elem, "to");
        if (result_type.len == 0) {
            // Key submission: start capturing the key text. The refresh
            // waits for the validated callback initiation at element end:
            // an empty or malformed key is never progress, and a peer
            // repeating one must not hold the window open.
            session.startDbResult(db_from, db_to);
            log.info("inbound dialback key submission from {s}", .{db_from});
        }
    }
}

/// The SASL auth opening of processInboundElementStart. EXTERNAL is the
/// only acceptable mechanism; a success restarts the stream.
fn handleInboundSaslAuth(
    daemon: *S2sDaemon,
    session: *S2sSession,
    reader: *XmlReader,
    elem: xml.Element,
    batch: *ChangeList,
) void {
    const session_id = session.id;
    // Check mechanism attribute
    var mechanism: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "mechanism")) mechanism = attr.value;
    }
    if (std.mem.eql(u8, mechanism, "EXTERNAL")) {
        const action = session.stream.handleSaslExternal();
        // Only acceptance is progress: a rejected EXTERNAL (no DANE, wrong
        // state) renews nothing, or a peer repeating one would hold the
        // lifecycle window open without ever advancing the session.
        if (action == .send_sasl_success) {
            if (!daemon.touchInboundDeadline(batch, session)) return;
        }
        executeAction(daemon, session, action, batch);
        const live_session = daemon.getInbound(session_id) orelse return;
        // After successful SASL, the remote will restart the stream.
        // State is awaiting_stream_open_tls (reused for post-SASL restart).
        if (live_session.stream.state == .awaiting_stream_open_tls) {
            reader.reset();
        }
    } else {
        // Unsupported mechanism
        sendStreamError(session, .not_authorized);
    }
}

/// The text branch of processInboundEvent: stanza text is raw-captured,
/// db:result key text accumulates, and db:verify key text is answered.
fn processInboundText(
    daemon: *S2sDaemon,
    session: *S2sSession,
    text_content: []const u8,
    batch: *ChangeList,
) void {
    if (session.stanza_active) return;
    // Capture db:result key text (dialback key submission)
    if (session.db_result_pending) {
        const remaining = session.db_result_key_buf.len - session.db_result_key_len;
        const to_copy = @min(text_content.len, remaining);
        if (to_copy > 0) {
            @memcpy(
                session.db_result_key_buf[session.db_result_key_len .. session.db_result_key_len + to_copy],
                text_content[0..to_copy],
            );
            session.db_result_key_len += to_copy;
        }
        return;
    }
    // Handle db:verify key text
    if (session.db_verify_pending) {
        answerInboundDbVerify(daemon, session, text_content, batch);
    }
}

/// Answer a db:verify key submission: the to= host must be one we serve,
/// the key is checked against the shared secret, and the verdict echoes
/// the exchange's from, to and id back to the submitter.
fn answerInboundDbVerify(
    daemon: *S2sDaemon,
    session: *S2sSession,
    text_content: []const u8,
    batch: *ChangeList,
) void {
    const from = session.getDbVerifyFrom();
    const to = session.getDbVerifyTo();
    const verify_id = session.getDbVerifyId();
    // The db:verify to= names the authoritative host; only a host
    // we serve can answer, and the answer echoes it (S2).
    if (!daemon.servesHost(to)) {
        log.warn("dialback verify: addressed to unserved host {s}; failing stream", .{to});
        session.db_verify_pending = false;
        sendStreamError(session, .host_unknown);
        _ = session.flushWrite() catch {};
        daemon.closeInbound(batch, session.id);
        return;
    }
    const valid = dialback.verifyKey(
        &daemon.dialback_secret,
        from,
        to,
        verify_id,
        text_content,
    );
    var resp_buf: [1024]u8 = undefined;
    const resp = dialback.buildDbVerifyResponse(
        &resp_buf,
        to,
        from,
        verify_id,
        valid,
    ) catch {
        // XEP-0220 2.3: the authoritative server owes a verdict.
        // An unbuildable answer ends the stream rather than
        // leaving the submitter waiting on this exchange.
        log.err("inbound S2S id={d}: cannot build the db:verify response", .{session.id});
        session.db_verify_pending = false;
        sendStreamError(session, .internal_server_error);
        _ = session.flushWrite() catch {};
        daemon.closeInbound(batch, session.id);
        return;
    };
    session.queueWrite(resp) catch {
        session.db_verify_pending = false;
        failInboundQueueWrite(daemon, session, batch, "db:verify response");
        return;
    };
    // The verdict is queued: the exchange actually advanced, so the
    // deadline renews here. A request rejected without an answer, and
    // text that never becomes one, earns nothing.
    if (!daemon.touchInboundDeadline(batch, session)) return;
    session.db_verify_pending = false;
    if (valid) {
        log.info("dialback verify: valid key from {s} for stream {s}", .{ from, verify_id });
    } else {
        log.warn("dialback verify: invalid key from {s} for stream {s}", .{ from, verify_id });
    }
}

const RootOpenAttr = struct {
    name: []const u8,
    value_start: usize,
    value_end: usize,
};

const RootOpenScan = struct {
    name: []const u8 = "",
    end: usize = 0,
    insert_pos: usize,
    self_closing: bool = false,
    attrs: [64]RootOpenAttr = undefined,
    attr_count: usize = 0,

    fn declaresPrefix(self: *const RootOpenScan, prefix: []const u8) bool {
        for (self.attrs[0..self.attr_count]) |attr| {
            if (std.mem.startsWith(u8, attr.name, "xmlns:") and std.mem.eql(u8, attr.name[6..], prefix)) return true;
        }
        return false;
    }
};

fn isRootScanSpace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r';
}

/// Scan the already well-formed root start tag of a captured stanza. The
/// reader validates the same bytes before dispatch, so malformed structure
/// here is an internal invariant failure rather than peer input to repair.
fn scanCapturedRootOpen(raw: []const u8) !RootOpenScan {
    var scan: RootOpenScan = .{ .insert_pos = 0 };
    if (raw.len < 3 or raw[0] != '<' or raw[1] == '/') return error.InvalidCapturedStanza;

    var i: usize = 1;
    while (i < raw.len and !isRootScanSpace(raw[i]) and raw[i] != '/' and raw[i] != '>') : (i += 1) {}
    if (i == raw.len) return error.InvalidCapturedStanza;
    scan.name = raw[1..i];

    while (true) {
        while (i < raw.len and isRootScanSpace(raw[i])) : (i += 1) {}
        if (i >= raw.len) return error.InvalidCapturedStanza;
        if (raw[i] == '>') {
            scan.insert_pos = i;
            scan.end = i + 1;
            return scan;
        }
        if (raw[i] == '/') {
            if (i + 1 >= raw.len or raw[i + 1] != '>') return error.InvalidCapturedStanza;
            scan.insert_pos = i;
            scan.end = i + 2;
            scan.self_closing = true;
            return scan;
        }

        const name_start = i;
        while (i < raw.len and raw[i] != '=' and !isRootScanSpace(raw[i]) and raw[i] != '/' and raw[i] != '>') : (i += 1) {}
        const name_end = i;
        while (i < raw.len and isRootScanSpace(raw[i])) : (i += 1) {}
        if (i >= raw.len or raw[i] != '=' or name_end == name_start) return error.InvalidCapturedStanza;
        i += 1;
        while (i < raw.len and isRootScanSpace(raw[i])) : (i += 1) {}
        if (i >= raw.len or (raw[i] != '\'' and raw[i] != '"')) return error.InvalidCapturedStanza;
        const quote = raw[i];
        i += 1;
        const value_start = i;
        while (i < raw.len and raw[i] != quote) : (i += 1) {}
        if (i >= raw.len) return error.InvalidCapturedStanza;
        if (scan.attr_count >= scan.attrs.len) return error.InvalidCapturedStanza;
        scan.attrs[scan.attr_count] = .{
            .name = raw[name_start..name_end],
            .value_start = value_start,
            .value_end = i,
        };
        scan.attr_count += 1;
        i += 1;
    }
}

fn nameUsesPrefix(name: []const u8, prefix: []const u8) bool {
    return name.len > prefix.len + 1 and
        std.mem.startsWith(u8, name, prefix) and
        name[prefix.len] == ':';
}

fn scannedTagUsesPrefix(scan: *const RootOpenScan, prefix: []const u8) bool {
    if (nameUsesPrefix(scan.name, prefix)) return true;
    for (scan.attrs[0..scan.attr_count]) |attr| {
        if (nameUsesPrefix(attr.name, prefix)) return true;
    }
    return false;
}

fn prefixBit(index: usize) u16 {
    const shift: u4 = @intCast(index);
    return @as(u16, 1) << shift;
}

fn popPrefixScope(frame: u16, counts: *[xml.max_ns_bindings]u16) void {
    for (0..xml.max_ns_bindings) |bi| {
        if ((frame & prefixBit(bi)) != 0) counts[bi] -= 1;
    }
}

/// One namespace-aware pass over the captured stanza. A use counts only when
/// the prefix has no element-scoped local declaration, meaning it resolves to
/// the inherited stream binding being considered for reconstruction. XML
/// character data cannot contain a raw '<', so every raw '<' in validated
/// input starts markup.
fn capturedStanzaPrefixNeeds(
    raw: []const u8,
    bindings: *const [xml.max_ns_bindings]xml.NamespaceBinding,
    binding_count: usize,
) ![xml.max_ns_bindings]bool {
    var needed = [_]bool{false} ** xml.max_ns_bindings;
    var local_counts = [_]u16{0} ** xml.max_ns_bindings;
    var scope_frames: [xml.max_ns_depth]u16 = undefined;
    var depth: usize = 0;
    var i: usize = 0;

    while (i + 1 < raw.len) {
        if (raw[i] != '<') {
            i += 1;
            continue;
        }
        if (raw[i + 1] == '!') {
            const end: usize = if (std.mem.startsWith(u8, raw[i..], "<!--"))
                (std.mem.indexOfPos(u8, raw, i + 4, "-->") orelse return error.InvalidCapturedStanza) + 3
            else if (std.mem.startsWith(u8, raw[i..], "<![CDATA["))
                (std.mem.indexOfPos(u8, raw, i + 9, "]]>") orelse return error.InvalidCapturedStanza) + 3
            else
                (std.mem.indexOfScalarPos(u8, raw, i + 2, '>') orelse return error.InvalidCapturedStanza) + 1;
            i = end;
            continue;
        }
        if (raw[i + 1] == '?') {
            i = (std.mem.indexOfPos(u8, raw, i + 2, "?>") orelse return error.InvalidCapturedStanza) + 2;
            continue;
        }
        if (raw[i + 1] == '/') {
            const gt = std.mem.indexOfScalarPos(u8, raw, i + 2, '>') orelse return error.InvalidCapturedStanza;
            if (depth == 0) return error.InvalidCapturedStanza;
            depth -= 1;
            popPrefixScope(scope_frames[depth], &local_counts);
            i = gt + 1;
            continue;
        }

        const scan = try scanCapturedRootOpen(raw[i..]);
        var frame: u16 = 0;
        for (bindings[0..binding_count], 0..) |binding, bi| {
            if (binding.prefix.len > 0 and scan.declaresPrefix(binding.prefix)) {
                local_counts[bi] += 1;
                frame |= prefixBit(bi);
            }
        }
        for (bindings[0..binding_count], 0..) |binding, bi| {
            if (binding.prefix.len > 0 and local_counts[bi] == 0 and scannedTagUsesPrefix(&scan, binding.prefix)) {
                needed[bi] = true;
            }
        }

        if (scan.self_closing) {
            popPrefixScope(frame, &local_counts);
        } else {
            if (depth >= scope_frames.len) return error.InvalidCapturedStanza;
            scope_frames[depth] = frame;
            depth += 1;
        }
        i += scan.end;
    }
    if (depth != 0) return error.InvalidCapturedStanza;
    return needed;
}

fn appendXmlEscaped(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: []const u8) !void {
    var start: usize = 0;
    for (value, 0..) |c, i| {
        const replacement: ?[]const u8 = switch (c) {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '\'' => "&apos;",
            '"' => "&quot;",
            else => null,
        };
        if (replacement) |entity| {
            try out.appendSlice(allocator, value[start..i]);
            try out.appendSlice(allocator, entity);
            start = i + 1;
        }
    }
    try out.appendSlice(allocator, value[start..]);
}

fn bindingNeedsInjection(binding: xml.NamespaceBinding) bool {
    return binding.prefix.len > 0 and
        !std.mem.eql(u8, binding.prefix, "xml") and
        !std.mem.eql(u8, binding.prefix, "xmlns") and
        !std.mem.eql(u8, binding.uri, xml.ns.streams);
}

/// Adapt captured bytes only where stream extraction requires it: inherited
/// non-stream prefix bindings are made explicit, and local from/to spellings
/// are replaced by their prepared forms. Returns null when the exact capture
/// is already valid to forward.
fn adaptRawStanza(
    allocator: std.mem.Allocator,
    raw: []const u8,
    reader: *const XmlReader,
    original_from: []const u8,
    prepared_from: []const u8,
    original_to: []const u8,
    prepared_to: []const u8,
) !?[]u8 {
    const scan = try scanCapturedRootOpen(raw);
    const replace_from = !std.mem.eql(u8, original_from, prepared_from);
    const replace_to = !std.mem.eql(u8, original_to, prepared_to);

    var bindings: [xml.max_ns_bindings]xml.NamespaceBinding = undefined;
    const binding_count = reader.activeNamespaceBindings(&bindings);
    const prefix_needs = try capturedStanzaPrefixNeeds(raw, &bindings, binding_count);
    var inject = [_]bool{false} ** xml.max_ns_bindings;
    var inject_count: usize = 0;
    for (bindings[0..binding_count], 0..) |binding, bi| {
        if (bindingNeedsInjection(binding) and
            prefix_needs[bi] and
            !scan.declaresPrefix(binding.prefix))
        {
            inject[bi] = true;
            inject_count += 1;
        }
    }

    if (!replace_from and !replace_to and inject_count == 0) return null;

    var out: std.ArrayList(u8) = .{};
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    for (scan.attrs[0..scan.attr_count]) |attr| {
        const replacement: ?[]const u8 = if (replace_from and std.mem.eql(u8, attr.name, "from"))
            prepared_from
        else if (replace_to and std.mem.eql(u8, attr.name, "to"))
            prepared_to
        else
            null;
        if (replacement) |value| {
            if (attr.value_start < pos) return error.InvalidCapturedStanza;
            try out.appendSlice(allocator, raw[pos..attr.value_start]);
            try appendXmlEscaped(&out, allocator, value);
            pos = attr.value_end;
        }
    }

    try out.appendSlice(allocator, raw[pos..scan.insert_pos]);
    for (bindings[0..binding_count], 0..) |binding, bi| {
        if (!inject[bi]) continue;
        try out.appendSlice(allocator, " xmlns:");
        try out.appendSlice(allocator, binding.prefix);
        try out.appendSlice(allocator, "='");
        try appendXmlEscaped(&out, allocator, binding.uri);
        try out.appendSlice(allocator, "'");
    }
    try out.appendSlice(allocator, raw[scan.insert_pos..]);
    return try out.toOwnedSlice(allocator);
}

/// Domainpart of a JID (RFC 7622 section 3.1): cut at the resource separator
/// FIRST, then split off the localpart. Cutting at '@' first would let
/// "victim.example/x@them.example" resolve to "them.example" (S2).
fn jidDomain(jid: []const u8) []const u8 {
    const bare = if (std.mem.indexOfScalar(u8, jid, '/')) |slash| jid[0..slash] else jid;
    if (std.mem.indexOfScalar(u8, bare, '@')) |at| return bare[at + 1 ..];
    return bare;
}

/// RFC 6120 sections 4.9.3.9 and 4.9.3.6: an inbound stanza's from= domain must be
/// authenticated for the session (dialback or EXTERNAL+DANE; auth_ok is the
/// caller's set lookup), and to= must be a host we serve (bare domain or the
/// MUC host).
fn validateInboundAddress(local_domain: []const u8, muc_host: ?[]const u8, auth_ok: bool, from: []const u8, to: []const u8) ?StreamError {
    const from_dom = jidDomain(from);
    if (from_dom.len == 0 or !auth_ok) return .invalid_from;
    const to_dom = jidDomain(to);
    if (to_dom.len == 0) return .host_unknown;
    if (std.ascii.eqlIgnoreCase(to_dom, local_domain)) return null;
    if (muc_host) |m| {
        if (std.ascii.eqlIgnoreCase(to_dom, m)) return null;
    }
    return .host_unknown;
}

/// Forward a complete inbound stanza to xmppd-core via IPC.
///
/// closeInbound frees the session; every reject path resets the stanza
/// root state before closing, so no deferred reset can touch freed
/// memory (S2).
fn dispatchInboundStanza(daemon: *S2sDaemon, session: *S2sSession, reader: *XmlReader, batch: *ChangeList) void {
    const from = session.getStanzaFrom();
    const to = session.getStanzaTo();

    const raw_stanza = reader.lastRawItem() orelse {
        const slot = session.id;
        log.err("inbound S2S id={d} completed stanza without raw capture", .{slot});
        session.resetStanza();
        closeInboundWithStreamError(daemon, batch, slot, .internal_server_error);
        return;
    };

    if (from.len == 0 or to.len == 0) {
        // RFC 6120 section 4.9.3.10: missing from/to on an established stream.
        log.warn("inbound stanza missing from/to (improper-addressing)", .{});
        sendStreamError(session, .improper_addressing);
        _ = session.flushWrite() catch {};
        session.resetStanza();
        daemon.closeInbound(batch, session.id);
        return;
    }

    // An over-long from=/to= overflowed its buffer in startStanza; the
    // truncated prefix must not reach validation or preparation. Same
    // outcomes as a preparation failure: to= drops only this stanza,
    // from= fails the stream invalid-from.
    if (session.stanza_to_overflowed) {
        _ = daemon_mod.inbound_stanza_drops.fetchAdd(1, .monotonic);
        log.warn("inbound S2S stanza dropped: to= exceeds {d} octets", .{session.stanza_to_buf.len});
        session.resetStanza();
        return;
    }
    if (session.stanza_from_overflowed) {
        log.warn("inbound S2S stanza rejected: from= exceeds {d} octets", .{session.stanza_from_buf.len});
        sendStreamError(session, .invalid_from);
        _ = session.flushWrite() catch {};
        session.resetStanza();
        daemon.closeInbound(batch, session.id);
        return;
    }

    // Authenticated-domain and served-host checks before anything is
    // forwarded (T351/S2): without them any federated peer could speak as
    // any local user. from= must name a domain the session authenticated
    // for (DANE+EXTERNAL or dialback), not whatever the header claims.
    if (validateInboundAddress(daemon.local_domain, daemon.muc_host, session.isAuthenticatedDomain(jidDomain(from)), from, to)) |err| {
        log.warn("inbound S2S stanza rejected ({s}): from={s} to={s} (peer pinned {s})", .{ err.toString(), from, to, session.getRemoteDomain() });
        sendStreamError(session, err);
        _ = session.flushWrite() catch {};
        session.resetStanza();
        daemon.closeInbound(batch, session.id);
        return;
    }

    // Ingress preparation (F6): a local-domain to= is rewritten to the
    // configured spelling with its localpart folded, so IPC forwarding and
    // every downstream compare see one spelling; remote-domain JIDs pass
    // through unchanged. to= runs first: a malformed recipient drops only
    // this stanza, while a malformed from= fails the stream invalid-from
    // because the peer authenticated for that domain.
    var prep_to_buf: [session.stanza_to_buf.len]u8 = undefined;
    const prepared_to = xmpp.prepareLocalDomainJid(to, daemon.local_domain, &prep_to_buf) catch |err| {
        _ = daemon_mod.inbound_stanza_drops.fetchAdd(1, .monotonic);
        log.warn("inbound S2S stanza dropped: cannot prepare to={s} ({s})", .{ to, @errorName(err) });
        session.resetStanza();
        return;
    };

    var prep_from_buf: [session.stanza_from_buf.len]u8 = undefined;
    const prepared_from = xmpp.prepareLocalDomainJid(from, daemon.local_domain, &prep_from_buf) catch |err| {
        log.warn("inbound S2S stanza rejected: cannot prepare from={s} ({s})", .{ from, @errorName(err) });
        sendStreamError(session, .invalid_from);
        _ = session.flushWrite() catch {};
        session.resetStanza();
        daemon.closeInbound(batch, session.id);
        return;
    };

    var owned_stanza: ?[]u8 = null;
    defer if (owned_stanza) |buf| daemon.allocator.free(buf);
    owned_stanza = adaptRawStanza(daemon.allocator, raw_stanza, reader, from, prepared_from, to, prepared_to) catch |err| {
        const slot = session.id;
        log.err("inbound S2S id={d} cannot adapt captured stanza: {s}", .{ slot, @errorName(err) });
        session.resetStanza();
        closeInboundWithStreamError(daemon, batch, slot, .internal_server_error);
        return;
    };
    const stanza_xml: []const u8 = owned_stanza orelse raw_stanza;

    // A passthrough result aliases the session buffer itself; copying it
    // over itself is illegal, so copy only when preparation rewrote it.
    if (prepared_to.ptr != to.ptr) @memcpy(session.stanza_to_buf[0..prepared_to.len], prepared_to);
    session.stanza_to_len = prepared_to.len;
    if (prepared_from.ptr != from.ptr) @memcpy(session.stanza_from_buf[0..prepared_from.len], prepared_from);
    session.stanza_from_len = prepared_from.len;

    const fwd_from = session.getStanzaFrom();
    const fwd_to = session.getStanzaTo();
    defer session.resetStanza();

    log.info("forwarding inbound {s} from {s} to {s}", .{ session.getStanzaTag(), fwd_from, fwd_to });

    // Send to ONE core IPC client (round-robin). The receiving worker uses
    // the shared SessionMap to route — if the target is on a different worker,
    // it delivers via MPSC. Sending to all workers would cause N duplicates.
    const msg = protocol.Message{ .s2s_inbound = .{
        .from_jid = fwd_from,
        .to_jid = fwd_to,
        .stanza_xml = stanza_xml,
        .stanza_tag = session.getStanzaTag(),
        .stanza_namespace = session.getStanzaNamespace(),
        .stanza_type = session.getStanzaType(),
        .stanza_id = session.getStanzaId(),
    } };

    // Find next connected client via round-robin
    var queued = false;
    var attempts: usize = 0;
    while (attempts < ipc_server_mod.MAX_IPC_CLIENTS) : (attempts += 1) {
        const idx = daemon.next_ipc_rr % ipc_server_mod.MAX_IPC_CLIENTS;
        daemon.next_ipc_rr = (daemon.next_ipc_rr + 1) % ipc_server_mod.MAX_IPC_CLIENTS;
        if (daemon.ipc.getClient(idx)) |client| {
            client.queueSend(msg) catch {
                log.err("failed to queue inbound stanza to IPC client {d}", .{idx});
                continue;
            };
            if (client.hasPendingSend()) {
                batch.addWriteOnce(client.fd, IPC_CLIENT_UDATA_BASE + idx) catch {
                    // The changelist is full. The stanza stays in the lane's
                    // backlog and the next pass retries against a fresh
                    // changelist with a non-blocking poll; closing the lane
                    // here would discard its whole backlog for one lost arm.
                    daemon.ipc_write_arm_retry = true;
                    log.warn("inbound stanza to IPC client {d}: write arm deferred to the next pass", .{idx});
                };
            }
            queued = true;
            break;
        }
    }

    if (!queued) {
        // No core lane took the stanza: tell the peer instead of dropping it.
        _ = daemon_mod.inbound_stanza_drops.fetchAdd(1, .monotonic);
        // RFC 6120 8.3.1: an error stanza is never answered with an error,
        // and a result IQ needs no answer. Those are counted and dropped.
        const stanza_type = session.getStanzaType();
        if (std.mem.eql(u8, stanza_type, "error") or std.mem.eql(u8, stanza_type, "result")) {
            log.warn("inbound {s} type='{s}' from {s} to {s} dropped: no core lane accepted it", .{ session.getStanzaTag(), stanza_type, fwd_from, fwd_to });
            return;
        }
        log.warn("inbound stanza from {s} to {s} bounced: no core lane accepted it", .{ fwd_from, fwd_to });
        var bounce_buf: [1024]u8 = undefined;
        const bounce = session.buildStanzaBounce(&bounce_buf, "service-unavailable") catch {
            log.err("inbound S2S id={d}: cannot build the stanza bounce", .{session.id});
            return;
        };
        session.queueWrite(bounce) catch {
            failInboundQueueWrite(daemon, session, batch, "stanza bounce");
            return;
        };
    }
}

/// Build the SASL success answer, then record the verified domain and mark
/// the stream authenticated. The answer must exist before any state change:
/// a build failure leaves the session unauthenticated and records nothing
/// (C6). S2: the FSM only reaches SASL success after DANE verified, so the
/// verified domain joins the authenticated set; a full set means the
/// identity cannot be recorded and the exchange fails instead of succeeding
/// unrecorded.
fn beginInboundSaslSuccess(session: *S2sSession, buf: []u8) ![]const u8 {
    const success = try session.buildSaslSuccess(buf);
    if (!session.promoteDaneCandidate()) return error.AuthenticatedDomainSetFull;
    session.stream.completeSaslExternal();
    return success;
}

/// A protocol write that cannot be admitted to the bounded outbox is
/// fail-closed: without those bytes the peer would otherwise wait forever
/// on a stream state we no longer share.
pub fn failInboundQueueWrite(daemon: *S2sDaemon, session: *S2sSession, batch: ?*ChangeList, op: []const u8) void {
    log.warn("inbound S2S id={d}: {s} cannot enter the outbox; closing", .{ session.id, op });
    if (batch) |b| daemon.closeInbound(b, session.id);
}

/// Write the SASL EXTERNAL success and authenticate the session. Authentication
/// ends the pre-authentication lifecycle: the deadline is disarmed here, and
/// the fire path guards on stream state for batchless callers.
fn writeInboundSaslSuccess(daemon: *S2sDaemon, session: *S2sSession, batch: ?*ChangeList) void {
    var buf: [2048]u8 = undefined;
    const success = beginInboundSaslSuccess(session, &buf) catch |err| {
        if (err == error.AuthenticatedDomainSetFull) {
            log.warn("inbound S2S id={d}: authenticated-domain set full; SASL EXTERNAL rejected", .{session.id});
            const failure = session.buildSaslFailure(&buf, "policy") catch return;
            session.queueWrite(failure) catch {
                failInboundQueueWrite(daemon, session, batch, "SASL policy failure");
                return;
            };
        } else {
            log.err("inbound S2S id={d}: cannot build the SASL success", .{session.id});
            const failure = session.buildSaslFailure(&buf, "internal-server-error") catch return;
            session.queueWrite(failure) catch {
                failInboundQueueWrite(daemon, session, batch, "SASL internal-error failure");
                return;
            };
        }
        return;
    };
    session.queueWrite(success) catch {
        failInboundQueueWrite(daemon, session, batch, "SASL success");
        return;
    };
    _ = session.flushWrite() catch {
        if (batch) |b| daemon.closeInbound(b, session.id);
        return;
    };
    if (batch) |b| daemon.clearInboundDeadline(b, session);
    log.info("inbound S2S authenticated: remote={s}", .{session.getRemoteDomain()});
}

/// Execute an S2sStreamAction by building and queuing the appropriate XML response.
pub fn executeAction(daemon: *S2sDaemon, session: *S2sSession, action: S2sStreamAction, batch: ?*ChangeList) void {
    var buf: [2048]u8 = undefined;

    switch (action) {
        .send_stream_open => {
            const response = session.buildStreamOpenResponse(&buf) catch {
                log.err("failed to build stream open response", .{});
                return;
            };
            session.queueWrite(response) catch {
                failInboundQueueWrite(daemon, session, batch, "stream-open response");
                return;
            };
            session.stream_header_sent = true;
        },
        .send_features => {
            const features = session.buildFeatures(&buf) catch {
                log.err("failed to build features", .{});
                return;
            };
            session.queueWrite(features) catch {
                failInboundQueueWrite(daemon, session, batch, "stream features");
                return;
            };
        },
        .send_tls_proceed => {
            const proceed = session.buildTlsProceed(&buf) catch return;
            session.queueWrite(proceed) catch {
                failInboundQueueWrite(daemon, session, batch, "STARTTLS proceed");
                return;
            };

            // Only upgrade once the plaintext buffer is fully flushed: a
            // partially sent <proceed/> would otherwise leak into the TLS
            // record stream (T250). A partial flush (no error) defers the
            // upgrade to the writable handler; a write error closes.
            const flushed = session.flushWrite() catch {
                log.err("inbound S2S id={d} write error at STARTTLS proceed", .{session.id});
                if (batch) |b| daemon.closeInbound(b, session.id);
                return;
            };
            if (flushed == .drained) {
                if (daemon.tls_ctx) |ctx| {
                    session.upgradeToTls(ctx) catch {
                        log.err("inbound S2S id={d} TLS upgrade failed", .{session.id});
                        return;
                    };
                    log.info("inbound S2S id={d} starting TLS handshake", .{session.id});
                } else {
                    log.warn("inbound S2S id={d} STARTTLS requested but no TLS configured", .{session.id});
                }
            } else {
                if (daemon.tls_ctx) |ctx| {
                    session.tls_upgrade_pending = true;
                    session.pending_tls_ctx = ctx;
                } else {
                    log.warn("inbound S2S id={d} STARTTLS requested but no TLS configured", .{session.id});
                }
            }
        },
        .send_sasl_success => writeInboundSaslSuccess(daemon, session, batch),
        .send_sasl_failure => |reason| {
            const failure = session.buildSaslFailure(&buf, reason) catch return;
            session.queueWrite(failure) catch {
                failInboundQueueWrite(daemon, session, batch, "SASL failure");
                return;
            };
        },
        .send_error => |err| {
            const error_xml = session.buildStreamError(&buf, err.toString()) catch return;
            session.queueWrite(error_xml) catch {
                failInboundQueueWrite(daemon, session, batch, "stream error");
                return;
            };
            // RFC 6120 4.9.1: the stream ends after a stream error. Leaving
            // the session open would let the peer send another stream header
            // and drive the same cycle again.
            _ = session.flushWrite() catch {};
            if (batch) |b| daemon.closeInbound(b, session.id);
            return;
        },
        .stream_established => {
            log.info("inbound S2S stream established: remote={s}", .{session.getRemoteDomain()});
        },
        .close => {
            session.queueWrite("</stream:stream>") catch {
                failInboundQueueWrite(daemon, session, batch, "stream close");
                return;
            };
        },
        .none => {},
        .start_tls => {},
        .send_starttls => {},
        .send_sasl_external => {},
        .begin_dialback => {},
    }
}

/// Send a stream error and close.
pub fn sendStreamError(session: *S2sSession, err: StreamError) void {
    // A peer whose header we never answered gets one first, as c2s does
    // (RFC 6120 4.9.1). Queued separately and before the error so a host or
    // domain at the buffer limit cannot stop the error from being sent:
    // leaving the peer to wait is worse than an unopened error.
    if (!session.stream_header_sent) {
        var header_buf: [1024]u8 = undefined;
        if (session.buildStreamOpenResponse(&header_buf)) |header| {
            session.queueWrite(header) catch {};
            session.stream_header_sent = true;
        } else |_| {}
    }
    var buf: [512]u8 = undefined;
    const error_xml = session.buildStreamError(&buf, err.toString()) catch return;
    session.queueWrite(error_xml) catch {};
}

fn closeInboundWithStreamError(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, err: StreamError) void {
    const session = daemon.getInbound(slot) orelse return;
    sendStreamError(session, err);
    _ = session.flushWrite() catch {};
    daemon.closeInbound(batch, slot);
}

/// Arm the direction that can advance the inbound byte cursor. A TLS
/// retry blocked on read progress is the exception: read dispatch resumes
/// it explicitly, so writable interest would only spin. A read waiting on
/// output progress is the other exception: its own one-shot edge is armed,
/// and that pass flushes the outbox after re-driving the read.
pub fn armInboundWriteRetry(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, session: *S2sSession, op: []const u8) bool {
    if (session.write_retry == .read) return true;
    if (session.read_retry == .write) return true;
    batch.addWriteOnce(session.fd, daemon.inboundUdata(slot)) catch {
        log.warn("inbound S2S id={d}: {s} failed; closing session", .{ slot, op });
        daemon.closeInbound(batch, slot);
        return false;
    };
    return true;
}

/// A TLS read that wanted output progress wakes on the same writable edge as
/// an outbox retry. The edge is one-shot because an idle writable socket is
/// otherwise a permanent readiness source, and read interest is held off for
/// the wait: with output blocked, a level-triggered read edge would wake the
/// loop on every pass for a read that cannot run. Writable dispatch clears
/// the state and re-enables reads once the re-drive no longer needs output.
fn armInboundReadRetry(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, session: *S2sSession) bool {
    batch.addWriteOnce(session.fd, daemon.inboundUdata(slot)) catch {
        log.warn("inbound S2S id={d}: read retry arm failed; closing session", .{slot});
        daemon.closeInbound(batch, slot);
        return false;
    };
    batch.disableRead(session.fd, daemon.inboundUdata(slot)) catch {
        log.warn("inbound S2S id={d}: read retry hold failed; closing session", .{slot});
        daemon.closeInbound(batch, slot);
        return false;
    };
    return true;
}

/// Finish one inbound flush pass: run the deferred STARTTLS upgrade only
/// after plaintext drained, and re-arm the direction an incomplete outbox
/// needs. T250 keeps a partially sent <proceed/> out of the TLS record layer.
fn finishInboundWriteFlush(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, session: *S2sSession) void {
    if (session.tls_upgrade_pending and !session.hasPendingWrite()) {
        session.tls_upgrade_pending = false;
        if (session.pending_tls_ctx) |ctx| {
            session.pending_tls_ctx = null;
            session.upgradeToTls(ctx) catch {
                log.err("inbound S2S id={d} deferred TLS upgrade failed", .{session.id});
                daemon.closeInbound(batch, slot);
                return;
            };
            log.info("inbound S2S id={d} starting TLS handshake (deferred)", .{session.id});
            batch.addRead(session.fd, daemon.inboundUdata(slot)) catch {
                log.warn("inbound S2S id={d}: deferred TLS read arm failed; closing session", .{slot});
                daemon.closeInbound(batch, slot);
            };
        }
        return;
    }

    if (session.hasPendingWrite()) {
        _ = armInboundWriteRetry(daemon, batch, slot, session, "write re-arm");
    }
}

/// Readable progress is what a read-blocked TLS write was waiting for.
/// Resume it after input has been drained, then finish the same bounded
/// write work a writable edge would have performed.
fn resumeReadBlockedInboundWrite(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, session: *S2sSession) void {
    _ = session.resumeReadBlockedWrite() catch {
        daemon.closeInbound(batch, slot);
        return;
    };
    if (session.write_retry == .read) return;
    finishInboundWriteFlush(daemon, batch, slot, session);
}

pub fn handleInboundWritable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
    const session = daemon.getInbound(slot) orelse return;

    // A TLS read blocked behind output progress owns the first writable pass.
    // The redrive is one level deep: if it still needs write progress, read
    // dispatch has already re-armed the edge and this pass must not fall
    // through into unrelated outbox work.
    if (session.read_retry == .write) {
        session.read_retry = .none;
        handleInboundReadable(daemon, batch, slot);
        if (daemon.getInbound(slot) == null) return;
        if (session.read_retry == .write) return;
        // The wait held read interest off. A DANE lookup started by the
        // re-drive holds it too and its completion lifts that one; the two
        // waits never overlap, because no receive runs while a lookup pends.
        // A lost EV_ENABLE strands the session with reads disabled forever
        // (L5): close rather than lie.
        if (!session.dane_lookup_pending) {
            batch.enableRead(session.fd, daemon.inboundUdata(slot)) catch {
                daemon.inbound_kevent_closes += 1;
                log.warn("inbound S2S id={d}: kevent read re-enable failed after a read retry; closing session", .{slot});
                daemon.closeInbound(batch, slot);
                return;
            };
        }
    }

    // If TLS handshake wants to write, drive the handshake
    if (session.isTlsHandshaking()) {
        continueTlsHandshake(daemon, batch, slot, session);
        return;
    }

    _ = session.flushWrite() catch {
        daemon.closeInbound(batch, slot);
        return;
    };
    finishInboundWriteFlush(daemon, batch, slot, session);
}

// ============================================================================
// Inbound DANE lookup and verification
// ============================================================================

/// Kick the async DANE lookup for an inbound S2S session after the
/// post-TLS stream open revealed the remote domain (X2b). The SRV + TLSA
/// chain is _xmpps-server then _xmpp-server,
/// the top target by (priority, weight), then _port._tcp.target TLSA, with
/// the bare-domain fallback on 5269. Returns true while the lookup is in
/// flight: the caller defers the auth features until it lands, since the
/// EXTERNAL advertisement depends on the result.
pub fn performInboundDane(
    daemon: *S2sDaemon,
    batch: *ChangeList,
    session: *S2sSession,
    remote_domain: []const u8,
) bool {
    // The candidate promotes into the session's authenticated set only if
    // the SASL EXTERNAL exchange succeeds (S2).
    session.setDaneCandidate(remote_domain);

    // Captured before the resolver runs: a cached chain can complete
    // synchronously inside the query call, and its lifecycle touch can
    // close the session, so no field of it may be read afterwards.
    const slot = session.id;

    session.dane_key = daemon.next_dns_key;
    daemon.next_dns_key +%= 1;
    session.dane_lookup_pending = true;
    session.dane_phase = .srv_tls;
    session.dane_tlsa_status = .absent;
    daemon.batch = batch;
    issueInboundDaneQuery(daemon, session) catch {
        session.dane_lookup_pending = false;
        session.dane_phase = .none;
        session.dane_key = 0;
        session.stream.setDaneVerified(false);
        return false;
    };
    // A synchronous completion (cache hit) already landed through
    // finishInboundDane inside the query call, and its lifecycle touch
    // can have closed the session: the cap is absolute across touches,
    // so a slow pre-auth chain dies even when the resolver answers from
    // cache. The slot decides whether the pointer is still valid before
    // any field is read; returning true keeps the caller off the freed
    // session exactly as a still-pending lookup would.
    if (daemon.getInbound(slot) != session) return true;
    // A synchronous completion (cache hit) already landed through
    // finishInboundDane; only an in-flight lookup holds the read.
    // Inbound read interest is level-triggered: left armed while the
    // lookup pends, any peer byte spins the loop until the chain lands.
    if (session.dane_lookup_pending) {
        batch.disableRead(session.fd, daemon.inboundUdata(session.id)) catch {
            // A lost EV_DISABLE leaves the read armed on a lookup that
            // refuses every byte: the loop spins (L5). Close rather
            // than lie; returning true keeps the caller off the freed
            // session exactly as a still-pending lookup would.
            daemon.inbound_kevent_closes += 1;
            log.warn("inbound S2S id={d}: kevent disable failed; closing session", .{session.id});
            daemon.closeInbound(batch, session.id);
            return true;
        };
    }
    return true;
}

/// Send the current phase's record query for an inbound DANE lookup.
/// srv_tls: _xmpps-server SRV; srv_plain: _xmpp-server SRV; tlsa:
/// _port._tcp.target TLSA (or the _5269 fallback on the bare domain).
fn issueInboundDaneQuery(self: *S2sDaemon, session: *S2sSession) !void {
    var buf: [280]u8 = undefined;
    const qname = switch (session.dane_phase) {
        .srv_tls => try dns.srvQueryName(&buf, dns.xmpps_server_srv, session.daneDomain()),
        .srv_plain => try dns.srvQueryName(&buf, dns.xmpp_server_srv, session.daneDomain()),
        .tlsa => if (session.dane_target_len > 0)
            try dns.tlsaQueryName(&buf, session.dane_target_port, session.daneTarget())
        else
            try dns.tlsaQueryName(&buf, 5269, session.daneDomain()),
        .none => return error.NoPhase,
    };
    try self.resolver.query(qname, if (session.dane_phase == .tlsa) .tlsa else .srv, session.dane_key);
}

/// Raw record query completion demux: every inbound DANE hop carries the
/// session's dane_key; the session is found by scanning the slot table
/// (bounded by MAX_INBOUND_SESSIONS). An unknown key is a cancelled or
/// closed session; the result is freed and dropped.
pub fn onQueryDone(ctx: ?*anyopaque, session_key: usize, status: dns_async.Status, res: ?dns_async.RecordResult) void {
    const self: *S2sDaemon = @ptrCast(@alignCast(ctx));
    for (&self.inbound) |*slot| {
        const session = slot.* orelse continue;
        if (session.dane_key == session_key) {
            applyInboundDaneResult(self, session, status, res);
            return;
        }
    }
    if (res) |*r| {
        var rr = r.*;
        rr.deinitOn(self.allocator);
    }
}

/// Consume one hop of the inbound DANE chain. SRV answers are parsed and
/// ordered (priority asc, weight desc, as resolver.querySrv sorted); the
/// top target moves the chain to its TLSA query. NXDOMAIN/NODATA walks to
/// the next phase; a wire failure on the TLSA hop is lookup_failed, never
/// "no TLSA" (ADR-13).
pub fn applyInboundDaneResult(self: *S2sDaemon, session: *S2sSession, status: dns_async.Status, res: ?dns_async.RecordResult) void {
    switch (session.dane_phase) {
        .srv_tls, .srv_plain => {
            defer if (res) |*r| {
                var rr = r.*;
                rr.deinitOn(self.allocator);
            };
            if (status == .resolved and res != null) {
                var srvs: std.ArrayList(dns.SrvRecord) = .empty;
                defer {
                    for (srvs.items) |s| self.allocator.free(s.target);
                    srvs.deinit(self.allocator);
                }
                for (res.?.rrs) |rr| {
                    if (rr.rtype != @intFromEnum(dns_async.RType.srv)) continue;
                    const rec = dns.parseSrvRdata(rr.rdata, self.allocator) catch continue;
                    if (std.mem.eql(u8, rec.target, ".")) continue;
                    srvs.append(self.allocator, rec) catch continue;
                }
                if (srvs.items.len > 0) {
                    std.mem.sort(dns.SrvRecord, srvs.items, {}, dns.SrvRecord.lessThan);
                    const top = srvs.items[0];
                    // parseDnsName bounds the dotted form at 253, so a
                    // target that still cannot be staged makes this SRV
                    // set unusable and the chain walks on (H1).
                    if (session.setDaneTarget(top.target, top.port)) |_| {
                        session.dane_phase = .tlsa;
                        if (issueInboundDaneQuery(self, session)) |_| return else |_| {}
                    } else |_| {}
                }
            }
            // Empty, absent or failed SRV: walk the chain. A failed
            // _xmpps hop falls through to _xmpp like "." does; a failed
            // _xmpp hop is a temporary failure, not proof of absence.
            if (session.dane_phase == .srv_tls) {
                session.dane_phase = .srv_plain;
                if (issueInboundDaneQuery(self, session)) |_| return else |_| {}
            } else if (status != .failed) {
                // Both SRV names absent: the bare-domain fallback.
                session.setDaneTarget("", 5269) catch unreachable;
                session.dane_phase = .tlsa;
                if (issueInboundDaneQuery(self, session)) |_| return else |_| {}
            }
            finishInboundDane(self, session, .lookup_failed);
        },
        .tlsa => {
            if (status == .nxdomain) return finishInboundDane(self, session, .absent);
            if (status != .resolved or res == null) return finishInboundDane(self, session, .lookup_failed);
            defer {
                var rr = res.?;
                rr.deinitOn(self.allocator);
            }
            var recs: std.ArrayList(dns.TlsaRecord) = .empty;
            errdefer {
                for (recs.items) |r| self.allocator.free(r.association_data);
                recs.deinit(self.allocator);
            }
            // The resolver's own rule (lib/dns/async.zig): any TLSA RR
            // the answer carried is .present, with wire bytes the record
            // grammar rejects arriving as malformed placeholders the
            // verifier's record set counts but never matches;
            // .lookup_failed means nothing carried (allocation failure)
            // and no TLSA records at all is .absent.
            var saw = false;
            for (res.?.rrs) |rr| {
                if (rr.rtype != @intFromEnum(dns_async.RType.tlsa)) continue;
                saw = true;
                const rec = dns.parseTlsaRdataOrMalformed(rr.rdata, self.allocator) catch continue;
                recs.append(self.allocator, rec) catch {
                    self.allocator.free(rec.association_data);
                    continue;
                };
            }
            if (recs.items.len == 0) {
                recs.deinit(self.allocator);
                return finishInboundDane(self, session, if (saw) .lookup_failed else .absent);
            }
            session.adoptDaneTlsa(recs.items, self.allocator) catch {
                // Adoption failed: the caller still owns the records, and
                // an unpresentable set is a lookup failure, never "no
                // TLSA" and never a present-but-empty adoption.
                for (recs.items) |r| self.allocator.free(r.association_data);
                recs.deinit(self.allocator);
                return finishInboundDane(self, session, .lookup_failed);
            };
            recs.deinit(self.allocator); // items moved to the session
            finishInboundDane(self, session, .present);
        },
        .none => {
            if (res) |*r| {
                var rr = r.*;
                rr.deinitOn(self.allocator);
            }
        },
    }
}

/// Land the inbound DANE outcome: records + status stay on the session
/// (the seam PR #49 consumes), the stream learns whether DANE verified,
/// the deferred features go out, and buffered inbound data drains.
fn finishInboundDane(self: *S2sDaemon, session: *S2sSession, status: dns_async.TlsaStatus) void {
    const batch = self.batch orelse return;
    const slot = session.id;
    session.dane_lookup_pending = false;
    session.dane_phase = .none;
    session.dane_key = 0;
    session.dane_tlsa_status = status;
    // The lookup's end is progress: the features go out now and the peer
    // gets a fresh window to answer them. Without this a slow chain could
    // spend most of the lifecycle window before the peer is asked anything.
    if (session.deadline_ident != 0 and !self.touchInboundDeadline(batch, session)) return;
    // Re-arm the read interest performInboundDane held for the wait.
    batch.enableRead(session.fd, self.inboundUdata(slot)) catch {
        // A lost EV_ENABLE strands the session with reads held off
        // forever (L5): close rather than lie.
        self.inbound_kevent_closes += 1;
        log.warn("inbound S2S id={d}: kevent re-enable failed; closing session", .{session.id});
        self.closeInbound(batch, session.id);
        return;
    };

    var verified = false;
    if (status == .present) {
        verified = verifyInboundDane(self, session);
    }
    session.stream.setDaneVerified(verified);
    // A failed lookup is a temporary failure of the peer's DANE data, not
    // proof of absence: it is logged as such (and never counted as verified)
    // so an operator can tell it apart from a peer with no TLSA at all.
    if (status == .lookup_failed) {
        _ = daemon_mod.inbound_dane_lookup_failures.fetchAdd(1, .monotonic);
        log.warn("inbound DANE lookup failed for {s}: will offer dialback only", .{session.daneDomain()});
    } else {
        log.info("inbound DANE for {s}: {s} ({s})", .{
            session.daneDomain(),
            if (verified) "verified" else "not verified (will offer dialback)",
            @tagName(status),
        });
    }

    self.sendInboundFeaturesTail(batch, session);
    if (self.getInbound(slot) == null) return;
    handleInboundReadable(self, batch, slot);
}

/// Verify an inbound peer against the TLSA records DANE resolved for its
/// domain. Null means DANE could not run at all (no usable record, no
/// verification context, no TLS connection); the caller keeps dialback.
///
/// The peer chain is already on the live connection, so the same
/// `X509_verify_cert` path the outbound handshake uses runs in place. That
/// work runs on the loop thread today; plan section 4 moves it to the
/// handshake pool with ADR-11/F7.
fn verifyInboundPeer(daemon: *S2sDaemon, session: *S2sSession, tlsa_records: []const dns.TlsaRecord) ?ssl.DaneVerdict {
    // Built at startup with the other contexts; a missing one is a bug, not
    // a runtime condition, but DANE stays unavailable rather than asserting.
    const verify_ctx = if (daemon.dane_verify_ctx) |*c| c else {
        log.err("inbound: DANE verifier context missing (not built at startup)", .{});
        return null;
    };
    const tls = if (session.tls_conn) |*t| t else return null;

    const records = convertTlsaRecords(daemon.allocator, tlsa_records) catch return null;
    defer daemon.allocator.free(records);

    // The stream's from-domain is the only identifier known before the
    // session authenticates; the SRV target is not ours to assume inbound.
    var names_buf: [1][]const u8 = undefined;
    names_buf[0] = session.daneDomain();
    var state = ssl.initDane(daemon.allocator, .{ .names = &names_buf }, records) catch |err| {
        log.warn("inbound {s}: cannot build DANE state: {}", .{ session.daneDomain(), err });
        return null;
    };
    defer state.deinit();
    if (state.set.len() == 0) return null;

    return tls.conn.verifyPeerDane(verify_ctx, &state);
}

/// True only for a verified peer; every other outcome keeps dialback.
fn verifyInboundDane(daemon: *S2sDaemon, session: *S2sSession) bool {
    const verdict = verifyInboundPeer(daemon, session, session.dane_tlsa_records) orelse return false;
    return verdict.outcome == .verified;
}

// ============================================================================
// Tests
// ============================================================================

fn connectInboundForTest(daemon: *S2sDaemon) !posix.fd_t {
    try daemon.listen("127.0.0.1", 0);
    if (std.c.fcntl(daemon.listener_fd, std.c.F.SETFL, @as(c_int, 0)) != 0) {
        return error.SetBlockingFailed;
    }
    var addr: std.c.sockaddr.in = undefined;
    var addr_len: posix.socklen_t = @sizeOf(std.c.sockaddr.in);
    if (std.c.getsockname(daemon.listener_fd, @ptrCast(&addr), &addr_len) != 0) {
        return error.GetSockNameFailed;
    }

    const client_fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    errdefer posix.close(client_fd);
    var connect_addr = std.c.sockaddr.in{
        .port = addr.port,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    try posix.connect(client_fd, @ptrCast(&connect_addr), @sizeOf(std.c.sockaddr.in));
    const slot = (try daemon.acceptInbound()) orelse return error.NoSlot;
    try std.testing.expectEqual(@as(usize, 0), slot);
    const session = daemon.getInbound(slot) orelse return error.NoSession;
    if (std.c.fcntl(session.fd, std.c.F.SETFL, @as(c_int, 0)) != 0) {
        return error.SetBlockingFailed;
    }
    return client_fd;
}

fn attachInboundSocketpairForTest(daemon: *S2sDaemon, slot: usize) !posix.fd_t {
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds) != 0) {
        return error.SocketPairFailed;
    }
    var daemon_owns_fd = false;
    errdefer if (!daemon_owns_fd) posix.close(fds[0]);
    errdefer posix.close(fds[1]);

    const session = try daemon.allocator.create(S2sSession);
    session.* = S2sSession.init(fds[0], slot, daemon.local_domain, daemon.allocator) catch |err| {
        daemon.allocator.destroy(session);
        return err;
    };
    daemon.inbound[slot] = session;
    daemon_owns_fd = true;
    const reader = try daemon.allocator.create(XmlReader);
    reader.* = XmlReader.init(daemon.allocator);
    reader.setMaxItemBytes(xml.max_item_bytes_pre_auth);
    reader.setRawItemCapture(true);
    daemon.readers[slot] = reader;
    return fds[1];
}

fn feedInboundForTest(daemon: *S2sDaemon, batch: *ChangeList, peer_fd: posix.fd_t, payload: []const u8) !void {
    var offset: usize = 0;
    while (offset < payload.len) {
        const end = @min(offset + 2048, payload.len);
        try std.testing.expectEqual(end - offset, try posix.write(peer_fd, payload[offset..end]));
        batch.reset();
        handleInboundReadable(daemon, batch, 0);
        offset = end;
        if (daemon.getInbound(0) == null) break;
    }
}

test "S2sDaemon: G5 an XML error is flushed once and closes the session" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const client_fd = try connectInboundForTest(&daemon);
    defer posix.close(client_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    _ = try posix.write(client_fd, "<foo/>");
    handleInboundReadable(&daemon, &batch, 0);

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [2048]u8 = undefined;
    const n = try posix.read(client_fd, &response);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, response[0..n], "<stream:error>"));
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "not-well-formed") != null);
    try std.testing.expectEqual(@as(usize, 0), try posix.read(client_fd, &response));
}

test "S2sDaemon: E6 an over-long token maps to policy-violation at the call site" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();

    const payload = try alloc.alloc(u8, xml.scanner.max_token_bytes + 2);
    defer alloc.free(payload);
    payload[0] = '<';
    @memset(payload[1..], 'a');
    try feedInboundForTest(&daemon, &batch, peer_fd, payload);

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [4096]u8 = undefined;
    const n = try posix.read(peer_fd, &response);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, response[0..n], "<stream:error>"));
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "policy-violation") != null);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "not-well-formed") == null);
}

test "S2sDaemon: G5 a small pre-auth item cap closes an unterminated stanza" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const client_fd = try connectInboundForTest(&daemon);
    defer posix.close(client_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='b.example' to='a.example' version='1.0'>";
    _ = try posix.write(client_fd, stream_open);
    handleInboundReadable(&daemon, &batch, 0);
    try std.testing.expect(daemon.getInbound(0) != null);
    // Pre-TLS the only legitimate element is the STARTTLS request: the
    // cap this test exercises is the pre-AUTH one, so the stream stands
    // in the post-TLS auth phase where stanzas are still not established
    // traffic and the reader cap is what closes them.
    daemon.getInbound(0).?.stream.state = .features_auth;

    _ = try posix.write(client_fd, "<iq>");
    handleInboundReadable(&daemon, &batch, 0);
    // The synchronous test invokes the readable handler directly, so loopback
    // readiness races must not block it.
    const nb: c_int = @bitCast(std.c.O{ .NONBLOCK = true });
    if (std.c.fcntl(daemon.getInbound(0).?.fd, std.c.F.SETFL, nb) != 0) {
        return error.SetNonblockingFailed;
    }
    for (0..20_000) |_| {
        if (daemon.getInbound(0) == null) break;
        batch.reset();
        _ = try posix.write(client_fd, "<a/>");
        handleInboundReadable(&daemon, &batch, 0);
    }

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [16384]u8 = undefined;
    const n = try posix.read(client_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "policy-violation") != null);
}

test "S2sDaemon: G5 the pre-auth cap covers an unterminated stream header" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const client_fd = try connectInboundForTest(&daemon);
    defer posix.close(client_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    _ = try posix.write(client_fd, "<stream:stream xmlns='jabber:server' from='");
    handleInboundReadable(&daemon, &batch, 0);
    try std.testing.expect(daemon.getInbound(0) != null);

    const nb: c_int = @bitCast(std.c.O{ .NONBLOCK = true });
    if (std.c.fcntl(daemon.getInbound(0).?.fd, std.c.F.SETFL, nb) != 0) {
        return error.SetNonblockingFailed;
    }
    const chunk = [_]u8{'a'} ** 64;
    for (0..2000) |_| {
        if (daemon.getInbound(0) == null) break;
        batch.reset();
        _ = try posix.write(client_fd, &chunk);
        handleInboundReadable(&daemon, &batch, 0);
    }

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [2048]u8 = undefined;
    const n = try posix.read(client_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "policy-violation") != null);
}

test "S2sDaemon: G4 a stanza beyond the authenticated item cap is rejected whole" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("b.example"));

    const prefix = "<message from='b.example' to='alice@a.example'><body>";
    const suffix = "</body></message>";
    const payload = try alloc.alloc(u8, prefix.len + 21_000 + suffix.len);
    defer alloc.free(payload);
    @memcpy(payload[0..prefix.len], prefix);
    @memset(payload[prefix.len..][0..21_000], 'x');
    @memcpy(payload[prefix.len + 21_000 ..], suffix);
    try feedInboundForTest(&daemon, &batch, peer_fd, payload);

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [4096]u8 = undefined;
    const n = try posix.read(peer_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "policy-violation") != null);
}

test "S2sDaemon: X1 an over-16 KiB stanza is forwarded whole through IPC" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("b.example"));

    const prefix = "<message from='b.example' to='alice@a.example'><body>";
    const suffix = "</body></message>";
    const payload = try alloc.alloc(u8, xml.max_item_bytes_authenticated);
    defer alloc.free(payload);
    @memcpy(payload[0..prefix.len], prefix);
    @memset(payload[prefix.len..][0 .. payload.len - prefix.len - suffix.len], 'x');
    @memcpy(payload[payload.len - suffix.len ..], suffix);
    try feedInboundForTest(&daemon, &batch, peer_fd, payload);

    try std.testing.expect(daemon.getInbound(0) != null);
    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings(payload, msg.s2s_inbound.stanza_xml);
}

test "S2sDaemon: X1 inbound stanza forwarding preserves exact wire bytes" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:ext='urn:ext' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("b.example"));

    const stanza = "<presence custom=\"q\" from='bob@b.example/res' to='alice@a.example' id='p1' xmlns:ext='urn:ext'><ext:child ext:a='1'><leaf> a &amp; b </leaf></ext:child><received xmlns='urn:xmpp:receipts'/></presence>";
    const cut = stanza.len / 2;
    try feedInboundForTest(&daemon, &batch, peer_fd, stanza[0..cut]);
    try feedInboundForTest(&daemon, &batch, peer_fd, stanza[cut..]);

    try std.testing.expect(daemon.getInbound(0) != null);
    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings(stanza, msg.s2s_inbound.stanza_xml);
}

test "S2sDaemon: X1 an inherited extension prefix is bound on the forwarded root" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:ext='urn:ext' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("b.example"));

    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='bob@b.example' to='alice@a.example'><ext:child ext:a='1'><ext:leaf>exact  bytes</ext:leaf></ext:child></message>");

    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings(
        "<message from='bob@b.example' to='alice@a.example' xmlns:ext='urn:ext'><ext:child ext:a='1'><ext:leaf>exact  bytes</ext:leaf></ext:child></message>",
        msg.s2s_inbound.stanza_xml,
    );
}

test "S2sDaemon: X1 an attribute-limit stanza keeps validated facts across namespace materialization" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:ext='urn:ext' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("b.example"));

    // from/to/type/id plus 60 extension attributes are exactly the ingress
    // reader's 64-attribute acceptance boundary. Materializing the inherited
    // ext binding then creates a 65-attribute root on the IPC payload.
    var stanza_builder: std.ArrayList(u8) = .{};
    defer stanza_builder.deinit(alloc);
    var expected_builder: std.ArrayList(u8) = .{};
    defer expected_builder.deinit(alloc);
    const root_open = "<message from='bob@b.example' to='alice@a.example' type='chat' id='boundary&#x31;'";
    try stanza_builder.appendSlice(alloc, root_open);
    try expected_builder.appendSlice(alloc, root_open);
    for (0..60) |i| {
        var attr_buf: [32]u8 = undefined;
        const attr = try std.fmt.bufPrint(&attr_buf, " a{d}='v{d}'", .{ i, i });
        try stanza_builder.appendSlice(alloc, attr);
        try expected_builder.appendSlice(alloc, attr);
    }
    try stanza_builder.appendSlice(alloc, "><ext:child/><body>federated</body></message>");
    try expected_builder.appendSlice(alloc, " xmlns:ext='urn:ext'><ext:child/><body>federated</body></message>");

    try feedInboundForTest(&daemon, &batch, peer_fd, stanza_builder.items);

    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings(expected_builder.items, msg.s2s_inbound.stanza_xml);
    try std.testing.expectEqualStrings("message", msg.s2s_inbound.stanza_tag);
    try std.testing.expectEqualStrings("jabber:server", msg.s2s_inbound.stanza_namespace);
    try std.testing.expectEqualStrings("chat", msg.s2s_inbound.stanza_type);
    try std.testing.expectEqualStrings("boundary1", msg.s2s_inbound.stanza_id);
}

test "S2sDaemon: X1 an extension binding spelled stream survives an alternate stream root prefix" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<s:stream xmlns='jabber:server' xmlns:s='http://etherx.jabber.org/streams' xmlns:stream='urn:ext' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("b.example"));

    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='bob@b.example' to='alice@a.example'><stream:child stream:a='1'/></message>");

    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings(
        "<message from='bob@b.example' to='alice@a.example' xmlns:stream='urn:ext'><stream:child stream:a='1'/></message>",
        msg.s2s_inbound.stanza_xml,
    );
}

test "F6: inbound S2S stanza to= on the local domain is prepared before forwarding" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "localhost");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='remote.example' to='localhost' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("remote.example"));

    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='Peer@Remote.Example' to='NaplesTB@LOCALHOST'><body>hi</body></message>");

    try std.testing.expect(daemon.getInbound(0) != null);
    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("naplestb@localhost", msg.s2s_inbound.to_jid);
    try std.testing.expectEqualStrings("Peer@Remote.Example", msg.s2s_inbound.from_jid);
    try std.testing.expectEqualStrings(
        "<message from='Peer@Remote.Example' to='naplestb@localhost'><body>hi</body></message>",
        msg.s2s_inbound.stanza_xml,
    );
}

test "F6: an unprepareable inbound to= drops only that stanza" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "localhost");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='remote.example' to='localhost' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("remote.example"));

    // to='@localhost' passes address validation (its domain is served) but
    // fails preparation on the empty localpart: drop the stanza only.
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='peer@remote.example' to='@localhost'><body>x</body></message>");
    try std.testing.expect(daemon.getInbound(0) != null);
    const ipc = daemon.ipc.getClient(0).?;
    try std.testing.expectEqual(@as(usize, 0), ipc.pendingSendBytes());

    // The stream still forwards a following valid stanza.
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='peer@remote.example' to='juliet@localhost'><body>y</body></message>");
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("juliet@localhost", msg.s2s_inbound.to_jid);
}

test "F6: an unprepareable inbound from= fails the stream invalid-from" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "localhost");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='remote.example' to='localhost' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("remote.example"));

    // from='@remote.example' names an authenticated domain so validation
    // passes, but the empty localpart fails preparation: invalid-from.
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='@remote.example' to='juliet@localhost'><body>x</body></message>");

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [4096]u8 = undefined;
    const n = try posix.read(peer_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "invalid-from") != null);
}

test "F6: an over-long inbound to= drops only that stanza" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "localhost");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='remote.example' to='localhost' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("remote.example"));

    // to= beyond the RFC 7622 wire cap: the truncated prefix must not be
    // routed, the stanza drops, and the stream survives.
    var stanza: [4600]u8 = undefined;
    const prefix = "<message from='peer@remote.example' to='";
    const suffix = "@localhost'><body>x</body></message>";
    @memcpy(stanza[0..prefix.len], prefix);
    @memset(stanza[prefix.len .. stanza.len - suffix.len], 'a');
    @memcpy(stanza[stanza.len - suffix.len ..], suffix);
    try feedInboundForTest(&daemon, &batch, peer_fd, &stanza);
    try std.testing.expect(daemon.getInbound(0) != null);
    const ipc = daemon.ipc.getClient(0).?;
    try std.testing.expectEqual(@as(usize, 0), ipc.pendingSendBytes());

    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='peer@remote.example' to='juliet@localhost'><body>y</body></message>");
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("juliet@localhost", msg.s2s_inbound.to_jid);
}

test "F6: a JID-length inbound to= forwards intact" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "localhost");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) {
        return error.SocketPairFailed;
    }
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{
        .fd = ipc_fds[0],
        .alloc = alloc,
        .active = true,
    };

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='remote.example' to='localhost' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("remote.example"));

    // A legal 1033-octet local JID (1023-octet localpart) is over the old
    // 512 capture; it must forward whole, not drop or truncate.
    var local: [1023]u8 = undefined;
    @memset(&local, 'u');
    var stanza: [1400]u8 = undefined;
    const prefix = "<message from='peer@remote.example' to='";
    const mid = "@localhost'><body>x</body></message>";
    @memcpy(stanza[0..prefix.len], prefix);
    @memcpy(stanza[prefix.len..][0..local.len], &local);
    @memcpy(stanza[prefix.len + local.len ..][0..mid.len], mid);
    const wire = stanza[0 .. prefix.len + local.len + mid.len];
    try feedInboundForTest(&daemon, &batch, peer_fd, wire);

    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    var want_buf: [1100]u8 = undefined;
    const want = try std.fmt.bufPrint(&want_buf, "{s}@localhost", .{&local});
    try std.testing.expectEqualStrings(want, msg.s2s_inbound.to_jid);
}

test "F6: an over-long inbound from= fails the stream invalid-from" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "localhost");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='remote.example' to='localhost' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("remote.example"));

    // from= beyond the wire cap: validation must never see the truncated
    // prefix, so the stream fails invalid-from like any bad sender.
    var stanza: [4600]u8 = undefined;
    const prefix = "<message from='";
    const suffix = "@remote.example' to='juliet@localhost'><body>x</body></message>";
    @memcpy(stanza[0..prefix.len], prefix);
    @memset(stanza[prefix.len .. stanza.len - suffix.len], 'b');
    @memcpy(stanza[stanza.len - suffix.len ..], suffix);
    try feedInboundForTest(&daemon, &batch, peer_fd, &stanza);

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [4096]u8 = undefined;
    const n = try posix.read(peer_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "invalid-from") != null);
}

test "S2sDaemon: stanza reject path resets before closeInbound frees" {
    // resetStanza must run BEFORE closeInbound destroys the session here:
    // DebugAllocator re-poisons with its own magic, so wrap c_allocator to
    // observe the right order on the chunk.
    var pf = PoisonOnFreeAllocator{ .inner = std.heap.c_allocator };
    const alloc = pf.allocator();
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer {
        daemon.deinit();
        pf.releaseQuarantine();
    }

    try daemon.listen("127.0.0.1", 0);
    var addr: std.c.sockaddr.in = undefined;
    var addr_len: posix.socklen_t = @sizeOf(std.c.sockaddr.in);
    _ = std.c.getsockname(daemon.listener_fd, @ptrCast(&addr), &addr_len);
    const client_fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    defer posix.close(client_fd);
    const connect_addr = std.c.sockaddr.in{ .port = addr.port, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    posix.connect(client_fd, @ptrCast(&connect_addr), @sizeOf(std.c.sockaddr.in)) catch |err| {
        if (err != error.WouldBlock) return err;
    };
    std.Thread.sleep(10 * std.time.ns_per_ms);

    const slot = (try daemon.acceptInbound()) orelse return error.NoSlot;
    const session = daemon.getInbound(slot).?;

    // A from= with nothing authenticated rejects (invalid_from).
    session.startStanza(.{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:server",
        .attributes = &.{
            .{ .name = "from", .local_name = "from", .prefix = "", .value = "eve@evil.example" },
            .{ .name = "to", .local_name = "to", .prefix = "", .value = "juliet@us.example" },
        },
        .self_closing = true,
    });

    const reader = daemon.readers[slot].?;
    const wire = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='evil.example' to='us.example' version='1.0'>" ++
        "<message from='eve@evil.example' to='juliet@us.example'/>";
    var wire_pos: usize = 0;
    var scan_guard: usize = 0;
    while (reader.lastRawItem() == null and scan_guard < 100) : (scan_guard += 1) {
        _ = try reader.next(wire, &wire_pos);
    }
    try std.testing.expect(reader.lastRawItem() != null);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    dispatchInboundStanza(&daemon, session, reader, &cl);
    try std.testing.expect(daemon.getInbound(slot) == null); // rejected and closed

    // The session chunk is still poison-filled: if resetStanza had run
    // after the free it would have written stanza_active to false through
    // the stale pointer, and the quarantined fill would show it.
    try std.testing.expect(pf.biggest_freed_len >= @sizeOf(S2sSession));
    try pf.checkQuarantine();
}

test "S2sDaemon: an inbound read-blocked TLS write waits for readable progress" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var peer = try attachInboundTestTls(&daemon, in1.session, in1.peer_fd);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    // The established server SSL is put back into accept state only as a
    // deterministic WANT_READ shape, matching the outbound event-state rig.
    // Both ends otherwise remain userland TLS on loopback (PR 296498).
    tc.SSL_set_accept_state(@ptrCast(in1.session.tls_conn.?.conn.ssl));
    try in1.session.queueWrite("pinned-by-inbound-tls");
    try std.testing.expect((try in1.session.flushWrite()) == .want_read);
    try std.testing.expect(in1.session.hasPendingWrite());

    // Writable readiness is the wrong direction for this retry: dispatching
    // it must not re-arm another writable turn while the pinned write is
    // waiting for TLS input.
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const attempts_before_writable = in1.session.write_flush_attempts;
    handleInboundWritable(&daemon, &cl, 1);
    try std.testing.expectEqual(attempts_before_writable, in1.session.write_flush_attempts);
    try std.testing.expectEqual(@as(usize, 0), cl.count());
    try std.testing.expect(daemon.getInbound(1) == in1.session);

    // Bytes queued behind the pin do not unlock it; only input progress does.
    try in1.session.queueWrite("queued-behind-pin");
    const attempts_before_producer = in1.session.write_flush_attempts;
    handleInboundWritable(&daemon, &cl, 1);
    try std.testing.expectEqual(attempts_before_producer, in1.session.write_flush_attempts);
    try std.testing.expect(in1.session.hasPendingWrite());
    try std.testing.expect(daemon.getInbound(1) == in1.session);

    // Feed the accept-state machine a real client flight through a raw
    // relay. After the handshake input is consumed, readable dispatch must
    // explicitly resume the pinned write rather than stop at receive work.
    const relay_fds = try makeS2sTestTcpPair();
    defer posix.close(relay_fds[0]);
    defer posix.close(relay_fds[1]);
    var relay_client = try SslConn.initClient(daemon.tls_client_ctx.?, relay_fds[0], "localhost");
    defer relay_client.deinit();
    _ = relay_client.doHandshake() catch {};
    try std.testing.expect((try moveRawTlsFlight(relay_fds[1], in1.peer_fd)) > 0);

    const attempts_before_read = in1.session.write_flush_attempts;
    cl.reset();
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) == in1.session);
    try std.testing.expectEqual(attempts_before_read + 1, in1.session.write_flush_attempts);
}

test "S2sDaemon: a TLS read wanting writable progress arms the writable retry" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInboundTcp(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // A connect-state SSL_read first owes a ClientHello. Keep the kernel send
    // queue full so that read cannot make the output progress it needs.
    const sndbuf: c_int = 8192;
    try posix.setsockopt(in1.session.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var filler: [4096]u8 = undefined;
    @memset(&filler, 'x');
    var blocked_rounds: u8 = 0;
    while (blocked_rounds < 4) {
        _ = posix.write(in1.session.fd, &filler) catch |err| switch (err) {
            error.WouldBlock => {
                blocked_rounds += 1;
                std.Thread.sleep(2 * std.time.ns_per_ms);
                continue;
            },
            else => return error.FillFailed,
        };
        blocked_rounds = 0;
    }

    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();
    in1.session.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, in1.session.fd, null) };
    in1.session.tls_state = .established;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    handleInboundReadable(&daemon, &cl, 1);

    try std.testing.expect(daemon.getInbound(1) == in1.session);
    try std.testing.expectEqual(session_mod.ReadRetryState.write, in1.session.read_retry);
    // One one-shot writable edge for the retry, and read interest held off
    // for the wait.
    try std.testing.expectEqual(@as(usize, 2), cl.count());
    const ev = cl.slice()[0];
    try std.testing.expect(ev.filter == std.c.EVFILT.WRITE);
    try std.testing.expect(ev.flags & std.c.EV.ONESHOT != 0);
    const hold = cl.slice()[1];
    try std.testing.expect(hold.filter == std.c.EVFILT.READ);
    try std.testing.expect(hold.flags & std.c.EV.DISABLE != 0);
    // The hold keeps the session's dispatch tag: a change to an existing
    // knote rewrites its udata.
    try std.testing.expectEqual(daemon.inboundUdata(1), hold.udata);

    // Ordinary readable dispatch must not retry a read the writable pass
    // owns: no receive attempt on the wrong readiness direction and no new
    // writable registration, however often the read edge wakes the loop.
    cl.reset();
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expectEqual(@as(usize, 0), cl.count());
    try std.testing.expectEqual(session_mod.ReadRetryState.write, in1.session.read_retry);

    // A producer answering during this window must not reach the transport
    // before the pending read is retried: the dialback answer stays queued
    // for the writable pass that owns the read retry, which also stages
    // nothing while that pass is pending.
    const attempts_before_producer = in1.session.write_flush_attempts;
    answerDbResultInvalid(&daemon, &cl, in1.session, "them.example", "them.example");
    try std.testing.expectEqual(attempts_before_producer, in1.session.write_flush_attempts);
    try std.testing.expect(in1.session.hasPendingWrite());
    try std.testing.expectEqual(@as(usize, 0), cl.count());

    // Both events in one batch: a readable that arrives while the writable
    // pass owns the retry stays gated, before or after that writable, and
    // only the writable pass clears the state and invokes the receive
    // driver. Output is still blocked here, so each writable re-drive stalls
    // again and re-arms.
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expectEqual(@as(usize, 0), cl.count());
    handleInboundWritable(&daemon, &cl, 1);
    try std.testing.expectEqual(session_mod.ReadRetryState.write, in1.session.read_retry);
    const staged_after_writable = cl.count();
    try std.testing.expectEqual(@as(usize, 2), staged_after_writable);
    try std.testing.expect(cl.slice()[0].filter == std.c.EVFILT.WRITE);
    try std.testing.expect(cl.slice()[1].filter == std.c.EVFILT.READ);
    try std.testing.expect(cl.slice()[1].flags & std.c.EV.DISABLE != 0);
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expectEqual(staged_after_writable, cl.count());

    // Once output space exists, the writable pass re-drives the read first.
    // The connect-state SSL_read can then send its ClientHello and returns to
    // ordinary read starvation rather than re-arming writable readiness.
    var drain_buf: [8192]u8 = undefined;
    var drained: usize = 0;
    while (true) {
        const n = posix.read(in1.peer_fd, &drain_buf) catch |err| switch (err) {
            error.WouldBlock => break,
            else => return error.DrainFailed,
        };
        if (n == 0) break;
        drained += n;
    }
    try std.testing.expect(drained > 0);
    try std.testing.expect(try waitFdEvent(in1.session.fd, std.c.EVFILT.WRITE, 1000));
    cl.reset();
    handleInboundWritable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) == in1.session);
    try std.testing.expectEqual(session_mod.ReadRetryState.none, in1.session.read_retry);
    // The answer's single flush attempt belongs to this pass, after the read
    // re-drive. It stays queued: a connect-state connection cannot put
    // application data on the wire before the handshake completes, so the
    // re-drive arms one writable edge for the outbox. The retry's read hold
    // is lifted after it, now that the re-drive no longer needs output.
    try std.testing.expectEqual(attempts_before_producer + 1, in1.session.write_flush_attempts);
    try std.testing.expect(in1.session.hasPendingWrite());
    try std.testing.expectEqual(@as(usize, 2), cl.count());
    const outbox_arm = cl.slice()[0];
    try std.testing.expect(outbox_arm.filter == std.c.EVFILT.WRITE);
    try std.testing.expect(outbox_arm.flags & std.c.EV.ONESHOT != 0);
    const lifted = cl.slice()[1];
    try std.testing.expect(lifted.filter == std.c.EVFILT.READ);
    try std.testing.expect(lifted.flags & std.c.EV.ENABLE != 0);
    try std.testing.expectEqual(daemon.inboundUdata(1), lifted.udata);
}

test "S2sDaemon: a lifted read hold routes the next readable event to its session" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInboundTcp(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // The session's persistent read registration with its dispatch tag, on a
    // real kqueue: the loop routes an inbound readable event by this tag.
    const kq = try posix.kqueue();
    defer posix.close(kq);
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var events: [8]posix.Kevent = undefined;
    const nowait: posix.timespec = .{ .sec = 0, .nsec = 0 };
    try cl.addRead(in1.session.fd, daemon.inboundUdata(1));
    try std.testing.expectEqual(@as(usize, 0), try posix.kevent(kq, cl.slice(), &events, &nowait));

    // A connect-state SSL_read first owes a ClientHello. Keep the kernel send
    // queue full so that read cannot make the output progress it needs.
    const sndbuf: c_int = 8192;
    try posix.setsockopt(in1.session.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var filler: [4096]u8 = undefined;
    @memset(&filler, 'x');
    var blocked_rounds: u8 = 0;
    while (blocked_rounds < 4) {
        _ = posix.write(in1.session.fd, &filler) catch |err| switch (err) {
            error.WouldBlock => {
                blocked_rounds += 1;
                std.Thread.sleep(2 * std.time.ns_per_ms);
                continue;
            },
            else => return error.FillFailed,
        };
        blocked_rounds = 0;
    }

    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();
    in1.session.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, in1.session.fd, null) };
    in1.session.tls_state = .established;

    // The read stalls on output progress: the retry arms the writable edge
    // and holds the read off, on the real kqueue.
    cl.reset();
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expectEqual(session_mod.ReadRetryState.write, in1.session.read_retry);
    try std.testing.expectEqual(@as(usize, 0), try posix.kevent(kq, cl.slice(), &events, &nowait));

    // Output space appears: the one-shot writable edge fires on the real
    // kqueue, and that pass re-drives the read, then lifts the hold.
    var drain_buf: [8192]u8 = undefined;
    while (true) {
        const n = posix.read(in1.peer_fd, &drain_buf) catch |err| switch (err) {
            error.WouldBlock => break,
            else => return error.DrainFailed,
        };
        if (n == 0) break;
    }
    var wait: posix.timespec = .{ .sec = 1, .nsec = 0 };
    const fired = try posix.kevent(kq, &.{}, &events, &wait);
    try std.testing.expectEqual(@as(usize, 1), fired);
    try std.testing.expectEqual(std.c.EVFILT.WRITE, events[0].filter);
    try std.testing.expectEqual(daemon.inboundUdata(1), events[0].udata);
    cl.reset();
    handleInboundWritable(&daemon, &cl, 1);
    try std.testing.expectEqual(session_mod.ReadRetryState.none, in1.session.read_retry);
    try std.testing.expectEqual(@as(usize, 0), try posix.kevent(kq, cl.slice(), &events, &nowait));

    // The next peer byte must come back tagged for this session. A lift that
    // rewrites the knote's udata delivers tag 0, and the loop routes that
    // nowhere: the session is silently stranded.
    _ = try posix.write(in1.peer_fd, "x");
    const delivered = try posix.kevent(kq, &.{}, &events, &wait);
    try std.testing.expectEqual(@as(usize, 1), delivered);
    try std.testing.expectEqual(std.c.EVFILT.READ, events[0].filter);
    try std.testing.expectEqual(daemon.inboundUdata(1), events[0].udata);
}

test "S2sDaemon: a post-SASL empty receive returns to kqueue readiness" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var peer = try attachInboundTestTls(&daemon, in1.session, in1.peer_fd);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    in1.session.setDaneCandidate("them.example");
    in1.session.stream.setDaneVerified(true);
    in1.session.stream.state = .features_auth;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    executeAction(&daemon, in1.session, .send_sasl_success, &cl);

    // SASL success committed the post-auth restart state. Drain the proof
    // before measuring the empty turn.
    try std.testing.expect(in1.session.stream.authenticated);
    try std.testing.expectEqual(stream_mod.S2sStreamState.awaiting_stream_open_tls, in1.session.stream.state);
    var wire: [2048]u8 = undefined;
    const success = wire[0..drainTlsPeer(&peer, &wire)];
    try std.testing.expect(std.mem.indexOf(u8, success, "<success") != null);

    // No restart and no socket input: the re-drive must end instead of
    // recursively re-entering the same state. Nothing is owed to the write
    // side once the success drained.
    const attempts_before_empty = in1.session.write_flush_attempts;
    cl.reset();
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) == in1.session);
    try std.testing.expectEqual(stream_mod.S2sStreamState.awaiting_stream_open_tls, in1.session.stream.state);
    try std.testing.expectEqual(attempts_before_empty, in1.session.write_flush_attempts);
    try std.testing.expectEqual(@as(usize, 0), cl.count());
}

test "S2sDaemon: a write-stalled post-SASL success arms writable readiness" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInboundTcp(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    const sndbuf: c_int = 1024;
    try posix.setsockopt(in1.session.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var peer = try attachInboundTestTls(&daemon, in1.session, in1.peer_fd);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    // Leave a large TLS write stalled in the kernel-facing outbox. The
    // success queued behind it is valid TLS application data, but cannot
    // make progress until writable readiness arrives.
    var filler: [16384]u8 = undefined;
    @memset(&filler, 'f');
    try in1.session.queueWrite(&filler);
    const stalled = try in1.session.flushWrite();
    if (stalled == .drained) return error.SkipZigTest;
    try std.testing.expect(stalled == .want_write);
    try std.testing.expectEqual(session_mod.WriteRetryState.write, in1.session.write_retry);

    in1.session.setDaneCandidate("them.example");
    in1.session.stream.setDaneVerified(true);
    in1.session.stream.state = .features_auth;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    executeAction(&daemon, in1.session, .send_sasl_success, &cl);
    cl.reset();
    const attempts_before_read = in1.session.write_flush_attempts;
    handleInboundReadable(&daemon, &cl, 1);

    // The empty read turn must not recursively chase the restart. Since
    // the write needs output progress, the shared finish path arms exactly
    // the one-shot writable edge instead.
    try std.testing.expect(daemon.getInbound(1) == in1.session);
    try std.testing.expect(in1.session.stream.authenticated);
    try std.testing.expectEqual(stream_mod.S2sStreamState.awaiting_stream_open_tls, in1.session.stream.state);
    try std.testing.expect(in1.session.hasPendingWrite());
    try std.testing.expectEqual(attempts_before_read, in1.session.write_flush_attempts);
    try std.testing.expectEqual(@as(usize, 1), cl.count());
    const ev = cl.slice()[0];
    try std.testing.expect(ev.filter == std.c.EVFILT.WRITE);
    try std.testing.expect(ev.flags & std.c.EV.ONESHOT != 0);
}

test "S2sDaemon: a read-stalled post-SASL success resumes from readable progress" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var peer = try attachInboundTestTls(&daemon, in1.session, in1.peer_fd);
    defer {
        peer.shutdown();
        peer.deinit();
    }

    in1.session.setDaneCandidate("them.example");
    in1.session.stream.setDaneVerified(true);
    in1.session.stream.state = .features_auth;

    // Accept-state TLS makes the success write need read progress. That
    // pins the exact retry before the stream enters the post-SASL wait.
    tc.SSL_set_accept_state(@ptrCast(in1.session.tls_conn.?.conn.ssl));
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    executeAction(&daemon, in1.session, .send_sasl_success, &cl);
    try std.testing.expect(in1.session.stream.authenticated);
    try std.testing.expectEqual(stream_mod.S2sStreamState.awaiting_stream_open_tls, in1.session.stream.state);
    try std.testing.expectEqual(session_mod.WriteRetryState.read, in1.session.write_retry);

    // Feed the accept-state machine a real client flight through a raw
    // relay. The post-SASL readable path must reach the shared read-resume
    // instead of recursively waiting for a restart that has not arrived.
    const relay_fds = try makeS2sTestTcpPair();
    defer posix.close(relay_fds[0]);
    defer posix.close(relay_fds[1]);
    var relay_client = try SslConn.initClient(daemon.tls_client_ctx.?, relay_fds[0], "localhost");
    defer relay_client.deinit();
    _ = relay_client.doHandshake() catch {};
    try std.testing.expect((try moveRawTlsFlight(relay_fds[1], in1.peer_fd)) > 0);

    const attempts_before_read = in1.session.write_flush_attempts;
    cl.reset();
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) == in1.session);
    try std.testing.expectEqual(stream_mod.S2sStreamState.awaiting_stream_open_tls, in1.session.stream.state);
    try std.testing.expectEqual(attempts_before_read + 1, in1.session.write_flush_attempts);
}

test "S2sDaemon: inbound address validation enforces authenticated domain and served host (T351)" {
    const local = "us.example";
    const muc = "conference.us.example";

    // Happy: authenticated from= to our domain (full and bare forms).
    try std.testing.expect(validateInboundAddress(local, muc, true, "romeo@them.example/orchard", "juliet@us.example/capulet") == null);
    try std.testing.expect(validateInboundAddress(local, muc, true, "them.example", "us.example") == null);

    // from= with a domain but the session has no authentication for any of
    // it (auth_ok=false covers forging peers AND never-authenticated ones).
    try std.testing.expectEqual(StreamError.invalid_from, validateInboundAddress(local, muc, false, "user@them.example", "juliet@us.example").?);
    // A bare "from=naked" IS a valid domain JID; it is only rejected because
    // nothing authenticates it (auth_ok=false comes from the session set).
    try std.testing.expectEqual(StreamError.invalid_from, validateInboundAddress(local, muc, false, "naked", "juliet@us.example").?);
    // Truly empty from= is a format rejection regardless.
    try std.testing.expectEqual(StreamError.invalid_from, validateInboundAddress(local, muc, true, "", "juliet@us.example").?);

    // Right sender, wrong destination domain (we do not serve it).
    try std.testing.expectEqual(StreamError.host_unknown, validateInboundAddress(local, muc, true, "romeo@them.example", "someone@else.example").?);
    try std.testing.expectEqual(StreamError.host_unknown, validateInboundAddress(local, muc, true, "romeo@them.example/c", "someone@else.example/x").?);

    // The MUC host is served for federation (conference.<host>); without a
    // muc_host configured it gets host-unknown.
    try std.testing.expect(validateInboundAddress(local, muc, true, "romeo@them.example", "r@conference.us.example") == null);
    try std.testing.expectEqual(StreamError.host_unknown, validateInboundAddress(local, null, true, "romeo@them.example", "r@conference.us.example").?);

    // Compares are case-insensitive.
    try std.testing.expect(validateInboundAddress(local, "CONFERENCE.us.example", true, "romeo@them.example", "r@Conference.US.example") == null);
    try std.testing.expect(validateInboundAddress(local, muc, true, "romeo@them.example", "juliet@US.example") == null);
}

test "S2sDaemon: jidDomain cuts at the resource separator before the localpart" {
    try std.testing.expectEqualStrings("them.example", jidDomain("user@them.example"));
    try std.testing.expectEqualStrings("them.example", jidDomain("user@them.example/orchard"));
    try std.testing.expectEqualStrings("them.example", jidDomain("them.example"));
    try std.testing.expectEqualStrings("them.example", jidDomain("them.example/orchard"));
    // Slash-first is the point: a forged domain must not survive inside the
    // resourcepart.
    try std.testing.expectEqualStrings("victim.example", jidDomain("victim.example/x@them.example"));
    try std.testing.expectEqualStrings("", jidDomain("/x"));
    try std.testing.expectEqualStrings("", jidDomain("user@/x"));
    try std.testing.expectEqualStrings("", jidDomain(""));
}

/// Create an inbound session in `slot` over a UNIX socketpair. Returns the
/// session and the peer fd; the test speaks the peer side.
pub fn makeTestInbound(alloc: std.mem.Allocator, daemon: *S2sDaemon, slot: usize) !struct { session: *S2sSession, peer_fd: posix.fd_t } {
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.SocketPairFailed;
    errdefer posix.close(fds[0]);
    errdefer posix.close(fds[1]);
    const session = try alloc.create(S2sSession);
    session.* = S2sSession.init(fds[0], slot, daemon.local_domain, alloc) catch |err| {
        alloc.destroy(session);
        return err;
    };
    daemon.inbound[slot] = session;
    const reader = try alloc.create(XmlReader);
    errdefer alloc.destroy(reader);
    reader.* = XmlReader.init(alloc);
    reader.setRawItemCapture(true);
    daemon.readers[slot] = reader;
    return .{ .session = session, .peer_fd = fds[1] };
}

/// TCP loopback variant of makeTestInbound for rigs that need real
/// SO_SNDBUF backpressure; AF_UNIX socketpairs do not enforce it strictly.
fn makeTestInboundTcp(alloc: std.mem.Allocator, daemon: *S2sDaemon, slot: usize) !struct { session: *S2sSession, peer_fd: posix.fd_t } {
    const fds = try makeS2sTestTcpPair();
    errdefer posix.close(fds[0]);
    errdefer posix.close(fds[1]);
    const session = try alloc.create(S2sSession);
    session.* = S2sSession.init(fds[0], slot, daemon.local_domain, alloc) catch |err| {
        alloc.destroy(session);
        return err;
    };
    daemon.inbound[slot] = session;
    const reader = try alloc.create(XmlReader);
    errdefer alloc.destroy(reader);
    reader.* = XmlReader.init(alloc);
    reader.setRawItemCapture(true);
    daemon.readers[slot] = reader;
    return .{ .session = session, .peer_fd = fds[1] };
}

/// Fill an inbound outbox exactly to its 1 MiB fail-closed byte cap.
pub fn fillInboundOutboxForTest(alloc: std.mem.Allocator, session: *S2sSession) !void {
    const cap = 1 << 20;
    const pending = session.outbox.bytes();
    try std.testing.expect(pending < cap);
    const filler = try alloc.alloc(u8, cap - pending);
    defer alloc.free(filler);
    @memset(filler, ' ');
    try session.queueWrite(filler);
    try std.testing.expectEqual(cap, session.outbox.bytes());
}

/// Read what a non-blocking peer fd has sent. A write on loopback is not
/// always visible to the reader in the same instant, so wait briefly for
/// the first byte and stop once the stream stays idle.
pub fn drainPeer(fd: posix.fd_t, buf: []u8) usize {
    var total: usize = 0;
    var idle_ms: usize = 0;
    while (total < buf.len) {
        const n = posix.read(fd, buf[total..]) catch |err| switch (err) {
            error.WouldBlock => {
                if (total > 0 and idle_ms >= 20) return total;
                if (idle_ms >= 200) return total;
                std.Thread.sleep(std.time.ns_per_ms);
                idle_ms += 1;
                continue;
            },
            else => return total,
        };
        if (n == 0) return total;
        total += n;
        idle_ms = 0;
    }
    return total;
}

test "S2sDaemon: an inbound DANE lookup failure keeps EXTERNAL closed" {
    // A failed TLSA query is a temporary failure of the peer's DANE data,
    // never proof that the peer authenticated. The stream must reach the
    // features tail with EXTERNAL closed and dialback offered.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try initTestTlsContextsFrom(&daemon, tmp.dir);
    daemon.bindResolver();

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));
    in1.session.dane_phase = .tlsa;

    applyInboundDaneResult(&daemon, in1.session, .failed, null);

    const features = in1.session.stream.getFeatures().?;
    try std.testing.expect(!features.sasl_external);
    try std.testing.expect(features.dialback);
    try std.testing.expectEqual(dns_async.TlsaStatus.lookup_failed, in1.session.dane_tlsa_status);
}

test "S2sDaemon: an inbound DANE failure keeps EXTERNAL closed and rejects it" {
    // The production link the review asked for: the verdict landed by
    // finishInboundDane decides whether the stream offers EXTERNAL, and an
    // EXTERNAL attempt on an unverified stream is refused. A peer that
    // presents a certificate the TLSA record does not name must not be able
    // to authenticate with it.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);
    // Same certificate, one flipped byte: verified only if the module
    // compares the association data at all.
    const forged = try alloc.dupe(u8, leaf_der);
    defer alloc.free(forged);
    forged[forged.len - 1] ^= 0xFF;

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try initTestTlsContextsFrom(&daemon, tmp.dir);
    daemon.bindResolver();

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    // A real TLS link on both ends: the inbound verifier reads the peer
    // certificate off the session's connection, so the peer must present one.
    var peer_ctx = try initTestPeerCtx(alloc, tmp.dir);
    defer peer_ctx.deinit();
    in1.session.tls_conn = .{ .conn = try SslConn.init(daemon.tls_ctx.?, in1.session.fd) };
    var peer = try SslConn.initClient(peer_ctx, in1.peer_fd, "localhost");
    defer peer.deinit();
    try completeTestTlsHandshake(&in1.session.tls_conn.?.conn, &peer);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));

    // Land the TLSA hop directly: the DNSSEC chain is out of scope here.
    in1.session.dane_phase = .tlsa;
    const wire = @import("wire");
    const rrs = try alloc.alloc(wire.Rr, 1);
    rrs[0] = .{
        .name = try alloc.dupe(u8, "_5269._tcp.them.example"),
        .rtype = @intFromEnum(dns_async.RType.tlsa),
        .class = 1,
        .ttl = 300,
        // TLSA 3 0 0 over the forged bytes.
        .rdata = try std.mem.concat(alloc, u8, &.{ &.{ 3, 0, 0 }, forged }),
    };
    applyInboundDaneResult(&daemon, in1.session, .resolved, .{ .rrs = rrs, .ttl = 300 });

    // Unverified: EXTERNAL is not advertised, dialback is.
    const features = in1.session.stream.getFeatures().?;
    try std.testing.expect(!features.sasl_external);
    try std.testing.expect(features.dialback);

    // And an EXTERNAL attempt anyway is refused, not accepted.
    var attrs = [_]xml.Attribute{testAttr("mechanism", "EXTERNAL")};
    const auth = xml.Element{
        .name = "auth",
        .prefix = "",
        .local_name = "auth",
        .namespace_uri = xml.ns.sasl,
        .attributes = &attrs,
        .self_closing = true,
    };
    _ = try in1.session.flushWrite();
    var rbuf: [2048]u8 = undefined;
    _ = drainTlsPeer(&peer, &rbuf);
    processInboundEvent(&daemon, in1.session, daemon.readers[1].?, .{ .element_start = auth }, &cl);
    _ = try in1.session.flushWrite();
    const resp = rbuf[0..drainTlsPeer(&peer, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "<failure") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "not-authorized") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "<success") == null);
    try std.testing.expect(!in1.session.isAuthenticatedDomain("them.example"));
}

/// Serve one NXDOMAIN reply carrying an SOA authority record: the negative
/// answer is cacheable (its TTL is the SOA minimum), so the next query for
/// the same name completes inside the resolver call that issues it.
fn nsServeNxdomainWithSoa(fd: posix.fd_t) !bool {
    var pkt: [512]u8 = undefined;
    var pfd = [1]posix.pollfd{.{ .fd = fd, .events = std.c.POLL.IN, .revents = 0 }};
    if (try posix.poll(&pfd, 500) == 0) return false;
    var peer: posix.sockaddr = undefined;
    var plen: posix.socklen_t = @sizeOf(posix.sockaddr);
    const n = try posix.recvfrom(fd, &pkt, 0, &peer, &plen);
    const q = pkt[0..n];
    if (q.len < 16) return false;

    var out: [512]u8 = undefined;
    @memcpy(out[0..2], q[0..2]);
    std.mem.writeInt(u16, out[2..4], 0x8183, .big); // response, NXDOMAIN
    std.mem.writeInt(u16, out[4..6], 1, .big); // qd
    std.mem.writeInt(u16, out[6..8], 0, .big); // an
    std.mem.writeInt(u16, out[8..10], 1, .big); // ns
    std.mem.writeInt(u16, out[10..12], 0, .big); // ar
    const qlen = q.len - 12;
    @memcpy(out[12 .. 12 + qlen], q[12..]);
    var pos = 12 + qlen;
    // Authority SOA: owner is the question name (compressed), class IN,
    // TTL 30, root mname and rname, minimum 30.
    out[pos] = 0xC0;
    out[pos + 1] = 0x0C;
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 6, .big);
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 1, .big);
    pos += 2;
    std.mem.writeInt(u32, out[pos..][0..4], 30, .big);
    pos += 4;
    std.mem.writeInt(u16, out[pos..][0..2], 22, .big);
    pos += 2;
    out[pos] = 0; // root mname
    out[pos + 1] = 0; // root rname
    pos += 2;
    for (0..4) |_| {
        std.mem.writeInt(u32, out[pos..][0..4], 0, .big);
        pos += 4;
    }
    std.mem.writeInt(u32, out[pos..][0..4], 30, .big); // minimum
    pos += 4;
    _ = try posix.sendto(fd, out[0..pos], 0, &peer, plen);
    return true;
}

test "S2sDaemon: a cached DANE completion across the lifecycle cap closes before caller reuse" {
    // The resolver answers a cache hit inside the query call itself, so
    // finishInboundDane runs before performInboundDane regains control.
    // When the lifecycle cap has passed, the completion's touch closes
    // the session; the caller must revalidate the slot rather than read
    // the freed session. Poison-on-free makes a dangling read visible.
    var pf = daemon_mod.PoisonOnFreeAllocator{ .inner = std.heap.c_allocator };
    const alloc = pf.allocator();
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer {
        daemon.deinit();
        pf.releaseQuarantine();
    }
    daemon.bindResolver();

    const ns = try nsFixtureSocket();
    defer posix.close(ns.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", ns.port));

    // Warm the cache: the fixture NXDOMAINs the first hop with an SOA, so
    // the negative answer is cached and the chain ends absent.
    {
        const warm = try makeTestInbound(alloc, &daemon, 1);
        var scratch: [16]posix.Kevent = undefined;
        var cl = ChangeList.init(&scratch);
        try std.testing.expect(performInboundDane(&daemon, &cl, warm.session, "them.example"));
        for (0..32) |_| {
            _ = try nsServeNxdomainWithSoa(ns.fd);
            daemon.resolver.step(25);
            if (!warm.session.dane_lookup_pending) break;
        }
        try std.testing.expect(!warm.session.dane_lookup_pending);
        try std.testing.expectEqual(dns_async.TlsaStatus.absent, warm.session.dane_tlsa_status);
        daemon.closeInbound(&cl, 1);
        posix.close(warm.peer_fd);
    }

    // The cached negative now completes the whole chain synchronously:
    // the first query fires NXDOMAIN inline and finishInboundDane lands
    // inside the issuing call. The lifecycle stamp is already past the
    // cap, so the completion's touch closes the session mid-call.
    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));
    in1.session.deadline_started_ms = daemon.now_ms() - 121_000;

    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));
    try std.testing.expect(daemon.getInbound(1) == null);
    try pf.checkQuarantine();
}

test "S2sDaemon: an inbound DANE match opens EXTERNAL to the verified domain" {
    // Positive control for the gate above: with a record that names the
    // presented certificate the same path offers EXTERNAL, and the exchange
    // records the peer domain.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try initTestTlsContextsFrom(&daemon, tmp.dir);
    daemon.bindResolver();

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    var peer_ctx = try initTestPeerCtx(alloc, tmp.dir);
    defer peer_ctx.deinit();
    in1.session.tls_conn = .{ .conn = try SslConn.init(daemon.tls_ctx.?, in1.session.fd) };
    var peer = try SslConn.initClient(peer_ctx, in1.peer_fd, "localhost");
    defer peer.deinit();
    try completeTestTlsHandshake(&in1.session.tls_conn.?.conn, &peer);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));

    in1.session.dane_phase = .tlsa;
    const wire = @import("wire");
    const rrs = try alloc.alloc(wire.Rr, 1);
    rrs[0] = .{
        .name = try alloc.dupe(u8, "_5269._tcp.them.example"),
        .rtype = @intFromEnum(dns_async.RType.tlsa),
        .class = 1,
        .ttl = 300,
        .rdata = try std.mem.concat(alloc, u8, &.{ &.{ 3, 0, 0 }, leaf_der }),
    };
    applyInboundDaneResult(&daemon, in1.session, .resolved, .{ .rrs = rrs, .ttl = 300 });

    const features = in1.session.stream.getFeatures().?;
    try std.testing.expect(features.sasl_external);
    try std.testing.expect(!features.dialback);

    var attrs = [_]xml.Attribute{testAttr("mechanism", "EXTERNAL")};
    const auth = xml.Element{
        .name = "auth",
        .prefix = "",
        .local_name = "auth",
        .namespace_uri = xml.ns.sasl,
        .attributes = &attrs,
        .self_closing = true,
    };
    _ = try in1.session.flushWrite();
    var rbuf: [2048]u8 = undefined;
    _ = drainTlsPeer(&peer, &rbuf);
    processInboundEvent(&daemon, in1.session, daemon.readers[1].?, .{ .element_start = auth }, &cl);
    _ = try in1.session.flushWrite();
    const resp = rbuf[0..drainTlsPeer(&peer, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "<success") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "<failure") == null);
    try std.testing.expect(in1.session.isAuthenticatedDomain("them.example"));
}

test "S2sDaemon: outbound DANE reference identifiers name the SRV target" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("some-cert", &digest, .{});
    const records = [_]ssl.DaneRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 1,
        .data = &digest,
    }};
    try adoptTestTarget(conn, &records);
    // The SRV target differs from the service domain (RFC 7673 section 4).
    alloc.free(conn.targets[0].host);
    conn.targets[0].host = try alloc.dupe(u8, "srv.them.example");

    try std.testing.expectEqual(OutboundDaneArm.armed, armOutboundDane(&daemon, conn));
    const names = conn.dane_state.?.names;
    try std.testing.expectEqual(@as(usize, 2), names.len);
    try std.testing.expectEqualStrings("them.example", names[0]);
    try std.testing.expectEqualStrings("srv.them.example", names[1]);
}

test "S2sDaemon: inbound DANE rejects a peer whose TLSA names another cert" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const forged = try alloc.dupe(u8, leaf_der);
    defer alloc.free(forged);
    forged[forged.len - 1] ^= 0xFF;

    const tlsa = [_]dns.TlsaRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 0,
        .association_data = forged,
    }};

    try std.testing.expectEqual(
        ssl.DaneVerdict{ .outcome = .failed, .failure = .no_match },
        (try runTestInboundDane(&daemon, tmp.dir, "them.example", &tlsa)).?,
    );
}

test "S2sDaemon: inbound DANE accepts a peer whose TLSA matches" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
    defer alloc.free(leaf_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const tlsa = [_]dns.TlsaRecord{.{
        .usage = 3,
        .selector = 0,
        .matching_type = 0,
        .association_data = leaf_der,
    }};

    const verdict = (try runTestInboundDane(&daemon, tmp.dir, "them.example", &tlsa)).?;
    try std.testing.expectEqual(ssl.Outcome.verified, verdict.outcome);
    try std.testing.expectEqual(ssl.Usage.dane_ee, verdict.matched.?.usage);
}

test "S2sDaemon: inbound DANE admits a chain anchored at the TLSA DANE-TA" {
    // The inbound counterpart of the outbound DANE-TA case: a two-level
    // chain whose trust root is the TLSA record itself, verified after the
    // handshake because the peer domain arrives with the stream header.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const tlsa = [_]dns.TlsaRecord{.{
        .usage = 2,
        .selector = 0,
        .matching_type = 0,
        .association_data = ca_der,
    }};

    const verdict = (try runTestInboundDane(&daemon, tmp.dir, "localhost", &tlsa)).?;
    try std.testing.expectEqual(ssl.Outcome.verified, verdict.outcome);
    try std.testing.expectEqual(ssl.Usage.dane_ta, verdict.matched.?.usage);
}

test "S2sDaemon: inbound DANE admits a PKIX-TA record when the store anchors the chain" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .verifier);

    const tlsa = [_]dns.TlsaRecord{.{
        .usage = 0,
        .selector = 0,
        .matching_type = 0,
        .association_data = ca_der,
    }};
    const verdict = (try runTestInboundDane(&daemon, tmp.dir, "localhost", &tlsa)).?;
    try std.testing.expectEqual(ssl.Outcome.verified, verdict.outcome);
    try std.testing.expectEqual(ssl.Usage.pkix_ta, verdict.matched.?.usage);
}

test "S2sDaemon: inbound DANE refuses a PKIX usage no store can anchor" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    // The verifier context keeps its store empty. Inbound verification runs
    // after the handshake, so the connection exists either way and the
    // verdict is the rejection.
    const tlsa = [_]dns.TlsaRecord{.{
        .usage = 0,
        .selector = 0,
        .matching_type = 0,
        .association_data = ca_der,
    }};
    const verdict = (try runTestInboundDane(&daemon, tmp.dir, "localhost", &tlsa)).?;
    try std.testing.expectEqual(ssl.Outcome.failed, verdict.outcome);
    try std.testing.expectEqual(ssl.Failure.pkix_failed, verdict.failure.?);
}

test "S2sDaemon: inbound verification never falls back to the store without a usable record" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    // The verifier trusts the fixture CA, so the peer chain validates to
    // the store. The RRset carries nothing usable: one malformed
    // placeholder and one parseable record whose SHA-256 is a byte short.
    // PKIX validation of a present-but-unusable set is the outbound
    // fallback; inbound it never runs, store or no store, so the peer
    // keeps dialback. A change that lets the fallback fire here turns the
    // null verdict into a verification.
    try installTrustFileCtx(&daemon, tmp.dir, "ca.pem", .verifier);

    var short_hash: [31]u8 = undefined;
    @memset(&short_hash, 0x5a);
    const tlsa = [_]dns.TlsaRecord{
        .{ .usage = 255, .selector = 255, .matching_type = 255, .association_data = "" },
        .{ .usage = 3, .selector = 0, .matching_type = 1, .association_data = &short_hash },
    };
    try std.testing.expect((try runTestInboundDane(&daemon, tmp.dir, "localhost", &tlsa)) == null);
}

test "S2sDaemon: inbound DANE refuses a forged anchor (case 6)" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genForgedAnchorRig(alloc, tmp.dir);

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);

    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // Same rig as the outbound case: the peer's TLSA names the real CA and
    // the presented chain claims it, but the leaf was signed by another key.
    // Inbound verification has no handshake to fail, so the rejection is the
    // only thing standing between the peer and the dialback fallback: it must
    // be a signature failure, not a missing record.
    const tlsa = [_]dns.TlsaRecord{.{
        .usage = 2,
        .selector = 0,
        .matching_type = 0,
        .association_data = ca_der,
    }};
    const verdict = (try runTestInboundDane(&daemon, tmp.dir, "localhost", &tlsa)).?;
    try std.testing.expectEqual(ssl.Outcome.failed, verdict.outcome);
    try std.testing.expectEqual(ssl.Failure.signature_invalid, verdict.failure.?);
}

test "S2sDaemon: the forged-anchor rig is otherwise a valid DANE peer" {
    // Guard for the two forged-anchor tests: they must fail on the signature,
    // not on a rig that presents the wrong bytes. Against a DANE-EE record
    // over the leaf it actually sends, the same peer verifies in both
    // directions.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genForgedAnchorRig(alloc, tmp.dir);

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "leaf.pem");
    defer alloc.free(leaf_der);

    // Outbound: the module's DANE-EE record over the presented leaf.
    {
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();

        const tlsa = [_]ssl.DaneRecord{.{ .usage = 3, .selector = 0, .matching_type = 0, .data = leaf_der }};
        const result = try runTestDaneHandshake(&daemon, tmp.dir, &tlsa);
        try std.testing.expect(result.completed);
        try std.testing.expectEqual(ssl.Outcome.verified, result.verdict.?.outcome);
    }

    // Inbound: the same leaf as wire-format TLSA data.
    {
        var daemon = try S2sDaemon.init(alloc, "us.example");
        defer daemon.deinit();

        const tlsa = [_]dns.TlsaRecord{.{ .usage = 3, .selector = 0, .matching_type = 0, .association_data = leaf_der }};
        const verdict = (try runTestInboundDane(&daemon, tmp.dir, "localhost", &tlsa)).?;
        try std.testing.expectEqual(ssl.Outcome.verified, verdict.outcome);
    }
}

/// Drive a real inbound handshake and run `verifyInboundPeer` on the
/// resulting server-side connection, the way `performInboundDane` does once
/// the stream header names the peer domain. `tlsa_records` stands in for the
/// TLSA lookup, which is out of scope here. Null means DANE did not run.
fn runTestInboundDane(
    daemon: *S2sDaemon,
    cert_dir: std.fs.Dir,
    remote_domain: []const u8,
    tlsa_records: []const dns.TlsaRecord,
) !?ssl.DaneVerdict {
    const alloc = std.testing.allocator;
    try initTestTlsContextsFrom(daemon, cert_dir);

    const base = try cert_dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_path);

    // The inbound side requests the peer's certificate (SSL_VERIFY_PEER in
    // initServer), so the peer must present one.
    var peer_ctx = try SslContext.initClientWithCert(cert_path, key_path);
    defer peer_ctx.deinit();
    peer_ctx.disableKtls();

    const fds = try makeS2sTestTcpPair();
    var peer = try SslConn.initClient(peer_ctx, fds[1], "localhost");
    defer {
        peer.shutdown();
        peer.deinit();
        posix.close(fds[1]);
    }

    var session = try S2sSession.init(fds[0], 0, daemon.local_domain, alloc);
    defer session.deinit();
    session.tls_conn = .{ .conn = SslConn.init(daemon.tls_ctx.?, fds[0]) catch |err| {
        posix.close(fds[0]);
        session.closed = true;
        return err;
    } };
    try completeTestTlsHandshake(&peer, &session.tls_conn.?.conn);

    session.setDaneCandidate(remote_domain);
    return verifyInboundPeer(daemon, &session, tlsa_records);
}

/// Start TLS on an inbound test session and its peer, completing the
/// handshake. The session owns the server-side SSL object; the returned
/// client object is the test peer.
fn attachInboundTestTls(daemon: *S2sDaemon, session: *S2sSession, peer_fd: posix.fd_t) !SslConn {
    try ensureTestTlsContexts(daemon);
    var server = try SslConn.init(daemon.tls_ctx.?, session.fd);
    errdefer server.deinit();
    var peer = try SslConn.initClient(daemon.tls_client_ctx.?, peer_fd, "localhost");
    errdefer peer.deinit();
    try completeTestTlsHandshake(&server, &peer);
    session.tls_conn = .{ .conn = server };
    session.tls_state = .established;
    return peer;
}

test "S2sDaemon: a full domain set answers a valid dialback verdict invalid" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // The authenticated-domain set holds 8: fill it before the verdict.
    var n: usize = 0;
    while (n < 8) : (n += 1) {
        var dbuf: [32]u8 = undefined;
        const d = try std.fmt.bufPrint(&dbuf, "d{d}.example", .{n});
        try std.testing.expect(in1.session.addAuthenticatedDomain(d));
    }

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const key = "4444444444444444444444444444444444444444444444444444444444444444";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "us.example", key);

    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    // The verdict handling may close and free the session: everything
    // after it reaches the session through the slot table, never the rig
    // pointer (B5).
    try std.testing.expect(daemon.getInbound(1) != null);
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(1).?.getStreamId(), "them.example", "us.example");

    // The verdict cannot be honored (the set has no room for the origin):
    // the answer must be invalid, and nothing about the session turns
    // authenticated.
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
    try std.testing.expect(daemon.getInbound(1).?.inbound_dialback.isFailed());
    _ = try daemon.getInbound(1).?.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='invalid'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='valid'") == null);
}

test "S2sDaemon: SASL EXTERNAL with a full domain set fails instead of succeeding" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    var n: usize = 0;
    while (n < 8) : (n += 1) {
        var dbuf: [32]u8 = undefined;
        const d = try std.fmt.bufPrint(&dbuf, "d{d}.example", .{n});
        try std.testing.expect(in1.session.addAuthenticatedDomain(d));
    }
    in1.session.setDaneCandidate("them.example");

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // The action may close and free the session: reach it through the
    // slot table, never the rig pointer (B5).
    try std.testing.expect(daemon.getInbound(1) != null);
    executeAction(&daemon, daemon.getInbound(1).?, .send_sasl_success, &cl);

    // The identity cannot be recorded, so the exchange fails instead of
    // succeeding unrecorded.
    try std.testing.expect(daemon.getInbound(1) != null);
    _ = try daemon.getInbound(1).?.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "<failure") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "<success") == null);
    try std.testing.expect(!daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
}

test "S2sDaemon: the SASL success answer exists before the stream turns authenticated" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.setDaneCandidate("them.example");

    // A buffer too small for the answer: nothing is recorded and the stream
    // stays unauthenticated.
    var tiny: [8]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, beginInboundSaslSuccess(in1.session, &tiny));
    try std.testing.expect(!in1.session.stream.authenticated);
    try std.testing.expectEqual(@as(usize, 0), in1.session.auth_domain_count);
    try std.testing.expect(!in1.session.isAuthenticatedDomain("them.example"));

    // With room for the answer, the domain and the state are committed.
    var buf: [2048]u8 = undefined;
    const success = try beginInboundSaslSuccess(in1.session, &buf);
    try std.testing.expectEqualStrings("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>", success);
    try std.testing.expect(in1.session.stream.authenticated);
    try std.testing.expect(in1.session.isAuthenticatedDomain("them.example"));
}

test "S2sDaemon: a SASL EXTERNAL that cannot record its domain leaves the stream unauthenticated" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // The authenticated-domain set is full: the identity cannot be
    // recorded and the exchange answers <failure/>.
    var n: usize = 0;
    while (n < 8) : (n += 1) {
        var dbuf: [32]u8 = undefined;
        const d = try std.fmt.bufPrint(&dbuf, "d{d}.example", .{n});
        try std.testing.expect(in1.session.addAuthenticatedDomain(d));
    }
    in1.session.setDaneCandidate("them.example");
    in1.session.stream.setDaneVerified(true);
    in1.session.stream.state = .features_auth;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    _ = in1.session.stream.handleSaslExternal();
    // The action may close and free the session: everything after it
    // reaches the session through the slot table, never the rig pointer
    // (B5).
    try std.testing.expect(daemon.getInbound(1) != null);
    executeAction(&daemon, daemon.getInbound(1).?, .send_sasl_success, &cl);

    // A failed exchange leaves nothing behind: the stream is not
    // authenticated and not waiting for a post-auth restart.
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(!daemon.getInbound(1).?.stream.authenticated);
    try std.testing.expect(daemon.getInbound(1).?.stream.state != .awaiting_stream_open_tls);

    // The stream restart after the failed exchange must not reach
    // established.
    _ = daemon.getInbound(1).?.stream.handleStreamOpen("them.example", "us.example", "1.0");
    try std.testing.expect(!daemon.getInbound(1).?.stream.isEstablished());
}

test "S2sDaemon: a SASL success that cannot be queued closes the inbound session" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.setDaneCandidate("them.example");

    // Fill the outbox to its byte cap: the domain is recorded and the
    // stream is marked authenticated before the queue attempt fails closed.
    try fillInboundOutboxForTest(alloc, in1.session);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    executeAction(&daemon, in1.session, .send_sasl_success, &cl);

    // The reply never reached the peer, so the authenticated stream must
    // not survive without it.
    try std.testing.expect(daemon.getInbound(1) == null);
    var rbuf: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(in1.peer_fd, &rbuf));
}

test "S2sDaemon: stream restart with unauthenticated from= is rejected" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // First open pinned the origin.
    in1.session.stream_open_seen = true;
    in1.session.setRemoteDomain("them.example");

    // A restart that re-identifies the peer as another domain must fail the
    // stream with invalid-from and close it.
    var attrs = [_]xml.Attribute{ testAttr("from", "victim.example"), testAttr("to", "us.example"), testAttr("version", "1.0") };
    const elem = xml.Element{
        .name = "stream:stream",
        .prefix = "stream",
        .local_name = "stream",
        .namespace_uri = "http://etherx.jabber.org/streams",
        .attributes = &attrs,
        .self_closing = false,
    };
    processInboundEvent(&daemon, in1.session, daemon.readers[1].?, .{ .stream_open = elem }, &cl);

    try std.testing.expect(daemon.getInbound(1) == null);
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "invalid-from") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "</stream:stream>") != null);
}

test "S2sDaemon: stanza from unauthenticated domain on established session is rejected" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // The stream opens first; a restart on an established stream would be a
    // stream error and close the session before the stanza below.
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='evil.example' to='us.example' version='1.0'>";
    _ = try posix.write(in1.peer_fd, stream_open);
    handleInboundReadable(&daemon, &cl, 1);
    in1.session.stream.setAuthenticated();
    cl.reset();
    _ = try posix.write(in1.peer_fd, "<message from='eve@evil.example' to='juliet@us.example'/>");
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) == null);
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "invalid-from") != null);

    // Positive control: an authenticated domain passes the set lookup and
    // the session stays open.
    const in2 = try makeTestInbound(alloc, &daemon, 2);
    defer posix.close(in2.peer_fd);
    const stream_open2 = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>";
    cl.reset();
    _ = try posix.write(in2.peer_fd, stream_open2);
    handleInboundReadable(&daemon, &cl, 2);
    // Authenticate after the open: a stream header on an established stream
    // is a stream error and closes the session (RFC 6120 4.9.1).
    in2.session.stream.setAuthenticated();
    _ = in2.session.addAuthenticatedDomain("them.example");
    cl.reset();
    _ = try posix.write(in2.peer_fd, "<message from='romeo@them.example/orchard' to='juliet@us.example'/>");
    handleInboundReadable(&daemon, &cl, 2);
    try std.testing.expect(daemon.getInbound(2) != null);
}

test "S2sDaemon: plaintext bytes while the inbound TLS upgrade pends fail the stream (T250)" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // A <proceed/> is parked behind a partial flush; the peer speaks anyway.
    // Well-formed XML on purpose: without the guard it parses as an ignored
    // event and the session stays open.
    in1.session.tls_upgrade_pending = true;
    _ = try posix.write(in1.peer_fd, "<message to='juliet@us.example'/>");

    handleInboundReadable(&daemon, &cl, 1);

    try std.testing.expect(daemon.getInbound(1) == null);
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "policy-violation") != null);
}

test "S2sDaemon: a plaintext db:result key submission dies at the TLS boundary" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    const client_fd = try connectInboundForTest(&daemon);
    defer posix.close(client_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:db='jabber:server:dialback'" ++
        " xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>";
    _ = try posix.write(client_fd, stream_open);
    handleInboundReadable(&daemon, &batch, 0);
    // The open is answered with STARTTLS required; the peer skips it and
    // submits a well-formed dialback key anyway.
    try std.testing.expect(daemon.getInbound(0) != null);

    const key = "4444444444444444444444444444444444444444444444444444444444444444";
    const submission = "<db:result from='them.example' to='us.example'>" ++ key ++ "</db:result>";
    _ = try posix.write(client_fd, submission);
    handleInboundReadable(&daemon, &batch, 0);

    // The stream dies before the key can drive the callback exchange: no
    // outbound connection to the origin was ever created, no verdict
    // answers, and nothing authenticates.
    try std.testing.expect(daemon.getInbound(0) == null);
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
    var response: [4096]u8 = undefined;
    const n = try posix.read(client_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "policy-violation") != null);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "type='valid'") == null);
}

test "S2sDaemon: plaintext db:verify and typed db:result verdicts die at the TLS boundary" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:db='jabber:server:dialback'" ++
        " xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>";
    const key = "6666666666666666666666666666666666666666666666666666666666666666";
    const cases = [_][]const u8{
        "<db:verify from='them.example' to='us.example' id='v1'>" ++ key ++ "</db:verify>",
        "<db:result from='them.example' to='us.example' type='valid' id='v2'/>",
    };
    for (cases) |attack| {
        const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
        var scratch: [8]posix.Kevent = undefined;
        var batch = ChangeList.init(&scratch);
        _ = try posix.write(peer_fd, stream_open);
        handleInboundReadable(&daemon, &batch, 0);
        try std.testing.expect(daemon.getInbound(0) != null);

        _ = try posix.write(peer_fd, attack);
        handleInboundReadable(&daemon, &batch, 0);

        // Neither element is answered: the stream dies with the stream
        // error and no verdict or verify response leaves the daemon.
        try std.testing.expect(daemon.getInbound(0) == null);
        var response: [4096]u8 = undefined;
        const resp = response[0..drainPeer(peer_fd, &response)];
        try std.testing.expect(std.mem.indexOf(u8, resp, "policy-violation") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "type='valid'") == null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "type='invalid'") == null);
        posix.close(peer_fd);
    }
}

test "S2sDaemon: a plaintext SASL auth attempt dies at the TLS boundary" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    const client_fd = try connectInboundForTest(&daemon);
    defer posix.close(client_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>";
    _ = try posix.write(client_fd, stream_open);
    handleInboundReadable(&daemon, &batch, 0);
    try std.testing.expect(daemon.getInbound(0) != null);

    _ = try posix.write(client_fd, "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='EXTERNAL'>=</auth>");
    handleInboundReadable(&daemon, &batch, 0);

    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [4096]u8 = undefined;
    const n = try posix.read(client_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "policy-violation") != null);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "<success") == null);
}

test "S2sDaemon: a plaintext stanza dies at the TLS boundary" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    const client_fd = try connectInboundForTest(&daemon);
    defer posix.close(client_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>";
    _ = try posix.write(client_fd, stream_open);
    handleInboundReadable(&daemon, &batch, 0);
    try std.testing.expect(daemon.getInbound(0) != null);

    _ = try posix.write(client_fd, "<message from='them.example' to='juliet@us.example'><body>x</body></message>");
    handleInboundReadable(&daemon, &batch, 0);

    // The stream dies at the boundary, so the stanza can never be
    // dispatched: only established streams forward, and nothing plaintext
    // can reach established.
    try std.testing.expect(daemon.getInbound(0) == null);
    var response: [4096]u8 = undefined;
    const n = try posix.read(client_fd, &response);
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "policy-violation") != null);
}

test "S2sDaemon: dialback after the STARTTLS restart authenticates through the gate" {
    // Positive control for the boundary: the same db:result bytes the
    // plaintext tests die on flow through the real TLS data path once the
    // stream has crossed the upgrade. The post-TLS stream open restarts
    // into features_auth, the key submission drives the callback, the
    // valid verdict authenticates the origin and the stream establishes.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    try ensureTestTlsContexts(&daemon);

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // A real TLS link on both ends: the upgrade has completed and the
    // stream stands where the restart wait begins.
    in1.session.tls_conn = .{ .conn = try SslConn.init(daemon.tls_ctx.?, in1.session.fd) };
    var peer = try SslConn.initClient(daemon.tls_client_ctx.?, in1.peer_fd, "localhost");
    defer peer.deinit();
    try completeTestTlsHandshake(&in1.session.tls_conn.?.conn, &peer);
    in1.session.tls_state = .established;
    in1.session.stream.state = .awaiting_stream_open_tls;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // One write carries the post-TLS stream open and the key submission
    // behind it; the DANE chain holds the second element while it runs.
    const key = "4444444444444444444444444444444444444444444444444444444444444444";
    const payload =
        "<stream:stream xmlns='jabber:server' xmlns:db='jabber:server:dialback'" ++
        " xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>" ++
        "<db:result from='them.example' to='us.example'>" ++ key ++ "</db:result>";
    const wr = try peer.write(payload);
    try std.testing.expectEqual(@as(usize, payload.len), wr.ok);

    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(in1.session.dane_lookup_pending);
    try std.testing.expect(daemon.getInbound(1) != null);

    // No TLSA records exist for the origin: the chain lands absent, the
    // features restart offers dialback, and the buffered submission parses.
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    try std.testing.expect(!in1.session.dane_lookup_pending);

    // The gate passed the post-TLS submission: the stream restarted into
    // the auth phase and the callback exchange is registered on the conn.
    const session = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(stream_mod.S2sStreamState.features_auth, session.stream.state);
    try std.testing.expect(cb.conn.pendingVerifyCount() > 0);
    _ = try session.flushWrite();
    var fbuf: [4096]u8 = undefined;
    const features = fbuf[0..drainTlsPeer(&peer, &fbuf)];
    try std.testing.expect(std.mem.indexOf(u8, features, "stream:features") != null);

    // The valid verdict authenticates the origin and establishes the
    // stream; the answer goes back on the TLS link.
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    const sid = try alloc.dupe(u8, session.getStreamId());
    defer alloc.free(sid);
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", sid, "them.example", "us.example");

    const live = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    try std.testing.expect(live.isAuthenticatedDomain("them.example"));
    try std.testing.expect(live.stream.isEstablished());
    _ = try live.flushWrite();
    var rbuf: [4096]u8 = undefined;
    const resp = rbuf[0..drainTlsPeer(&peer, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='valid'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "policy-violation") == null);
}

test "S2sDaemon: db:result addressed to a host we do not serve is rejected" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    const key = "4444444444444444444444444444444444444444444444444444444444444444";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "other.example", key);

    // The to= check must fail the stream before any callback is registered.
    try std.testing.expect(daemon.getInbound(1) == null);
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "invalid-from") != null);
}

test "S2sDaemon: MUC host is served on stream open; replies echo the requested host" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.muc_host = "conference.us.example";

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // Stream open addressed to the MUC host is accepted and answered as it.
    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var attrs1 = [_]xml.Attribute{ testAttr("from", ""), testAttr("to", ""), testAttr("version", "") };
    const open1 = testStreamOpenElem("them.example", "conference.us.example", &attrs1);
    const s1 = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    processInboundEvent(&daemon, s1, daemon.readers[1].?, .{ .stream_open = open1 }, &cl);
    try std.testing.expect(daemon.getInbound(1) != null);
    _ = try daemon.getInbound(1).?.flushWrite();
    var rbuf: [2048]u8 = undefined;
    const resp1 = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp1, "from='conference.us.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp1, "to='them.example'") != null);

    // A stream addressed to a host we do not serve fails with host-unknown.
    const in2 = try makeTestInbound(alloc, &daemon, 2);
    defer posix.close(in2.peer_fd);
    var attrs2 = [_]xml.Attribute{ testAttr("from", ""), testAttr("to", ""), testAttr("version", "") };
    const open2 = testStreamOpenElem("them.example", "other.example", &attrs2);
    processInboundEvent(&daemon, in2.session, daemon.readers[2].?, .{ .stream_open = open2 }, &cl);
    try std.testing.expect(daemon.getInbound(2) == null);
    var rbuf2: [2048]u8 = undefined;
    const resp2 = rbuf2[0..drainPeer(in2.peer_fd, &rbuf2)];
    // RFC 6120 4.9.1: the error is preceded by the stream header we never sent,
    // so the peer can parse it. Both must arrive.
    try std.testing.expect(std.mem.indexOf(u8, resp2, "<stream:stream") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp2, "<stream:error>") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp2, "<stream:stream").? < std.mem.indexOf(u8, resp2, "<stream:error>").?);
    try std.testing.expect(std.mem.indexOf(u8, resp2, "host-unknown") != null);
}

test "S2sDaemon: db:result for the MUC host completes and answers as that host" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.muc_host = "conference.us.example";

    var cb = try makeTestCallbackConn(&daemon, "them.example");
    defer cb.deinit();
    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    const key = "5555555555555555555555555555555555555555555555555555555555555555";
    submitDbResult(&daemon, in1.session, &cl, "them.example", "conference.us.example", key);
    // Accepted and pending.
    try std.testing.expect(daemon.getInbound(1) != null);

    // The db:verify speaks as the MUC host.
    var vbuf: [1024]u8 = undefined;
    const verifies = vbuf[0..drainTlsPeer(&cb.peer, &vbuf)];
    try std.testing.expect(std.mem.indexOf(u8, verifies, "from='conference.us.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, verifies, "to='them.example'") != null);

    // The verdict echoes the MUC host as to= and completes the exchange.
    var reader = XmlReader.init(alloc);
    defer reader.deinit();
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(1).?.getStreamId(), "them.example", "conference.us.example");
    // The processing may close and free the session: reach it through the
    // slot table, never the rig pointer.
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(daemon.getInbound(1).?.isAuthenticatedDomain("them.example"));
    _ = try daemon.getInbound(1).?.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "from='conference.us.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "to='them.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='valid'") != null);
    try std.testing.expectEqual(@as(usize, 0), cb.conn.pendingVerifyCount());

    // A verdict addressed to the local domain matches no MUC-host entry.
    try std.testing.expect(daemon.getInbound(1) != null);
    submitDbResult(&daemon, daemon.getInbound(1).?, &cl, "them.example", "conference.us.example", key);
    try std.testing.expect(daemon.getInbound(1) != null);
    feedVerifyVerdict(&daemon, cb.conn, &cl, &reader, "valid", daemon.getInbound(1).?.getStreamId(), "them.example", "us.example");
    try std.testing.expectEqual(@as(usize, 1), cb.conn.pendingVerifyCount());
}

test "S2sDaemon: db:verify for the MUC host is answered as that host" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.muc_host = "conference.us.example";

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // We are the authoritative host; the key binds (verifier, MUC host, sid).
    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    // The verify answering is exercised as a post-TLS peer would use it:
    // the TLS-boundary gate refuses dialback elements that arrive before
    // STARTTLS.
    in1.session.stream.state = .features_auth;
    const sid = in1.session.getStreamId();
    const key = dialback.computeKeyHex(&daemon.dialback_secret, "them.example", "conference.us.example", sid);

    var attrs = [_]xml.Attribute{ testAttr("from", "them.example"), testAttr("to", "conference.us.example"), testAttr("id", sid) };
    const elem = xml.Element{
        .name = "db:verify",
        .prefix = "db",
        .local_name = "verify",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = false,
    };
    const v1 = daemon.getInbound(1) orelse return error.TestUnexpectedResult;
    processInboundEvent(&daemon, v1, daemon.readers[1].?, .{ .element_start = elem }, &cl);
    // The processing may close and free the session: everything after it
    // reaches the session through the slot table, never the rig pointer.
    try std.testing.expect(daemon.getInbound(1) != null);
    processInboundEvent(&daemon, daemon.getInbound(1).?, daemon.readers[1].?, .{ .text = &key }, &cl);
    try std.testing.expect(daemon.getInbound(1) != null);
    _ = try daemon.getInbound(1).?.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "from='conference.us.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "to='them.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "type='valid'") != null);

    // A db:verify for a host we do not serve fails the stream.
    const in2 = try makeTestInbound(alloc, &daemon, 2);
    defer posix.close(in2.peer_fd);
    in2.session.stream.state = .features_auth;
    var attrs2 = [_]xml.Attribute{ testAttr("from", "them.example"), testAttr("to", "other.example"), testAttr("id", "x") };
    const elem2 = xml.Element{
        .name = "db:verify",
        .prefix = "db",
        .local_name = "verify",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs2,
        .self_closing = false,
    };
    const v2 = daemon.getInbound(2) orelse return error.TestUnexpectedResult;
    processInboundEvent(&daemon, v2, daemon.readers[2].?, .{ .element_start = elem2 }, &cl);
    // The key text fails the stream and frees the session: re-fetch it from
    // the slot table before feeding the text.
    if (daemon.getInbound(2)) |live| {
        processInboundEvent(&daemon, live, daemon.readers[2].?, .{ .text = "6666666666666666666666666666666666666666666666666666666666666666" }, &cl);
    }
    try std.testing.expect(daemon.getInbound(2) == null);
    var rbuf2: [1024]u8 = undefined;
    const resp2 = rbuf2[0..drainPeer(in2.peer_fd, &rbuf2)];
    try std.testing.expect(std.mem.indexOf(u8, resp2, "host-unknown") != null);
}

test "F6: inbound S2S to= on the MUC host passes through unchanged" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "localhost");
    defer daemon.deinit();
    daemon.muc_host = "conference.localhost";
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);
    var ipc_fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &ipc_fds) != 0) return error.SocketPairFailed;
    defer posix.close(ipc_fds[1]);
    daemon.ipc.clients[0] = .{ .fd = ipc_fds[0], .alloc = alloc, .active = true };
    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    try feedInboundForTest(&daemon, &batch, peer_fd, "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='remote.example' to='localhost' version='1.0'>");
    daemon.getInbound(0).?.stream.setAuthenticated();
    try std.testing.expect(daemon.getInbound(0).?.addAuthenticatedDomain("remote.example"));
    // A remote-domain to= is a passthrough: the prepared slice aliases the
    // session buffer, so nothing may be copied over itself (M17 would panic
    // in @memcpy).
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='Peer@remote.example' to='BigRoom@conference.localhost/Nick' type='groupchat'><body>hi</body></message>");
    const ipc = daemon.ipc.getClient(0).?;
    const frame = (try protocol.parseFrame(ipc.unsentBytes())) orelse return error.NoIPCFrame;
    const msg = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("BigRoom@conference.localhost/Nick", msg.s2s_inbound.to_jid);
}

// ============================================================================
// X2b: async DNS resolution tests
// ============================================================================

test "S2sDaemon: an inbound DANE lookup defers then releases features" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));
    try std.testing.expect(in1.session.dane_lookup_pending);
    try std.testing.expectEqual(session_mod.InboundDanePhase.srv_tls, in1.session.dane_phase);
    try std.testing.expect(!in1.session.hasPendingWrite());

    // While the lookup pends, inbound reads defer entirely.
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(!in1.session.hasPendingWrite());

    // Both SRV hops come back absent; the fallback TLSA hop too.
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    try std.testing.expectEqual(session_mod.InboundDanePhase.srv_plain, in1.session.dane_phase);
    try std.testing.expect(in1.session.dane_lookup_pending);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    try std.testing.expectEqual(session_mod.InboundDanePhase.tlsa, in1.session.dane_phase);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);

    // Authenticated absence: unverified, the deferred features go out,
    // and the seam carries the status.
    try std.testing.expect(!in1.session.dane_lookup_pending);
    try std.testing.expectEqual(dns_async.TlsaStatus.absent, in1.session.dane_tlsa_status);
    _ = try in1.session.flushWrite();
    var rbuf: [2048]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "stream:features") != null);
}

test "S2sDaemon: the inbound DANE wait holds then releases read interest" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    // Bound but never answered: the lookup stays in flight for the whole
    // window the read hold is checked.
    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));
    try std.testing.expect(in1.session.dane_lookup_pending);

    // Inbound reads are level-triggered: left armed, any peer byte spins
    // the loop on reads handleInboundReadable refuses to take.
    var saw_disable = false;
    for (cl.slice()) |ev| {
        if (ev.ident == @as(usize, @intCast(in1.session.fd)) and
            ev.filter == std.c.EVFILT.READ and
            (ev.flags & std.c.EV.DISABLE) != 0) saw_disable = true;
    }
    try std.testing.expect(saw_disable);

    // Walk the chain to completion; the last hop lands the result.
    cl.reset();
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    try std.testing.expect(!in1.session.dane_lookup_pending);

    var saw_enable = false;
    for (cl.slice()) |ev| {
        if (ev.ident == @as(usize, @intCast(in1.session.fd)) and
            ev.filter == std.c.EVFILT.READ and
            (ev.flags & std.c.EV.ENABLE) != 0 and
            (ev.flags & std.c.EV.ADD) == 0) saw_enable = true;
    }
    try std.testing.expect(saw_enable);
}

test "S2sDaemon: bytes pipelined behind the post-TLS stream open wait for the DANE lookup" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    try ensureTestTlsContexts(&daemon);

    // Bound but never answered: the chain stays in flight while the
    // pipelined bytes must wait.
    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);

    // The post-TLS stream open only kicks the chain when tls_conn is
    // set, so the session needs a real link on both ends.
    in1.session.tls_conn = .{ .conn = try SslConn.init(daemon.tls_ctx.?, in1.session.fd) };
    var peer = try SslConn.initClient(daemon.tls_client_ctx.?, in1.peer_fd, "localhost");
    defer peer.deinit();
    try completeTestTlsHandshake(&in1.session.tls_conn.?.conn, &peer);
    in1.session.tls_state = .established;
    in1.session.stream.state = .awaiting_stream_open_tls;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // One write carries the stream open and a db:verify behind it. The
    // open starts the lookup; the verify must not parse while it runs.
    const payload =
        "<stream:stream xmlns='jabber:server' xmlns:db='jabber:server:dialback'" ++
        " xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>" ++
        "<db:verify from='them.example' to='us.example' id='v1'>not-the-key</db:verify>";
    const wr = try peer.write(payload);
    try std.testing.expectEqual(@as(usize, payload.len), wr.ok);

    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(in1.session.dane_lookup_pending);
    // The verify element is unparsed: the stream-open reply can flush, but
    // no verdict exists before the completion releases the buffered input.
    _ = try in1.session.flushWrite();
    var early_buf: [4096]u8 = undefined;
    const early = early_buf[0..drainTlsPeer(&peer, &early_buf)];
    try std.testing.expect(std.mem.indexOf(u8, early, "type='invalid'") == null);
    try std.testing.expect(in1.session.readableSlice().len > 0);

    // Land the chain as absent; the completion sends the features and
    // then parses the buffered verify exactly once.
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    try std.testing.expect(!in1.session.dane_lookup_pending);

    _ = try in1.session.flushWrite();
    var rbuf: [4096]u8 = undefined;
    const resp = rbuf[0..drainTlsPeer(&peer, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "stream:features") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, resp, "type='invalid'"));
}

test "S2sDaemon: a failed read-hold on the DANE wait closes the session" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    // A full changelist cannot stage the EV_DISABLE: the lookup would
    // pend with reads still armed and spin the loop on every peer byte.
    var scratch: [4]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var i: usize = 0;
    while (true) {
        cl.addTimer(4096 + i, 1, true, 0) catch break;
        i += 1;
    }

    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));
    try std.testing.expect(daemon.getInbound(1) == null);
    try std.testing.expectEqual(@as(usize, 1), daemon.inbound_kevent_closes);
}

test "S2sDaemon: a failed read re-arm on DANE completion closes the session" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(performInboundDane(&daemon, &cl, in1.session, "them.example"));
    try std.testing.expect(in1.session.dane_lookup_pending);

    // The completion re-arms the read interest the wait held. A full
    // changelist loses the EV_ENABLE and strands the session with reads
    // off forever, so it closes instead.
    var full_scratch: [4]posix.Kevent = undefined;
    var full_cl = ChangeList.init(&full_scratch);
    var i: usize = 0;
    while (true) {
        full_cl.addTimer(4096 + i, 1, true, 0) catch break;
        i += 1;
    }
    daemon.batch = &full_cl;

    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);

    try std.testing.expect(daemon.getInbound(1) == null);
    try std.testing.expectEqual(@as(usize, 1), daemon.inbound_kevent_closes);
    daemon.batch = null;
}

test "S2sDaemon: a stanza no core lane takes bounces, an error stanza does not (RFC 6120 8.3.1)" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    const session = daemon.getInbound(0).?;
    session.stream.setAuthenticated();
    try std.testing.expect(session.addAuthenticatedDomain("b.example"));

    // No IPC client is attached, so the stanza cannot reach the core. The
    // peer fd is blocking, so read once: the bounce is already flushed.
    const drops_before = daemon_mod.inbound_stanza_drops.load(.monotonic);
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='bob@b.example' to='alice@a.example' id='m1'><body>hi</body></message>");
    try std.testing.expectEqual(drops_before + 1, daemon_mod.inbound_stanza_drops.load(.monotonic));
    // The bounce is queued and a writable edge flushes it in production;
    // this rig has no event loop, so flush it here.
    _ = session.flushWrite() catch {};
    var rbuf: [4096]u8 = undefined;
    const bounce = rbuf[0..(posix.read(peer_fd, &rbuf) catch 0)];
    try std.testing.expect(std.mem.indexOf(u8, bounce, "service-unavailable") != null);
    // RFC 6120 8.3.3.19: service-unavailable is a cancel-type error.
    try std.testing.expect(std.mem.indexOf(u8, bounce, "type='cancel'") != null);
    try std.testing.expect(std.mem.indexOf(u8, bounce, "id='m1'") != null);

    // An error stanza is never answered with an error: counted and dropped,
    // with nothing queued for the peer.
    const error_drops_before = daemon_mod.inbound_stanza_drops.load(.monotonic);
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message type='error' from='bob@b.example' to='alice@a.example' id='e1'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></message>");
    try std.testing.expectEqual(error_drops_before + 1, daemon_mod.inbound_stanza_drops.load(.monotonic));
    try std.testing.expect(!session.hasPendingWrite());
    try std.testing.expect(daemon.getInbound(0) != null);
}

test "S2sDaemon: a stream error ends the stream (RFC 6120 4.9.1)" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    const peer_fd = try attachInboundSocketpairForTest(&daemon, 0);
    defer posix.close(peer_fd);

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='b.example' to='a.example' version='1.0'>";
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    daemon.getInbound(0).?.stream.setAuthenticated();

    // A second stream header on an established stream is a stream error, and
    // the stream ends after it. The error is flushed before the close, so one
    // read on the (blocking) peer fd carries it.
    try feedInboundForTest(&daemon, &batch, peer_fd, stream_open);
    try std.testing.expect(daemon.getInbound(0) == null);
    var rbuf: [4096]u8 = undefined;
    const resp = rbuf[0..(posix.read(peer_fd, &rbuf) catch 0)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "not-well-formed") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "</stream:stream>") != null);
}

test "S2sDaemon: a rejected SASL EXTERNAL attempt does not refresh the lifecycle deadline" {
    // dane_verified=false means the EXTERNAL attempt is refused with
    // not-authorized. The refusal is not progress: a peer repeating it
    // must not hold the pre-authentication window open.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;
    in1.session.stream.dane_verified = false;
    in1.session.deadline_ident = 4242;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var attrs: [1]xml.Attribute = undefined;
    attrs[0] = .{ .name = "mechanism", .value = "EXTERNAL", .prefix = "", .local_name = "mechanism" };
    const elem: xml.Element = .{
        .name = "auth",
        .prefix = "",
        .local_name = "auth",
        .namespace_uri = xml.ns.sasl,
        .attributes = &attrs,
        .self_closing = true,
    };
    const reader = daemon.readers[1].?;
    processInboundElementStart(&daemon, in1.session, reader, elem, &cl);

    try std.testing.expect(daemon.getInbound(1) == in1.session);
    for (cl.slice()) |ev| {
        try std.testing.expect(!(ev.filter == std.c.EVFILT.TIMER and ev.ident == 4242));
    }
}

test "S2sDaemon: an accepted SASL EXTERNAL attempt refreshes the lifecycle deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;
    in1.session.stream.dane_verified = true;
    in1.session.deadline_ident = 4243;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var attrs: [1]xml.Attribute = undefined;
    attrs[0] = .{ .name = "mechanism", .value = "EXTERNAL", .prefix = "", .local_name = "mechanism" };
    const elem: xml.Element = .{
        .name = "auth",
        .prefix = "",
        .local_name = "auth",
        .namespace_uri = xml.ns.sasl,
        .attributes = &attrs,
        .self_closing = true,
    };
    const reader = daemon.readers[1].?;
    processInboundElementStart(&daemon, in1.session, reader, elem, &cl);

    // Acceptance touches the deadline on the way in; the success answer
    // then disarms it because the lifecycle bound no longer applies, so
    // the batch carries its management either way. The rejected-attempt
    // control above produces no entry for the ident at all.
    var saw_timer_op = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == 4243) {
            saw_timer_op = true;
        }
    }
    try std.testing.expect(saw_timer_op);
}

fn dispatchDbVerify(daemon: *S2sDaemon, session: *S2sSession, cl: *ChangeList) void {
    var attrs: [3]xml.Attribute = undefined;
    attrs[0] = .{ .name = "from", .value = "them.example", .prefix = "", .local_name = "from" };
    attrs[1] = .{ .name = "to", .value = "us.example", .prefix = "", .local_name = "to" };
    attrs[2] = .{ .name = "id", .value = "v1", .prefix = "", .local_name = "id" };
    const elem: xml.Element = .{
        .name = "verify",
        .prefix = "db",
        .local_name = "verify",
        .namespace_uri = xml.ns.dialback,
        .attributes = &attrs,
        .self_closing = false,
    };
    processInboundElementStart(daemon, session, daemon.readers[1].?, elem, cl);
}

test "S2sDaemon: an empty db:verify element does not refresh the lifecycle deadline" {
    // The bare element carries no key text and is never answered, so it
    // is not progress: a peer streaming empty verifies must not hold the
    // pre-authentication window open. Driven through element dispatch,
    // not the answer helper, because the defect lived at dispatch.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;
    in1.session.deadline_ident = 4246;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    dispatchDbVerify(&daemon, in1.session, &cl);

    try std.testing.expect(in1.session.db_verify_pending);
    for (cl.slice()) |ev| {
        try std.testing.expect(!(ev.filter == std.c.EVFILT.TIMER and ev.ident == 4246));
    }
}

test "S2sDaemon: an empty db:verify abandons its capture at the close" {
    // Both empty spellings close without key text: the capture must end
    // there, or text belonging to a later unrelated item completes it and
    // earns a verdict for a key it never carried.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // Self-closing spelling: the capture opens and the close abandons it.
    dispatchDbVerify(&daemon, in1.session, &cl);
    try std.testing.expect(in1.session.db_verify_pending);
    processInboundEvent(&daemon, in1.session, daemon.readers[1].?, .{ .element_end = "db:verify" }, &cl);
    try std.testing.expect(!in1.session.db_verify_pending);

    // Text arriving now belongs to something else: no verdict is built,
    // no capture completes, the session is unanswered.
    cl.reset();
    processInboundEvent(&daemon, in1.session, daemon.readers[1].?, .{ .text = "stray" }, &cl);
    try std.testing.expect(!in1.session.db_verify_pending);
    if (daemon.getInbound(1)) |s| _ = try s.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(in1.peer_fd, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, resp, "db:verify") == null);

    // Paired spelling behaves the same: open, close empty, capture gone.
    dispatchDbVerify(&daemon, in1.session, &cl);
    try std.testing.expect(in1.session.db_verify_pending);
    processInboundEvent(&daemon, in1.session, daemon.readers[1].?, .{ .element_end = "db:verify" }, &cl);
    try std.testing.expect(!in1.session.db_verify_pending);
}

test "S2sDaemon: db:verify key text refreshes the lifecycle deadline at the answer" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;
    in1.session.deadline_ident = 4247;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    dispatchDbVerify(&daemon, in1.session, &cl);
    processInboundEvent(&daemon, in1.session, daemon.readers[1].?, .{ .text = "keybytes" }, &cl);

    var touched = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == 4247) touched = true;
    }
    try std.testing.expect(touched);
}

test "S2sDaemon: an empty dialback key submission does not refresh the lifecycle deadline" {
    // The element start only arms key capture; validation happens when the
    // key completes. An empty key fails validation inside the callback
    // initiation, so nothing about the submission may count as progress.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    in1.session.stream.state = .features_auth;
    in1.session.deadline_ident = 4244;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    in1.session.startDbResult("them.example", "us.example");
    in1.session.db_result_pending = false;
    initiateDialbackCallback(&daemon, &cl, in1.session);

    try std.testing.expect(daemon.getInbound(1) == in1.session);
    for (cl.slice()) |ev| {
        try std.testing.expect(!(ev.filter == std.c.EVFILT.TIMER and ev.ident == 4244));
    }
}
