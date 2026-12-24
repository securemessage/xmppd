//! # S2S Session — Per-connection state for inbound S2S federation
//!
//! Wraps a TCP connection with an XML reader, S2S stream FSM, and
//! connection-level state for a single inbound federation session.
//!
//! Mirrors `src/core/c2s/session.zig`'s Session struct but for `jabber:server`
//! namespace. The xmppd-s2s daemon manages a table of these.

const std = @import("std");
const posix = std.posix;
const xml = @import("xml");
const xmpp = @import("xmpp");
const stream_mod = @import("stream.zig");
const S2sStream = stream_mod.S2sStream;
const S2sStreamState = stream_mod.S2sStreamState;
const S2sStreamAction = stream_mod.S2sStreamAction;
const S2sFeatureSet = stream_mod.S2sFeatureSet;
const Role = stream_mod.Role;
const connector_mod = @import("connector.zig");
const DaneStatus = connector_mod.DaneStatus;
const dns = @import("dns");
const dns_async = @import("dns_async");
const ssl = @import("ssl");
const SslConn = ssl.SslConn;
const SslContext = ssl.SslContext;
const dialback_mod = @import("dialback.zig");
const net = @import("net");

/// The error type that goes with a stanza error condition (RFC 6120 8.3.3).
/// Only the conditions this daemon bounces with are listed; anything else is
/// a wait-type failure.
fn bounceErrorType(condition: []const u8) []const u8 {
    if (std.mem.eql(u8, condition, "service-unavailable")) return "cancel";
    return "wait";
}

const log = std.log.scoped(.s2s_session);

/// s2s is a single-loop daemon; the counter block is threadlocal so unit
/// tests on other threads cannot race the production loop's counters.
pub threadlocal var inbound_outbox_counters: net.Counters = .{};

/// The loop thread's outbox counter block, for the SIGUSR1 dump.
pub fn inboundCounters() *const net.Counters {
    return &inbound_outbox_counters;
}

/// Phase of the async inbound DANE chain (X2b): which record query the
/// pending dane_key refers to.
pub const InboundDanePhase = enum { none, srv_tls, srv_plain, tlsa };

/// TLS handshake state for non-blocking integration with kqueue.
pub const TlsState = enum {
    handshake_want_read,
    handshake_want_write,
    established,
};

/// Read buffer size — 8KB per connection.
const READ_BUF_SIZE = 8192;

const OUTBOX_RING_SIZE = 16384;
const OUTBOX_MAX_BYTES = 1 << 20;
const OUTBOX_FLUSH_BUDGET = 64 << 10;

/// Transport outcome of one bounded outbox flush.
pub const FlushWriteResult = enum {
    drained,
    want_read,
    want_write,
    budget_left,
    /// A TLS read that needs output progress owns the next writable pass:
    /// the outbox was left untouched for it.
    read_retry,
};

/// Event direction needed to make write progress.
pub const WriteRetryState = enum {
    none,
    read,
    write,
    budget,
};

/// Event direction needed before a transport read can make progress.
pub const ReadRetryState = enum {
    none,
    write,
};

/// An inbound S2S federation session.
pub const S2sSession = struct {
    /// Socket file descriptor.
    fd: posix.fd_t,
    /// Unique session ID (used as kqueue udata).
    id: usize,
    /// S2S stream FSM (receiving role).
    stream: S2sStream,
    /// Whether the connection is closed.
    closed: bool = false,
    /// Ident of the armed pre-authentication lifecycle deadline; 0 when
    /// none. Peer progress re-arms it and authentication disarms it; its
    /// expiry closes the session.
    deadline_ident: usize = 0,
    /// When the lifecycle window first armed (ms); 0 before the accept
    /// arm. Refresh never extends the session past INBOUND_CAP_MS from
    /// this stamp, however much progress arrives.
    deadline_started_ms: i64 = 0,
    /// Loop pass of the latest staged re-arm; a second refresh inside one
    /// pass is already covered by the staged add and stages nothing.
    deadline_refresh_pass: u64 = 0,
    /// TLS handshake state for kqueue integration.
    tls_state: ?TlsState = null,
    /// TLS connection — null for plain TCP, set after STARTTLS.
    /// lib/net owns the data-path wrapper so TLS writes share its exact-pin
    /// rules; the embedded SslConn remains the handshake/DANE object.
    tls_conn: ?net.Tls = null,
    /// Read byte storage. The inbox slice is allocated once at init; lib/net
    /// owns deferred compaction and the transport read result contract.
    inbox_buf: []u8,
    inbox: net.Inbox,
    /// A TLS read that needed writable progress first. Writable dispatch
    /// re-drives the read once instead of confusing it with outbox work,
    /// and no outbox byte reaches the transport until that pass.
    read_retry: ReadRetryState = .none,
    /// Write byte storage. The ring is one heap slice allocated at init;
    /// lib/net Outbox pins TLS retries only in that stable memory and uses
    /// its bounded spill behind the ring.
    alloc: std.mem.Allocator,
    outbox_ring: []u8,
    outbox: net.Outbox,
    /// Readiness direction required by the latest incomplete outbox flush.
    write_retry: WriteRetryState = .none,
    /// Number of bounded outbox flush attempts with bytes outstanding.
    write_flush_attempts: u64 = 0,
    /// <proceed/> queued but not fully flushed: the TLS upgrade waits for
    /// the drain (T250: a partially sent proceed must never reach the
    /// peer through the TLS record layer).
    tls_upgrade_pending: bool = false,
    pending_tls_ctx: ?SslContext = null,
    /// DANE verification status for the peer.
    dane_status: DaneStatus = .pending,
    /// Remote domain (set from stream open).
    remote_domain_buf: [256]u8 = undefined,
    remote_domain_len: usize = 0,
    /// Stream ID we assign to this session.
    stream_id_buf: [64]u8 = undefined,
    stream_id_len: usize = 0,
    /// Pending db:verify tracking for dialback callback verification.
    db_verify_from_buf: [256]u8 = undefined,
    db_verify_from_len: usize = 0,
    db_verify_to_buf: [256]u8 = undefined,
    db_verify_to_len: usize = 0,
    db_verify_id_buf: [64]u8 = undefined,
    db_verify_id_len: usize = 0,
    db_verify_pending: bool = false,

    /// Pending inbound db:result key capture (dialback: remote sends key text).
    db_result_pending: bool = false,
    db_result_from_buf: [256]u8 = undefined,
    db_result_from_len: usize = 0,
    db_result_to_buf: [256]u8 = undefined,
    db_result_to_len: usize = 0,
    db_result_key_buf: [128]u8 = undefined,
    db_result_key_len: usize = 0,

    /// Inbound dialback state tracker.
    inbound_dialback: dialback_mod.InboundDialback = .{},

    /// Domains this session is authenticated for (S2). Written only by a
    /// DANE-verified SASL EXTERNAL success or a dialback callback that
    /// returned valid for that origin. A stanza's from= must be in the set
    /// once the session is established; a restart header from= must never
    /// re-identify the peer.
    auth_domain_buf: [8][256]u8 = undefined,
    auth_domain_len: [8]u16 = @splat(0),
    auth_domain_count: usize = 0,
    /// Domain pending DANE verification on the current TLS stream. Promoted
    /// into the authenticated set only when the SASL EXTERNAL exchange for
    /// it succeeds (executeAction .send_sasl_success).
    dane_domain_buf: [256]u8 = undefined,
    dane_domain_len: usize = 0,
    /// Async inbound DANE lookup state (X2b): resolver session_key, the
    /// chain phase it refers to, and whether the auth features wait on it.
    dane_key: usize = 0,
    dane_lookup_pending: bool = false,
    dane_phase: InboundDanePhase = .none,
    /// SRV target chosen for the TLSA owner name (empty = _5269 fallback
    /// on the bare domain).
    dane_target_buf: [256]u8 = undefined,
    dane_target_len: usize = 0,
    dane_target_port: u16 = 0,
    /// TLSA outcome for this TLS stream (records + status per ADR-13):
    /// the seam the handshake-side DANE check consumes. Records are owned
    /// and freed at deinit; tlsa_status is authoritative over record count.
    dane_tlsa_records: []dns.TlsaRecord = &.{},
    dane_tlsa_status: dns_async.TlsaStatus = .absent,
    /// Whether a stream open was already processed; any later open on this
    /// socket is a restart (post-TLS, post-SASL, post-dialback).
    stream_open_seen: bool = false,
    /// Whether our own <stream:stream> has been written on the current stream.
    /// A stream error for a peer whose header we never answered must open the
    /// stream first (RFC 6120 4.9.1), as c2s does.
    stream_header_sent: bool = false,
    /// Host this stream is addressed to (to= of the stream header: the local
    /// domain or the MUC host). Replies echo it as their from= (S2).
    served_host_buf: [256]u8 = undefined,
    served_host_len: usize = 0,

    /// Inbound stanza identity and addressing captured from the root start
    /// tag. Child bytes are forwarded from the reader's raw capture instead.
    stanza_active: bool = false,
    stanza_tag_buf: [32]u8 = undefined,
    stanza_tag_len: usize = 0,
    stanza_from_buf: [xmpp.max_jid_octets]u8 = undefined,
    stanza_from_len: usize = 0,
    stanza_to_buf: [xmpp.max_jid_octets]u8 = undefined,
    stanza_to_len: usize = 0,
    /// Namespace URI, type and id are borrowed reader-arena slices. They stay
    /// valid for the stanza being parsed and are cleared by resetStanza before
    /// the next top-level item can reuse that arena.
    stanza_namespace: []const u8 = "",
    stanza_type: []const u8 = "",
    stanza_id: []const u8 = "",
    /// A from=/to= longer than its buffer is an overflow, not a JID: the
    /// truncated prefix must never reach address validation or
    /// preparation. dispatch drops the stanza (to=) or fails the stream
    /// invalid-from (from=).
    stanza_from_overflowed: bool = false,
    stanza_to_overflowed: bool = false,

    /// Record a domain as authenticated for this session (dedup,
    /// case-insensitive). Returns false when the set is full and the domain
    /// was NOT recorded, loudly: a silent drop would let a peer believe
    /// multiplexing succeeded. A restart with an unrecorded from= is
    /// rejected upstream by the from= check before FSM transitions.
    pub fn addAuthenticatedDomain(self: *S2sSession, domain: []const u8) bool {
        if (domain.len == 0 or domain.len > 256) return false;
        if (self.isAuthenticatedDomain(domain)) return true;
        if (self.auth_domain_count >= 8) {
            log.warn("inbound S2S id={d}: authenticated-domain set full (8); {s} NOT recorded", .{ self.id, domain });
            return false;
        }
        const i = self.auth_domain_count;
        @memcpy(self.auth_domain_buf[i][0..domain.len], domain);
        self.auth_domain_len[i] = @intCast(domain.len);
        self.auth_domain_count += 1;
        return true;
    }

    pub fn isAuthenticatedDomain(self: *const S2sSession, domain: []const u8) bool {
        for (self.auth_domain_buf[0..self.auth_domain_count], self.auth_domain_len[0..self.auth_domain_count]) |*buf, len| {
            if (std.ascii.eqlIgnoreCase(buf[0..len], domain)) return true;
        }
        return false;
    }

    /// Stash the domain DANE is asked to verify (performInboundDane).
    pub fn setDaneCandidate(self: *S2sSession, domain: []const u8) void {
        const n = @min(domain.len, self.dane_domain_buf.len);
        @memcpy(self.dane_domain_buf[0..n], domain[0..n]);
        self.dane_domain_len = n;
    }

    /// Promote the DANE candidate into the authenticated set. Called from
    /// the SASL-EXTERNAL success action; a no-op without a candidate.
    /// Returns false when a candidate exists but the domain set is full and
    /// it was NOT recorded: the identity must not be accepted then.
    pub fn promoteDaneCandidate(self: *S2sSession) bool {
        if (self.dane_domain_len == 0) return true;
        return self.addAuthenticatedDomain(self.dane_domain_buf[0..self.dane_domain_len]);
    }

    /// The domain under DANE verification (the candidate).
    pub fn daneDomain(self: *const S2sSession) []const u8 {
        return self.dane_domain_buf[0..self.dane_domain_len];
    }

    /// Record the SRV target the TLSA owner name is built from; an empty
    /// target selects the _5269 fallback on the bare domain. The target is
    /// peer-controlled wire data, so an oversized name is an error the
    /// caller drops the record on, never an assert (H1).
    pub fn setDaneTarget(self: *S2sSession, target: []const u8, port: u16) !void {
        if (target.len > self.dane_target_buf.len) return error.InvalidDnsName;
        @memcpy(self.dane_target_buf[0..target.len], target);
        self.dane_target_len = target.len;
        self.dane_target_port = port;
    }

    pub fn daneTarget(self: *const S2sSession) []const u8 {
        return self.dane_target_buf[0..self.dane_target_len];
    }

    /// Move parsed TLSA records onto the session (the inbound DANE seam);
    /// the caller's list storage is released but the record contents are
    /// adopted. Frees any previously adopted set first. On allocation
    /// failure the caller still owns `recs` and must finish the lookup as
    /// failed rather than present.
    pub fn adoptDaneTlsa(self: *S2sSession, recs: []dns.TlsaRecord, alloc: std.mem.Allocator) !void {
        self.dropDaneTlsa(alloc);
        const owned = try alloc.alloc(dns.TlsaRecord, recs.len);
        @memcpy(owned, recs);
        self.dane_tlsa_records = owned;
    }

    /// Free the adopted TLSA set.
    pub fn dropDaneTlsa(self: *S2sSession, alloc: std.mem.Allocator) void {
        for (self.dane_tlsa_records) |r| alloc.free(r.association_data);
        if (self.dane_tlsa_records.len > 0) alloc.free(self.dane_tlsa_records);
        self.dane_tlsa_records = &.{};
    }

    /// Whether a stream-restart from= is lawful: post-auth it must already
    /// be authenticated; pre-auth (post-TLS) it must not change origin.
    pub fn restartFromAllowed(self: *const S2sSession, from: []const u8) bool {
        if (self.auth_domain_count > 0) return self.isAuthenticatedDomain(from);
        return std.ascii.eqlIgnoreCase(from, self.getRemoteDomain());
    }

    pub fn init(fd: posix.fd_t, id: usize, local_domain: []const u8, alloc: std.mem.Allocator) !S2sSession {
        const inbox_buf = try alloc.alloc(u8, READ_BUF_SIZE);
        errdefer alloc.free(inbox_buf);
        const ring = try alloc.alloc(u8, OUTBOX_RING_SIZE);
        var session = S2sSession{
            .fd = fd,
            .id = id,
            .stream = S2sStream.init(.receiving, local_domain),
            .inbox_buf = inbox_buf,
            .inbox = net.Inbox.init(inbox_buf),
            .alloc = alloc,
            .outbox_ring = ring,
            .outbox = net.Outbox.init(ring, alloc, OUTBOX_MAX_BYTES, &inbound_outbox_counters),
        };
        // Generate a simple stream ID
        // The stream id correlates a dialback exchange, so a truncated or
        // shared id would break db:verify correlation: fail the session.
        const id_str = try std.fmt.bufPrint(&session.stream_id_buf, "s2s-{d}-{d}", .{ id, std.time.milliTimestamp() });
        session.stream_id_len = id_str.len;
        return session;
    }

    pub fn deinit(self: *S2sSession) void {
        self.close();
    }

    fn releaseOutbox(self: *S2sSession) void {
        if (self.outbox_ring.len == 0) return;
        self.outbox.deinit();
        self.alloc.free(self.outbox_ring);
        self.outbox_ring = &.{};
    }

    fn releaseInbox(self: *S2sSession) void {
        if (self.inbox_buf.len == 0) return;
        self.alloc.free(self.inbox_buf);
        self.inbox_buf = &.{};
        self.inbox = net.Inbox.init(self.inbox_buf);
    }

    /// Get the stream ID string.
    pub fn getStreamId(self: *const S2sSession) []const u8 {
        return self.stream_id_buf[0..self.stream_id_len];
    }

    /// Get the remote domain (set after stream open).
    pub fn getRemoteDomain(self: *const S2sSession) []const u8 {
        return self.remote_domain_buf[0..self.remote_domain_len];
    }

    /// Start tracking a pending db:verify callback.
    pub fn startDbVerify(self: *S2sSession, from: []const u8, to: []const u8, id: []const u8) void {
        const f_len = @min(from.len, self.db_verify_from_buf.len);
        @memcpy(self.db_verify_from_buf[0..f_len], from[0..f_len]);
        self.db_verify_from_len = f_len;
        const t_len = @min(to.len, self.db_verify_to_buf.len);
        @memcpy(self.db_verify_to_buf[0..t_len], to[0..t_len]);
        self.db_verify_to_len = t_len;
        const i_len = @min(id.len, self.db_verify_id_buf.len);
        @memcpy(self.db_verify_id_buf[0..i_len], id[0..i_len]);
        self.db_verify_id_len = i_len;
        self.db_verify_pending = true;
    }

    pub fn getDbVerifyFrom(self: *const S2sSession) []const u8 {
        return self.db_verify_from_buf[0..self.db_verify_from_len];
    }

    pub fn getDbVerifyTo(self: *const S2sSession) []const u8 {
        return self.db_verify_to_buf[0..self.db_verify_to_len];
    }

    pub fn getDbVerifyId(self: *const S2sSession) []const u8 {
        return self.db_verify_id_buf[0..self.db_verify_id_len];
    }

    /// Start tracking an inbound db:result key submission (for dialback callback).
    pub fn startDbResult(self: *S2sSession, from: []const u8, to: []const u8) void {
        const fl = @min(from.len, self.db_result_from_buf.len);
        @memcpy(self.db_result_from_buf[0..fl], from[0..fl]);
        self.db_result_from_len = fl;
        const tl = @min(to.len, self.db_result_to_buf.len);
        @memcpy(self.db_result_to_buf[0..tl], to[0..tl]);
        self.db_result_to_len = tl;
        self.db_result_key_len = 0;
        self.db_result_pending = true;
    }

    /// Get the db:result from domain.
    pub fn getDbResultFrom(self: *const S2sSession) []const u8 {
        return self.db_result_from_buf[0..self.db_result_from_len];
    }

    /// Get the db:result to domain.
    pub fn getDbResultTo(self: *const S2sSession) []const u8 {
        return self.db_result_to_buf[0..self.db_result_to_len];
    }

    /// Get the accumulated db:result key text.
    pub fn getDbResultKey(self: *const S2sSession) []const u8 {
        return self.db_result_key_buf[0..self.db_result_key_len];
    }

    /// Set the remote domain from the stream open.
    pub fn setRemoteDomain(self: *S2sSession, domain: []const u8) void {
        const copy_len = @min(domain.len, self.remote_domain_buf.len);
        @memcpy(self.remote_domain_buf[0..copy_len], domain[0..copy_len]);
        self.remote_domain_len = copy_len;
    }

    /// Set the host this stream is addressed to (validated by the caller
    /// against the served hosts).
    pub fn setServedHost(self: *S2sSession, host: []const u8) void {
        const n = @min(host.len, self.served_host_buf.len);
        @memcpy(self.served_host_buf[0..n], host[0..n]);
        self.served_host_len = n;
    }

    /// The host replies speak as: the requested host, or the local domain
    /// when the stream header carried no to=.
    pub fn getServedHost(self: *const S2sSession) []const u8 {
        return if (self.served_host_len > 0) self.served_host_buf[0..self.served_host_len] else self.stream.local_domain;
    }

    /// Whether the session is authenticated and established.
    pub fn isEstablished(self: *const S2sSession) bool {
        return self.stream.isEstablished();
    }

    /// Whether TLS handshake is in progress.
    pub fn isTlsHandshaking(self: *const S2sSession) bool {
        if (self.tls_state) |state| {
            return state != .established;
        }
        return false;
    }

    /// Receive one bounded transport read into the lib/net inbox. Returns the
    /// number of bytes newly buffered, 0 for EOF. TLS input never leaves the
    /// `SSL_read` path, and a read that needs writable progress is distinct
    /// from ordinary read starvation so dispatch can arm the correct edge.
    pub fn recv(self: *S2sSession) !usize {
        if (self.closed) return error.ConnectionClosed;
        self.inbox.compact();
        if (self.inbox.len >= self.inbox.buf.len) return error.BufferFull;

        var transport: net.Transport = .{ .plain = self.fd };
        if (self.tls_conn) |*tls| transport = .{ .tls = tls };
        const before = self.inbox.len;
        var budget = net.ReadBudget{
            .bytes = self.inbox.buf.len - self.inbox.len,
            .reads = 1,
        };
        const result = self.inbox.drain(&transport, &budget);
        const n = self.inbox.len - before;
        return switch (result) {
            .drained => if (n > 0) n else error.WouldBlock,
            .budget_left => n,
            .full => if (n > 0) n else error.BufferFull,
            .want_write => error.ReadWantWrite,
            .eof => if (n > 0) n else @as(usize, 0),
            .err => error.ConnectionReset,
        };
    }

    /// Get the readable portion of the inbox.
    pub fn readableSlice(self: *const S2sSession) []const u8 {
        return self.inbox.unread();
    }

    /// Mark bytes as consumed from the inbox. Compaction stays deferred to
    /// the next transport drain, so parser slices remain stable through the
    /// whole dispatch pass.
    pub fn consume(self: *S2sSession, n: usize) void {
        self.inbox.consume(n);
    }

    /// Drop buffered input at a stream restart boundary.
    pub fn resetReadBuffer(self: *S2sSession) void {
        self.inbox.len = 0;
        self.inbox.consumed = 0;
    }

    /// Queue data to the lib/net outbox. The outbox copies immediately, so
    /// caller-owned frames may be reused as soon as this returns.
    pub fn queueWrite(self: *S2sSession, data: []const u8) !void {
        if (self.closed) return error.ConnectionClosed;
        const parts = [_][]const u8{data};
        switch (self.outbox.append(&parts)) {
            .queued, .spilled => {},
            .failed_closed => return error.OutboxFull,
        }
    }

    /// Flush the outbox through the lib/net transport union. Outbox owns
    /// TLS retry pinning: ring bytes never move, and bytes queued behind a
    /// stalled retry are never joined into that retry (kTLS D3/S23).
    /// Returns the readiness needed by an incomplete flush. A retry already
    /// blocked on input reports want_read without touching the transport;
    /// only readable dispatch resumes it through resumeReadBlockedWrite.
    /// A read waiting on output progress reports read_retry for the same
    /// reason: the writable pass re-drives that read before any outbox
    /// byte may reach the transport.
    pub fn flushWrite(self: *S2sSession) !FlushWriteResult {
        if (self.closed) return error.ConnectionClosed;
        if (!self.hasPendingWrite()) {
            self.write_retry = .none;
            return .drained;
        }
        if (self.write_retry == .read) return .want_read;
        return self.flushWriteNow();
    }

    /// Retry a read-blocked write after readable dispatch. This is the only
    /// path that lifts the inbound flush driver's read gate; the read-side
    /// gate in flushWriteNow still holds.
    pub fn resumeReadBlockedWrite(self: *S2sSession) !FlushWriteResult {
        if (self.closed) return error.ConnectionClosed;
        if (self.write_retry != .read) return self.flushWrite();
        self.write_retry = .none;
        return self.flushWriteNow();
    }

    /// The one path that puts outbox bytes on the transport, so both retry
    /// gates hold for every producer: an asynchronous answer (a dialback
    /// verdict) reaches the socket through here and never ahead of the
    /// pending read's retry.
    fn flushWriteNow(self: *S2sSession) !FlushWriteResult {
        if (self.read_retry == .write) return .read_retry;
        var transport: net.Transport = .{ .plain = self.fd };
        if (self.tls_conn) |*tls| transport = .{ .tls = tls };
        self.write_flush_attempts += 1;
        const result = self.outbox.flush(&transport, OUTBOX_FLUSH_BUDGET);
        const outcome: FlushWriteResult = switch (result) {
            .drained => .drained,
            .want_read => .want_read,
            .want_write => .want_write,
            .budget_left => .budget_left,
            .err => return error.ConnectionReset,
        };
        self.write_retry = switch (outcome) {
            .drained => .none,
            .want_read => .read,
            .want_write => .write,
            .budget_left => .budget,
            // The gate above returns before an attempt; nothing changed.
            .read_retry => self.write_retry,
        };
        return outcome;
    }

    /// Whether there is pending write data.
    pub fn hasPendingWrite(self: *const S2sSession) bool {
        return self.outbox.bytes() != 0;
    }

    /// Upgrade this session to TLS using the server-side context.
    /// Initiates a non-blocking handshake.
    pub fn upgradeToTls(self: *S2sSession, ctx: SslContext) !void {
        self.tls_conn = .{ .conn = SslConn.init(ctx, self.fd) catch return error.TlsInitFailed };
        self.tls_state = .handshake_want_read;
    }

    /// Continue a non-blocking TLS handshake.
    /// Returns true when the handshake is complete.
    pub fn continueHandshake(self: *S2sSession) !bool {
        if (self.tls_conn) |*tls| {
            const result = tls.conn.doHandshake() catch return error.HandshakeFailed;
            switch (result) {
                .complete => {
                    self.tls_state = .established;
                    return true;
                },
                .want_read => {
                    self.tls_state = .handshake_want_read;
                    return false;
                },
                .want_write => {
                    self.tls_state = .handshake_want_write;
                    return false;
                },
            }
        }
        return error.NoTlsConnection;
    }

    /// Close the session and release its write storage. The outbox teardown
    /// is idempotent so deinit can run after an earlier close.
    pub fn close(self: *S2sSession) void {
        if (!self.closed) {
            if (self.tls_conn) |*tls| {
                tls.conn.shutdown();
                tls.conn.deinit();
                self.tls_conn = null;
            }
            posix.close(self.fd);
            self.closed = true;
        }
        self.releaseOutbox();
        self.releaseInbox();
    }

    /// Build the stream open response XML for an inbound connection.
    /// id/from are our own bytes (from= echoes the requested served host),
    /// but `to` is the peer-supplied stream-open from= value: escaped like
    /// any client/peer-controlled attribute (S1).
    pub fn buildStreamOpenResponse(self: *const S2sSession, buf: []u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<?xml version='1.0'?><stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:db='jabber:server:dialback' from='");
        try xmlEscapeWrite(writer, self.getServedHost());
        try writer.writeAll("' to='");
        try xmlEscapeWrite(writer, self.getRemoteDomain());
        try writer.writeAll("' id='");
        try xmlEscapeWrite(writer, self.getStreamId());
        try writer.writeAll("' version='1.0'>");
        return fbs.getWritten();
    }

    /// Build stream features XML for the current state.
    pub fn buildFeatures(self: *const S2sSession, buf: []u8) ![]const u8 {
        const features = self.stream.getFeatures() orelse return buf[0..0];
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<stream:features>");
        if (features.starttls_required) {
            try writer.writeAll("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>");
        }
        if (features.sasl_external) {
            try writer.writeAll("<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>EXTERNAL</mechanism></mechanisms>");
        }
        if (features.dialback) {
            // XEP-0220 2.4.2: support for graceful dialback error handling
            // is advertised with an empty <errors/> child. Traditional
            // dialback support is signaled by xmlns:db in the stream header.
            try writer.writeAll("<dialback xmlns='urn:xmpp:features:dialback'><errors/></dialback>");
        }
        try writer.writeAll("</stream:features>");
        return fbs.getWritten();
    }

    /// Build a SASL success response.
    pub fn buildSaslSuccess(_: *const S2sSession, buf: []u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>");
        return fbs.getWritten();
    }

    /// Build a SASL failure response.
    pub fn buildSaslFailure(_: *const S2sSession, buf: []u8, reason: []const u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><");
        try writer.writeAll(reason);
        try writer.writeAll("/></failure>");
        return fbs.getWritten();
    }

    /// Build a STARTTLS proceed response.
    pub fn buildTlsProceed(_: *const S2sSession, buf: []u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
        return fbs.getWritten();
    }

    /// Build a stream error response. The stream header is a separate write so
    /// an oversized host or domain cannot stop the error itself (RFC 6120
    /// 4.9.1); see sendStreamError.
    pub fn buildStreamError(_: *const S2sSession, buf: []u8, error_name: []const u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<stream:error><");
        try writer.writeAll(error_name);
        try writer.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>");
        return fbs.getWritten();
    }

    /// Build the bounce for an inbound stanza this daemon cannot hand to a
    /// core lane: the original tag with the addresses reversed, `type='error'`
    /// and the condition's own error type (RFC 6120 8.3.3). The payload is
    /// not reflected, so the peer learns the stanza was refused without
    /// receiving its body back.
    pub fn buildStanzaBounce(self: *const S2sSession, buf: []u8, condition: []const u8) ![]const u8 {
        const tag = self.getStanzaTag();
        var fbs = std.io.fixedBufferStream(buf);
        const w = fbs.writer();
        try w.writeAll("<");
        try w.writeAll(tag);
        try w.writeAll(" from='");
        try xml.escapeWrite(w, self.getStanzaTo());
        try w.writeAll("' to='");
        try xml.escapeWrite(w, self.getStanzaFrom());
        try w.writeAll("' type='error'");
        const id = self.getStanzaId();
        if (id.len > 0) {
            try w.writeAll(" id='");
            try xml.escapeWrite(w, id);
            try w.writeAll("'");
        }
        try w.writeAll("><error type='");
        try w.writeAll(bounceErrorType(condition));
        try w.writeAll("'><");
        try w.writeAll(condition);
        try w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></");
        try w.writeAll(tag);
        try w.writeAll(">");
        return fbs.getWritten();
    }

    // ========================================================================
    // Inbound stanza root tracking
    // ========================================================================

    /// Begin tracking a new inbound stanza. Called when element_start for
    /// message/presence/iq is seen on an established session.
    pub fn startStanza(self: *S2sSession, elem: xml.Element) void {
        self.stanza_active = true;
        // Tag name
        const tl = @min(elem.local_name.len, self.stanza_tag_buf.len);
        @memcpy(self.stanza_tag_buf[0..tl], elem.local_name[0..tl]);
        self.stanza_tag_len = tl;
        // Extract from/to/type/id attributes. An over-long from= or to=
        // keeps its truncated prefix for logging but flags the overflow so
        // dispatch rejects the stanza instead of preparing a clipped JID.
        self.stanza_from_len = 0;
        self.stanza_to_len = 0;
        self.stanza_namespace = elem.namespace_uri;
        self.stanza_type = "";
        self.stanza_id = "";
        self.stanza_from_overflowed = false;
        self.stanza_to_overflowed = false;
        for (elem.attributes) |attr| {
            if (attr.prefix.len == 0 and std.mem.eql(u8, attr.local_name, "from")) {
                const fl = @min(attr.value.len, self.stanza_from_buf.len);
                @memcpy(self.stanza_from_buf[0..fl], attr.value[0..fl]);
                self.stanza_from_len = fl;
                self.stanza_from_overflowed = attr.value.len > self.stanza_from_buf.len;
            } else if (attr.prefix.len == 0 and std.mem.eql(u8, attr.local_name, "to")) {
                const tol = @min(attr.value.len, self.stanza_to_buf.len);
                @memcpy(self.stanza_to_buf[0..tol], attr.value[0..tol]);
                self.stanza_to_len = tol;
                self.stanza_to_overflowed = attr.value.len > self.stanza_to_buf.len;
            } else if (attr.prefix.len == 0 and std.mem.eql(u8, attr.local_name, "type")) {
                self.stanza_type = attr.value;
            } else if (attr.prefix.len == 0 and std.mem.eql(u8, attr.local_name, "id")) {
                self.stanza_id = attr.value;
            }
        }
    }

    /// Reset stanza root state.
    pub fn resetStanza(self: *S2sSession) void {
        self.stanza_active = false;
        self.stanza_tag_len = 0;
        self.stanza_from_len = 0;
        self.stanza_to_len = 0;
        self.stanza_namespace = "";
        self.stanza_type = "";
        self.stanza_id = "";
        self.stanza_from_overflowed = false;
        self.stanza_to_overflowed = false;
    }

    /// Get the stanza root tag name.
    pub fn getStanzaTag(self: *const S2sSession) []const u8 {
        return self.stanza_tag_buf[0..self.stanza_tag_len];
    }

    /// Get the stanza root 'from' attribute.
    pub fn getStanzaFrom(self: *const S2sSession) []const u8 {
        return self.stanza_from_buf[0..self.stanza_from_len];
    }

    /// Get the stanza root 'to' attribute.
    pub fn getStanzaTo(self: *const S2sSession) []const u8 {
        return self.stanza_to_buf[0..self.stanza_to_len];
    }

    /// Get the stanza root namespace URI resolved by the XML reader.
    pub fn getStanzaNamespace(self: *const S2sSession) []const u8 {
        return self.stanza_namespace;
    }

    /// Get the stanza root 'type' attribute.
    pub fn getStanzaType(self: *const S2sSession) []const u8 {
        return self.stanza_type;
    }

    /// Get the stanza root 'id' attribute.
    pub fn getStanzaId(self: *const S2sSession) []const u8 {
        return self.stanza_id;
    }
};

/// Re-encode text for XML output (entities like &amp; must be re-escaped).
/// Shared by the s2s builders in this directory; folds into lib/xml's
/// escapeWrite once the S1 core-side merge lands (openhands lane).
pub fn xmlEscapeWrite(writer: anytype, text: []const u8) !void {
    for (text) |c| {
        switch (c) {
            '&' => try writer.writeAll("&amp;"),
            '<' => try writer.writeAll("&lt;"),
            '>' => try writer.writeAll("&gt;"),
            '\'' => try writer.writeAll("&apos;"),
            '"' => try writer.writeAll("&quot;"),
            else => try writer.writeByte(c),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

test "S2sSession: init and basic state" {
    var session = try S2sSession.init(-1, 42, "a.example", std.testing.allocator);
    defer session.deinit();
    try std.testing.expectEqual(@as(usize, 42), session.id);
    try std.testing.expect(!session.isEstablished());
    try std.testing.expect(!session.isTlsHandshaking());
    try std.testing.expect(session.getStreamId().len > 0);
    session.closed = true; // prevent close() on invalid fd
}

test "S2sSession: set and get remote domain" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    session.setRemoteDomain("b.example");
    try std.testing.expectEqualStrings("b.example", session.getRemoteDomain());
}

test "S2sSession: buildStreamOpenResponse" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    session.setRemoteDomain("b.example");
    var buf: [1024]u8 = undefined;
    const out = try session.buildStreamOpenResponse(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "xmlns='jabber:server'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "from='a.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "to='b.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "version='1.0'") != null);
}

test "S2sSession: buildFeatures — TLS required" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    // Set stream to features_tls state
    _ = session.stream.handleStreamOpen("b.example", "a.example", "1.0");
    var buf: [1024]u8 = undefined;
    const out = try session.buildFeatures(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "<starttls") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "<required/>") != null);
}

test "S2sSession: buildFeatures — auth with DANE" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    _ = session.stream.handleStreamOpen("b.example", "a.example", "1.0");
    _ = session.stream.handleStarttls();
    session.stream.tlsEstablished();
    session.stream.setDaneVerified(true);
    _ = session.stream.handleStreamOpen("b.example", "a.example", "1.0");
    var buf: [1024]u8 = undefined;
    const out = try session.buildFeatures(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "EXTERNAL") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "dialback") == null);
}

test "S2sSession: buildFeatures — auth without DANE" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    _ = session.stream.handleStreamOpen("b.example", "a.example", "1.0");
    _ = session.stream.handleStarttls();
    session.stream.tlsEstablished();
    session.stream.setDaneVerified(false);
    _ = session.stream.handleStreamOpen("b.example", "a.example", "1.0");
    var buf: [1024]u8 = undefined;
    const out = try session.buildFeatures(&buf);
    // EXTERNAL needs DANE, so only the XEP-0220 2.4.2 dialback-errors
    // feature is offered: traditional dialback support itself stays
    // signaled by the xmlns:db stream header declaration.
    try std.testing.expect(std.mem.indexOf(u8, out, "EXTERNAL") == null);
    try std.testing.expectEqualStrings(
        "<stream:features><dialback xmlns='urn:xmpp:features:dialback'><errors/></dialback></stream:features>",
        out,
    );
}

test "S2sSession: buildSaslSuccess" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    var buf: [256]u8 = undefined;
    const out = try session.buildSaslSuccess(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "<success") != null);
}

test "S2sSession: buildSaslFailure" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    var buf: [256]u8 = undefined;
    const out = try session.buildSaslFailure(&buf, "not-authorized");
    try std.testing.expect(std.mem.indexOf(u8, out, "not-authorized") != null);
}

test "S2sSession: buildTlsProceed" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    var buf: [256]u8 = undefined;
    const out = try session.buildTlsProceed(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "<proceed") != null);
}

test "S2sSession: stream-open response escapes peer-controlled and local attrs" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true; // no real fd: nothing to close on teardown
    session.setRemoteDomain("bad' to='injected.attacker.example' x='");
    var buf: [512]u8 = undefined;
    const out = try session.buildStreamOpenResponse(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "&apos;") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "injected.attacker.example' x='") == null);
}

test "S2sSession: buildStreamError" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    var buf: [512]u8 = undefined;
    const out = try session.buildStreamError(&buf, "host-unknown");
    try std.testing.expect(std.mem.indexOf(u8, out, "host-unknown") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "</stream:stream>") != null);
}

test "S2sSession: write buffer operations" {
    // Use a socketpair for testing
    var fds: [2]posix.fd_t = undefined;
    const rc = std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds);
    if (rc != 0) return error.SocketPairFailed;
    defer posix.close(fds[1]);

    var session = try S2sSession.init(fds[0], 1, "a.example", std.testing.allocator);
    defer session.deinit();

    try session.queueWrite("hello");
    try std.testing.expect(session.hasPendingWrite());

    const flushed = try session.flushWrite();
    try std.testing.expectEqual(FlushWriteResult.drained, flushed);
    try std.testing.expect(!session.hasPendingWrite());
}

test "S2sSession: flushed ring space accepts bytes behind a partial write" {
    const fds = try makeTestTcpPair();
    defer posix.close(fds[1]);

    const sndbuf: c_int = 2048;
    try posix.setsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var actual_sndbuf: c_int = 0;
    var optlen: posix.socklen_t = @sizeOf(c_int);
    if (std.c.getsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&actual_sndbuf), &optlen) != 0)
        return error.SkipZigTest;

    var filler: [16384]u8 = undefined;
    for (&filler, 0..) |*b, i| b.* = @truncate(i);
    if (actual_sndbuf >= filler.len) return error.SkipZigTest;

    var session = try S2sSession.init(fds[0], 1, "a.example", std.testing.allocator);
    defer session.deinit();

    var pfd = [1]posix.pollfd{.{ .fd = fds[0], .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);

    try session.queueWrite(&filler);
    try std.testing.expect((try session.flushWrite()) != .drained);

    var rin = [1]posix.pollfd{.{ .fd = fds[1], .events = std.c.POLL.IN, .revents = 0 }};
    try std.testing.expect(try posix.poll(&rin, 1000) > 0);
    var first: [1]u8 = undefined;
    const first_n = posix.read(fds[1], &first) catch return error.PeerReadFailed;
    try std.testing.expectEqual(@as(usize, 1), first_n);
    try std.testing.expectEqual(filler[0], first[0]);

    // The retired linear buffer kept write_end at its cap even after the
    // flush advanced write_start. Freed ring space must accept this byte.
    try session.queueWrite("x");

    var received: [filler.len - 1 + 1]u8 = undefined;
    var got: usize = 0;
    var chunk: [4096]u8 = undefined;
    const deadline = std.time.milliTimestamp() + 5000;
    while (got < received.len and std.time.milliTimestamp() < deadline) {
        if (session.hasPendingWrite()) {
            _ = session.flushWrite() catch return error.FlushFailed;
        }
        const n = posix.read(fds[1], &chunk) catch |err| switch (err) {
            error.WouldBlock => 0,
            else => return error.PeerReadFailed,
        };
        if (n == 0) {
            std.Thread.sleep(1 * std.time.ns_per_ms);
            continue;
        }
        @memcpy(received[got .. got + n], chunk[0..n]);
        got += n;
    }
    try std.testing.expectEqual(received.len, got);
    try std.testing.expect(std.mem.eql(u8, filler[1..], received[0 .. filler.len - 1]));
    try std.testing.expectEqual(@as(u8, 'x'), received[received.len - 1]);
}

test "S2sSession: recv into read buffer" {
    var fds: [2]posix.fd_t = undefined;
    const rc = std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds);
    if (rc != 0) return error.SocketPairFailed;
    defer posix.close(fds[1]);

    var session = try S2sSession.init(fds[0], 1, "a.example", std.testing.allocator);
    defer session.deinit();

    // Write to the other end
    _ = try posix.write(fds[1], "test data");
    std.Thread.sleep(5 * std.time.ns_per_ms);

    const n = try session.recv();
    try std.testing.expect(n > 0);
    const data = session.readableSlice();
    try std.testing.expectEqualStrings("test data", data[0..9]);
    session.consume(9);
}

test "S2sSession: a TLS read that needs writable progress is not hidden as WouldBlock" {
    const fds = try makeTestTcpPair();
    defer posix.close(fds[1]);

    // SSL_read on a connect-state object first owes the peer a ClientHello.
    // Fill the kernel send queue so that write cannot even start; the read
    // must report writable progress as its dependency, not read starvation.
    const sndbuf: c_int = 256;
    try posix.setsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var filler: [4096]u8 = undefined;
    @memset(&filler, 'x');
    var blocked_rounds: u8 = 0;
    while (blocked_rounds < 4) {
        _ = posix.write(fds[0], &filler) catch |err| switch (err) {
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

    var session = try S2sSession.init(fds[0], 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, fds[0], null) };
    session.tls_state = .established;

    try std.testing.expectError(error.ReadWantWrite, session.recv());
}

test "S2sSession: a pending TLS read retry keeps every producer off the transport" {
    const fds = try makeTestTcpPair();
    defer posix.close(fds[1]);

    // Same connect-state rig: the read owes a ClientHello that cannot leave,
    // so the session records a read that needs writable progress.
    const sndbuf: c_int = 256;
    try posix.setsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var filler: [4096]u8 = undefined;
    @memset(&filler, 'x');
    var blocked_rounds: u8 = 0;
    while (blocked_rounds < 4) {
        _ = posix.write(fds[0], &filler) catch |err| switch (err) {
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

    var session = try S2sSession.init(fds[0], 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, fds[0], null) };
    session.tls_state = .established;

    try std.testing.expectError(error.ReadWantWrite, session.recv());
    session.read_retry = .write;

    // A producer flush and the readable-dispatch resume both report the read
    // retry without putting a byte on the transport.
    try session.queueWrite("behind-the-read-retry");
    try std.testing.expectEqual(FlushWriteResult.read_retry, try session.flushWrite());
    try std.testing.expectEqual(FlushWriteResult.read_retry, try session.resumeReadBlockedWrite());
    try std.testing.expectEqual(@as(u64, 0), session.write_flush_attempts);
    try std.testing.expect(session.hasPendingWrite());

    // Writable dispatch clears the state before it re-drives the read, so
    // the same flush reaches the transport afterwards.
    session.read_retry = .none;
    _ = try session.flushWrite();
    try std.testing.expectEqual(@as(u64, 1), session.write_flush_attempts);
}

// --- S23: pinned TLS write retry under backpressure -----------------------

/// Self-signed throwaway cert+key for "localhost" via the openssl CLI (no
/// key material in the tree). error.SkipZigTest when the tool is missing.
/// openssl writes key-generation progress to stderr, which can exceed a
/// small output cap under load, so allow generous room for it.
fn genTestTlsCert(dir: std.fs.Dir) !void {
    const r = std.process.Child.run(.{
        .allocator = std.testing.allocator,
        .argv = &.{ "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "1", "-keyout", "key.pem", "-out", "cert.pem" },
        .cwd_dir = dir,
        .max_output_bytes = 64 * 1024,
    }) catch return error.SkipZigTest;
    defer std.testing.allocator.free(r.stdout);
    defer std.testing.allocator.free(r.stderr);
    switch (r.term) {
        .Exited => |code| {
            if (code != 0) return error.SkipZigTest;
        },
        else => return error.SkipZigTest,
    }
}

/// Drive both ends of a non-blocking TLS pair until the handshake finishes.
fn driveTestTlsHandshake(server: *SslConn, client: *SslConn) !void {
    const deadline = std.time.milliTimestamp() + 5000;
    var s_done = false;
    var c_done = false;
    while ((!s_done or !c_done) and std.time.milliTimestamp() < deadline) {
        if (!s_done) s_done = (try server.doHandshake()) == .complete;
        if (!c_done) c_done = (try client.doHandshake()) == .complete;
    }
    if (!s_done or !c_done) return error.TlsHandshakeTimeout;
}

/// Connected non-blocking TCP loopback pair for TLS test rigs. AF_UNIX
/// socketpairs do not enforce SO_SNDBUF strictly on stream sockets, so the
/// backpressure rig needs real TCP.
fn makeTestTcpPair() ![2]posix.fd_t {
    const listen_fd = posix.socket(posix.AF.INET, posix.SOCK.STREAM, 0) catch return error.SocketFailed;
    defer posix.close(listen_fd);
    var addr: std.c.sockaddr.in = .{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    posix.bind(listen_fd, @ptrCast(&addr), @sizeOf(std.c.sockaddr.in)) catch return error.BindFailed;
    posix.listen(listen_fd, 1) catch return error.ListenFailed;
    var alen: posix.socklen_t = @sizeOf(std.c.sockaddr.in);
    posix.getsockname(listen_fd, @ptrCast(&addr), &alen) catch return error.GetSockNameFailed;

    const client_fd = posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0) catch return error.SocketFailed;
    errdefer posix.close(client_fd);
    posix.connect(client_fd, @ptrCast(&addr), @sizeOf(std.c.sockaddr.in)) catch |err| switch (err) {
        error.WouldBlock => {},
        else => return error.ConnectFailed,
    };
    const server_fd = posix.accept(listen_fd, null, null, posix.SOCK.NONBLOCK) catch return error.AcceptFailed;
    errdefer posix.close(server_fd);

    // nodelay keeps the interleaved drive loop free of delayed-ACK stalls.
    const nodelay: c_int = 1;
    try posix.setsockopt(client_fd, 6, 1, std.mem.asBytes(&nodelay)); // IPPROTO_TCP, TCP_NODELAY
    try posix.setsockopt(server_fd, 6, 1, std.mem.asBytes(&nodelay));
    return .{ client_fd, server_fd };
}

test "S2sSession: stalled TLS write pins its slice; bytes queued behind it still arrive" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    genTestTlsCert(tmp.dir) catch return error.SkipZigTest;
    const base = try tmp.dir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(std.testing.allocator, "{s}/cert.pem", .{base}, 0);
    defer std.testing.allocator.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(std.testing.allocator, "{s}/key.pem", .{base}, 0);
    defer std.testing.allocator.free(key_path);

    const fds = try makeTestTcpPair();

    // Tiny send buffer on the session side forces TLS write backpressure.
    const head_len = 8192;
    const sndbuf: c_int = 2048;
    try posix.setsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var actual_sndbuf: c_int = 0;
    var optlen: posix.socklen_t = @sizeOf(c_int);
    if (std.c.getsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&actual_sndbuf), &optlen) != 0)
        return error.SkipZigTest;
    // One ~8 KiB TLS record must not fit, or the rig cannot stall the write.
    if (actual_sndbuf >= head_len) return error.SkipZigTest;

    // kTLS stays off on both ends: two kTLS peers over lo0 hit FreeBSD
    // PR 296498 (EBADMSG). This rig is entirely userland TLS.
    var server_ctx = try SslContext.initServer(cert_path, key_path);
    defer server_ctx.deinit();
    server_ctx.disableKtls();
    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();

    var session = try S2sSession.init(fds[0], 1, "a.example", std.testing.allocator);
    defer session.deinit(); // also closes fds[0]
    session.tls_conn = .{ .conn = try SslConn.init(server_ctx, fds[0]) };
    session.tls_state = .established;
    var client = try SslConn.initClient(client_ctx, fds[1], null);
    defer {
        client.deinit();
        posix.close(fds[1]);
    }
    try driveTestTlsHandshake(&session.tls_conn.?.conn, &client);

    // Q11: the accessors behind the post-handshake kTLS log line.
    {
        const tls = &(session.tls_conn orelse unreachable).conn;
        try std.testing.expect(tls.versionName().len > 0);
        try std.testing.expect(tls.cipherName().len > 0);
        _ = tls.ktlsSend();
        _ = tls.ktlsRecv();
    }

    var head: [head_len]u8 = undefined;
    for (&head, 0..) |*b, i| b.* = @truncate(i);
    const tail = "TAIL-AFTER-PINNED-WRITE";

    // First flush exceeds the send buffer: it must stall and pin the slice.
    try session.queueWrite(&head);
    try std.testing.expect((try session.flushWrite()) != .drained);
    try std.testing.expect(session.write_retry != .none);

    // Queue while pinned: the tail must wait behind the pinned slice, not
    // grow the retry.
    try session.queueWrite(tail);

    var received: [head_len + tail.len]u8 = undefined;
    var got: usize = 0;
    var chunk: [4096]u8 = undefined;
    const deadline = std.time.milliTimestamp() + 5000;
    while (got < received.len and std.time.milliTimestamp() < deadline) {
        if (session.hasPendingWrite()) {
            _ = session.flushWrite() catch return error.FlushFailed;
        }
        const rr = client.read(&chunk) catch return error.PeerReadFailed;
        switch (rr) {
            .ok => |n| {
                @memcpy(received[got .. got + n], chunk[0..n]);
                got += n;
            },
            .want_read, .want_write => {},
        }
    }
    try std.testing.expectEqual(received.len, got);
    try std.testing.expect(std.mem.eql(u8, &head, received[0..head_len]));
    try std.testing.expectEqualStrings(tail, received[head_len..][0..tail.len]);
    try std.testing.expectEqual(WriteRetryState.none, session.write_retry);
    try std.testing.expect(!session.hasPendingWrite());
}

test "S2sSession: authenticated-domain set" {
    var session = try S2sSession.init(-1, 1, "us.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true; // no real fd

    try std.testing.expectEqual(@as(usize, 0), session.auth_domain_count);
    try std.testing.expect(!session.isAuthenticatedDomain("them.example"));

    _ = session.addAuthenticatedDomain("them.example");
    _ = session.addAuthenticatedDomain("OTHER.example");
    try std.testing.expect(session.addAuthenticatedDomain("them.example")); // dedup: already recorded
    try std.testing.expectEqual(@as(usize, 2), session.auth_domain_count);
    try std.testing.expect(session.isAuthenticatedDomain("THEM.example")); // case-insensitive
    try std.testing.expect(session.isAuthenticatedDomain("other.example"));
    try std.testing.expect(!session.isAuthenticatedDomain("stranger.example"));
}

test "S2sSession: the 9th authenticated domain is refused loudly, not dropped silently" {
    var session = try S2sSession.init(-1, 1, "us.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true; // no real fd

    var name: [32]u8 = undefined;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        const n = std.fmt.bufPrint(&name, "d{d}.example", .{i}) catch unreachable;
        try std.testing.expect(session.addAuthenticatedDomain(n));
    }
    try std.testing.expectEqual(@as(usize, 8), session.auth_domain_count);

    // The set is full: the 9th must report refusal (and log), never pretend
    // to record.
    try std.testing.expect(!session.addAuthenticatedDomain("ninth.example"));
    try std.testing.expectEqual(@as(usize, 8), session.auth_domain_count);
    try std.testing.expect(!session.isAuthenticatedDomain("ninth.example"));
    // Already-recorded and invalid inputs keep their contracts.
    try std.testing.expect(session.addAuthenticatedDomain("d0.example")); // dedup true
    try std.testing.expect(!session.addAuthenticatedDomain("")); // invalid false
}

test "S2sSession: DANE candidate promotes only on demand" {
    var session = try S2sSession.init(-1, 1, "us.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;

    session.setDaneCandidate("them.example");
    try std.testing.expect(!session.isAuthenticatedDomain("them.example"));
    try std.testing.expect(session.promoteDaneCandidate());
    try std.testing.expect(session.isAuthenticatedDomain("them.example"));
}

test "S2sSession: a full domain set rejects the DANE promotion" {
    var session = try S2sSession.init(-1, 1, "us.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;

    // The set holds 8 domains: the candidate is the 9th.
    var n: usize = 0;
    while (n < 8) : (n += 1) {
        var buf: [32]u8 = undefined;
        const d = try std.fmt.bufPrint(&buf, "d{d}.example", .{n});
        try std.testing.expect(session.addAuthenticatedDomain(d));
    }
    session.setDaneCandidate("them.example");
    try std.testing.expect(!session.promoteDaneCandidate());
    try std.testing.expect(!session.isAuthenticatedDomain("them.example"));
}

test "S2sSession: restart from= pins origin until auth, then uses the set" {
    var session = try S2sSession.init(-1, 1, "us.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;

    session.setRemoteDomain("them.example");
    // Pre-auth restart must not change origin.
    try std.testing.expect(session.restartFromAllowed("THEM.example"));
    try std.testing.expect(!session.restartFromAllowed("victim.example"));

    // Post-auth: only authenticated domains pass, including the victim one.
    _ = session.addAuthenticatedDomain("them.example");
    try std.testing.expect(session.restartFromAllowed("them.example"));
    try std.testing.expect(!session.restartFromAllowed("victim.example"));
    try std.testing.expect(!session.restartFromAllowed(""));
}

test "S2sSession: isTlsHandshaking" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    try std.testing.expect(!session.isTlsHandshaking());

    session.tls_state = .handshake_want_read;
    try std.testing.expect(session.isTlsHandshaking());

    session.tls_state = .established;
    try std.testing.expect(!session.isTlsHandshaking());
}

test "S2sSession: prefixed attributes are not stanza addressing" {
    var session = try S2sSession.init(-1, 1, "a.example", std.testing.allocator);
    defer session.deinit();
    session.closed = true;
    session.startStanza(.{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:server",
        .attributes = &.{
            .{ .name = "to", .local_name = "to", .prefix = "", .value = "juliet@a.example" },
            .{ .name = "x:to", .local_name = "to", .prefix = "x", .value = "attacker@a.example" },
            .{ .name = "x:from", .local_name = "from", .prefix = "x", .value = "eve@them.example" },
        },
        .self_closing = false,
    });
    try std.testing.expectEqualStrings("juliet@a.example", session.getStanzaTo());
    try std.testing.expectEqualStrings("", session.getStanzaFrom());
}
