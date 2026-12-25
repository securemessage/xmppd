//! # S2S Outbound Connector — Non-blocking connection establishment
//!
//! Manages outbound S2S connections from this server to remote XMPP domains.
//! Each connection goes through a multi-step establishment process:
//!
//! 1. DNS SRV resolution (`_xmpp-server._tcp.domain`)
//! 2. TCP connect (non-blocking)
//! 3. TLS handshake (STARTTLS or direct TLS)
//! 4. DANE/TLSA validation
//! 5. Stream open (`<stream:stream xmlns='jabber:server'>`)
//! 6. Authentication (SASL EXTERNAL if DANE passed, else dialback)
//!
//! The connector is designed to be driven by a kqueue event loop in the
//! `xmppd-s2s` binary. State transitions happen in response to socket
//! readability/writability events.

const std = @import("std");
const posix = std.posix;
const stream_mod = @import("stream.zig");
const S2sStream = stream_mod.S2sStream;
const S2sStreamState = stream_mod.S2sStreamState;
const S2sStreamAction = stream_mod.S2sStreamAction;
const Role = stream_mod.Role;
const ssl_mod = @import("ssl");
const SslConn = ssl_mod.SslConn;
const SslContext = ssl_mod.SslContext;
const session_mod = @import("session.zig");
const TlsState = session_mod.TlsState;
const dns_async = @import("dns_async");
const dns_mod = @import("dns");
const net = @import("net");

/// s2s is a single-loop daemon; the counter block is threadlocal so unit
/// tests on other threads cannot race the production loop's counters.
pub threadlocal var outbound_outbox_counters: net.Counters = .{};

/// The loop thread's outbox counter block, for the SIGUSR1 dump.
pub fn outboundCounters() *const net.Counters {
    return &outbound_outbox_counters;
}

/// Outbound connection establishment state.
pub const OutboundState = enum {
    /// DNS SRV lookup complete, attempting TCP connect.
    connecting,
    /// TCP connected, initiating TLS (STARTTLS or direct).
    tls_handshake,
    /// TLS established, DANE/TLSA check in progress.
    dane_check,
    /// Sent stream open, waiting for remote stream header.
    stream_open,
    /// Negotiating STARTTLS before TLS handshake.
    starttls_negotiation,
    /// Authenticating (EXTERNAL or dialback).
    authenticating,
    /// Fully established — stanzas can flow.
    established,
    /// Connection failed permanently.
    failed,
};

/// Result of DANE verification for the connection.
pub const DaneStatus = enum {
    /// DANE-EE or DANE-TA match — use SASL EXTERNAL.
    verified,
    /// No TLSA records — fall back to dialback.
    no_records,
    /// TLSA records exist but didn't match — reject.
    failed,
    /// Not yet checked.
    pending,
};

/// Maximum concurrent dialback callbacks on one outbound connection.
pub const MAX_PENDING_VERIFY = 8;

/// Transport outcome of one bounded outbox flush.
pub const FlushWriteResult = enum {
    drained,
    want_read,
    want_write,
    budget_left,
};

/// Event direction needed to make write progress.
pub const WriteRetryState = enum {
    none,
    read,
    write,
    budget,
};

/// One pending dialback verification exchange on an outbound connection:
/// an inbound session submitted a db:result and we are waiting for the
/// origin's verdict on our db:verify. Entries are keyed by (stream id,
/// origin); a verdict only completes the entry whose id, from and to match,
/// and only while the inbound slot still holds the same session
/// (generation check) (S2).
pub const PendingVerify = struct {
    in_use: bool = false,
    /// Inbound session slot that submitted the db:result.
    inbound_slot: usize = 0,
    /// Slot generation when the callback was registered.
    inbound_gen: u32 = 0,
    /// Inbound session stream id (the id= of our db:verify).
    stream_id_buf: [64]u8 = undefined,
    stream_id_len: usize = 0,
    /// Claimed origin (from= of the db:result).
    origin_buf: [256]u8 = undefined,
    origin_len: usize = 0,
    /// Host the db:result was addressed to (local domain or MUC host); our
    /// db:verify and the final db:result answer speak as this host.
    target_buf: [256]u8 = undefined,
    target_len: usize = 0,
    /// Dialback key to be verified.
    key_buf: [128]u8 = undefined,
    key_len: usize = 0,
    /// db:verify was written to the peer.
    verify_sent: bool = false,

    pub fn streamId(self: *const PendingVerify) []const u8 {
        return self.stream_id_buf[0..self.stream_id_len];
    }

    pub fn origin(self: *const PendingVerify) []const u8 {
        return self.origin_buf[0..self.origin_len];
    }

    pub fn target(self: *const PendingVerify) []const u8 {
        return self.target_buf[0..self.target_len];
    }

    pub fn key(self: *const PendingVerify) []const u8 {
        return self.key_buf[0..self.key_len];
    }
};

/// An outbound S2S connection to a remote domain.
pub const OutboundConnection = struct {
    /// Remote domain we're connecting to.
    remote_domain: []const u8,
    /// Local domain (us).
    local_domain: []const u8,
    /// Current connection state.
    state: OutboundState,
    /// The S2S stream FSM for this connection.
    stream: S2sStream,
    /// Socket file descriptor (-1 if not yet connected).
    fd: posix.fd_t = -1,
    /// Target host we connected to (borrowed from the adopted target
    /// list; empty before the first connect attempt).
    target_host: []const u8 = "",
    /// Target port.
    target_port: u16 = 0,
    /// Whether this is a direct TLS connection (from _xmpps-server SRV).
    is_direct_tls: bool = false,
    /// DANE verification status.
    dane_status: DaneStatus = .pending,
    /// Stanzas queued for delivery while connection is establishing.
    pending_stanzas: PendingQueue,
    /// Origin metadata for stanzas already copied into the outbox.
    /// Entries survive until the write cursor passes their end offset, so
    /// teardown can still answer bytes the kernel never accepted.
    write_stanzas: WriteCompletionQueue,
    /// Allocator used for pending stanzas and write completion metadata.
    alloc: std.mem.Allocator,
    /// Stream ID assigned by the remote server.
    remote_stream_id: [64]u8 = undefined,
    remote_stream_id_len: usize = 0,
    /// Error message if state == .failed.
    error_msg: []const u8 = "",
    /// Pending dialback callbacks awaiting a verdict (S2). One entry
    /// per (stream id, origin, target): a later db:result for a different
    /// target must not overwrite another session's callback.
    db_pending: [MAX_PENDING_VERIFY]PendingVerify = [_]PendingVerify{.{}} ** MAX_PENDING_VERIFY,
    /// Our own outbound dialback key awaiting its verdict: set when the key
    /// is written on this connection, cleared by the typed db:result that
    /// answers it. A verdict can only authenticate this connection while
    /// that exchange is outstanding.
    db_assertion_pending: bool = false,
    /// The peer answered our dialback key with type='error' (XEP-0220 2.5):
    /// this domain pair is dead but the stream stays up for any other
    /// exchanges it still carries. New stanzas for the pair bounce at once.
    db_assertion_errored: bool = false,
    /// Parse depth while reading a peer's type='error' verdict: 0 outside
    /// one, 1 inside the db:result/db:verify element, 2 inside its <error/>
    /// child, deeper content swallowed until the verdict closes.
    /// Qualified name of the stream features block currently open on this
    /// attempt, captured at its start element. The close is matched by
    /// this exact qname so a peer binding the streams namespace to any
    /// prefix still completes the block; empty means no block is open.
    features_qname_buf: [80]u8 = undefined,
    features_qname_len: u8 = 0,
    /// Nesting depth of further same-qname features elements inside the
    /// open block: their closes decrement here rather than completing the
    /// block early.
    features_depth: u8 = 0,
    db_error_depth: u8 = 0,
    /// Stanza error condition captured from the verdict's <error/> child
    /// (informational; logged when the verdict closes).
    db_error_cond_buf: [64]u8 = undefined,
    db_error_cond_len: usize = 0,
    /// A SASL <auth/> element was written on this connection. A SASL
    /// outcome is only meaningful after the peer has seen our auth request.
    sasl_auth_sent: bool = false,
    /// TLS connection — null for plain TCP, set after STARTTLS or direct TLS.
    /// lib/net owns the data-path wrapper so TLS writes share its exact-pin
    /// rules; the embedded SslConn remains the handshake/DANE object.
    tls_conn: ?net.Tls = null,
    /// TLS handshake state for kqueue integration.
    tls_state: ?TlsState = null,
    /// The fd and TLS object are owned by an F7 handshake-pool job. While
    /// set, this connection must not close either object or drive the
    /// handshake itself; completion routing is slot-generation checked.
    tls_pool_inflight: bool = false,
    /// DANE state armed before the handshake. Present only when the TLSA
    /// lookup found usable records, in which case the handshake itself
    /// fails unless a record matches; null means the dialback fallback.
    dane_state: ?ssl_mod.DaneState = null,
    /// What `prepareDane` installed, read back for the verdict.
    dane_prepared: ssl_mod.DanePrepared = .dane,
    /// Persistent read buffer (survives across kqueue events).
    read_buf: [READ_BUF_SIZE]u8 = undefined,
    read_start: usize = 0,
    read_end: usize = 0,
    /// Outbound byte storage. The ring is one heap slice allocated at init;
    /// lib/net Outbox pins TLS retries only in that stable memory and uses
    /// its bounded spill behind the ring.
    outbox_ring: []u8,
    outbox: net.Outbox,
    /// Logical byte positions for every byte ever queued and for the write
    /// cursor. They let stanza completion be tracked independently of
    /// outbox ring/spill movement.
    write_stream_pos: u64 = 0,
    write_flushed_pos: u64 = 0,
    /// Readiness direction required by the latest incomplete outbox flush.
    write_retry: WriteRetryState = .none,
    /// Number of bounded outbox flush attempts with bytes outstanding.
    write_flush_attempts: u64 = 0,
    /// Connect targets from the last completed resolution, in RFC 2782
    /// try order (AAAA then A per SRV target). The conn owns every slice;
    /// empty until a resolution arrives.
    targets: []dns_async.Target = &.{},
    /// Index of the target the live or in-flight connect is bound to.
    target_idx: usize = 0,
    /// Next untried target; advances on connect failure or deadline.
    next_idx: usize = 0,
    /// Socket address of the current target (IP:port already resolved).
    target_addr: std.net.Address = undefined,
    /// Resolver session_key while a resolve is in flight; 0 when none.
    dns_key: usize = 0,
    /// Ident of the armed per-target connect deadline; 0 when none.
    deadline_ident: usize = 0,
    /// Ident of the armed negotiation deadline; 0 when none. Nonzero
    /// between TCP connect and establishment: peer progress re-arms it,
    /// and its expiry fails the attempt as temporary.
    negotiation_ident: usize = 0,
    /// When the negotiation window first armed for this attempt (ms); 0
    /// before TCP connect. Refresh never extends the negotiation past
    /// NEGOTIATION_CAP_MS from this stamp, however much progress arrives.
    negotiation_started_ms: i64 = 0,
    /// Loop pass of the latest staged re-arm; a second refresh inside one
    /// pass is already covered by the staged add and stages nothing.
    negotiation_refresh_pass: u64 = 0,
    /// Ident of the armed retry backoff deadline; 0 when none. Nonzero
    /// means the conn is in backoff after a temporary failure (ADR-13):
    /// no attempt is running and new stanzas only join the queue.
    retry_ident: usize = 0,
    /// Interval the armed backoff carries, so a kernel-rejected arm can
    /// re-stage the same wait instead of firing the retry early.
    retry_delay_ms: u32 = 0,
    /// Wallclock before which a kernel-rejected retry arm must not be
    /// re-staged; 0 while no rejection is owed. The failure receipt is
    /// synchronous, so re-staging at once would spin the loop.
    retry_rearm_after_ms: i64 = 0,
    /// Same pacing for the negotiation watchdog while the handshake pool
    /// owns the attempt: its rejection otherwise re-arms inline forever.
    negotiation_rearm_after_ms: i64 = 0,
    /// Post-auth stream negotiation has completed (features end handled).
    /// SASL success alone only ends authentication: stanzas must not drain
    /// and lifecycle guards must not lift until this is set.
    post_auth_complete: bool = false,
    /// The lifecycle cap passed while the handshake pool owned fd and TLS.
    /// The queue is already bounced; the completion path tears the conn
    /// down instead of establishing or advancing it.
    queue_expired_inflight: bool = false,
    /// Count of temporary failures so far; indexes the backoff schedule.
    retry_attempt: u8 = 0,
    /// When the first queued stanza arrived (ms); 0 while the queue is
    /// empty or unstamped. The queue bounces once its lifetime ends.
    queue_started_ms: i64 = 0,

    const READ_BUF_SIZE = 8192;
    const OUTBOX_RING_SIZE = 16384;
    const OUTBOX_MAX_BYTES = 1 << 20;
    const OUTBOX_FLUSH_BUDGET = 64 << 10;
    /// Bound on queued stanzas per domain (X1, ADR-13): overflow is
    /// bounced and counted by the daemon.
    pub const MAX_PENDING_STANZAS = 256;
    /// Byte bound on the same queue. The count bound alone would let one
    /// domain pin 256 maximum-size stanzas (16 MiB) while its connection is
    /// down; with 128 domains that is gigabytes of queued stanza bytes.
    pub const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
    const PendingQueue = std.ArrayList(PendingStanza);
    const WriteCompletionQueue = std.ArrayList(WriteCompletion);

    pub fn init(
        allocator: std.mem.Allocator,
        local_domain: []const u8,
        remote_domain: []const u8,
    ) !OutboundConnection {
        // Copy the domain: callers hand slices that borrow the IPC recv
        // buffer; the pool key depends on it being stable (T275).
        const domain = try allocator.dupe(u8, remote_domain);
        errdefer allocator.free(domain);
        const ring = try allocator.alloc(u8, OUTBOX_RING_SIZE);
        return .{
            .remote_domain = domain,
            .local_domain = local_domain,
            .state = .connecting,
            .stream = S2sStream.init(.initiating, local_domain),
            .pending_stanzas = PendingQueue{},
            .write_stanzas = WriteCompletionQueue{},
            .alloc = allocator,
            .outbox_ring = ring,
            .outbox = net.Outbox.init(ring, allocator, OUTBOX_MAX_BYTES, &outbound_outbox_counters),
        };
    }

    pub fn deinit(self: *OutboundConnection, allocator: std.mem.Allocator) void {
        for (self.pending_stanzas.items) |stanza| {
            stanza.deinit(allocator);
        }
        self.pending_stanzas.deinit(allocator);
        for (self.write_stanzas.items) |completion| {
            completion.deinit(allocator);
        }
        self.write_stanzas.deinit(allocator);
        allocator.free(self.remote_domain);
        self.outbox.deinit();
        allocator.free(self.outbox_ring);
        self.outbox_ring = &.{};
        // dropTargets below frees the DANE state too (it borrows target data).
        if (self.tls_conn) |*tls| {
            tls.conn.shutdown();
            tls.conn.deinit();
            self.tls_conn = null;
        }
        if (self.fd >= 0) {
            posix.close(self.fd);
            self.fd = -1;
        }
        self.dropTargets();
    }

    /// The target the live or in-flight connect is bound to: addr, host,
    /// TLSA records and tlsa_status for that target alone. Null before the
    /// first resolution completes; the TLSA result is the seam consumed by
    /// the outbound DANE check (X2b, ADR-13).
    pub fn curTarget(self: *const OutboundConnection) ?*const dns_async.Target {
        if (self.target_idx >= self.targets.len) return null;
        return &self.targets[self.target_idx];
    }

    /// Take ownership of a resolution's target list for this connection.
    pub fn adoptTargets(self: *OutboundConnection, targets: []dns_async.Target) void {
        self.dropTargets();
        self.targets = targets;
        self.target_idx = 0;
        self.next_idx = 0;
    }

    /// Free the adopted targets and drop any DANE state built for them.
    pub fn dropTargets(self: *OutboundConnection) void {
        for (self.targets) |t| {
            self.alloc.free(t.host);
            for (t.tlsa) |r| self.alloc.free(r.association_data);
            if (t.tlsa.len > 0) self.alloc.free(t.tlsa);
        }
        if (self.targets.len > 0) self.alloc.free(self.targets);
        self.targets = &.{};
        self.target_host = "";
        self.dropDaneState();
    }

    /// Release the DANE state alone: it borrows the target's record data, so
    /// it must never outlive the targets it was built from.
    pub fn dropDaneState(self: *OutboundConnection) void {
        if (self.dane_state) |*s| s.deinit();
        self.dane_state = null;
        self.dane_prepared = .dane;
    }

    /// Reset every transport and stream artifact of one target attempt while
    /// preserving domain-lifetime work: queued stanzas and registered
    /// dialback exchanges survive, but wire-specific proof that a verify or
    /// SASL request was sent does not. The caller must first give any
    /// unfinished stanza represented in write_stanzas its terminal answer;
    /// this reset drops the wire bytes those entries describe.
    /// Record the qualified name of the features block that just opened.
    /// Names longer than the capture buffer are not tracked: the close of
    /// one falls back to no completion, exactly an unanswerable peer.
    pub fn openFeaturesBlock(self: *OutboundConnection, qname: []const u8) void {
        if (qname.len > self.features_qname_buf.len) {
            self.features_qname_len = 0;
            return;
        }
        @memcpy(self.features_qname_buf[0..qname.len], qname);
        self.features_qname_len = @intCast(qname.len);
    }

    /// The close qname of the open features block, or null when none is.
    pub fn featuresCloseName(self: *OutboundConnection) ?[]const u8 {
        if (self.features_qname_len == 0) return null;
        return self.features_qname_buf[0..self.features_qname_len];
    }

    pub fn resetAttemptState(self: *OutboundConnection) void {
        std.debug.assert(!self.tls_pool_inflight);
        if (self.tls_conn) |*tls| {
            tls.conn.shutdown();
            tls.conn.deinit();
            self.tls_conn = null;
        }
        self.tls_state = null;
        self.dropDaneState();
        self.dane_status = .pending;
        self.state = .connecting;
        self.post_auth_complete = false;
        self.queue_expired_inflight = false;
        self.negotiation_started_ms = 0;
        self.stream = S2sStream.init(.initiating, self.local_domain);
        self.remote_stream_id_len = 0;
        self.error_msg = "";
        self.db_assertion_pending = false;
        self.db_assertion_errored = false;
        self.features_qname_len = 0;
        self.features_depth = 0;
        self.db_error_depth = 0;
        self.db_error_cond_len = 0;
        self.sasl_auth_sent = false;
        for (&self.db_pending) |*p| p.verify_sent = false;
        self.read_start = 0;
        self.read_end = 0;
        std.debug.assert(self.write_stanzas.items.len == 0);
        self.outbox.deinit();
        self.outbox = net.Outbox.init(self.outbox_ring, self.alloc, OUTBOX_MAX_BYTES, &outbound_outbox_counters);
        self.write_stream_pos = 0;
        self.write_flushed_pos = 0;
        self.write_retry = .none;
        self.write_flush_attempts = 0;
    }

    /// Hostname of the current target, for logs and TLSA owner names.
    /// Borrows from the adopted target list; "" before the first attempt.
    pub fn targetHost(self: *const OutboundConnection) []const u8 {
        if (self.target_host.len > 0) return self.target_host;
        const t = self.curTarget() orelse return "";
        return t.host;
    }

    /// Whether TLS handshake is in progress.
    pub fn isTlsHandshaking(self: *const OutboundConnection) bool {
        if (self.tls_state) |s| {
            return s != .established;
        }
        return false;
    }

    /// Upgrade this connection to TLS using the client-side context.
    /// Initiates a non-blocking handshake.
    pub fn upgradeToTls(self: *OutboundConnection, ctx: SslContext) !void {
        // Build null-terminated SNI hostname
        var hostname_buf: [256:0]u8 = undefined;
        if (self.remote_domain.len >= hostname_buf.len) return error.HostnameTooLong;
        @memcpy(hostname_buf[0..self.remote_domain.len], self.remote_domain);
        hostname_buf[self.remote_domain.len] = 0;

        self.tls_conn = .{ .conn = SslConn.initClient(ctx, self.fd, &hostname_buf) catch return error.TlsInitFailed };
        self.tls_state = .handshake_want_read;
    }

    /// Move fd and TLS ownership into a handshake-pool job. The connection
    /// keeps tls_state as handshaking, but its fd is the -1 sentinel and
    /// tls_conn is null until completion adopts or destroys them.
    pub fn releaseTlsForPool(self: *OutboundConnection) ?struct { fd: posix.fd_t, tls: net.Tls } {
        if (self.tls_pool_inflight) return null;
        const tls = self.tls_conn orelse return null;
        const fd = self.fd;
        self.tls_conn = null;
        self.fd = -1;
        self.tls_pool_inflight = true;
        return .{ .fd = fd, .tls = tls };
    }

    /// Put back a handoff the pool refused before taking ownership.
    pub fn restoreTlsFromPool(self: *OutboundConnection, fd: posix.fd_t, tls: net.Tls) void {
        std.debug.assert(self.tls_pool_inflight);
        std.debug.assert(self.tls_conn == null);
        self.fd = fd;
        self.tls_conn = tls;
        self.tls_state = .handshake_want_read;
        self.tls_pool_inflight = false;
    }

    /// Adopt the fd and TLS object returned after a successful pooled handshake.
    pub fn adoptTlsFromPool(self: *OutboundConnection, fd: posix.fd_t, tls: net.Tls) void {
        std.debug.assert(self.tls_pool_inflight);
        std.debug.assert(self.tls_conn == null);
        self.fd = fd;
        self.tls_conn = tls;
        self.tls_state = .established;
        self.tls_pool_inflight = false;
    }

    /// Abandon a failed pool handoff after the caller destroyed its objects.
    pub fn failTlsPoolHandoff(self: *OutboundConnection) void {
        std.debug.assert(self.tls_pool_inflight);
        self.tls_pool_inflight = false;
        self.tls_state = null;
    }

    /// Continue a non-blocking TLS handshake.
    /// Returns true when the handshake is complete.
    pub fn continueHandshake(self: *OutboundConnection) !bool {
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

    /// Receive data from the socket into the persistent read buffer.
    /// Returns number of bytes read, 0 for EOF.
    pub fn recv(self: *OutboundConnection) !usize {
        // Compact if needed
        if (self.read_start > 0) {
            const remaining = self.read_end - self.read_start;
            if (remaining > 0) {
                std.mem.copyForwards(u8, self.read_buf[0..remaining], self.read_buf[self.read_start..self.read_end]);
            }
            self.read_end = remaining;
            self.read_start = 0;
        }
        if (self.read_end >= self.read_buf.len) return error.BufferFull;

        const buf = self.read_buf[self.read_end..];

        if (self.tls_conn) |*tls| {
            const result = tls.conn.read(buf) catch |err| {
                return switch (err) {
                    ssl_mod.SslError.ConnectionClosed => @as(usize, 0),
                    else => error.ConnectionReset,
                };
            };
            return switch (result) {
                .ok => |n| blk: {
                    self.read_end += n;
                    break :blk n;
                },
                .want_read => error.WouldBlock,
                .want_write => error.WouldBlock,
            };
        }

        const n = posix.read(self.fd, buf) catch |err| {
            return switch (err) {
                error.WouldBlock => error.WouldBlock,
                else => error.ConnectionReset,
            };
        };
        if (n == 0) return 0; // EOF
        self.read_end += n;
        return n;
    }

    /// Get the readable portion of the read buffer.
    pub fn readableSlice(self: *const OutboundConnection) []const u8 {
        return self.read_buf[self.read_start..self.read_end];
    }

    /// Mark bytes as consumed from the read buffer.
    pub fn consume(self: *OutboundConnection, n: usize) void {
        self.read_start += n;
    }

    /// Queue data to the lib/net outbox. The outbox copies immediately, so
    /// caller-owned frames may be reused as soon as this returns.
    pub fn queueWrite(self: *OutboundConnection, data: []const u8) !void {
        const parts = [_][]const u8{data};
        switch (self.outbox.append(&parts)) {
            .queued, .spilled => self.write_stream_pos += data.len,
            .failed_closed => return error.OutboxFull,
        }
    }

    /// Flush the outbox through the lib/net transport union. Outbox owns
    /// TLS retry pinning: ring bytes never move, and bytes queued behind a
    /// stalled retry are never joined into that retry (kTLS D3/S23).
    /// Returns the readiness needed by an incomplete flush. A retry already
    /// blocked on input reports want_read without touching the transport;
    /// only readable dispatch resumes it through resumeReadBlockedWrite.
    pub fn flushWrite(self: *OutboundConnection) !FlushWriteResult {
        if (!self.hasPendingWrite()) {
            self.write_retry = .none;
            return .drained;
        }
        if (self.write_retry == .read) return .want_read;
        return self.flushWriteNow();
    }

    /// Retry a read-blocked write after readable dispatch. This is the only
    /// path that lifts the shared flush driver's read gate.
    pub fn resumeReadBlockedWrite(self: *OutboundConnection) !FlushWriteResult {
        if (self.write_retry != .read) return self.flushWrite();
        self.write_retry = .none;
        return self.flushWriteNow();
    }

    fn flushWriteNow(self: *OutboundConnection) !FlushWriteResult {
        var transport: net.Transport = .{ .plain = self.fd };
        if (self.tls_conn) |*tls| transport = .{ .tls = tls };
        self.write_flush_attempts += 1;
        const result = self.outbox.flush(&transport, OUTBOX_FLUSH_BUDGET);
        self.syncWriteCompletion();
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
        };
        return outcome;
    }

    /// Reconcile the logical cursor with the bytes still owned by the
    /// outbox, then retire stanza provenance only after the cursor has
    /// passed that stanza's final byte.
    fn syncWriteCompletion(self: *OutboundConnection) void {
        const outstanding: u64 = @intCast(self.outbox.bytes());
        if (self.write_stream_pos < outstanding) return;
        const flushed_pos = self.write_stream_pos - outstanding;
        if (flushed_pos <= self.write_flushed_pos) return;
        self.write_flushed_pos = flushed_pos;
        while (self.write_stanzas.items.len > 0 and
            self.write_stanzas.items[0].end_pos <= self.write_flushed_pos)
        {
            const completion = self.write_stanzas.orderedRemove(0);
            completion.deinit(self.alloc);
        }
    }

    /// Copy a stanza into the outbox while retaining its origin
    /// provenance until every byte reaches the transport. The copies are
    /// made before queueWrite: a failure cannot leave bytes without metadata.
    pub fn queueStanzaWrite(self: *OutboundConnection, allocator: std.mem.Allocator, origin_worker: u16, from: []const u8, to: []const u8, stanza_xml: []const u8) !void {
        if (self.write_stanzas.items.len >= MAX_PENDING_STANZAS) return error.QueueFull;
        try self.write_stanzas.ensureUnusedCapacity(allocator, 1);
        const from_copy = try allocator.dupe(u8, from);
        errdefer allocator.free(from_copy);
        const to_copy = try allocator.dupe(u8, to);
        errdefer allocator.free(to_copy);

        try self.queueWrite(stanza_xml);
        self.write_stanzas.appendAssumeCapacity(.{
            .origin_worker = origin_worker,
            .from_jid = from_copy,
            .to_jid = to_copy,
            .end_pos = self.write_stream_pos,
            .bytes = stanza_xml.len,
        });
    }

    /// Remove the oldest unfinished stanza completion. Ownership of its
    /// provenance copies passes to the caller.
    pub fn popWriteCompletion(self: *OutboundConnection) ?WriteCompletion {
        if (self.write_stanzas.items.len == 0) return null;
        return self.write_stanzas.orderedRemove(0);
    }

    /// Whether there is pending write data.
    pub fn hasPendingWrite(self: *const OutboundConnection) bool {
        return self.outbox.bytes() != 0;
    }

    /// Queue a stanza for delivery once the connection is established.
    /// from/to/xml are all copied: the caller's slices borrow the IPC recv
    /// buffer whose next frame rewrites them (T275).
    pub fn queueStanza(self: *OutboundConnection, allocator: std.mem.Allocator, origin_worker: u16, from: []const u8, to: []const u8, xml: []const u8) !void {
        // Bytes already copied but not yet written still carry provenance
        // and memory, so they count against the same per-domain bound.
        if (self.pending_stanzas.items.len + self.write_stanzas.items.len >= MAX_PENDING_STANZAS) return error.QueueFull;
        if (self.pendingBytes() + xml.len > MAX_PENDING_BYTES) return error.QueueFull;
        const from_copy = try allocator.dupe(u8, from);
        errdefer allocator.free(from_copy);
        const to_copy = try allocator.dupe(u8, to);
        errdefer allocator.free(to_copy);
        const xml_copy = try allocator.dupe(u8, xml);
        errdefer allocator.free(xml_copy);
        try self.pending_stanzas.append(allocator, .{
            .origin_worker = origin_worker,
            .from_jid = from_copy,
            .to_jid = to_copy,
            .xml = xml_copy,
        });
    }

    /// Check if the connection is ready to deliver stanzas.
    pub fn isEstablished(self: *const OutboundConnection) bool {
        return self.state == .established;
    }

    /// Check if the connection has permanently failed.
    pub fn isFailed(self: *const OutboundConnection) bool {
        return self.state == .failed;
    }

    /// Whether a db:verify may be written on this connection. Only the
    /// post-TLS auth phase or an established stream may carry the dialback
    /// key: earlier the key would go out in cleartext.
    pub fn canSendDbVerify(self: *const OutboundConnection) bool {
        if (self.tls_conn == null) return false;
        return self.state == .authenticating or
            self.state == .established or
            self.stream.state == .features_auth;
    }

    /// Whether a SASL <success/> or <failure/> may be accepted now: TLS is
    /// up, the auth phase is open, and our <auth/> went out. Any other
    /// outcome means the peer skipped a negotiation step.
    pub fn canAcceptSaslOutcome(self: *const OutboundConnection) bool {
        return self.tls_conn != null and
            self.state == .authenticating and
            self.stream.state == .authenticating and
            self.sasl_auth_sent;
    }

    /// Transition to the TLS handshake phase after TCP connect completes.
    pub fn tcpConnected(self: *OutboundConnection) void {
        if (self.is_direct_tls) {
            self.state = .tls_handshake;
        } else {
            // For STARTTLS, we first open the stream and negotiate
            self.state = .stream_open;
        }
    }

    /// Transition after TLS handshake completes.
    pub fn tlsHandshakeComplete(self: *OutboundConnection) void {
        self.stream.tlsEstablished();
        self.state = .dane_check;
    }

    /// Set the DANE verification result and transition state.
    pub fn setDaneResult(self: *OutboundConnection, status: DaneStatus) void {
        self.dane_status = status;
        switch (status) {
            .verified => {
                self.stream.setDaneVerified(true);
                // After DANE, open the post-TLS stream
                self.state = .stream_open;
            },
            .no_records => {
                self.stream.setDaneVerified(false);
                self.state = .stream_open;
            },
            .failed => {
                self.state = .failed;
                self.error_msg = "dane-verification-failed";
            },
            .pending => {},
        }
    }

    /// Process a received stream open from the remote server.
    pub fn handleRemoteStreamOpen(self: *OutboundConnection, from: []const u8, id: []const u8) void {
        // Store the remote stream ID (needed for dialback)
        const copy_len = @min(id.len, self.remote_stream_id.len);
        @memcpy(self.remote_stream_id[0..copy_len], id[0..copy_len]);
        self.remote_stream_id_len = copy_len;

        _ = self.stream.handleStreamOpen(from, self.local_domain, "1.0");

        // If we're in features_auth state after post-TLS stream open,
        // choose auth method
        if (self.stream.state == .features_auth) {
            self.state = .authenticating;
        }
    }

    /// Process received stream features (post-TLS: auth mechanisms).
    pub fn handleRemoteFeatures(self: *OutboundConnection, has_external: bool, has_dialback: bool) OutboundAction {
        _ = has_dialback;
        if (self.stream.state == .features_auth) {
            const action = self.stream.chooseAuthMethod();
            self.state = .authenticating;
            return switch (action) {
                .send_sasl_external => .send_sasl_external,
                .begin_dialback => .begin_dialback,
                else => .none,
            };
        }
        // Pre-TLS features — should contain STARTTLS
        if (self.stream.state == .features_tls or self.state == .stream_open) {
            if (!self.is_direct_tls) {
                self.state = .starttls_negotiation;
                return .send_starttls;
            }
        }
        _ = has_external;
        return .none;
    }

    /// STARTTLS proceed received: by the time <proceed/> arrives, all bytes
    /// through the <starttls/> request are by definition on the wire (the
    /// peer could not have seen it otherwise; T250). Anything left in
    /// the local outbox was queued after <starttls/>; flushing it now
    /// would push plaintext into the TLS record layer, so fail instead.
    pub fn handleStarttlsProceed(self: *OutboundConnection) bool {
        if (self.hasPendingWrite()) {
            self.fail("plaintext-after-starttls");
            return false;
        }
        self.state = .tls_handshake;
        return true;
    }

    /// SASL success received — connection is authenticated.
    pub fn handleAuthSuccess(self: *OutboundConnection) void {
        self.stream.setAuthenticated();
        self.state = .established;
    }

    /// Register a dialback callback. A repeated db:result for the same
    /// (stream id, origin, target) replaces that entry; returns null when
    /// the table is full.
    pub fn addPendingVerify(
        self: *OutboundConnection,
        inbound_slot: usize,
        inbound_gen: u32,
        stream_id: []const u8,
        origin: []const u8,
        target: []const u8,
        key: []const u8,
    ) ?usize {
        var idx: ?usize = null;
        for (&self.db_pending, 0..) |*p, i| {
            if (p.in_use) {
                if (std.mem.eql(u8, p.streamId(), stream_id) and
                    std.ascii.eqlIgnoreCase(p.origin(), origin) and
                    std.ascii.eqlIgnoreCase(p.target(), target))
                {
                    idx = i; // same exchange resubmitted: replace it
                    break;
                }
            } else if (idx == null) {
                idx = i;
            }
        }
        const slot = idx orelse return null;
        var p = &self.db_pending[slot];
        p.* = .{
            .in_use = true,
            .inbound_slot = inbound_slot,
            .inbound_gen = inbound_gen,
        };
        const sl = @min(stream_id.len, p.stream_id_buf.len);
        @memcpy(p.stream_id_buf[0..sl], stream_id[0..sl]);
        p.stream_id_len = sl;
        const ol = @min(origin.len, p.origin_buf.len);
        @memcpy(p.origin_buf[0..ol], origin[0..ol]);
        p.origin_len = ol;
        const tl = @min(target.len, p.target_buf.len);
        @memcpy(p.target_buf[0..tl], target[0..tl]);
        p.target_len = tl;
        const kl = @min(key.len, p.key_buf.len);
        @memcpy(p.key_buf[0..kl], key[0..kl]);
        p.key_len = kl;
        return slot;
    }

    /// Find the pending entry a verdict refers to: id must equal the entry's
    /// stream id, from the claimed origin, to the host the db:result named
    /// (S2 correlation).
    pub fn findPendingVerify(
        self: *const OutboundConnection,
        id: []const u8,
        from: []const u8,
        to: []const u8,
    ) ?usize {
        if (id.len == 0 or from.len == 0) return null;
        for (self.db_pending, 0..) |p, i| {
            // A verdict can only answer a db:verify that reached the peer.
            if (!p.in_use or !p.verify_sent) continue;
            if (std.mem.eql(u8, p.streamId(), id) and
                std.ascii.eqlIgnoreCase(p.origin(), from) and
                std.ascii.eqlIgnoreCase(p.target(), to)) return i;
        }
        return null;
    }

    pub fn clearPendingVerify(self: *OutboundConnection, idx: usize) void {
        if (idx < self.db_pending.len) self.db_pending[idx] = .{};
    }

    /// Complete the outstanding dialback key this connection sent, if the
    /// verdict answers it. The responder echoes from and to swapped
    /// (from=peer, to=us); a missing attribute is not a mismatch. Returns
    /// false, leaving the exchange outstanding, for anything else.
    pub fn takePendingAssertion(self: *OutboundConnection, from: []const u8, to: []const u8) bool {
        // The dialback key only leaves the connection after TLS, so a
        // verdict arriving in cleartext cannot answer it.
        if (self.tls_conn == null) return false;
        if (!self.db_assertion_pending) return false;
        if (from.len > 0 and !std.ascii.eqlIgnoreCase(from, self.remote_domain)) return false;
        if (to.len > 0 and !std.ascii.eqlIgnoreCase(to, self.local_domain)) return false;
        self.db_assertion_pending = false;
        return true;
    }

    /// The stanza error condition captured from the last type='error'
    /// verdict; empty when none arrived.
    pub fn dbErrorCond(self: *const OutboundConnection) []const u8 {
        return self.db_error_cond_buf[0..self.db_error_cond_len];
    }

    /// Begin capturing a peer's type='error' verdict: element events are
    /// swallowed until the verdict closes, and the stanza error condition
    /// inside its <error/> child is recorded for the log (XEP-0220 2.5).
    pub fn armDbErrorCapture(self: *OutboundConnection) void {
        self.db_error_depth = 1;
        self.db_error_cond_len = 0;
    }

    /// Any registered callback (sent or not).
    pub fn hasPendingVerify(self: *const OutboundConnection) bool {
        for (self.db_pending) |p| {
            if (p.in_use) return true;
        }
        return false;
    }

    /// Any registered callback whose db:verify has not been written yet.
    pub fn hasUnsentVerify(self: *const OutboundConnection) bool {
        for (self.db_pending) |p| {
            if (p.in_use and !p.verify_sent) return true;
        }
        return false;
    }

    pub fn pendingVerifyCount(self: *const OutboundConnection) usize {
        var n: usize = 0;
        for (self.db_pending) |p| {
            if (p.in_use) n += 1;
        }
        return n;
    }

    /// SASL failure or auth rejected.
    pub fn handleAuthFailure(self: *OutboundConnection) void {
        self.state = .failed;
        self.error_msg = "authentication-failed";
    }

    /// Mark the connection as failed with a reason.
    pub fn fail(self: *OutboundConnection, reason: []const u8) void {
        self.state = .failed;
        self.error_msg = reason;
    }

    /// Get the stream open XML to send to the remote server.
    /// remote_domain was peer-supplied at queue time (T275 duped it, but the
    /// incoming bytes may still be entity-decoded specials: escape (S1).
    pub fn buildStreamOpen(self: *const OutboundConnection, buf: []u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<?xml version='1.0'?><stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:db='jabber:server:dialback' from='");
        try @import("session.zig").xmlEscapeWrite(writer, self.local_domain);
        try writer.writeAll("' to='");
        try @import("session.zig").xmlEscapeWrite(writer, self.remote_domain);
        try writer.writeAll("' version='1.0'>");
        return fbs.getWritten();
    }

    /// Get the SASL EXTERNAL auth XML.
    pub fn buildSaslExternal(self: *const OutboundConnection, buf: []u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        // Encode our domain as the authorization identity (base64)
        try writer.writeAll("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='EXTERNAL'>");
        // Base64 encode the local domain
        const encoder = std.base64.standard.Encoder;
        const encoded_len = encoder.calcSize(self.local_domain.len);
        var b64_buf: [256]u8 = undefined;
        if (encoded_len > b64_buf.len) return error.NoSpaceLeft;
        const encoded = encoder.encode(&b64_buf, self.local_domain);
        try writer.writeAll(encoded);
        try writer.writeAll("</auth>");
        return fbs.getWritten();
    }

    /// Get the STARTTLS request XML.
    pub fn buildStarttls(_: *const OutboundConnection, buf: []u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const writer = fbs.writer();
        try writer.writeAll("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
        return fbs.getWritten();
    }

    /// Get the number of pending stanzas.
    pub fn pendingCount(self: *const OutboundConnection) usize {
        return self.pending_stanzas.items.len;
    }

    /// Stanza bytes this connection still holds: queued stanzas plus the
    /// ones already copied into the outbox whose completion has not retired.
    /// Counted on demand; both queues are bounded at MAX_PENDING_STANZAS.
    pub fn pendingBytes(self: *const OutboundConnection) usize {
        var total: usize = 0;
        for (self.pending_stanzas.items) |stanza| total += stanza.xml.len;
        for (self.write_stanzas.items) |completion| total += completion.bytes;
        return total;
    }

    /// Get the remote stream ID.
    pub fn getRemoteStreamId(self: *const OutboundConnection) []const u8 {
        return self.remote_stream_id[0..self.remote_stream_id_len];
    }
};

/// A stanza queued for delivery. Owns all three slices.
pub const PendingStanza = struct {
    origin_worker: u16,
    from_jid: []const u8,
    to_jid: []const u8,
    xml: []const u8,

    pub fn deinit(self: PendingStanza, allocator: std.mem.Allocator) void {
        allocator.free(self.from_jid);
        allocator.free(self.to_jid);
        allocator.free(self.xml);
    }
};

/// Provenance for one stanza copied into the userspace outbox. The
/// stanza payload itself lives in the outbox; end_pos is the logical write
/// position just after its final byte. Owns from_jid and to_jid.
pub const WriteCompletion = struct {
    origin_worker: u16,
    from_jid: []const u8,
    to_jid: []const u8,
    end_pos: u64,
    /// Stanza bytes this completion still accounts for, so the byte bound
    /// covers copied-but-unwritten stanzas as well as queued ones.
    bytes: usize = 0,

    pub fn deinit(self: WriteCompletion, allocator: std.mem.Allocator) void {
        allocator.free(self.from_jid);
        allocator.free(self.to_jid);
    }
};

/// Actions the connector tells the event loop to perform.
pub const OutboundAction = enum {
    /// Send STARTTLS request to remote.
    send_starttls,
    /// Send SASL EXTERNAL auth.
    send_sasl_external,
    /// Begin dialback protocol.
    begin_dialback,
    /// No action needed.
    none,
};

/// Connection pool — maps remote domains to outbound connections.
pub const ConnectionPool = struct {
    connections: std.StringHashMap(*OutboundConnection),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) ConnectionPool {
        return .{
            .connections = std.StringHashMap(*OutboundConnection).init(allocator),
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *ConnectionPool) void {
        var it = self.connections.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.*.deinit(self.allocator);
            self.allocator.destroy(entry.value_ptr.*);
        }
        self.connections.deinit();
    }

    /// Get or create a connection for a remote domain.
    /// Returns the connection (may be in any state — caller checks).
    pub fn getOrCreate(
        self: *ConnectionPool,
        local_domain: []const u8,
        remote_domain: []const u8,
    ) !*OutboundConnection {
        if (self.connections.get(remote_domain)) |conn| {
            // If the existing connection has failed, remove and create fresh.
            // A failed conn that still carries work is not silent-reapable:
            // only the daemon can answer its stanzas and dialback exchanges.
            if (conn.isFailed()) {
                if (conn.pendingCount() > 0 or conn.hasPendingVerify()) return error.FailedConnectionPendingWork;
                _ = self.connections.remove(remote_domain);
                conn.deinit(self.allocator);
                self.allocator.destroy(conn);
            } else {
                return conn;
            }
        }

        const conn = try self.allocator.create(OutboundConnection);
        conn.* = OutboundConnection.init(self.allocator, local_domain, remote_domain) catch |err| {
            self.allocator.destroy(conn);
            return err;
        };
        // The map key is the connection's own duped domain (T275): one
        // owner, freed at deinit; a caller-borrowed slice never reaches it.
        self.connections.put(conn.remote_domain, conn) catch |err| {
            conn.deinit(self.allocator);
            self.allocator.destroy(conn);
            return err;
        };
        return conn;
    }

    /// Remove a connection from the pool (e.g., on permanent failure or idle timeout).
    pub fn remove(self: *ConnectionPool, remote_domain: []const u8) void {
        if (self.connections.fetchRemove(remote_domain)) |kv| {
            kv.value.deinit(self.allocator);
            self.allocator.destroy(kv.value);
        }
    }

    /// Get an existing connection if one exists and is established.
    pub fn getEstablished(self: *ConnectionPool, remote_domain: []const u8) ?*OutboundConnection {
        const conn = self.connections.get(remote_domain) orelse return null;
        if (conn.isEstablished()) return conn;
        return null;
    }

    /// Number of active connections.
    pub fn count(self: *const ConnectionPool) usize {
        return self.connections.count();
    }
};

// ============================================================================
// Tests
// ============================================================================

test "OutboundConnection: init and basic state" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    try std.testing.expectEqual(OutboundState.connecting, conn.state);
    try std.testing.expectEqualStrings("a.example", conn.local_domain);
    try std.testing.expectEqualStrings("b.example", conn.remote_domain);
    try std.testing.expect(!conn.isEstablished());
    try std.testing.expect(!conn.isFailed());
}

test "OutboundConnection: canSendDbVerify requires a TLS layer" {
    const alloc = std.testing.allocator;
    var ctx = try SslContext.initClient();
    defer ctx.deinit();

    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    conn.state = .established;
    try std.testing.expect(!conn.canSendDbVerify());

    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds) != 0)
        return error.SocketPairFailed;
    defer posix.close(fds[1]);
    conn.fd = fds[0]; // owned by the conn now; deinit closes it
    conn.tls_conn = .{ .conn = try SslConn.initClient(ctx, fds[0], null) };
    try std.testing.expect(conn.canSendDbVerify());
}

test "OutboundConnection: TCP connected → stream open (STARTTLS path)" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    conn.is_direct_tls = false;
    conn.tcpConnected();
    try std.testing.expectEqual(OutboundState.stream_open, conn.state);
}

test "OutboundConnection: TCP connected → TLS handshake (direct TLS path)" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    conn.is_direct_tls = true;
    conn.tcpConnected();
    try std.testing.expectEqual(OutboundState.tls_handshake, conn.state);
}

test "OutboundConnection: full DANE-verified lifecycle" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    // Direct TLS path
    conn.is_direct_tls = true;
    conn.tcpConnected();
    try std.testing.expectEqual(OutboundState.tls_handshake, conn.state);

    conn.tlsHandshakeComplete();
    try std.testing.expectEqual(OutboundState.dane_check, conn.state);

    conn.setDaneResult(.verified);
    try std.testing.expectEqual(OutboundState.stream_open, conn.state);
    try std.testing.expect(conn.stream.dane_verified);

    // Simulate remote stream open
    conn.handleRemoteStreamOpen("b.example", "stream-id-123");
    try std.testing.expectEqualStrings("stream-id-123", conn.getRemoteStreamId());

    // Features received — should choose EXTERNAL
    const action = conn.handleRemoteFeatures(true, false);
    try std.testing.expectEqual(OutboundAction.send_sasl_external, action);
    try std.testing.expectEqual(OutboundState.authenticating, conn.state);

    // Auth success
    conn.handleAuthSuccess();
    try std.testing.expect(conn.isEstablished());
}

test "OutboundConnection: <proceed/> with plaintext beyond <starttls/> fails the connection (T250)" {
    const alloc = std.testing.allocator;

    // TCP loopback pair with a tiny send buffer (unix socketpairs ignore
    // SO_SNDBUF on FreeBSD): queue the <starttls/> request plus a tail.
    const fds = try makeTestTcpPair();
    defer posix.close(fds[1]); // fds[0] goes out via conn.deinit below

    const sndbuf: c_int = 2048;
    var actual_sndbuf: c_int = 0;
    var optlen: posix.socklen_t = @sizeOf(c_int);
    try posix.setsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    if (std.c.getsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&actual_sndbuf), &optlen) != 0)
        return error.SkipZigTest;

    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);
    conn.fd = fds[0];
    conn.tcpConnected();
    conn.state = .starttls_negotiation;

    // Queue the <starttls/> request...
    var buf: [2048]u8 = undefined;
    const msg = try conn.buildStarttls(&buf);
    try conn.queueWrite(msg);

    // ...and a tail queued AFTER <starttls/> (the protocol error), big
    // enough that the flush below cannot drain it into the tiny send
    // buffer: the guard must catch bytes a real flush left behind (T250).
    const tail = try alloc.alloc(u8, 8192);
    defer alloc.free(tail);
    @memset(tail, 'x');
    try conn.queueWrite(tail);

    // A real flush under backpressure: part goes out, the tail lingers.
    const flushed_all = try conn.flushWrite();
    try std.testing.expect(flushed_all != .drained);
    try std.testing.expect(conn.hasPendingWrite());

    // <proceed/> arrives: the connection must fail, no upgrade begins.
    try std.testing.expect(!conn.handleStarttlsProceed());
    try std.testing.expect(conn.isFailed());
    try std.testing.expectEqualStrings("plaintext-after-starttls", conn.error_msg);
}

test "OutboundConnection: STARTTLS lifecycle with no DANE" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    conn.is_direct_tls = false;
    conn.tcpConnected();
    try std.testing.expectEqual(OutboundState.stream_open, conn.state);

    // Remote stream opens, we get features with starttls required
    conn.handleRemoteStreamOpen("b.example", "sid-456");
    const starttls_action = conn.handleRemoteFeatures(false, false);
    try std.testing.expectEqual(OutboundAction.send_starttls, starttls_action);
    try std.testing.expectEqual(OutboundState.starttls_negotiation, conn.state);

    // Proceed received
    _ = conn.handleStarttlsProceed();
    try std.testing.expectEqual(OutboundState.tls_handshake, conn.state);

    // TLS done, DANE check
    conn.tlsHandshakeComplete();
    try std.testing.expectEqual(OutboundState.dane_check, conn.state);

    // No TLSA records — fall back to dialback
    conn.setDaneResult(.no_records);
    try std.testing.expectEqual(OutboundState.stream_open, conn.state);

    // Post-TLS stream open
    conn.handleRemoteStreamOpen("b.example", "sid-789");

    // Features with dialback
    const action = conn.handleRemoteFeatures(false, true);
    try std.testing.expectEqual(OutboundAction.begin_dialback, action);
    try std.testing.expectEqual(OutboundState.authenticating, conn.state);
}

test "OutboundConnection: DANE failure rejects connection" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    conn.is_direct_tls = true;
    conn.tcpConnected();
    conn.tlsHandshakeComplete();
    conn.setDaneResult(.failed);
    try std.testing.expect(conn.isFailed());
    try std.testing.expectEqualStrings("dane-verification-failed", conn.error_msg);
}

test "OutboundConnection: queue and count pending stanzas" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    try conn.queueStanza(alloc, 0, "alice@a.example", "bob@b.example", "<message><body>hi</body></message>");
    try conn.queueStanza(alloc, 0, "carol@a.example", "dave@b.example", "<message><body>hey</body></message>");
    try std.testing.expectEqual(@as(usize, 2), conn.pendingCount());
}

test "OutboundConnection: one pending verify per (stream id, origin, target)" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    // One socket to the remote host carries verifies for several origin or
    // target pairs sharing a stream id: each is its own entry.
    const s1 = conn.addPendingVerify(1, 10, "stream1", "a.example", "one.example", "key1") orelse return error.NoSlot;
    const s2 = conn.addPendingVerify(2, 11, "stream1", "a.example", "two.example", "key2") orelse return error.NoSlot;
    try std.testing.expect(s1 != s2);
    try std.testing.expectEqual(@as(usize, 2), conn.pendingVerifyCount());

    // A verdict only answers a verify that reached the peer.
    try std.testing.expect(conn.findPendingVerify("stream1", "a.example", "one.example") == null);
    conn.db_pending[s1].verify_sent = true;
    conn.db_pending[s2].verify_sent = true;

    // A verdict correlates to its own entry (S2).
    try std.testing.expectEqual(s1, conn.findPendingVerify("stream1", "a.example", "one.example").?);
    try std.testing.expectEqual(s2, conn.findPendingVerify("stream1", "a.example", "two.example").?);

    // The same triple resubmitted replaces its entry in place.
    const s3 = conn.addPendingVerify(3, 12, "stream1", "a.example", "one.example", "key3") orelse return error.NoSlot;
    try std.testing.expectEqual(s1, s3);
    try std.testing.expectEqual(@as(usize, 2), conn.pendingVerifyCount());
    try std.testing.expectEqualStrings("key3", conn.db_pending[s1].key());
}

test "OutboundConnection: buildStreamOpen" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    var buf: [1024]u8 = undefined;
    const xml = try conn.buildStreamOpen(&buf);
    try std.testing.expect(std.mem.indexOf(u8, xml, "xmlns='jabber:server'") != null);
    try std.testing.expect(std.mem.indexOf(u8, xml, "from='a.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, xml, "to='b.example'") != null);
    try std.testing.expect(std.mem.indexOf(u8, xml, "version='1.0'") != null);
}

test "OutboundConnection: buildStreamOpen declares the dialback namespace" {
    // XEP-0220: db:result/db:verify elements are only legal while the
    // stream header declares xmlns:db; dropping it would silently break
    // every dialback exchange including error verdicts.
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    var buf: [1024]u8 = undefined;
    const xml = try conn.buildStreamOpen(&buf);
    try std.testing.expect(std.mem.indexOf(u8, xml, "xmlns:db='jabber:server:dialback'") != null);
}

test "OutboundConnection: buildSaslExternal" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    var buf: [1024]u8 = undefined;
    const xml = try conn.buildSaslExternal(&buf);
    try std.testing.expect(std.mem.indexOf(u8, xml, "mechanism='EXTERNAL'") != null);
    try std.testing.expect(std.mem.indexOf(u8, xml, "urn:ietf:params:xml:ns:xmpp-sasl") != null);
    // Should contain base64 of "a.example"
    try std.testing.expect(std.mem.indexOf(u8, xml, "YS5leGFtcGxl") != null);
}

test "OutboundConnection: buildStarttls" {
    const alloc = std.testing.allocator;
    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);

    var buf: [256]u8 = undefined;
    const xml = try conn.buildStarttls(&buf);
    try std.testing.expect(std.mem.indexOf(u8, xml, "urn:ietf:params:xml:ns:xmpp-tls") != null);
}

test "ConnectionPool: init/deinit" {
    const alloc = std.testing.allocator;
    var pool = ConnectionPool.init(alloc);
    defer pool.deinit();

    try std.testing.expectEqual(@as(usize, 0), pool.count());
}

test "ConnectionPool: getOrCreate creates new connection" {
    const alloc = std.testing.allocator;
    var pool = ConnectionPool.init(alloc);
    defer pool.deinit();

    const conn = try pool.getOrCreate("a.example", "b.example");
    try std.testing.expectEqualStrings("b.example", conn.remote_domain);
    try std.testing.expectEqual(@as(usize, 1), pool.count());

    // Same domain returns same connection
    const conn2 = try pool.getOrCreate("a.example", "b.example");
    try std.testing.expectEqual(conn, conn2);
    try std.testing.expectEqual(@as(usize, 1), pool.count());
}

test "ConnectionPool: getOrCreate replaces failed connection" {
    const alloc = std.testing.allocator;
    var pool = ConnectionPool.init(alloc);
    defer pool.deinit();

    const conn = try pool.getOrCreate("a.example", "b.example");
    conn.fail("test-failure");
    try std.testing.expect(conn.isFailed());

    // Getting the same domain should create a fresh connection
    const conn2 = try pool.getOrCreate("a.example", "b.example");
    try std.testing.expect(!conn2.isFailed());
    try std.testing.expectEqual(OutboundState.connecting, conn2.state);
}

test "ConnectionPool: remove" {
    const alloc = std.testing.allocator;
    var pool = ConnectionPool.init(alloc);
    defer pool.deinit();

    _ = try pool.getOrCreate("a.example", "b.example");
    try std.testing.expectEqual(@as(usize, 1), pool.count());

    pool.remove("b.example");
    try std.testing.expectEqual(@as(usize, 0), pool.count());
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
/// backpressure rig needs real TCP; both ends run userland TLS (PR 296498).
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

test "OutboundConnection: a stanza larger than the inline ring spills through the outbox" {
    const alloc = std.testing.allocator;
    const fds = try makeTestTcpPair();
    defer posix.close(fds[1]);

    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc);
    conn.fd = fds[0];

    const stanza_len = 20 * 1024;
    const stanza = try alloc.alloc(u8, stanza_len);
    defer alloc.free(stanza);
    for (stanza, 0..) |*b, i| b.* = @truncate(i *% 31);

    try conn.queueStanzaWrite(alloc, 7, "sender@a.example", "peer@b.example", stanza);
    var received = try std.ArrayList(u8).initCapacity(alloc, stanza_len);
    defer received.deinit(alloc);
    var chunk: [8192]u8 = undefined;
    const deadline = std.time.milliTimestamp() + 2000;
    while (received.items.len < stanza_len and std.time.milliTimestamp() < deadline) {
        if (conn.hasPendingWrite()) _ = try conn.flushWrite();
        const n = posix.read(fds[1], &chunk) catch |err| switch (err) {
            error.WouldBlock => continue,
            else => return error.PeerReadFailed,
        };
        if (n == 0) return error.UnexpectedEof;
        received.appendSlice(alloc, chunk[0..n]) catch return error.OutOfMemory;
    }
    try std.testing.expectEqualSlices(u8, stanza, received.items);
    try std.testing.expect(conn.write_stanzas.items.len == 0);
}

test "OutboundConnection: stalled TLS write pins its slice; bytes queued behind it still arrive" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    genTestTlsCert(tmp.dir) catch return error.SkipZigTest;
    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_path);

    const fds = try makeTestTcpPair();
    // The listener side is only a scripted TLS server for this rig.
    defer posix.close(fds[1]);

    // Tiny send buffer on the connection side forces TLS write backpressure.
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
    var client_ctx = try SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();
    var server_ctx = try SslContext.initServer(cert_path, key_path);
    defer server_ctx.deinit();
    server_ctx.disableKtls();

    var conn = try OutboundConnection.init(alloc, "a.example", "b.example");
    defer conn.deinit(alloc); // also closes fds[0]
    conn.fd = fds[0];
    conn.tls_conn = .{ .conn = try SslConn.initClient(client_ctx, fds[0], null) };
    conn.tls_state = .established;
    var server = try SslConn.init(server_ctx, fds[1]);
    defer server.deinit();
    try driveTestTlsHandshake(&server, &conn.tls_conn.?.conn);

    // Q11: the accessors behind the post-handshake kTLS log line.
    {
        const tls = &(conn.tls_conn orelse unreachable).conn;
        try std.testing.expect(tls.versionName().len > 0);
        try std.testing.expect(tls.cipherName().len > 0);
        _ = tls.ktlsSend();
        _ = tls.ktlsRecv();
    }

    var head: [head_len]u8 = undefined;
    for (&head, 0..) |*b, i| b.* = @truncate(i);
    const tail = "TAIL-AFTER-PINNED-WRITE";

    // First flush exceeds the send buffer: it must stall and pin the slice.
    try conn.queueWrite(&head);
    try std.testing.expect((try conn.flushWrite()) != .drained);
    try std.testing.expect(conn.hasPendingWrite());

    // Queue while pinned: the tail must wait behind the pinned slice, not
    // grow the retry.
    try conn.queueWrite(tail);

    var received: [head_len + tail.len]u8 = undefined;
    var got: usize = 0;
    var chunk: [4096]u8 = undefined;
    const deadline = std.time.milliTimestamp() + 5000;
    while (got < received.len and std.time.milliTimestamp() < deadline) {
        if (conn.hasPendingWrite()) {
            _ = conn.flushWrite() catch return error.FlushFailed;
        }
        const rr = server.read(&chunk) catch return error.PeerReadFailed;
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
    try std.testing.expect(!conn.hasPendingWrite());
}

test "ConnectionPool: getEstablished" {
    const alloc = std.testing.allocator;
    var pool = ConnectionPool.init(alloc);
    defer pool.deinit();

    const conn = try pool.getOrCreate("a.example", "b.example");
    try std.testing.expect(pool.getEstablished("b.example") == null);

    // Simulate full establishment
    conn.is_direct_tls = true;
    conn.tcpConnected();
    conn.tlsHandshakeComplete();
    conn.setDaneResult(.verified);
    conn.handleRemoteStreamOpen("b.example", "sid");
    _ = conn.handleRemoteFeatures(true, false);
    conn.handleAuthSuccess();

    try std.testing.expect(pool.getEstablished("b.example") != null);
}
