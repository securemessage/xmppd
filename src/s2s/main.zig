//! # xmppd-s2s — Server-to-Server federation daemon
//!
//! Separate process that handles S2S (server-to-server) XMPP federation.
//! Communicates with xmppd-core via Unix domain socket IPC.
//!
//! ## Architecture
//!
//! ```
//! xmppd-core ──IPC──→ xmppd-s2s ──TCP/TLS──→ remote XMPP server
//!                           │
//!                    inbound listener (:5269)
//!                           │
//!             remote XMPP server ──TCP/TLS──→ xmppd-s2s ──IPC──→ xmppd-core
//! ```
//!
//! ## Usage
//!
//! ```sh
//! xmppd-s2s --host example.com --port 5269 \
//!           --cert /etc/xmppd/s2s.pem --key /etc/xmppd/s2s.key \
//!           --core-socket /var/run/xmppd/s2s.sock
//! ```
//!
//! ## Signals
//!
//! - SIGTERM/SIGINT: graceful shutdown

const std = @import("std");
const xmppd_log = @import("xmppd_log");
const root_allocator = @import("root_allocator");
pub const std_options = xmppd_log.std_options;

const posix = std.posix;
const ipc_server_mod = @import("ipc_server");
const IpcServer = ipc_server_mod.IpcServer;
const protocol = @import("ipc_protocol");
const event_loop_mod = @import("event_loop");
const EventLoop = event_loop_mod.EventLoop;
const ChangeList = event_loop_mod.ChangeList;
const Event = event_loop_mod.Event;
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
const ConnectionPool = connector_mod.ConnectionPool;
const OutboundConnection = connector_mod.OutboundConnection;
const session_mod = @import("session.zig");
const S2sSession = session_mod.S2sSession;
const stream_mod = @import("stream.zig");
const S2sStreamAction = stream_mod.S2sStreamAction;
const StreamError = stream_mod.StreamError;
const dialback = @import("dialback.zig");
const xmpp = @import("xmpp");
const conf = @import("conf");
const schema = @import("schema");
const handshake_pool_mod = @import("handshake_pool");

const tc = @cImport({
    @cInclude("openssl/ssl.h");
});

const log = std.log.scoped(.@"xmppd-s2s");

/// SO_NOSIGPIPE (FreeBSD): a reset peer must surface as EPIPE on the write
/// path instead of raising SIGPIPE.
const so_nosigpipe: c_int = 0x0800;

/// Suppress SIGPIPE process-wide: a federation peer that resets a socket
/// while the outbox holds bytes would otherwise terminate the daemon. The
/// write path reports the error instead.
fn ignoreSigpipe() void {
    const ign: posix.Sigaction = .{
        .handler = .{ .handler = posix.SIG.IGN },
        .flags = 0,
        .mask = posix.sigemptyset(),
    };
    posix.sigaction(posix.SIG.PIPE, &ign, null);
}

/// Set SO_NOSIGPIPE on `fd`, so a write to a reset peer returns an error
/// even if the process disposition is ever restored. The process-wide
/// SIG_IGN is the backstop, so a failed option is logged, not fatal.
fn setNoSigpipe(fd: posix.fd_t) void {
    const one: c_int = 1;
    posix.setsockopt(fd, posix.SOL.SOCKET, so_nosigpipe, std.mem.asBytes(&one)) catch |err| {
        log.warn("SO_NOSIGPIPE on fd {d} failed: {s}", .{ fd, @errorName(err) });
    };
}

/// Sentinel udata values for kqueue events.
const LISTENER_UDATA: usize = std.math.maxInt(usize);
const IPC_LISTEN_UDATA: usize = LISTENER_UDATA - 1;
/// Base udata for IPC client connections (one udata per IPC slot).
const IPC_CLIENT_UDATA_BASE: usize = LISTENER_UDATA - (ipc_server_mod.MAX_IPC_CLIENTS + 1);

/// Base udata for inbound S2S sessions.
const INBOUND_UDATA_BASE: usize = 0x10000;
/// Base udata for outbound S2S connections.
const OUTBOUND_UDATA_BASE: usize = 0x20000;
/// Udata for the resolver's own kqueue fd: it reads ready whenever the
/// resolver has pending events (UDP replies, TCP legs, deadlines).
const DNS_UDATA: usize = INBOUND_UDATA_BASE - 1;
/// Udata for the s2s daemon's single F7 handshake completion endpoint.
const HANDSHAKE_PIPE_UDATA: usize = DNS_UDATA - 1;

/// Maximum inbound S2S sessions.
const MAX_INBOUND_SESSIONS = 256;
/// Maximum outbound S2S connections.
const MAX_OUTBOUND_CONNS = 128;
/// Matches the master's core worker cap (src/master/main.zig).
const MAX_CORE_WORKERS = 64;
/// Deadline for one connect attempt to a resolved target (X2b).
const CONNECT_DEADLINE_MS: u32 = 10_000;

/// Inbound DANE lookups that failed (SERVFAIL, timeout, refused). A lookup
/// failure is not proof that the peer publishes no TLSA: the session falls
/// back to dialback, but the count tells an operator the peer's DANE data
/// was unreachable rather than absent. Process-wide; the M1 metrics task
/// exports it later, as with the delivery-queue counters.
pub var inbound_dane_lookup_failures = std.atomic.Value(u64).init(0);

/// Outbound stanzas bounced because the domain's pending queue was full
/// (X1 bound, ADR-13). Process-wide like the counter above; the M1
/// metrics task exports it later.
pub var outbound_queue_overflows = std.atomic.Value(u64).init(0);

/// Delivery-failure notices that could not reach the originating worker:
/// its lane was already gone, or queueing/arming the notice failed. The
/// stanza itself is still failed exactly once; this counter measures only
/// the loss of the notification.
pub var delivery_failure_notice_losses = std.atomic.Value(u64).init(0);

/// Inbound stanzas destroyed before a core lane took them: no lane accepted
/// the message, the recipient could not be prepared, or the lane's write arm
/// was lost. Process-wide; the SIGUSR1 dump exports it.
pub var inbound_stanza_drops = std.atomic.Value(u64).init(0);

/// Outbound stanzas failed to the sender instead of being written: oversize
/// for the IPC payload cap, or out of memory while queueing the write.
/// Process-wide; the SIGUSR1 dump exports it.
pub var outbound_stanza_failures = std.atomic.Value(u64).init(0);

/// Base ident for EVFILT_TIMER connect deadlines, same pattern as the
/// udata bases: the low range is the lifecycle range (retry backoff
/// deadlines, ADR-13) and the .timer arm dispatches on the boundary.
const CONNECT_DEADLINE_IDENT_BASE: usize = 0x100000;

/// Ident of the one-shot timer that resumes a paused listener. It sits far
/// above the connect-deadline space, whose counter would need 2^64 attempts
/// to reach it, and handleTimerEvent checks it first.
const LISTENER_RESUME_IDENT: usize = std.math.maxInt(usize);

/// How long a paused listener waits before it tries accepting again.
const LISTENER_RESUME_MS: u32 = 1_000;

/// Backoff schedule for a temporary outbound failure (ADR-13): the
/// domain's queue survives the attempt and a lifecycle deadline retries
/// it; entries past the end repeat the last delay.
const RETRY_DELAYS_MS = [_]u32{ 5_000, 15_000, 45_000 };

/// How long a domain's pending queue lives across retries, counted from
/// the first queued stanza; every queued stanza bounces
/// remote-server-timeout once it ends (ADR-13).
const QUEUE_LIFETIME_MS: i64 = 120_000;
/// Changelist capacity: worst case per loop iteration is one connect
/// attempt (write arm + deadline) per outbound conn plus one DANE
/// completion (read enable, write arm) and a few stanza/IPC arms per
/// inbound session, plus one accept arm each.
const S2S_CHANGE_BUF: usize = 2 * MAX_OUTBOUND_CONNS + 8 * MAX_INBOUND_SESSIONS + 256;

/// The S2S federation daemon.
pub const S2sDaemon = struct {
    allocator: std.mem.Allocator,
    local_domain: []const u8,
    running: bool = true,

    /// IPC server for communication with xmppd-core.
    /// Heap-allocated: the struct is ~2 MB, too big to embed in this
    /// (already large) struct.
    ipc: *IpcServer,

    /// TLS context for inbound connections (server-side).
    tls_ctx: ?SslContext = null,

    /// Dialback secret (XEP-0220) — generated at startup, never disclosed.
    dialback_secret: [dialback.SECRET_LEN]u8 = undefined,

    /// Outbound connection pool (maps domain → OutboundConnection).
    pool: ConnectionPool,

    /// Outbound slot table — maps slot indices to pool entries for kqueue dispatch.
    /// Parallel to outbound_readers.
    outbound: [MAX_OUTBOUND_CONNS]?*OutboundConnection = [_]?*OutboundConnection{null} ** MAX_OUTBOUND_CONNS,
    outbound_readers: [MAX_OUTBOUND_CONNS]?*XmlReader = [_]?*XmlReader{null} ** MAX_OUTBOUND_CONNS,
    /// Per-slot generation for F7 handshake completion routing. Bumped when
    /// the slot is released so a late completion can never hit a reused conn.
    outbound_gens: [MAX_OUTBOUND_CONNS]u32 = [_]u32{1} ** MAX_OUTBOUND_CONNS,
    next_outbound_id: usize = 0,

    /// F7 outbound TLS handshake pool. Null only in unit rigs that use the
    /// test-only direct handshake driver; production main always configures it.
    handshake_pool: ?*handshake_pool_mod.Pool = null,
    /// Owner kqueue while the production event loop is running. Used to make
    /// TLS handoff detachment durable before another thread can own the fd.
    event_loop: ?*EventLoop = null,

    /// Round-robin index for IPC inbound stanza delivery.
    next_ipc_rr: usize = 0,

    /// Current core worker identity for each IPC lane, and the inverse map
    /// used only for delivery-failure notices. The s2s event loop owns both.
    ipc_slot_workers: [ipc_server_mod.MAX_IPC_CLIENTS]?u16 = [_]?u16{null} ** ipc_server_mod.MAX_IPC_CLIENTS,
    worker_ipc_slots: [MAX_CORE_WORKERS]?usize = [_]?usize{null} ** MAX_CORE_WORKERS,

    /// TLS context for outbound connections (client-side).
    tls_client_ctx: ?SslContext = null,

    /// TLS context for outbound connections that verify through DANE. Built
    /// lazily; the TLSA match is the only accepted anchor and our own
    /// certificate is still presented for SASL EXTERNAL.
    tls_client_ctx_dane: ?SslContext = null,

    /// PKIX-verifying client context, used when a target publishes an RRset
    /// whose records are all unusable. Built on first use.
    tls_client_ctx_ca: ?SslContext = null,

    /// Paths of our own certificate and key, kept so the DANE client context
    /// can be built on first use. Empty when none was configured.
    cert_path: ?[:0]const u8 = null,
    key_path: ?[:0]const u8 = null,

    /// DANE verification context for inbound peers, whose domain is known
    /// only after the TLS handshake. Built lazily; carries DANE settings and
    /// an empty store, so it never falls back to traditional anchors.
    dane_verify_ctx: ?SslContext = null,

    /// Inbound session table.
    inbound: [MAX_INBOUND_SESSIONS]?*S2sSession = [_]?*S2sSession{null} ** MAX_INBOUND_SESSIONS,
    /// Per-session XML readers (parallel to inbound table).
    readers: [MAX_INBOUND_SESSIONS]?*XmlReader = [_]?*XmlReader{null} ** MAX_INBOUND_SESSIONS,
    /// Per-slot generation counters: bumped on closeInbound so a stale
    /// dialback callback can never land on a reused slot (S2).
    inbound_gens: [MAX_INBOUND_SESSIONS]u32 = [_]u32{0} ** MAX_INBOUND_SESSIONS,
    next_inbound_id: usize = 0,
    /// Inbound sessions closed because a kevent change could not be
    /// staged (L5): a lost EV_DISABLE spins the loop on a held read and
    /// a lost EV_ENABLE strands the session with reads off, so each
    /// failure closes rather than lies.
    inbound_kevent_closes: usize = 0,
    /// Outbound attempts failed because a kevent change could not be
    /// staged mid-handshake: the attempt is failed as temporary so the
    /// queue retries instead of hanging with no interest.
    outbound_kevent_closes: usize = 0,

    /// Inbound listener fd (-1 if not listening).
    listener_fd: posix.fd_t = -1,

    /// True while the listener's read interest is paused after an accept
    /// failed on descriptor exhaustion; `closeInbound` re-arms it.
    listener_paused: bool = false,

    /// Set when a write arm for a queued IPC stanza was lost to a full
    /// changelist; the next iteration re-arms every lane that still holds
    /// unsent bytes.
    ipc_write_arm_retry: bool = false,

    /// Served MUC host for the to= check on inbound stanzas (S2):
    /// the master forwards [muc] host as --muc-host; conference traffic is
    /// served locally even though it is a different domain.
    muc_host: ?[]const u8 = null,

    /// Test seam (T277 regression): when set, recordOutboundDane applies this
    /// verdict instead of reading the handshake's, so the DANE-failed teardown
    /// path can run without live DNS and TLS. Always null in production.
    dane_verdict_override: ?connector_mod.DaneStatus = null,

    /// Inbound listener port.
    listener_port: u16 = 5269,

    /// Async resolver driven by this loop (X2b). Owns its own kqueue,
    /// opened eagerly in bindResolver and registered once on the event
    /// loop at startup as DNS_UDATA.
    resolver: dns_async.Resolver,
    /// Monotonic session_key space shared by outbound resolve() and
    /// inbound query() waiters.
    next_dns_key: usize = 1,
    /// Monotonic ident space for per-target connect deadlines.
    next_deadline_ident: usize = 1,
    /// Monotonic ident space for retry backoff deadlines (ADR-13): the
    /// lifecycle range below CONNECT_DEADLINE_IDENT_BASE.
    next_lifecycle_ident: usize = 1,
    /// Clock seam: tests substitute a controlled clock for the queue
    /// lifetime. Production reads the wall clock.
    now_ms: *const fn () i64 = std.time.milliTimestamp,
    /// The ChangeList currently being accumulated: resolver callbacks have
    /// no batch parameter (they can fire inside resolver.step or inside a
    /// synchronous resolve/query completion), so entry points stash it here.
    batch: ?*ChangeList = null,

    pub fn init(allocator: std.mem.Allocator, local_domain: []const u8) !S2sDaemon {
        const ipc = try allocator.create(IpcServer);
        ipc.* = IpcServer.init(allocator);
        var d = S2sDaemon{
            .allocator = allocator,
            .local_domain = local_domain,
            .ipc = ipc,
            .pool = ConnectionPool.init(allocator),
            .resolver = dns_async.Resolver.init(allocator),
        };
        d.dialback_secret = dialback.generateSecret();
        return d;
    }

    /// Point the resolver's callbacks at this daemon. Called after init()
    /// returns, once the daemon's address is stable. Also opens the
    /// resolver kqueue eagerly so the loop can register kqFd() once at
    /// startup; a failure here surfaces as a query error later.
    pub fn bindResolver(self: *S2sDaemon) void {
        self.resolver.setCallback(.{ .ctx = self, .fun = onResolveDone });
        self.resolver.setQueryCallback(.{ .ctx = self, .fun = onQueryDone });
        if (self.resolver.openKq()) |_| {} else |err| {
            log.warn("dns: resolver kqueue unavailable: {}", .{err});
        }
    }

    fn resolverCounterDump(self: *const S2sDaemon) dns_async.CounterDump {
        return self.resolver.counterDump("s2s");
    }

    noinline fn dumpResolverCounters(self: *const S2sDaemon) void {
        log.info("{f}", .{self.resolverCounterDump()});
        // The counters the X1 slices add are only useful if an operator can
        // read them; SIGUSR1 is the daemon's dump point.
        log.info(
            "s2s counters: inbound_dane_lookup_failures={d} inbound_stanza_drops={d} inbound_kevent_closes={d} outbound_queue_overflows={d} outbound_kevent_closes={d} delivery_failure_notice_losses={d}",
            .{
                inbound_dane_lookup_failures.load(.monotonic),
                inbound_stanza_drops.load(.monotonic),
                self.inbound_kevent_closes,
                outbound_queue_overflows.load(.monotonic),
                self.outbound_kevent_closes,
                delivery_failure_notice_losses.load(.monotonic),
            },
        );
        // Threadlocal blocks: this runs on the loop thread that owns them.
        const in = session_mod.inboundCounters();
        const out = connector_mod.outboundCounters();
        log.info(
            "s2s outbox counters: inbound failed_closed={d} interest_failed={d} loop_close_failed={d} requeue_failed={d} spill_release_failed={d}; outbound failed_closed={d} interest_failed={d} loop_close_failed={d} requeue_failed={d} spill_release_failed={d}",
            .{
                in.outbox_failed_closed,  in.interest_failed,  in.loop_close_failed,  in.requeue_failed,  in.spill_release_failed,
                out.outbox_failed_closed, out.interest_failed, out.loop_close_failed, out.requeue_failed, out.spill_release_failed,
            },
        );
    }

    pub fn deinit(self: *S2sDaemon) void {
        // Close all inbound sessions and their readers
        for (&self.inbound, &self.readers) |*slot, *reader_slot| {
            if (reader_slot.*) |reader| {
                reader.deinit();
                self.allocator.destroy(reader);
                reader_slot.* = null;
            }
            if (slot.*) |session| {
                session.dropDaneTlsa(self.allocator);
                session.deinit();
                self.allocator.destroy(session);
                slot.* = null;
            }
        }

        // Clean up outbound readers (connections owned by pool)
        for (&self.outbound_readers, &self.outbound) |*reader_slot, *ob_slot| {
            if (reader_slot.*) |reader| {
                reader.deinit();
                self.allocator.destroy(reader);
                reader_slot.* = null;
            }
            ob_slot.* = null;
        }

        // Connections hold SSL objects created from these contexts; free
        // them first, as SslContext.deinit requires.
        self.pool.deinit();
        self.resolver.deinit();
        if (self.tls_ctx) |*ctx| ctx.deinit();
        if (self.tls_client_ctx) |*ctx| ctx.deinit();
        if (self.tls_client_ctx_dane) |*ctx| ctx.deinit();
        if (self.tls_client_ctx_ca) |*ctx| ctx.deinit();
        if (self.dane_verify_ctx) |*ctx| ctx.deinit();
        self.ipc.deinit();
        self.allocator.destroy(self.ipc);

        if (self.listener_fd >= 0) {
            posix.close(self.listener_fd);
            self.listener_fd = -1;
        }
    }

    /// Start the inbound listener on the given address and port.
    pub fn listen(self: *S2sDaemon, address: []const u8, port: u16) !void {
        self.listener_port = port;

        const fd = try posix.socket(
            posix.AF.INET,
            posix.SOCK.STREAM | posix.SOCK.NONBLOCK,
            0,
        );
        errdefer posix.close(fd);

        const one: c_int = 1;
        try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one));

        const ip = parseIPv4(address) orelse return error.InvalidAddress;
        var addr = std.c.sockaddr.in{
            .port = std.mem.nativeToBig(u16, port),
            .addr = ip,
        };

        posix.bind(fd, @ptrCast(&addr), @sizeOf(std.c.sockaddr.in)) catch |err| {
            return switch (err) {
                error.AddressInUse => error.AddressInUse,
                error.AccessDenied => error.PermissionDenied,
                else => error.SystemResources,
            };
        };

        posix.listen(fd, 128) catch return error.SystemResources;
        self.listener_fd = fd;
        log.info("S2S listener on {s}:{d}", .{ address, port });
    }

    /// Start the IPC server for xmppd-core connections.
    pub fn startIpc(self: *S2sDaemon, socket_path: []const u8) !void {
        try self.ipc.listen(socket_path);
        log.info("IPC server on {s}", .{socket_path});
    }

    /// Accept a pending inbound S2S connection.
    pub fn acceptInbound(self: *S2sDaemon) !?usize {
        if (self.listener_fd < 0) return null;

        const client_fd = posix.accept(self.listener_fd, null, null, posix.SOCK.NONBLOCK) catch |err| {
            return switch (err) {
                error.WouldBlock => null,
                // A peer that reset before accept is not a resource problem:
                // skip it and keep draining the backlog.
                error.ConnectionAborted, error.ProtocolFailure => null,
                else => error.SystemResources,
            };
        };

        // Disable Nagle — S2S stanzas should be sent immediately.
        // TCP_NODELAY = 1 (netinet/tcp.h), IPPROTO_TCP = 6
        const nodelay_one: c_int = 1;
        posix.setsockopt(client_fd, 6, 1, std.mem.asBytes(&nodelay_one)) catch {};
        setNoSigpipe(client_fd);

        // Find a free slot
        const slot = self.allocateInboundSlot() orelse {
            posix.close(client_fd);
            log.warn("inbound S2S session limit reached", .{});
            return null;
        };

        const session = self.allocator.create(S2sSession) catch {
            posix.close(client_fd);
            return null;
        };
        session.* = S2sSession.init(client_fd, slot, self.local_domain, self.allocator) catch {
            posix.close(client_fd);
            self.allocator.destroy(session);
            return null;
        };
        session.stream.tls_available = self.tls_ctx != null;
        self.inbound[slot] = session;

        // Create XML reader for this session
        const reader = self.allocator.create(XmlReader) catch {
            session.deinit();
            self.allocator.destroy(session);
            self.inbound[slot] = null;
            return null;
        };
        reader.* = XmlReader.init(self.allocator);
        reader.setMaxItemBytes(xml.max_item_bytes_pre_auth);
        reader.setRawItemCapture(true);
        self.readers[slot] = reader;

        log.info("accepted inbound S2S connection id={d} fd={d}", .{ slot, client_fd });
        return slot;
    }

    /// Record the worker identity carried by a lane's hello. A replacement
    /// lane for the same worker displaces the older lane: delivery-failure
    /// routing must never become ambiguous.
    fn registerCoreWorker(self: *S2sDaemon, batch: *ChangeList, ipc_slot: usize, worker_id_u32: u32) void {
        if (worker_id_u32 >= MAX_CORE_WORKERS) {
            log.warn("core IPC slot={d} sent invalid worker id {d}", .{ ipc_slot, worker_id_u32 });
            closeIpcClientLane(self, batch, ipc_slot);
            return;
        }
        const worker_id: u16 = @intCast(worker_id_u32);
        if (self.ipc_slot_workers[ipc_slot] == worker_id) return;
        if (self.worker_ipc_slots[worker_id]) |old_slot| {
            if (old_slot != ipc_slot) {
                log.warn("core worker {d} moved IPC slot {d} -> {d}; closing old lane", .{ worker_id, old_slot, ipc_slot });
                closeIpcClientLane(self, batch, old_slot);
            }
        }
        if (self.ipc_slot_workers[ipc_slot]) |old_worker| {
            if (self.worker_ipc_slots[old_worker] == ipc_slot) self.worker_ipc_slots[old_worker] = null;
        }
        self.ipc_slot_workers[ipc_slot] = worker_id;
        self.worker_ipc_slots[worker_id] = ipc_slot;
        log.info("core worker {d} identified on IPC slot={d}", .{ worker_id, ipc_slot });
    }

    /// Process an IPC message from xmppd-core.
    pub fn handleCoreMessage(self: *S2sDaemon, batch: *ChangeList, ipc_slot: usize, msg: protocol.Message) void {
        switch (msg) {
            .s2s_worker_hello => |hello| {
                self.registerCoreWorker(batch, ipc_slot, hello.worker_id);
            },
            .s2s_deliver => |d| {
                const origin_worker = self.ipc_slot_workers[ipc_slot] orelse {
                    log.warn("core IPC slot={d} sent delivery before worker hello", .{ipc_slot});
                    closeIpcClientLane(self, batch, ipc_slot);
                    return;
                };
                self.handleDelivery(batch, origin_worker, d.from_jid, d.to_jid, d.stanza_xml);
            },
            else => {
                log.warn("unexpected IPC message from core", .{});
            },
        }
    }

    /// Handle a stanza delivery request from xmppd-core.
    /// If an established connection exists, deliver immediately.
    /// Otherwise, initiate a new outbound connection (DNS → TCP → TLS → auth).
    fn handleDelivery(self: *S2sDaemon, batch: *ChangeList, origin_worker: u16, from: []const u8, to: []const u8, stanza_xml: []const u8) void {
        // Extract the target domain from the 'to' JID
        const domain = extractDomain(to);
        if (domain.len == 0) {
            log.warn("delivery request with empty domain: to={s}", .{to});
            self.sendDeliveryFailed(batch, origin_worker, from, to, "invalid-jid");
            return;
        }

        // Get or create outbound connection. A failed conn is never
        // silently reaped: its queued stanzas are answered before the
        // replacement attempt is created.
        const conn = self.getOrCreateOutbound(batch, domain) catch {
            self.sendDeliveryFailed(batch, origin_worker, from, to, "internal-error");
            return;
        };

        // A pair whose dialback assertion already errored is dead on a
        // stream kept alive for other exchanges (XEP-0220 2.5): bounce at
        // once instead of queueing behind a verdict that will never come.
        if (conn.db_assertion_errored) {
            self.sendDeliveryFailed(batch, origin_worker, from, to, "remote-server-timeout");
            return;
        }

        // Queue the stanza first (delivery happens when connection is established)
        conn.queueStanza(self.allocator, origin_worker, from, to, stanza_xml) catch |err| {
            switch (err) {
                error.QueueFull => {
                    _ = outbound_queue_overflows.fetchAdd(1, .monotonic);
                    self.sendDeliveryFailed(batch, origin_worker, from, to, "resource-constraint");
                },
                else => self.sendDeliveryFailed(batch, origin_worker, from, to, "internal-error"),
            }
            return;
        };
        if (conn.queue_started_ms == 0) conn.queue_started_ms = self.now_ms();

        if (conn.isEstablished()) {
            // Connection ready — flush queued stanzas
            _ = self.flushOutboundStanzas(batch, conn);
        } else if (conn.isFailed()) {
            self.sendDeliveryFailed(batch, origin_worker, from, to, conn.error_msg);
        } else if (conn.state == .connecting and conn.fd < 0 and conn.dns_key == 0 and conn.retry_ident == 0) {
            // New connection — initiate DNS + TCP connect. A conn in
            // backoff (retry_ident armed) only queues: its deadline
            // starts the next attempt (ADR-13).
            self.initiateOutbound(batch, conn, domain);
        }
        // else: connection is in progress (TLS, auth, etc.) — stanza is queued
    }

    /// Initiate an outbound connection: async SRV/A/AAAA/TLSA resolution
    /// on the shared resolver (X2b). While the resolve is in flight the
    /// conn stays .connecting with fd < 0 and dns_key != 0; the completion
    /// lands in deliverResolution and the connect iterator takes over.
    /// The callback may fire synchronously inside resolve() (cache hit,
    /// literal IP), so dns_key is assigned before the call.
    fn initiateOutbound(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, domain: []const u8) void {
        self.batch = batch;
        // A name that cannot appear on the wire fails immediately rather
        // than spending a resolver job on it (RFC 1035 length bounds).
        if (!validDomainName(domain)) {
            self.failOutboundInitiation(batch, conn, "remote-server-not-found");
            return;
        }
        conn.dns_key = self.next_dns_key;
        self.next_dns_key +%= 1;
        self.resolver.resolve(domain, .server, 5269, conn.dns_key, true) catch {
            conn.dns_key = 0;
            self.failOutboundAttempt(batch, conn, "dns-resolution-failed");
            return;
        };
    }

    /// Resolver kq fd reported pending events: drain them. Completion
    /// callbacks fire inside step and arm follow-up work through `batch`.
    fn handleResolverEvent(self: *S2sDaemon, batch: *ChangeList) void {
        self.batch = batch;
        self.resolver.step(0);
    }

    /// Resolver completion demux: every outbound resolve carries the
    /// conn's dns_key; the conn is found by scanning the pool (bounded by
    /// MAX_OUTBOUND_CONNS). An unknown key means the waiter was cancelled
    /// or the conn already tore down; the answer is freed and dropped.
    fn onResolveDone(ctx: ?*anyopaque, session_key: usize, status: dns_async.Status, res: ?dns_async.Resolution) void {
        const self: *S2sDaemon = @ptrCast(@alignCast(ctx));
        var it = self.pool.connections.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            if (conn.dns_key == session_key) {
                conn.dns_key = 0;
                const batch = self.batch orelse {
                    if (res) |*r| {
                        var rr = r.*;
                        rr.deinitOn(self.allocator);
                    }
                    conn.fail("internal-error");
                    return;
                };
                self.deliverResolution(batch, conn, status, res);
                return;
            }
        }
        if (res) |*r| {
            var rr = r.*;
            rr.deinitOn(self.allocator);
        }
    }

    /// Apply a finished resolution to an outbound conn. Also the test
    /// seam: tests call it directly with a fabricated Resolution, which
    /// exercises the same target adoption and connect iteration as a real
    /// wire answer. `batch` arms connect write interest and deadlines.
    pub fn deliverResolution(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, status: dns_async.Status, res: ?dns_async.Resolution) void {
        self.batch = batch;
        switch (status) {
            .resolved => {
                var r = res.?;
                if (r.targets.len == 0) {
                    r.deinitOn(self.allocator);
                    self.failOutboundInitiation(batch, conn, "remote-server-not-found");
                    return;
                }
                conn.adoptTargets(r.targets);
                self.connectNextTarget(batch, conn);
            },
            .nxdomain, .service_unavailable => {
                if (res) |*r| {
                    var rr = r.*;
                    rr.deinitOn(self.allocator);
                }
                self.failOutboundInitiation(batch, conn, "remote-server-not-found");
            },
            .failed => {
                if (res) |*r| {
                    var rr = r.*;
                    rr.deinitOn(self.allocator);
                }
                // SERVFAIL, timeout, REFUSED, malformed: a wire failure is
                // temporary per ADR-13, never proof of absence. The queue
                // survives and a backoff deadline retries.
                self.failOutboundAttempt(batch, conn, "remote-server-timeout");
            },
        }
    }

    /// The slot a conn's fd events dispatch through; allocated on the
    /// first live connect attempt (the conn has no fd while resolving).
    fn ensureOutboundSlot(self: *S2sDaemon, conn: *OutboundConnection) ?usize {
        if (self.findOutboundSlot(conn)) |slot| return slot;
        const slot = self.allocateOutboundSlot() orelse return null;
        self.outbound[slot] = conn;
        return slot;
    }

    /// Tear down the current connect attempt: disarm its deadline and
    /// purge staged knote entries before closing the fd (a same-iteration
    /// socket() can reuse the number).
    fn abortConnectAttempt(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        self.clearConnectDeadline(batch, conn);
        batch.purgeFd(conn.fd);
        posix.close(conn.fd);
        conn.fd = -1;
    }

    /// Whether an exhausted target list fails the initiation outright or
    /// keeps the queue and retries on a backoff deadline (ADR-13).
    const OutboundFailureKind = enum { temporary, permanent };

    /// Give up on the current target for a reason found before its TLS
    /// handshake began (a DANE lookup or state failure). The attempt is torn
    /// down and the next target is tried; when the list is exhausted `kind`
    /// decides whether the initiation fails with `reason` or the queue
    /// survives for a backoff retry.
    fn advanceOrFailOutbound(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8, kind: OutboundFailureKind) void {
        if (conn.fd >= 0) self.abortConnectAttempt(batch, conn);
        self.clearConnectDeadline(batch, conn);
        if (conn.next_idx < conn.targets.len) {
            self.connectNextTarget(batch, conn);
            return;
        }
        switch (kind) {
            .temporary => self.failOutboundAttempt(batch, conn, reason),
            .permanent => self.failOutboundInitiation(batch, conn, reason),
        }
    }

    /// Disarm the per-target connect deadline if one is armed.
    fn clearConnectDeadline(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        _ = self;
        if (conn.deadline_ident == 0) return;
        batch.removeTimer(conn.deadline_ident) catch {};
        conn.deadline_ident = 0;
    }

    /// Walk the adopted target list in RFC 2782 order and start the next
    /// connect attempt: a target whose TLSA lookup failed is a temporary
    /// failure of that target and is skipped, never connected to (ADR-13).
    /// Every attempt is nonblocking and carries a one-shot deadline; a
    /// connect error or the deadline advances to the next target, and an
    /// exhausted list fails the initiation as temporary.
    fn connectNextTarget(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        self.resetOutboundAttempt(batch, conn);
        while (conn.next_idx < conn.targets.len) {
            const idx = conn.next_idx;
            const t = &conn.targets[idx];
            conn.next_idx += 1;
            if (t.tlsa_status == .lookup_failed) {
                log.warn("outbound {s}: skipping {s}:{d}: TLSA lookup failed (temporary)", .{ conn.remote_domain, t.host, t.addr.getPort() });
                continue;
            }

            const sock = posix.socket(t.addr.any.family, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0) catch {
                continue;
            };
            const nodelay_one: c_int = 1;
            posix.setsockopt(sock, 6, 1, std.mem.asBytes(&nodelay_one)) catch {};
            setNoSigpipe(sock);
            posix.connect(sock, &t.addr.any, t.addr.getOsSockLen()) catch |err| {
                switch (err) {
                    error.WouldBlock => {},
                    // A synchronous connect error is this target's
                    // failure: log it and try the next one.
                    else => {
                        log.warn("outbound {s}: connect to {s}:{d} failed synchronously: {s}", .{ conn.remote_domain, t.host, t.addr.getPort(), @errorName(err) });
                        posix.close(sock);
                        continue;
                    },
                }
            };

            const slot = self.ensureOutboundSlot(conn) orelse {
                posix.close(sock);
                self.failOutboundInitiation(batch, conn, "outbound-slots-exhausted");
                return;
            };
            if (self.outbound_readers[slot] == null) {
                const reader = self.allocator.create(XmlReader) catch {
                    self.abortSlotFd(batch, sock);
                    self.failOutboundInitiation(batch, conn, "internal-error");
                    return;
                };
                reader.* = XmlReader.init(self.allocator);
                self.outbound_readers[slot] = reader;
            }

            conn.target_idx = idx;
            conn.target_addr = t.addr;
            conn.target_host = t.host;
            conn.target_port = t.addr.getPort();
            conn.is_direct_tls = t.is_direct_tls;
            conn.fd = sock;
            conn.deadline_ident = CONNECT_DEADLINE_IDENT_BASE + self.next_deadline_ident;
            self.next_deadline_ident +%= 1;

            log.info("connecting to {s}:{d} for domain {s} (direct_tls={any})", .{
                t.host, conn.target_port, conn.remote_domain, conn.is_direct_tls,
            });

            batch.addWriteOnce(sock, OUTBOUND_UDATA_BASE + slot) catch {
                self.abortSlotFd(batch, sock);
                conn.fd = -1;
                self.failOutboundInitiation(batch, conn, "internal-error");
                return;
            };
            batch.addTimer(conn.deadline_ident, CONNECT_DEADLINE_MS, true, 0) catch {
                self.abortConnectAttempt(batch, conn);
                self.failOutboundInitiation(batch, conn, "internal-error");
                return;
            };
            return;
        }
        // Every target was consumed: connect errors, deadlines and
        // lookup_failed targets are all temporary (ADR-13). The queue
        // survives and a backoff deadline retries the initiation.
        self.failOutboundAttempt(batch, conn, "remote-server-timeout");
    }

    /// Free a connect fd that never reached the armed state.
    fn abortSlotFd(self: *S2sDaemon, batch: *ChangeList, sock: posix.fd_t) void {
        _ = self;
        batch.purgeFd(sock);
        posix.close(sock);
    }

    /// A one-shot connect deadline fired: the attempt was too slow, so it
    /// is torn down and the next target is tried. The ident no longer
    /// matches an armed timer (it already fired), only the conn record.
    fn handleConnectDeadline(self: *S2sDaemon, batch: *ChangeList, ident: usize) void {
        self.batch = batch;
        for (&self.outbound) |*slot_conn| {
            const conn = slot_conn.* orelse continue;
            if (conn.deadline_ident == ident and conn.fd >= 0) {
                conn.deadline_ident = 0;
                log.warn("outbound connect deadline for {s}", .{conn.remote_domain});
                self.abortConnectAttempt(batch, conn);
                self.connectNextTarget(batch, conn);
                return;
            }
        }
        // Stale ident: the attempt already completed or was cancelled.
    }

    /// EVFILT_TIMER demux: idents at CONNECT_DEADLINE_IDENT_BASE and
    /// above are per-target connect deadlines; lower idents are lifecycle
    /// timers (retry backoff, ADR-13) and must not reach the connect path.
    fn handleTimerEvent(self: *S2sDaemon, batch: *ChangeList, ident: usize) void {
        if (ident == LISTENER_RESUME_IDENT) {
            self.resumeListener(batch);
            return;
        }
        if (ident >= CONNECT_DEADLINE_IDENT_BASE) {
            self.handleConnectDeadline(batch, ident);
            return;
        }
        self.handleRetryDeadline(batch, ident);
    }

    /// A retry backoff deadline fired: re-initiate the domain's outbound
    /// unless its queue lifetime has ended, in which case the queued
    /// stanzas bounce remote-server-timeout (ADR-13). An ident that matches
    /// no conn's armed retry is stale (the conn left the pool or the timer
    /// was disarmed) and is ignored.
    fn handleRetryDeadline(self: *S2sDaemon, batch: *ChangeList, ident: usize) void {
        self.batch = batch;
        var it = self.pool.connections.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            if (conn.retry_ident != ident) continue;
            conn.retry_ident = 0;
            if (self.now_ms() - conn.queue_started_ms >= QUEUE_LIFETIME_MS) {
                self.failOutboundInitiation(batch, conn, "remote-server-timeout");
                return;
            }
            log.info("outbound {s}: retrying after temporary failure", .{conn.remote_domain});
            self.initiateOutbound(batch, conn, conn.remote_domain);
            return;
        }
    }

    /// Flush queued stanzas on an established outbound connection.
    /// Every flushed PendingStanza frees all three owned slices after its
    /// bytes and provenance enter the bounded lib/net outbox. Unsent
    /// outbox bytes arm a one-shot write event so the writable edge
    /// resumes them. Outbox byte-cap overflow is fail-closed; a stanza
    /// beyond the IPC payload cap is failed to the sender instead of
    /// wedging the queue.
    fn flushOutboundStanzas(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) FlushOutboundResult {
        // Stanzas never travel before TLS. A conn in .established without a
        // TLS layer is a downgrade: keep the queue where it is.
        if (conn.tls_conn == null) {
            log.warn("outbound {s}: refusing to flush stanzas without TLS", .{conn.remote_domain});
            return .alive;
        }
        const items = conn.pending_stanzas.items;
        var i: usize = 0;
        var kept: usize = 0;
        var stalled = false;
        while (i < items.len) : (i += 1) {
            const stanza = items[i];
            if (stanza.xml.len > protocol.MAX_PAYLOAD_SIZE) {
                _ = outbound_stanza_failures.fetchAdd(1, .monotonic);
                log.warn("outbound stanza too large for {s} ({d} bytes); delivery-failed", .{ conn.remote_domain, stanza.xml.len });
                self.sendDeliveryFailed(batch, stanza.origin_worker, stanza.from_jid, stanza.to_jid, "stanza-too-large");
                stanza.deinit(self.allocator);
                continue;
            }
            if (!stalled) {
                if (conn.queueStanzaWrite(self.allocator, stanza.origin_worker, stanza.from_jid, stanza.to_jid, stanza.xml)) {
                    stanza.deinit(self.allocator);
                    continue;
                } else |err| {
                    if (err == error.OutOfMemory) {
                        _ = outbound_stanza_failures.fetchAdd(1, .monotonic);
                        self.sendDeliveryFailed(batch, stanza.origin_worker, stanza.from_jid, stanza.to_jid, "internal-error");
                        stanza.deinit(self.allocator);
                        continue;
                    }
                    if (err == error.OutboxFull) {
                        // lib/net Outbox is fail-closed past its byte cap.
                        // Commit the queue compaction before terminal
                        // teardown: entries already promoted or answered are
                        // no longer pending-owned, while this stanza and the
                        // untouched tail remain queue-owned in wire order.
                        const tail_len = items.len - i;
                        std.mem.copyForwards(@TypeOf(items[0]), items[kept .. kept + tail_len], items[i..]);
                        conn.pending_stanzas.items.len = kept + tail_len;
                        log.warn("outbound outbox full for {s}; closing the conn", .{conn.remote_domain});
                        conn.fail("write-failed");
                        self.closeOutboundConn(batch, conn);
                        return .closed;
                    }
                    // write_stanzas metadata pressure is transient: entries
                    // retire as bytes reach the transport. Keep the tail in
                    // order and let the writable edge retry it.
                    log.warn("outbound write metadata full for {s}: {d} stanza(s) stay queued", .{ conn.remote_domain, items.len - i });
                    stalled = true;
                }
            }
            items[kept] = stanza;
            kept += 1;
        }
        conn.pending_stanzas.items.len = kept;
        if (kept == 0) conn.queue_started_ms = 0;
        _ = conn.flushWrite() catch {
            log.warn("outbound write failed for {s}", .{conn.remote_domain});
            conn.fail("write-failed");
            self.closeOutboundConn(batch, conn);
            return .closed;
        };
        if (kept > 0 or conn.hasPendingWrite()) {
            if (self.findOutboundSlot(conn)) |slot| {
                if (!armOutboundWriteRetry(self, batch, slot, conn, "outbound write re-arm")) return .closed;
            }
        }
        return .alive;
    }

    /// Find the outbound slot for a given connection pointer.
    fn findOutboundSlot(self: *S2sDaemon, conn: *OutboundConnection) ?usize {
        for (self.outbound, 0..) |slot, i| {
            if (slot) |c| {
                if (c == conn) return i;
            }
        }
        return null;
    }

    /// Release the conn's slot-table entry when it owns one: the fd's
    /// staged knote entries are purged (a same-iteration socket can
    /// reuse the number, T238/T277), the reader is destroyed and the
    /// slot becomes allocatable again. The one teardown every path that
    /// destroys a conn must run: leaving the slot set after pool.remove
    /// would dangle the conn pointer for every later slot scan.
    fn releaseOutboundSlot(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        const slot = self.findOutboundSlot(conn) orelse return;
        if (conn.fd >= 0) batch.purgeFd(conn.fd);
        if (self.outbound_readers[slot]) |reader| {
            reader.deinit();
            self.allocator.destroy(reader);
            self.outbound_readers[slot] = null;
        }
        self.outbound[slot] = null;
        self.outbound_gens[slot] +%= 1;
        if (self.outbound_gens[slot] == 0) self.outbound_gens[slot] = 1;
        // A released outbound slot frees a descriptor: a listener paused on
        // exhaustion can take connections again.
        self.resumeListener(batch);
    }

    /// Answer every stanza still owned by an outbound conn. The conn owns
    /// and frees the stanza copies; this only emits their one terminal
    /// notice while those slices are still valid.
    fn failQueuedStanzas(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8) void {
        for (conn.pending_stanzas.items) |*stanza| {
            self.sendDeliveryFailed(batch, stanza.origin_worker, stanza.from_jid, stanza.to_jid, reason);
        }
    }

    /// Answer stanzas copied into the outbox whose final byte the
    /// write cursor never passed. Their order precedes every stanza still
    /// in the pending queue.
    fn failWriteCompletions(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8) void {
        while (conn.popWriteCompletion()) |completion| {
            self.sendDeliveryFailed(batch, completion.origin_worker, completion.from_jid, completion.to_jid, reason);
            completion.deinit(self.allocator);
        }
    }

    /// The one outbound teardown path. Every queued stanza is answered
    /// exactly once, every pending dialback exchange receives a verdict,
    /// resolver/timer state is disarmed, fd-keyed staged changes are purged
    /// before close, and only then is the conn removed from the pool.
    fn destroyOutbound(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, stanza_reason: []const u8, db_verdict: DbVerdict) void {
        self.cancelResolve(conn);
        self.clearConnectDeadline(batch, conn);
        self.clearRetryDeadline(batch, conn);
        self.failWriteCompletions(batch, conn, stanza_reason);
        self.failQueuedStanzas(batch, conn, stanza_reason);
        for (0..conn.db_pending.len) |idx| {
            if (conn.db_pending[idx].in_use) handleDbVerifyResponse(self, batch, conn, idx, db_verdict);
        }
        if (self.findOutboundSlot(conn)) |_| {
            self.releaseOutboundSlot(batch, conn);
        } else if (conn.fd >= 0) {
            batch.purgeFd(conn.fd);
        }
        log.info("closing outbound S2S to {s}", .{conn.remote_domain});
        self.pool.remove(conn.remote_domain);
    }

    /// Close an outbound conn. A conn that carried no explicit failure
    /// (EOF or peer stream close) reports unfinished stanzas as a timeout;
    /// a conn that already failed keeps that reason.
    fn closeOutboundConn(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        const reason = if (conn.error_msg.len > 0) conn.error_msg else "remote-server-timeout";
        self.destroyOutbound(batch, conn, reason, .error_timeout);
    }

    /// Close an outbound connection slot. Purges its staged kevent entries
    /// first: a same-iteration accept can reuse the fd number (T238/T277).
    /// Every exchange the conn still carries is answered before teardown,
    /// so a read error, EOF, parse error or write failure never leaves the
    /// submitting stream waiting for a verdict that can no longer arrive.
    fn closeOutbound(self: *S2sDaemon, batch: *ChangeList, slot: usize) void {
        if (slot >= MAX_OUTBOUND_CONNS) return;
        if (self.outbound[slot]) |conn| {
            self.closeOutboundConn(batch, conn);
        } else if (self.outbound_readers[slot]) |reader| {
            reader.deinit();
            self.allocator.destroy(reader);
            self.outbound_readers[slot] = null;
        }
    }

    /// Return a conn for `domain`, first tearing down a failed predecessor
    /// through the shared path. ConnectionPool cannot answer queued stanzas
    /// itself, so the daemon must reap before asking it for a replacement.
    fn getOrCreateOutbound(self: *S2sDaemon, batch: *ChangeList, domain: []const u8) !*OutboundConnection {
        if (self.pool.connections.get(domain)) |existing| {
            if (existing.isFailed()) self.closeOutboundConn(batch, existing);
        }
        return self.pool.getOrCreate(self.local_domain, domain);
    }

    /// Fail an outbound connection that never reached the wire. Every
    /// stanza queued on it is failed back to the core with `reason`, every
    /// pending db:verify is answered invalid, and the conn leaves the pool
    /// so the next delivery starts a fresh attempt.
    fn failOutboundInitiation(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8) void {
        conn.fail(reason);
        const verdict: DbVerdict = if (std.mem.eql(u8, reason, "remote-server-not-found")) .error_not_found else .error_timeout;
        self.destroyOutbound(batch, conn, reason, verdict);
    }

    /// Return one outbound conn to the pre-connect baseline while preserving
    /// domain-lifetime queued work. The XML parser is slot-owned, so its
    /// reset lives here rather than on the conn.
    fn resetOutboundAttempt(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        // A reset drops the wire buffer before its cursor can pass any
        // unfinished stanza; those stanzas cannot safely be retried because
        // a partial prefix may already have reached the peer.
        self.failWriteCompletions(batch, conn, "write-failed");
        conn.resetAttemptState();
        if (self.findOutboundSlot(conn)) |slot| {
            if (self.outbound_readers[slot]) |reader| reader.reset();
        }
    }

    /// A temporary failure of the initiation (ADR-13): the live attempt is
    /// torn down but the domain's queue survives, and a lifecycle deadline
    /// retries on the backoff schedule (5 s, 15 s, then 45 s). A queue that
    /// has already outlived its lifetime fails the initiation instead, and
    /// a changelist that cannot arm the deadline fails it as internal.
    fn failOutboundAttempt(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8) void {
        self.cancelResolve(conn);
        if (conn.fd >= 0) self.abortConnectAttempt(batch, conn);
        self.clearConnectDeadline(batch, conn);
        self.clearRetryDeadline(batch, conn);
        self.resetOutboundAttempt(batch, conn);
        const now = self.now_ms();
        // Callback-only conns carry no stanza: stamp the queue so its
        // lifetime is still bounded.
        if (conn.queue_started_ms == 0) conn.queue_started_ms = now;
        const remaining = QUEUE_LIFETIME_MS - (now - conn.queue_started_ms);
        if (remaining <= 0) {
            self.failOutboundInitiation(batch, conn, "remote-server-timeout");
            return;
        }
        const backoff = RETRY_DELAYS_MS[@min(conn.retry_attempt, RETRY_DELAYS_MS.len - 1)];
        const delay: u32 = @intCast(@min(@as(i64, backoff), remaining));
        conn.retry_attempt +|= 1;
        const ident = self.nextLifecycleIdent();
        batch.addTimer(ident, delay, true, 0) catch {
            self.failOutboundInitiation(batch, conn, "internal-error");
            return;
        };
        conn.retry_ident = ident;
        log.warn("outbound {s}: temporary failure ({s}); retry {d} in {d} ms", .{
            conn.remote_domain, reason, conn.retry_attempt, delay,
        });
    }

    /// Disarm the conn's retry backoff deadline if one is armed. A failed
    /// disarm is safe to only log: the one-shot fires later, matches no
    /// conn's retry_ident and handleRetryDeadline drops it as stale.
    fn clearRetryDeadline(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        _ = self;
        if (conn.retry_ident == 0) return;
        batch.removeTimer(conn.retry_ident) catch {
            log.warn("outbound {s}: retry timer disarm failed (ident {d}); a stale fire is ignored", .{ conn.remote_domain, conn.retry_ident });
        };
        conn.retry_ident = 0;
    }

    /// Next ident in the lifecycle range. Armed idents are unique per conn
    /// and bounded by MAX_OUTBOUND_CONNS, so the wrap cannot collide with
    /// a live one in practice.
    fn nextLifecycleIdent(self: *S2sDaemon) usize {
        const ident = self.next_lifecycle_ident;
        self.next_lifecycle_ident += 1;
        if (self.next_lifecycle_ident >= CONNECT_DEADLINE_IDENT_BASE) self.next_lifecycle_ident = 1;
        return ident;
    }

    /// Detach a conn's in-flight resolve from the resolver: no callback
    /// fires for its key afterwards. Idempotent (dns_key 0 means none).
    fn cancelResolve(self: *S2sDaemon, conn: *OutboundConnection) void {
        if (conn.dns_key == 0) return;
        self.resolver.cancel(conn.dns_key);
        conn.dns_key = 0;
    }

    fn allocateOutboundSlot(self: *S2sDaemon) ?usize {
        var i: usize = 0;
        while (i < MAX_OUTBOUND_CONNS) : (i += 1) {
            const idx = (self.next_outbound_id + i) % MAX_OUTBOUND_CONNS;
            if (self.outbound[idx] == null) {
                self.next_outbound_id = (idx + 1) % MAX_OUTBOUND_CONNS;
                return idx;
            }
        }
        return null;
    }

    /// Send one delivery failure notification back to the originating
    /// xmppd-core worker. Worker lanes may reconnect while a stanza is
    /// queued, so the origin id rather than the accepting lane is the
    /// durable provenance. A missing or unusable lane is counted: copying
    /// the notice to other workers would recreate the fan-out bug.
    fn sendDeliveryFailed(self: *S2sDaemon, batch: *ChangeList, origin_worker: u16, from: []const u8, to: []const u8, reason: []const u8) void {
        const msg = protocol.Message{ .s2s_delivery_failed = .{
            .from_jid = from,
            .to_jid = to,
            .error_type = reason,
        } };
        const ipc_slot = self.worker_ipc_slots[origin_worker] orelse {
            _ = delivery_failure_notice_losses.fetchAdd(1, .monotonic);
            log.warn("delivery-failed notice for worker {d} lost: no current IPC lane", .{origin_worker});
            return;
        };
        const client = self.ipc.getClient(ipc_slot) orelse {
            self.worker_ipc_slots[origin_worker] = null;
            self.ipc_slot_workers[ipc_slot] = null;
            _ = delivery_failure_notice_losses.fetchAdd(1, .monotonic);
            log.warn("delivery-failed notice for worker {d} lost: stale IPC lane {d}", .{ origin_worker, ipc_slot });
            return;
        };
        client.queueSend(msg) catch {
            _ = delivery_failure_notice_losses.fetchAdd(1, .monotonic);
            log.err("failed to queue delivery-failed to worker {d} IPC slot {d}", .{ origin_worker, ipc_slot });
            closeIpcClientLane(self, batch, ipc_slot);
            return;
        };
        if (client.fd >= 0 and client.hasPendingSend()) {
            batch.addWriteOnce(client.fd, IPC_CLIENT_UDATA_BASE + ipc_slot) catch {
                _ = delivery_failure_notice_losses.fetchAdd(1, .monotonic);
                log.err("failed to arm delivery-failed write to worker {d} IPC slot {d}", .{ origin_worker, ipc_slot });
                closeIpcClientLane(self, batch, ipc_slot);
            };
        }
    }

    /// Close an inbound session. Purges its staged kevent entries first:
    /// a same-iteration accept can reuse the fd number (T238/T277).
    pub fn closeInbound(self: *S2sDaemon, batch: *ChangeList, slot: usize) void {
        if (slot >= MAX_INBOUND_SESSIONS) return;
        if (self.inbound[slot]) |session| {
            batch.purgeFd(session.fd);
        }
        if (self.readers[slot]) |reader| {
            reader.deinit();
            self.allocator.destroy(reader);
            self.readers[slot] = null;
        }
        if (self.inbound[slot]) |session| {
            log.info("closing inbound S2S session id={d}", .{slot});
            if (session.dane_key != 0) {
                self.resolver.cancel(session.dane_key);
                session.dane_key = 0;
            }
            session.dane_lookup_pending = false;
            session.dropDaneTlsa(self.allocator);
            session.deinit();
            self.allocator.destroy(session);
            self.inbound[slot] = null;
        }
        self.inbound_gens[slot] +%= 1;

        // A closed session frees a descriptor, so a listener paused on
        // exhaustion can take connections again.
        self.resumeListener(batch);
    }

    /// Pause the listener's read interest. A level-triggered listener whose
    /// backlog cannot be accepted would otherwise spin the loop at 100% CPU
    /// until descriptors free up.
    pub fn pauseListener(self: *S2sDaemon, batch: *ChangeList) void {
        if (self.listener_paused or self.listener_fd < 0) return;
        batch.disableRead(self.listener_fd, LISTENER_UDATA) catch {
            log.warn("cannot pause the S2S listener: changelist full", .{});
            return;
        };
        self.listener_paused = true;
        // Exhaustion can be relieved by anything in this process, or by
        // another process on the host, so a deadline re-arms the listener
        // even when none of our own descriptors are released.
        batch.addTimer(LISTENER_RESUME_IDENT, LISTENER_RESUME_MS, true, 0) catch {
            log.warn("cannot arm the listener resume deadline", .{});
        };
        log.warn("S2S listener paused: accept failed (descriptor exhaustion)", .{});
    }

    /// Re-arm write interest on every IPC lane that still holds unsent
    /// bytes. Runs on the iteration after a lost arm.
    fn rearmIpcWrites(self: *S2sDaemon, batch: *ChangeList) void {
        var idx: usize = 0;
        while (idx < ipc_server_mod.MAX_IPC_CLIENTS) : (idx += 1) {
            const client = self.ipc.getClient(idx) orelse continue;
            if (!client.hasPendingSend()) continue;
            batch.addWriteOnce(client.fd, IPC_CLIENT_UDATA_BASE + idx) catch {
                // Still full: the next pass tries again.
                self.ipc_write_arm_retry = true;
            };
        }
    }

    /// Re-arm the listener after a pause. A no-op when it is not paused.
    pub fn resumeListener(self: *S2sDaemon, batch: *ChangeList) void {
        if (!self.listener_paused or self.listener_fd < 0) return;
        batch.enableRead(self.listener_fd, LISTENER_UDATA) catch {
            // The changelist is full: the listener stays paused, so its
            // deadline has to come back or nothing would ever retry.
            log.warn("cannot resume the S2S listener: changelist full; re-arming the deadline", .{});
            batch.addTimer(LISTENER_RESUME_IDENT, LISTENER_RESUME_MS, true, 0) catch {
                log.warn("cannot re-arm the listener resume deadline", .{});
            };
            return;
        };
        self.listener_paused = false;
        log.info("S2S listener resumed", .{});
    }

    /// After the stream open response, send the features for the current
    /// phase. Deferred while an inbound DANE lookup is in flight; the
    /// completion calls this once the result is known.
    fn sendInboundFeaturesTail(self: *S2sDaemon, batch: *ChangeList, session: *S2sSession) void {
        if (session.stream.getFeatures()) |_| {
            const features_action = S2sStreamAction{ .send_features = session.stream.getFeatures().? };
            executeAction(self, session, features_action, batch);
        } else if (session.stream.isEstablished()) {
            // Post-auth stream: send empty features
            session.queueWrite("<stream:features/>") catch {
                failInboundQueueWrite(self, session, batch, "empty stream features");
                return;
            };
            log.info("inbound S2S stream established: remote={s}", .{session.getRemoteDomain()});
        }
    }

    /// Get an inbound session by slot index.
    pub fn getInbound(self: *S2sDaemon, slot: usize) ?*S2sSession {
        if (slot >= MAX_INBOUND_SESSIONS) return null;
        return self.inbound[slot];
    }

    /// Whether a host is one we serve: the local domain or the MUC host
    /// (S2: conference.<host> is a valid dialback/stream target).
    pub fn servesHost(self: *const S2sDaemon, host: []const u8) bool {
        if (host.len == 0) return false;
        if (std.ascii.eqlIgnoreCase(host, self.local_domain)) return true;
        if (self.muc_host) |m| {
            if (std.ascii.eqlIgnoreCase(host, m)) return true;
        }
        return false;
    }

    /// Count active inbound sessions.
    pub fn inboundCount(self: *const S2sDaemon) usize {
        var count: usize = 0;
        for (self.inbound) |slot| {
            if (slot != null) count += 1;
        }
        return count;
    }

    /// Stop the daemon.
    pub fn stop(self: *S2sDaemon) void {
        self.running = false;
    }

    fn allocateInboundSlot(self: *S2sDaemon) ?usize {
        var i: usize = 0;
        while (i < MAX_INBOUND_SESSIONS) : (i += 1) {
            const idx = (self.next_inbound_id + i) % MAX_INBOUND_SESSIONS;
            if (self.inbound[idx] == null) {
                self.next_inbound_id = (idx + 1) % MAX_INBOUND_SESSIONS;
                return idx;
            }
        }
        return null;
    }
};

/// Extract the domain part from a JID (user@domain/resource → domain).
fn extractDomain(jid: []const u8) []const u8 {
    // Find @ sign
    var domain_start: usize = 0;
    for (jid, 0..) |ch, i| {
        if (ch == '@') {
            domain_start = i + 1;
            break;
        }
    }

    // Find / (resource separator)
    var domain_end = jid.len;
    var i = domain_start;
    while (i < jid.len) : (i += 1) {
        if (jid[i] == '/') {
            domain_end = i;
            break;
        }
    }

    if (domain_start == 0 and domain_end == jid.len) {
        // No @ sign — might be a bare domain
        // Check for / (resource on bare domain)
        for (jid, 0..) |ch, idx| {
            if (ch == '/') return jid[0..idx];
        }
        return jid;
    }

    return jid[domain_start..domain_end];
}

/// Whether a JID domainpart is a DNS name that can exist on the wire:
/// 253 octets total, each label 1-63 octets (RFC 1035 3.1).
fn validDomainName(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;
    var label_len: usize = 0;
    for (name) |ch| {
        if (ch == '.') {
            if (label_len == 0) return false;
            label_len = 0;
        } else {
            label_len += 1;
            if (label_len > 63) return false;
        }
    }
    return label_len > 0;
}

/// Parse an IPv4 address string to network-order u32.
fn parseIPv4(address: []const u8) ?u32 {
    if (address.len == 0 or std.mem.eql(u8, address, "0.0.0.0")) {
        return 0; // INADDR_ANY
    }
    if (std.mem.eql(u8, address, "127.0.0.1")) {
        return std.mem.nativeToBig(u32, 0x7f000001);
    }
    // Try to parse dotted-decimal IPv4
    var octets: [4]u8 = undefined;
    var octet_idx: usize = 0;
    var i: usize = 0;
    while (i < address.len and octet_idx < 4) {
        var val: u16 = 0;
        var digits: usize = 0;
        while (i < address.len and address[i] != '.') : (i += 1) {
            if (address[i] < '0' or address[i] > '9') return null;
            val = val * 10 + @as(u16, address[i] - '0');
            digits += 1;
        }
        if (digits == 0 or val > 255) return null;
        octets[octet_idx] = @intCast(val);
        octet_idx += 1;
        if (i < address.len and address[i] == '.') i += 1;
    }
    if (octet_idx != 4) return null;
    return @as(u32, octets[0]) | (@as(u32, octets[1]) << 8) | (@as(u32, octets[2]) << 16) | (@as(u32, octets[3]) << 24);
}

/// Resolve `[tls] handshake_threads` for the daemon's single s2s endpoint.
fn resolveHandshakeThreads(v: *const schema.Sections) usize {
    switch (v.tls.handshake_threads) {
        .num => |n| return @max(@as(usize, n), 1),
        .kw => {
            const cpus = std.Thread.getCpuCount() catch 1;
            return @min(@max((cpus + 3) / 4, 1), 8);
        },
    }
}

/// Poll timeout for one loop pass. While a write-arm retry is owed the loop
/// must come back immediately: the re-arm runs after `batch.reset()` and a
/// blocking wait would park it until an unrelated event arrives.
fn pollTimeoutMs(retry_owed: bool) ?u32 {
    return if (retry_owed) 0 else null;
}

pub fn main() !void {
    var root = root_allocator.Root.init();
    defer root.deinit();
    const allocator = root.allocator();

    // A federation peer that resets a socket must never terminate the
    // daemon: every write path reports the error instead.
    ignoreSigpipe();

    // Configuration: lib/conf applies default < file < forwarded < CLI
    // with per-field provenance (ADR-9). --conf-fd and --config are
    // prescanned because the fd must be read and the file loaded before
    // the CLI applies. Unknown arguments, unknown file keys and bad
    // values are startup errors with the Diag; --config is honored.
    var args = try std.process.argsWithAllocator(allocator);
    defer args.deinit();
    _ = args.next(); // argv[0]
    var argv = std.ArrayList([]const u8).empty;
    defer argv.deinit(allocator);
    while (args.next()) |arg| try argv.append(allocator, arg);

    var diag: conf.Diag = .{};
    var loaded = loadS2sConfig(allocator, argv.items, &diag) catch |err| {
        log.err("{f}", .{&diag});
        return err;
    };
    defer loaded.deinit();
    const v = &loaded.values;

    if (v.meta.help) {
        try printUsage(allocator);
        return;
    }

    const host = v.server.hostname;
    // s2s.bind_address overrides; empty follows server.bind_address.
    const address: []const u8 = if (v.s2s.bind_address.len != 0) v.s2s.bind_address else v.server.bind_address;
    const port = v.s2s.port;
    const core_socket: ?[]const u8 = if (v.s2s.socket.len != 0) v.s2s.socket else null;
    const listen_fd: ?posix.fd_t = if (v.s2s.listen_fd >= 0) v.s2s.listen_fd else null;

    // cert/key are valid only as a pair and are sentinel-terminated for
    // the C TLS API; tls.enabled=false or an empty pair leaves TLS off.
    if ((v.tls.cert.len == 0) != (v.tls.key.len == 0)) {
        log.err("tls.cert and tls.key must be set together", .{});
        return error.InvalidArgs;
    }
    const tls_on = v.tls.enabled and v.tls.cert.len != 0;
    const cert_path: ?[:0]const u8 = if (tls_on) try loaded.arena_state.allocator().dupeZ(u8, v.tls.cert) else null;
    const key_path: ?[:0]const u8 = if (tls_on) try loaded.arena_state.allocator().dupeZ(u8, v.tls.key) else null;

    schema.validateTlsHandshakePool(&loaded, schema.configPathArg(argv.items), &diag) catch |err| {
        log.err("{f}", .{&diag});
        return err;
    };

    log.info("xmppd-s2s starting host={s} port={d} listen_fd={any}", .{ host, port, listen_fd });

    var handshake_pool: handshake_pool_mod.Pool = undefined;
    const lane_count = resolveHandshakeThreads(v);
    try handshake_pool.init(allocator, .{
        .workers = 1,
        .threads = lane_count,
        .active_per_thread = v.tls.handshake_concurrency,
        .queue_per_thread = v.tls.handshake_queue,
        .timeout_ms = v.tls.handshake_timeout_ms,
    });
    defer handshake_pool.deinit();
    try handshake_pool.start();
    log.info("outbound TLS handshake pool: {d} lanes, {d} active + {d} queued per lane, timeout {d} ms", .{
        lane_count, v.tls.handshake_concurrency, v.tls.handshake_queue, v.tls.handshake_timeout_ms,
    });

    var daemon = try S2sDaemon.init(allocator, host);
    defer daemon.deinit();
    daemon.handshake_pool = &handshake_pool;
    daemon.bindResolver();
    // An empty muc.host resolves to conference.<hostname>, matching the
    // value the master used to compute and forward (ADR-9).
    var muc_host_buf: [256]u8 = undefined;
    daemon.muc_host = if (v.muc.host.len != 0)
        v.muc.host
    else
        std.fmt.bufPrint(&muc_host_buf, "conference.{s}", .{host}) catch null;

    // Configure TLS if cert and key are provided
    if (cert_path) |cert| {
        if (key_path) |key| {
            log.info("TLS configured: cert={s} key={s}", .{ cert, key });
            daemon.tls_ctx = SslContext.initServer(cert, key) catch |err| {
                log.err("failed to initialize TLS context: {}", .{err});
                return error.InvalidArgs;
            };
        } else {
            log.err("--cert requires --key", .{});
            return error.InvalidArgs;
        }
    }

    // Initialize client TLS context for outbound connections (with our cert for SASL EXTERNAL)
    const client_cert: ?[*:0]const u8 = if (cert_path) |p| p.ptr else null;
    const client_key: ?[*:0]const u8 = if (key_path) |p| p.ptr else null;
    if (daemon.tls_ctx == null) {
        // RFC 7590 3.1: TLS is mandatory for XMPP federation. A daemon with
        // no server context cannot advertise STARTTLS, and refusing the
        // request would leave the peer free to run plaintext dialback, so
        // the daemon does not start at all.
        log.err("no TLS context: [tls] enabled with tls.cert and tls.key is required for federation; refusing to start", .{});
        return error.InvalidArgs;
    }
    daemon.tls_client_ctx = SslContext.initClientWithCert(client_cert, client_key) catch |err| {
        log.err("failed to initialize client TLS context: {}", .{err});
        return err;
    };
    daemon.cert_path = cert_path;
    daemon.key_path = key_path;

    // The DANE and PKIX client contexts and the inbound verifier context are
    // built here, not on first use: the certificate chain and key are read
    // from disk now, so a bad path fails at startup instead of stalling the
    // loop on the first DANE connection.
    daemon.tls_client_ctx_dane = SslContext.initClientDaneWithCert(client_cert, client_key) catch |err| {
        log.err("failed to initialize DANE client TLS context: {}", .{err});
        return err;
    };
    daemon.tls_client_ctx_ca = SslContext.initClientVerified() catch |err| {
        log.err("failed to initialize PKIX client TLS context: {}", .{err});
        return err;
    };
    daemon.dane_verify_ctx = SslContext.initDaneVerifier() catch |err| {
        log.err("failed to initialize inbound DANE verifier context: {}", .{err});
        return err;
    };

    // Start inbound listener (from pre-bound fd or bind ourselves)
    if (listen_fd) |fd| {
        daemon.listener_fd = fd;
        daemon.listener_port = port;
        log.info("S2S using inherited listener fd={d} port={d}", .{ fd, port });
    } else {
        daemon.listen(address, port) catch |err| {
            log.err("failed to bind S2S listener: {}", .{err});
            return err;
        };
    }

    // Start IPC server for core communication
    if (core_socket) |socket_path| {
        daemon.startIpc(socket_path) catch |err| {
            log.err("failed to start IPC server: {}", .{err});
            return err;
        };
    } else {
        log.warn("no --core-socket specified, running without core IPC", .{});
    }

    // Initialize event loop
    var loop = try EventLoop.init(allocator, 64);
    defer loop.deinit();
    daemon.event_loop = &loop;
    defer daemon.event_loop = null;

    // Register inbound listener
    if (daemon.listener_fd >= 0) {
        try loop.addFd(daemon.listener_fd, .read, LISTENER_UDATA);
    }

    // Register IPC listener for core connections
    if (daemon.ipc.listen_fd >= 0) {
        try loop.addFd(daemon.ipc.listen_fd, .read, IPC_LISTEN_UDATA);
    }

    // Register the resolver's kqueue once, level-triggered: pending
    // resolver events keep it readable until step(0) drains them. A
    // registration lost to a full changelist would stall every pending
    // resolve, so it cannot ride the per-iteration batch (X2b).
    if (daemon.resolver.kqFd() >= 0) {
        try loop.addFd(daemon.resolver.kqFd(), .read, DNS_UDATA);
    }

    // Register the single F7 completion endpoint. The pipe byte is a wake;
    // the authoritative completion transfer is the bounded worker ring.
    if (daemon.handshake_pool) |pool| {
        try loop.addFd(pool.completionFd(0), .read, HANDSHAKE_PIPE_UDATA);
    }

    // Register signals (automatically blocked from default delivery)
    try loop.addSignal(posix.SIG.TERM);
    try loop.addSignal(posix.SIG.INT);
    try loop.addSignal(posix.SIG.USR1);

    log.info("xmppd-s2s event loop started", .{});

    // Scratch buffer for batching kqueue changes across iterations.
    // Changes accumulated in iteration N are submitted at the top of iteration N+1
    // via submitAndPoll — one syscall both commits changes AND waits for events.
    // Sized for the worst case per iteration: every outbound conn can
    // stage a write arm and a connect deadline, every inbound session a
    // DANE completion (read enable, write arm) plus a few stanza writes,
    // and the accept loop one read arm per session.
    var scratch: [S2S_CHANGE_BUF]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    // Main event loop
    // While a write-arm retry is owed, the next poll must not block: the
    // retry needs the loop to come back with the fresh changelist, and a
    // blocking wait would park it until an unrelated event arrives.
    while (daemon.running) {
        // The flag is set during event processing, so the timeout is derived
        // from it at submit time: a blocking wait here would park the re-arm
        // until an unrelated event arrives.
        const events = loop.submitAndPoll(batch.slice(), pollTimeoutMs(daemon.ipc_write_arm_retry)) catch |err| {
            log.err("event loop poll failed: {}", .{err});
            break;
        };
        batch.reset();

        if (daemon.ipc_write_arm_retry) {
            daemon.ipc_write_arm_retry = false;
            daemon.rearmIpcWrites(&batch);
        }

        for (events) |ev| {
            switch (ev) {
                .signal => |s| {
                    if (s.signo == posix.SIG.TERM or s.signo == posix.SIG.INT) {
                        log.info("received signal {d}, shutting down", .{s.signo});
                        daemon.stop();
                    } else if (s.signo == posix.SIG.USR1) {
                        daemon.dumpResolverCounters();
                    }
                },
                .fd_readable => |e| {
                    if (e.udata == DNS_UDATA) {
                        daemon.handleResolverEvent(&batch);
                    } else if (e.udata == HANDSHAKE_PIPE_UDATA) {
                        handleOutboundHandshakeCompletions(&daemon, &batch);
                    } else if (e.udata == LISTENER_UDATA) {
                        // Accept inbound S2S connections
                        while (true) {
                            const slot = daemon.acceptInbound() catch {
                                daemon.pauseListener(&batch);
                                break;
                            };
                            if (slot == null) break;

                            const session = daemon.getInbound(slot.?) orelse continue;
                            // A lost read arm would leave the session in the
                            // table with no interest and no deadline: close it.
                            batch.addRead(session.fd, INBOUND_UDATA_BASE + slot.?) catch {
                                daemon.closeInbound(&batch, slot.?);
                                break;
                            };
                        }
                    } else if (e.udata == IPC_LISTEN_UDATA) {
                        handleIpcAccept(&daemon, &batch);
                    } else if (e.udata >= IPC_CLIENT_UDATA_BASE and e.udata < LISTENER_UDATA) {
                        const ipc_slot = e.udata - IPC_CLIENT_UDATA_BASE;
                        handleIpcReadable(&daemon, &batch, ipc_slot);
                    } else if (e.udata >= OUTBOUND_UDATA_BASE and e.udata < IPC_CLIENT_UDATA_BASE) {
                        const slot = e.udata - OUTBOUND_UDATA_BASE;
                        handleOutboundReadable(&daemon, &batch, slot);
                    } else if (e.udata >= INBOUND_UDATA_BASE and e.udata < OUTBOUND_UDATA_BASE) {
                        const slot = e.udata - INBOUND_UDATA_BASE;
                        handleInboundReadable(&daemon, &batch, slot);
                    }
                },
                .fd_writable => |e| {
                    if (e.udata >= IPC_CLIENT_UDATA_BASE and e.udata < LISTENER_UDATA) {
                        const ipc_slot = e.udata - IPC_CLIENT_UDATA_BASE;
                        handleIpcWritable(&daemon, &batch, ipc_slot);
                    } else if (e.udata >= OUTBOUND_UDATA_BASE and e.udata < IPC_CLIENT_UDATA_BASE) {
                        const slot = e.udata - OUTBOUND_UDATA_BASE;
                        handleOutboundWritable(&daemon, &batch, slot);
                    } else if (e.udata >= INBOUND_UDATA_BASE and e.udata < OUTBOUND_UDATA_BASE) {
                        const slot = e.udata - INBOUND_UDATA_BASE;
                        handleInboundWritable(&daemon, &batch, slot);
                    }
                },
                .timer => |t| {
                    daemon.handleTimerEvent(&batch, t.ident);
                },
                else => {},
            }
        }
    }

    log.info("xmppd-s2s shutdown complete", .{});
}

fn handleInboundReadable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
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
    const complete = session.continueHandshake() catch {
        log.err("inbound S2S id={d} TLS handshake failed", .{slot});
        daemon.closeInbound(batch, slot);
        return;
    };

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
            batch.addRead(session.fd, INBOUND_UDATA_BASE + slot) catch {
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
                .handshake_want_read => batch.addRead(session.fd, INBOUND_UDATA_BASE + slot) catch {
                    daemon.inbound_kevent_closes += 1;
                    log.warn("inbound S2S id={d}: kevent read arm failed mid-handshake; closing session", .{slot});
                    daemon.closeInbound(batch, slot);
                },
                // One-shot: a writable idle TLS socket is ALWAYS writable;
                // a persistent arm would spin kevent at 100% CPU (S10).
                .handshake_want_write => batch.addWriteOnce(session.fd, INBOUND_UDATA_BASE + slot) catch {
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
fn processInboundEvent(daemon: *S2sDaemon, session: *S2sSession, reader: *XmlReader, event: XmlEvent, batch: *ChangeList) void {
    const session_id = session.id;
    switch (event) {
        .stream_open => |elem| {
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
        },
        .element_start => |elem| {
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
                const action = session.stream.handleStarttls();
                executeAction(daemon, session, action, batch);
            }
            // Handle SASL auth
            else if (std.mem.eql(u8, elem.namespace_uri, xml.ns.sasl) and
                std.mem.eql(u8, elem.local_name, "auth"))
            {
                // Check mechanism attribute
                var mechanism: []const u8 = "";
                for (elem.attributes) |attr| {
                    if (std.mem.eql(u8, attr.local_name, "mechanism")) mechanism = attr.value;
                }
                if (std.mem.eql(u8, mechanism, "EXTERNAL")) {
                    const action = session.stream.handleSaslExternal();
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
            // Handle dialback verify callback: <db:verify from='...' to='...' id='...'>KEY</db:verify>
            else if (std.mem.eql(u8, elem.local_name, "verify") and
                std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
            {
                var from: []const u8 = "";
                var to: []const u8 = "";
                var verify_id: []const u8 = "";
                for (elem.attributes) |attr| {
                    if (std.mem.eql(u8, attr.local_name, "from")) from = attr.value;
                    if (std.mem.eql(u8, attr.local_name, "to")) to = attr.value;
                    if (std.mem.eql(u8, attr.local_name, "id")) verify_id = attr.value;
                }
                session.startDbVerify(from, to, verify_id);
            }
            // Handle inbound dialback result (remote initiates dialback to us)
            else if (std.mem.eql(u8, elem.local_name, "result") and
                std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
            {
                // Check if this is a result with type (response) or without (key submission)
                var result_type: []const u8 = "";
                var db_from: []const u8 = "";
                var db_to: []const u8 = "";
                for (elem.attributes) |attr| {
                    if (std.mem.eql(u8, attr.local_name, "type")) result_type = attr.value;
                    if (std.mem.eql(u8, attr.local_name, "from")) db_from = attr.value;
                    if (std.mem.eql(u8, attr.local_name, "to")) db_to = attr.value;
                }
                if (result_type.len == 0) {
                    // Key submission — start capturing the key text
                    session.startDbResult(db_from, db_to);
                    log.info("inbound dialback key submission from {s}", .{db_from});
                }
            }
        },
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
        },
        .text => |text_content| {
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
                session.db_verify_pending = false;
                if (valid) {
                    log.info("dialback verify: valid key from {s} for stream {s}", .{ from, verify_id });
                } else {
                    log.warn("dialback verify: invalid key from {s} for stream {s}", .{ from, verify_id });
                }
            }
        },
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
        _ = inbound_stanza_drops.fetchAdd(1, .monotonic);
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
        _ = inbound_stanza_drops.fetchAdd(1, .monotonic);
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
        _ = inbound_stanza_drops.fetchAdd(1, .monotonic);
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

/// Initiate a dialback verification callback: open an outbound connection to
/// the origin domain and send db:verify with the received key.
fn initiateDialbackCallback(daemon: *S2sDaemon, batch: *ChangeList, session: *S2sSession) void {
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

    // Store the dialback state on the inbound session
    session.inbound_dialback.receiveResult(origin, stream_id, key);

    // Get or create an outbound connection to the origin domain. A failed
    // predecessor is torn down through the stanza-answering path first.
    const conn = daemon.getOrCreateOutbound(batch, origin) catch {
        log.warn("dialback callback: failed to create outbound connection to {s}; answering type=invalid", .{origin});
        answerDbResultInvalid(daemon, batch, session, target, origin);
        return;
    };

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
fn sendDbVerifyOnCallback(daemon: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) bool {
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
            batch.addWriteOnce(conn.fd, OUTBOUND_UDATA_BASE + slot) catch {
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
fn answerDbResultInvalid(daemon: *S2sDaemon, batch: *ChangeList, session: *S2sSession, target: []const u8, origin: []const u8) void {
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

/// Verdict on a pending dialback callback. The peer's valid/invalid, or a
/// dialback error (XEP-0220 2.5): a Step-3 error verdict maps to
/// remote-server-not-found and our own failure to complete verification
/// maps to remote-server-timeout.
const DbVerdict = enum { valid, invalid, error_not_found, error_timeout };

/// flushOutboundStanzas can close its conn on a write or re-arm failure.
/// Callers must treat .closed as terminal for that dispatch.
const FlushOutboundResult = enum { alive, closed };

/// Handle a db:verify verdict that matched a pending callback entry.
/// Answers db:result on the original inbound session, addressed to the
/// verified origin, and only while the slot still holds the session that
/// submitted the key (generation check) (S2).
fn handleDbVerifyResponse(daemon: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, idx: usize, verdict: DbVerdict) void {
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
        log.info("dialback callback: {s} verified, inbound session {d} authenticated", .{ origin, inbound_slot });
    } else {
        session.inbound_dialback.setInvalid();
        log.warn("dialback callback: {s} rejected ({s}) for inbound session {d}", .{ origin, @tagName(verdict), inbound_slot });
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
fn failInboundQueueWrite(daemon: *S2sDaemon, session: *S2sSession, batch: ?*ChangeList, op: []const u8) void {
    log.warn("inbound S2S id={d}: {s} cannot enter the outbox; closing", .{ session.id, op });
    if (batch) |b| daemon.closeInbound(b, session.id);
}

/// Execute an S2sStreamAction by building and queuing the appropriate XML response.
fn executeAction(daemon: *S2sDaemon, session: *S2sSession, action: S2sStreamAction, batch: ?*ChangeList) void {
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
        .send_sasl_success => {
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
            log.info("inbound S2S authenticated: remote={s}", .{session.getRemoteDomain()});
        },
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
fn sendStreamError(session: *S2sSession, err: StreamError) void {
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
fn armInboundWriteRetry(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, session: *S2sSession, op: []const u8) bool {
    if (session.write_retry == .read) return true;
    if (session.read_retry == .write) return true;
    batch.addWriteOnce(session.fd, INBOUND_UDATA_BASE + slot) catch {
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
    batch.addWriteOnce(session.fd, INBOUND_UDATA_BASE + slot) catch {
        log.warn("inbound S2S id={d}: read retry arm failed; closing session", .{slot});
        daemon.closeInbound(batch, slot);
        return false;
    };
    batch.disableRead(session.fd, INBOUND_UDATA_BASE + slot) catch {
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
            batch.addRead(session.fd, INBOUND_UDATA_BASE + slot) catch {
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

fn handleInboundWritable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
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
            batch.enableRead(session.fd, INBOUND_UDATA_BASE + slot) catch {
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
// Outbound connection event handlers
// ============================================================================

/// Arm the direction that can advance the outbound byte cursor. A TLS
/// retry blocked on read progress is the exception: read dispatch resumes
/// it explicitly, so writable interest would only spin.
fn armOutboundWriteRetry(daemon: *S2sDaemon, batch: *ChangeList, slot: usize, conn: *OutboundConnection, op: []const u8) bool {
    if (conn.write_retry == .read) return true;
    batch.addWriteOnce(conn.fd, OUTBOUND_UDATA_BASE + slot) catch {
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
fn handleOutboundWritable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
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
                daemon.abortConnectAttempt(batch, conn);
                daemon.connectNextTarget(batch, conn);
                return;
            }

            daemon.clearConnectDeadline(batch, conn);
            log.info("outbound TCP connected to {s}:{d}", .{ conn.targetHost(), conn.target_port });
            conn.tcpConnected();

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
                batch.addRead(conn.fd, OUTBOUND_UDATA_BASE + slot) catch {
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
fn handleOutboundReadable(daemon: *S2sDaemon, batch: *ChangeList, slot: usize) void {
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

        processOutboundEvent(daemon, batch, slot, conn, reader, event.?);

        // Connection may have been closed
        if (daemon.outbound[slot] == null) return;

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
fn processOutboundEvent(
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
        .element_start => |elem| {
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
            // <starttls> features
            if (std.mem.eql(u8, elem.namespace_uri, xml.ns.tls)) {
                if (std.mem.eql(u8, elem.local_name, "proceed")) {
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
                // A SASL outcome is only meaningful after TLS and our
                // <auth/>; accepting one earlier marks a cleartext conn
                // established and lets keys and stanzas out unprotected.
                if (!conn.canAcceptSaslOutcome()) {
                    log.warn("outbound {s}: unsolicited SASL success (state={s}, tls={any}); failing the stream", .{ conn.remote_domain, @tagName(conn.state), conn.tls_conn != null });
                    conn.fail("unsolicited-sasl-success");
                    daemon.closeOutbound(batch, slot);
                    return;
                }
                log.info("outbound SASL success from {s}", .{conn.remote_domain});
                conn.handleAuthSuccess();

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
            } else if (std.mem.eql(u8, elem.local_name, "failure") and
                std.mem.eql(u8, elem.namespace_uri, xml.ns.sasl))
            {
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
            // Handle dialback result response: <db:result type='valid'/>
            else if (std.mem.eql(u8, elem.local_name, "result") and
                std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
            {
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
                    if (std.mem.eql(u8, result_type, "valid")) {
                        log.info("outbound dialback verified by {s}", .{conn.remote_domain});
                        conn.handleAuthSuccess();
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
                return;
            }
            // Handle db:verify response (dialback callback path)
            else if (std.mem.eql(u8, elem.local_name, "verify") and
                std.mem.eql(u8, elem.namespace_uri, xml.ns.dialback))
            {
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
        },
        .element_end => |name| {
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
            // End of <stream:features> — decide what to do
            if (std.mem.eql(u8, name, "features") or std.mem.eql(u8, name, "stream:features")) {
                // Post-auth features: connection is established, flush queued stanzas
                if (conn.state == .established) {
                    log.info("outbound S2S to {s} fully established", .{conn.remote_domain});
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
                    .send_starttls => {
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
                    },
                    .send_sasl_external => {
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
                    },
                    .begin_dialback => {
                        // The dialback key is authentication material: it
                        // never travels before TLS, whatever the FSM says.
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
                    },
                    .none => {},
                }
            }
        },
        .stream_close => {
            log.info("outbound stream closed by {s}", .{conn.remote_domain});
            daemon.closeOutbound(batch, slot);
        },
        .xml_declaration => {},
        .text => {},
    }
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
        } else {
            // Published but unusable RRset: PKIX against the system store,
            // with the module's identifiers so a subject CN never matches.
            tls.conn.applyPkixFallback(state) catch {
                log.err("outbound {s}: cannot apply the PKIX fallback", .{conn.remote_domain});
                conn.fail("dane-arm-failed");
                daemon.closeOutbound(batch, slot);
                return;
            };
            // The identifiers now live on the SSL; nothing asserts DANE for
            // this peer, so the state is dropped and the post-handshake
            // record reads as no-records (dialback decides).
            conn.dropDaneState();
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
const OutboundDaneArm = enum {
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
fn armOutboundDane(daemon: *S2sDaemon, conn: *OutboundConnection) OutboundDaneArm {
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
fn handleOutboundHandshakeCompletions(daemon: *S2sDaemon, batch: *ChangeList) void {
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
                .handshake_want_read => batch.addRead(conn.fd, OUTBOUND_UDATA_BASE + slot) catch {
                    daemon.outbound_kevent_closes += 1;
                    log.warn("outbound {s}: kevent read arm failed mid-handshake; failing the attempt", .{conn.remote_domain});
                    daemon.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
                },
                // One-shot: same persistent-write spin trap as the inbound
                // hold (S10).
                .handshake_want_write => batch.addWriteOnce(conn.fd, OUTBOUND_UDATA_BASE + slot) catch {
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
    batch.addRead(conn.fd, OUTBOUND_UDATA_BASE + slot) catch {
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
    if (conn.dane_state == null or conn.dane_prepared != .dane) return false;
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

/// Convert transport TLSA records into `ssl.DaneRecord`. Both carry the raw
/// wire fields, so this is a field copy; out-of-range values stay, and the
/// module drops them in `RecordSet.init` through `Record.isUsable`.
fn convertTlsaRecords(alloc: std.mem.Allocator, tlsa_records: []const dns.TlsaRecord) ![]ssl.DaneRecord {
    const records = try alloc.alloc(ssl.DaneRecord, tlsa_records.len);
    for (tlsa_records, 0..) |rec, i| {
        records[i] = .{
            .usage = rec.usage,
            .selector = rec.selector,
            .matching_type = rec.matching_type,
            .data = rec.association_data,
        };
    }
    return records;
}

/// Kick the async DANE lookup for an inbound S2S session after the
/// post-TLS stream open revealed the remote domain (X2b). The SRV + TLSA
/// chain is _xmpps-server then _xmpp-server,
/// the top target by (priority, weight), then _port._tcp.target TLSA, with
/// the bare-domain fallback on 5269. Returns true while the lookup is in
/// flight: the caller defers the auth features until it lands, since the
/// EXTERNAL advertisement depends on the result.
fn performInboundDane(daemon: *S2sDaemon, batch: *ChangeList, session: *S2sSession, remote_domain: []const u8) bool {
    // The candidate promotes into the session's authenticated set only if
    // the SASL EXTERNAL exchange succeeds (S2).
    session.setDaneCandidate(remote_domain);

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
    // finishInboundDane; only an in-flight lookup holds the read.
    // Inbound read interest is level-triggered: left armed while the
    // lookup pends, any peer byte spins the loop until the chain lands.
    if (session.dane_lookup_pending) {
        batch.disableRead(session.fd, INBOUND_UDATA_BASE + session.id) catch {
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
fn onQueryDone(ctx: ?*anyopaque, session_key: usize, status: dns_async.Status, res: ?dns_async.RecordResult) void {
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
fn applyInboundDaneResult(self: *S2sDaemon, session: *S2sSession, status: dns_async.Status, res: ?dns_async.RecordResult) void {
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
            // The resolver's own rule (lib/dns/async.zig): parsed records
            // are .present; an answer whose TLSA records all failed to
            // parse or append is .lookup_failed (a temporary failure,
            // never proof of absence); no TLSA records at all is .absent.
            var saw = false;
            for (res.?.rrs) |rr| {
                if (rr.rtype != @intFromEnum(dns_async.RType.tlsa)) continue;
                saw = true;
                const rec = dns.parseTlsaRdata(rr.rdata, self.allocator) catch continue;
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
    // Re-arm the read interest performInboundDane held for the wait.
    batch.enableRead(session.fd, INBOUND_UDATA_BASE + slot) catch {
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
        _ = inbound_dane_lookup_failures.fetchAdd(1, .monotonic);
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
// IPC event handlers
// ============================================================================

/// Accept a new IPC connection from xmppd-core.
fn handleIpcAccept(daemon: *S2sDaemon, batch: *ChangeList) void {
    const slot = daemon.ipc.accept() catch return;
    if (slot == null) return;

    const client = daemon.ipc.getClient(slot.?) orelse return;
    batch.addRead(client.fd, IPC_CLIENT_UDATA_BASE + slot.?) catch {};
    log.info("core connected via IPC slot={d}", .{slot.?});
}

/// Close an IPC client lane with full hygiene: purges its staged kevent
/// entries first (T277). A same-iteration accept may reuse the fd number,
/// and still-staged add/remove entries would attach to the new socket.
fn closeIpcClientLane(daemon: *S2sDaemon, batch: *ChangeList, ipc_slot: usize) void {
    const client = daemon.ipc.getClient(ipc_slot) orelse return;
    batch.purgeFd(client.fd);
    if (daemon.ipc_slot_workers[ipc_slot]) |worker_id| {
        if (daemon.worker_ipc_slots[worker_id] == ipc_slot) daemon.worker_ipc_slots[worker_id] = null;
        daemon.ipc_slot_workers[ipc_slot] = null;
    }
    daemon.ipc.closeClient(ipc_slot);
    // A closed lane frees a descriptor: a listener paused on exhaustion can
    // take connections again.
    daemon.resumeListener(batch);
}

/// Handle readable data on an IPC client connection.
fn handleIpcReadable(daemon: *S2sDaemon, batch: *ChangeList, ipc_slot: usize) void {
    const client = daemon.ipc.getClient(ipc_slot) orelse return;

    const rr = client.recv() catch {
        closeIpcClientLane(daemon, batch, ipc_slot);
        return;
    };
    if (rr == .eof) {
        // EOF — core disconnected
        log.info("core disconnected from IPC slot={d}", .{ipc_slot});
        closeIpcClientLane(daemon, batch, ipc_slot);
        return;
    }

    // Process all complete messages in the buffer
    while (true) {
        const msg = client.nextMessage() catch {
            log.err("IPC decode error on slot={d}", .{ipc_slot});
            closeIpcClientLane(daemon, batch, ipc_slot);
            return;
        };
        if (msg == null) break;
        daemon.handleCoreMessage(batch, ipc_slot, msg.?);
    }

    // If there's IPC response data to send, request write notification
    if (client.hasPendingSend()) {
        batch.addWriteOnce(client.fd, IPC_CLIENT_UDATA_BASE + ipc_slot) catch {};
    }
}

/// Handle writable IPC client connection (flush pending send data).
fn handleIpcWritable(daemon: *S2sDaemon, batch: *ChangeList, ipc_slot: usize) void {
    const client = daemon.ipc.getClient(ipc_slot) orelse return;

    _ = client.flush() catch {
        closeIpcClientLane(daemon, batch, ipc_slot);
        return;
    };

    if (client.hasPendingSend()) {
        batch.addWriteOnce(client.fd, IPC_CLIENT_UDATA_BASE + ipc_slot) catch {};
    }
}

/// Loads the s2s configuration through the shared loader (ADR-9): the
/// inherited --conf-fd blob is prescanned alongside --config, so a
/// supervised child gets file < forwarded < CLI and a manual run gets
/// default < file < CLI.
fn loadS2sConfig(gpa: std.mem.Allocator, argv: []const []const u8, diag: *conf.Diag) conf.Error!schema.S2sLoader {
    return schema.S2sLoader.load(gpa, .{
        .conf_fd = schema.confFdArg(argv),
        .path = schema.configPathArg(argv),
        .args = argv,
    }, diag);
}

/// --help is generated from the schema: every s2s_cli spelling plus
/// the shared file keys and their defaults. A fresh loader is used so
/// the defaults shown come from the schema initializers, not the
/// resolved values of this run.
fn printUsage(allocator: std.mem.Allocator) std.Io.Writer.Error!void {
    var gen = schema.S2sLoader.init(allocator);
    defer gen.deinit();
    var buf: [4096]u8 = undefined;
    var stdout = std.fs.File.stdout().writer(&buf);
    try stdout.interface.writeAll("Usage: xmppd-s2s [OPTIONS]\n\n");
    try gen.writeHelp(&stdout.interface);
    try stdout.interface.flush();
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

test "extractDomain: user@domain" {
    try std.testing.expectEqualStrings("b.example", extractDomain("alice@b.example"));
}

test "extractDomain: user@domain/resource" {
    try std.testing.expectEqualStrings("b.example", extractDomain("alice@b.example/res"));
}

test "extractDomain: bare domain" {
    try std.testing.expectEqualStrings("b.example", extractDomain("b.example"));
}

test "extractDomain: bare domain with resource" {
    try std.testing.expectEqualStrings("b.example", extractDomain("b.example/res"));
}

test "S2sDaemon: init and deinit" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();

    try std.testing.expectEqual(@as(usize, 0), daemon.pool.count());
    try std.testing.expectEqual(@as(usize, 0), daemon.inboundCount());
    try std.testing.expect(daemon.running);
}

test "S2sDaemon: resolver counters reach the SIGUSR1 dump format" {
    // Goal: the s2s dump includes every counter from its owned resolver.
    // Method: seed distinct values and format the same CounterDump used by
    // the production SIGUSR1 handler.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();
    daemon.resolver.stale_serves = 1;
    daemon.resolver.evict_scans = 2;
    daemon.resolver.too_many_jobs = 3;
    daemon.resolver.malformed_replies = 4;
    daemon.resolver.unmatched_replies = 5;
    daemon.resolver.stale_icmp = 6;
    daemon.resolver.kevent_errors = 7;
    daemon.resolver.udp_errors = 8;

    var buf: [512]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buf);
    try writer.print("{f}", .{daemon.resolverCounterDump()});
    try std.testing.expectEqualStrings(
        "s2s dns counters: stale_serves=1 evict_scans=2 too_many_jobs=3 " ++
            "malformed_replies=4 unmatched_replies=5 stale_icmp=6 " ++
            "kevent_errors=7 udp_errors=8",
        writer.buffered(),
    );
}

test "S2sDaemon: listen on high port" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();

    try daemon.listen("127.0.0.1", 0);
    try std.testing.expect(daemon.listener_fd >= 0);
}

test "S2sDaemon: accept inbound" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();

    try daemon.listen("127.0.0.1", 0);

    // Get the bound port
    var addr: std.c.sockaddr.in = undefined;
    var addr_len: posix.socklen_t = @sizeOf(std.c.sockaddr.in);
    _ = std.c.getsockname(daemon.listener_fd, @ptrCast(&addr), &addr_len);

    // Connect a client
    const client_fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    defer posix.close(client_fd);

    var connect_addr = std.c.sockaddr.in{
        .port = addr.port,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    posix.connect(client_fd, @ptrCast(&connect_addr), @sizeOf(std.c.sockaddr.in)) catch |err| {
        if (err != error.WouldBlock) return err;
    };

    std.Thread.sleep(10 * std.time.ns_per_ms);

    const slot = try daemon.acceptInbound();
    try std.testing.expect(slot != null);
    try std.testing.expectEqual(@as(usize, 1), daemon.inboundCount());

    const session = daemon.getInbound(slot.?);
    try std.testing.expect(session != null);
    try std.testing.expect(session.?.fd >= 0);
}

test "S2sDaemon: closeInbound" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();

    try daemon.listen("127.0.0.1", 0);

    var addr: std.c.sockaddr.in = undefined;
    var addr_len: posix.socklen_t = @sizeOf(std.c.sockaddr.in);
    _ = std.c.getsockname(daemon.listener_fd, @ptrCast(&addr), &addr_len);

    const client_fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    defer posix.close(client_fd);

    var connect_addr = std.c.sockaddr.in{
        .port = addr.port,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    posix.connect(client_fd, @ptrCast(&connect_addr), @sizeOf(std.c.sockaddr.in)) catch |err| {
        if (err != error.WouldBlock) return err;
    };

    std.Thread.sleep(10 * std.time.ns_per_ms);

    const slot = (try daemon.acceptInbound()) orelse return error.NoSlot;
    try std.testing.expectEqual(@as(usize, 1), daemon.inboundCount());

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.closeInbound(&cl, slot);
    try std.testing.expectEqual(@as(usize, 0), daemon.inboundCount());
}

/// Test allocator that poisons freed chunks, so a write-after-free is
/// visible by reading through the old pointer (S2, reject path).
const PoisonOnFreeAllocator = struct {
    inner: std.mem.Allocator,
    /// Freed chunks quarantined instead of handed back to the backing
    /// allocator: the poison fill stays checkable while this allocator
    /// still owns the bytes. Reading a chunk after the real free is
    /// undefined, so tests check through here.
    quarantine: [MAX_QUARANTINE]Quarantined = undefined,
    quarantine_len: usize = 0,
    /// Free-time snapshot of the frees seen so far: the first bytes of the
    /// biggest chunk exactly as freeFn received them, copied before the
    /// poison fill.
    biggest_freed_len: usize = 0,
    freed_prefix: [8]u8 = [_]u8{0} ** 8,
    poisoned_bytes: usize = 0,

    const MAX_QUARANTINE = 64;
    const Quarantined = struct {
        ptr: [*]u8,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    };

    fn allocator(self: *PoisonOnFreeAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = allocFn,
            .resize = resizeFn,
            .remap = remapFn,
            .free = freeFn,
        } };
    }
    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *PoisonOnFreeAllocator = @ptrCast(@alignCast(ctx));
        return self.inner.rawAlloc(len, alignment, ret_addr);
    }
    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *PoisonOnFreeAllocator = @ptrCast(@alignCast(ctx));
        return self.inner.rawResize(memory, alignment, new_len, ret_addr);
    }
    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *PoisonOnFreeAllocator = @ptrCast(@alignCast(ctx));
        return self.inner.rawRemap(memory, alignment, new_len, ret_addr);
    }
    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *PoisonOnFreeAllocator = @ptrCast(@alignCast(ctx));
        if (memory.len >= self.biggest_freed_len) {
            self.biggest_freed_len = memory.len;
            const n = @min(memory.len, self.freed_prefix.len);
            @memcpy(self.freed_prefix[0..n], memory[0..n]);
        }
        @memset(memory, 0xA5);
        self.poisoned_bytes += memory.len;
        if (self.quarantine_len == self.quarantine.len) {
            self.inner.rawFree(memory, alignment, ret_addr);
            return;
        }
        self.quarantine[self.quarantine_len] = .{
            .ptr = memory.ptr,
            .len = memory.len,
            .alignment = alignment,
            .ret_addr = ret_addr,
        };
        self.quarantine_len += 1;
    }

    /// Check every quarantined chunk is still poison-filled: a write
    /// through a stale pointer after its free would show here.
    fn checkQuarantine(self: *PoisonOnFreeAllocator) !void {
        for (self.quarantine[0..self.quarantine_len]) |q| {
            if (!std.mem.allEqual(u8, q.ptr[0..q.len], 0xA5)) return error.FreedMemoryWasWritten;
        }
    }

    /// Return every quarantined chunk to the backing allocator.
    fn releaseQuarantine(self: *PoisonOnFreeAllocator) void {
        for (self.quarantine[0..self.quarantine_len]) |q| {
            self.inner.rawFree(q.ptr[0..q.len], q.alignment, q.ret_addr);
        }
        self.quarantine_len = 0;
    }
};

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

test "S2sDaemon: flushOutboundStanzas frees from/to/xml as stanzas enter the outbox" {
    // std.testing.allocator reports any leak at teardown: flushed stanzas
    // must free from_jid/to_jid once their bytes and provenance move into
    // the bounded outbox.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();

    const conn = link.conn;
    conn.handleAuthSuccess(); // mark established without the protocol dance

    const pad = try alloc.alloc(u8, 9000);
    defer alloc.free(pad);
    @memset(pad, 'x');
    const big = try std.fmt.allocPrint(alloc, "<message from='a@us.example' to='b@them.example'><body>{s}</body></message>", .{pad});
    defer alloc.free(big);

    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>small</body></message>");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", big);
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", big);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    _ = daemon.flushOutboundStanzas(&cl, conn);
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
}

test "S2sDaemon: outbox bytes resume on the writable edge of an idle link" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();

    const conn = link.conn;
    conn.handleAuthSuccess();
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
    try std.testing.expectEqual(@as(@TypeOf(ev.udata), OUTBOUND_UDATA_BASE), ev.udata);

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

test "S2sDaemon: an oversize stanza is delivery-failed instead of wedging the queue (T275)" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();

    const conn = link.conn;
    conn.handleAuthSuccess();

    // A stanza beyond the IPC payload cap, queued ahead of a deliverable
    // one: it must fail delivery and let the follower out.
    const huge_pad = try alloc.alloc(u8, 70000);
    defer alloc.free(huge_pad);
    @memset(huge_pad, 'y');
    const huge = try std.fmt.allocPrint(alloc, "<message to='b@them.example'><body>{s}</body></message>", .{huge_pad});
    defer alloc.free(huge);

    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", huge);
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message to='b@them.example'><body>after</body></message>");

    // A connected core client makes the delivery-failure notice observable.
    makeBufferOnlyClient(&daemon, alloc);
    const client = &daemon.ipc.clients[0];

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    _ = daemon.flushOutboundStanzas(&cl, conn);

    // The queue drains: oversize failed to the sender, the follower went out.
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
    var rbuf: [4096]u8 = undefined;
    const got = rbuf[0..drainTlsPeer(&link.peer, &rbuf)];
    try std.testing.expect(std.mem.indexOf(u8, got, "after") != null);

    // The bounce reached the core client as a delivery-failed notice.
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("stanza-too-large", notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("a@us.example", notice.s2s_delivery_failed.from_jid);
    try std.testing.expectEqualStrings("b@them.example", notice.s2s_delivery_failed.to_jid);
}

test "S2sDaemon: an initiation failure answers every queued stanza" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // A domain longer than the SRV query-name buffer fails resolution
    // before any socket or network activity: a deterministic initiation
    // failure.
    const domain = try alloc.alloc(u8, 300);
    defer alloc.free(domain);
    @memset(domain, 'd');
    const to = try std.fmt.allocPrint(alloc, "b@{s}.example", .{domain});
    defer alloc.free(to);

    // A connected core client makes the delivery-failure notice observable.
    makeBufferOnlyClient(&daemon, alloc);
    const client = &daemon.ipc.clients[0];

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.handleDelivery(&cl, 0, "a@us.example", to, "<message to='b@them.example'><body>x</body></message>");

    // The queued stanza is failed back to its sender instead of vanishing
    // with the connection.
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("remote-server-not-found", notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("a@us.example", notice.s2s_delivery_failed.from_jid);
    try std.testing.expectEqualStrings(to, notice.s2s_delivery_failed.to_jid);

    // The failed conn leaves the pool so the next delivery starts fresh.
    try std.testing.expect(daemon.pool.connections.get(domain) == null);
    try std.testing.expectEqual(@as(usize, 0), daemon.pool.count());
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
fn makeVerifyRig(alloc: std.mem.Allocator, daemon: *S2sDaemon, origin: []const u8) !struct {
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

/// The failed initiation answered exactly one db:result verdict on the
/// submitting peer (type='invalid' or type='error' carrying `verdict_cond`),
/// nothing on any other session, and the delivery-failed notice carries
/// the failure reason.
fn expectInitiationFailure(daemon: *S2sDaemon, rig: anytype, expected_to: ?[]const u8, reason: []const u8, verdict_cond: []const u8) !void {
    if (daemon.getInbound(1)) |s| _ = try s.flushWrite();
    var rbuf: [1024]u8 = undefined;
    const resp = rbuf[0..drainPeer(rig.submitter_peer, &rbuf)];
    const answers = std.mem.count(u8, resp, "type='invalid'") + std.mem.count(u8, resp, "type='error'");
    try std.testing.expectEqual(@as(usize, 1), answers);
    try std.testing.expect(std.mem.indexOf(u8, resp, verdict_cond) != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "from='us.example'") != null);
    if (expected_to) |to| {
        try std.testing.expect(std.mem.indexOf(u8, resp, to) != null);
    }

    var other: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(rig.other_peer, &other));

    const client = &daemon.ipc.clients[0];
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings(reason, notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("a@us.example", notice.s2s_delivery_failed.from_jid);
    try std.testing.expectEqualStrings("b@them.example", notice.s2s_delivery_failed.to_jid);
}

/// A connected core client makes the delivery-failure notice observable.
fn makeBufferOnlyClient(daemon: *S2sDaemon, alloc: std.mem.Allocator) void {
    const client = &daemon.ipc.clients[0];
    client.* = .{};
    client.fd = -1; // buffer-only; never flushed
    client.alloc = alloc;
    client.active = true;
    daemon.ipc_slot_workers[0] = 0;
    daemon.worker_ipc_slots[0] = 0;
}

fn makeBufferOnlyClientAt(daemon: *S2sDaemon, alloc: std.mem.Allocator, slot: usize) void {
    const client = &daemon.ipc.clients[slot];
    client.* = .{};
    client.fd = -1;
    client.alloc = alloc;
    client.active = true;
}

/// Exactly one delivery-failed frame is queued, with the expected routing
/// provenance. `consumed == bytes.len` catches both a missing suffix notice
/// and a duplicate notice for a stanza already written.
fn expectSingleDeliveryFailed(bytes: []const u8, reason: []const u8, from: []const u8, to: []const u8) !void {
    const frame = (try protocol.parseFrame(bytes)) orelse return error.NoDeliveryFailedNotice;
    try std.testing.expectEqual(bytes.len, frame.consumed);
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings(reason, notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings(from, notice.s2s_delivery_failed.from_jid);
    try std.testing.expectEqualStrings(to, notice.s2s_delivery_failed.to_jid);
}

/// Exactly the expected delivery-failed frames are queued, in order. The
/// final cursor catches both missing notices and duplicates for stanzas
/// whose ownership already left the pending queue.
fn expectDeliveryFailedSequence(bytes: []const u8, reason: []const u8, expected_froms: []const []const u8, to: []const u8) !void {
    var pos: usize = 0;
    for (expected_froms) |from| {
        const frame = (try protocol.parseFrame(bytes[pos..])) orelse return error.NoDeliveryFailedNotice;
        const notice = try protocol.decode(frame.payload);
        try std.testing.expectEqualStrings(reason, notice.s2s_delivery_failed.error_type);
        try std.testing.expectEqualStrings(from, notice.s2s_delivery_failed.from_jid);
        try std.testing.expectEqualStrings(to, notice.s2s_delivery_failed.to_jid);
        pos += frame.consumed;
    }
    try std.testing.expectEqual(bytes.len, pos);
}

test "S2sDaemon: worker hello maps a lane and replacement displaces the old lane" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClientAt(&daemon, alloc, 0);
    makeBufferOnlyClientAt(&daemon, alloc, 1);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.handleCoreMessage(&cl, 0, .{ .s2s_worker_hello = .{ .worker_id = 2 } });
    try std.testing.expectEqual(@as(?u16, 2), daemon.ipc_slot_workers[0]);
    try std.testing.expectEqual(@as(?usize, 0), daemon.worker_ipc_slots[2]);

    daemon.handleCoreMessage(&cl, 1, .{ .s2s_worker_hello = .{ .worker_id = 2 } });
    try std.testing.expect(!daemon.ipc.clients[0].active);
    try std.testing.expectEqual(@as(?u16, null), daemon.ipc_slot_workers[0]);
    try std.testing.expectEqual(@as(?u16, 2), daemon.ipc_slot_workers[1]);
    try std.testing.expectEqual(@as(?usize, 1), daemon.worker_ipc_slots[2]);

    closeIpcClientLane(&daemon, &cl, 1);
    try std.testing.expectEqual(@as(?usize, null), daemon.worker_ipc_slots[2]);
}

test "S2sDaemon: delivery-failed goes only to the originating worker lane" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClientAt(&daemon, alloc, 0);
    makeBufferOnlyClientAt(&daemon, alloc, 1);
    daemon.ipc_slot_workers[0] = 0;
    daemon.worker_ipc_slots[0] = 0;
    daemon.ipc_slot_workers[1] = 1;
    daemon.worker_ipc_slots[1] = 1;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.sendDeliveryFailed(&cl, 1, "a@us.example", "b@them.example", "remote-server-timeout");

    try std.testing.expectEqual(@as(usize, 0), daemon.ipc.clients[0].unsentBytes().len);
    const frame = (try protocol.parseFrame(daemon.ipc.clients[1].unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("remote-server-timeout", notice.s2s_delivery_failed.error_type);

    const before = delivery_failure_notice_losses.load(.monotonic);
    daemon.sendDeliveryFailed(&cl, 3, "a@us.example", "b@them.example", "remote-server-timeout");
    try std.testing.expectEqual(before + 1, delivery_failure_notice_losses.load(.monotonic));
}

test "S2sDaemon: delivery before hello or an invalid hello closes the lane" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClientAt(&daemon, alloc, 0);
    makeBufferOnlyClientAt(&daemon, alloc, 1);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.handleCoreMessage(&cl, 0, .{ .s2s_deliver = .{
        .from_jid = "a@us.example",
        .to_jid = "b@them.example",
        .stanza_xml = "<message/>",
    } });
    try std.testing.expect(!daemon.ipc.clients[0].active);

    daemon.handleCoreMessage(&cl, 1, .{ .s2s_worker_hello = .{ .worker_id = MAX_CORE_WORKERS } });
    try std.testing.expect(!daemon.ipc.clients[1].active);
    try std.testing.expectEqual(@as(?u16, null), daemon.ipc_slot_workers[1]);
}

test "S2sDaemon: outbound teardown answers queued stanzas on their origin lanes" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClientAt(&daemon, alloc, 0);
    makeBufferOnlyClientAt(&daemon, alloc, 1);
    daemon.ipc_slot_workers[0] = 0;
    daemon.worker_ipc_slots[0] = 0;
    daemon.ipc_slot_workers[1] = 1;
    daemon.worker_ipc_slots[1] = 1;

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message><body>zero</body></message>");
    try conn.queueStanza(alloc, 1, "c@us.example", "d@them.example", "<message><body>one</body></message>");
    daemon.outbound[0] = conn;

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.closeOutbound(&cl, 0);

    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
    try std.testing.expect(daemon.outbound[0] == null);
    const frame0 = (try protocol.parseFrame(daemon.ipc.clients[0].unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice0 = try protocol.decode(frame0.payload);
    try std.testing.expectEqualStrings("remote-server-timeout", notice0.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("a@us.example", notice0.s2s_delivery_failed.from_jid);
    const frame1 = (try protocol.parseFrame(daemon.ipc.clients[1].unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice1 = try protocol.decode(frame1.payload);
    try std.testing.expectEqualStrings("remote-server-timeout", notice1.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("c@us.example", notice1.s2s_delivery_failed.from_jid);
}

test "S2sDaemon: writable tail teardown is terminal for writable dispatch" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();
    const conn = link.conn;
    conn.handleAuthSuccess();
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
    try std.testing.expectEqual(INBOUND_UDATA_BASE + 1, hold.udata);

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
    try std.testing.expectEqual(INBOUND_UDATA_BASE + 1, lifted.udata);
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
    try cl.addRead(in1.session.fd, INBOUND_UDATA_BASE + 1);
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
    try std.testing.expectEqual(INBOUND_UDATA_BASE + 1, events[0].udata);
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
    try std.testing.expectEqual(INBOUND_UDATA_BASE + 1, events[0].udata);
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

test "S2sDaemon: a failed conn is answered before a replacement is created" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClient(&daemon, alloc);

    const conn = try daemon.pool.getOrCreate("us.example", "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message/>");
    conn.fail("write-failed");

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const replacement = try daemon.getOrCreateOutbound(&cl, "them.example");
    try std.testing.expect(replacement != conn);
    try std.testing.expect(daemon.pool.connections.get("them.example") == replacement);

    const frame = (try protocol.parseFrame(daemon.ipc.clients[0].unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("write-failed", notice.s2s_delivery_failed.error_type);
    try std.testing.expectEqualStrings("a@us.example", notice.s2s_delivery_failed.from_jid);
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

test "S2sDaemon: a connect failure keeps the queue and arms a retry" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // connect(2) to the broadcast address fails synchronously (EACCES on
    // FreeBSD): the single target is consumed, the list exhausts, and the
    // initiation fails as temporary per ADR-13.
    daemon.deliverResolution(&cl, rig.conn, .resolved, try fabricateResolution(alloc, &.{.{ .addr = "255.255.255.255" }}));

    // Temporary: the conn stays in backoff with its queue and pending
    // verify; nothing is bounced yet.
    try std.testing.expect(daemon.pool.connections.get("them.example") == rig.conn);
    try std.testing.expectEqual(@as(usize, 1), rig.conn.pendingCount());
    try std.testing.expect(rig.conn.hasPendingVerify());
    try std.testing.expect(rig.conn.retry_ident != 0);
    try std.testing.expect(rig.conn.retry_ident < CONNECT_DEADLINE_IDENT_BASE);

    if (daemon.getInbound(1)) |s| _ = try s.flushWrite();
    var rbuf: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(rig.submitter_peer, &rbuf));
    const client = &daemon.ipc.clients[0];
    try std.testing.expect((try protocol.parseFrame(client.unsentBytes())) == null);
}

test "S2sDaemon: a DNS failure answers the pending verify remote-server-not-found" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // A domain longer than the SRV query-name buffer fails resolution
    // before any socket or network activity.
    const domain = try alloc.alloc(u8, 300);
    defer alloc.free(domain);
    @memset(domain, 'd');

    const rig = try makeVerifyRig(alloc, &daemon, domain);
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.initiateOutbound(&cl, rig.conn, domain);

    try expectInitiationFailure(&daemon, rig, null, "remote-server-not-found", "remote-server-not-found");
    try std.testing.expect(daemon.pool.connections.get(domain) == null);
}

test "S2sDaemon: a temporary resolution failure keeps the queue and arms a retry" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // SERVFAIL/timeout/REFUSED reach the conn as .failed: temporary (ADR-13).
    daemon.deliverResolution(&cl, rig.conn, .failed, null);

    // The conn stays pooled in backoff: the queued stanza and the pending
    // verify wait for the retry; nothing is bounced yet.
    try std.testing.expect(daemon.pool.connections.get("them.example") == rig.conn);
    try std.testing.expectEqual(@as(usize, 1), rig.conn.pendingCount());
    try std.testing.expect(rig.conn.hasPendingVerify());
    try std.testing.expect(rig.conn.retry_ident != 0);
    try std.testing.expect(rig.conn.retry_ident < CONNECT_DEADLINE_IDENT_BASE);
    try std.testing.expect(rig.conn.queue_started_ms != 0);

    if (daemon.getInbound(1)) |s| _ = try s.flushWrite();
    var rbuf: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), drainPeer(rig.submitter_peer, &rbuf));
    const client = &daemon.ipc.clients[0];
    try std.testing.expect((try protocol.parseFrame(client.unsentBytes())) == null);
}

test "S2sDaemon: a stanza for a domain in backoff joins the queue" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    try std.testing.expect(rig.conn.retry_ident != 0);

    // A backoff conn only queues: no fresh resolve, no early bounce.
    daemon.handleDelivery(&cl, 0, "a@us.example", "c@them.example", "<presence/>");
    try std.testing.expect(daemon.pool.count() == 1);
    try std.testing.expect(daemon.pool.connections.get("them.example") == rig.conn);
    try std.testing.expectEqual(@as(usize, 2), rig.conn.pendingCount());
    try std.testing.expect(rig.conn.retry_ident != 0);
    try std.testing.expect(rig.conn.dns_key == 0);
    try std.testing.expect(rig.conn.fd < 0);
}

test "S2sDaemon: a retry deadline re-initiates the outbound resolve" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);

    // Bound but never answered: the re-initiated resolve stays in flight.
    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    try std.testing.expect(daemon.pool.connections.get("them.example") == rig.conn);
    const ident = rig.conn.retry_ident;
    try std.testing.expect(ident != 0);

    daemon.handleTimerEvent(&cl, ident);
    try std.testing.expect(rig.conn.retry_ident == 0);
    try std.testing.expect(rig.conn.dns_key != 0);
    try std.testing.expectEqual(@as(usize, 1), rig.conn.pendingCount());
}

test "S2sDaemon: a permanent resolution failure bounces at once" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // NXDOMAIN is proof of absence (ADR-13): the queue dies immediately.
    daemon.deliverResolution(&cl, rig.conn, .nxdomain, null);

    try expectInitiationFailure(&daemon, rig, "to='them.example'", "remote-server-not-found", "remote-server-not-found");
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

var test_now_ms = std.atomic.Value(i64).init(0);

fn testNowMs() i64 {
    return test_now_ms.load(.monotonic);
}

test "S2sDaemon: a queue that outlives its lifetime bounces remote-server-timeout" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // t0: first temporary failure stamps the queue and arms the backoff.
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    try std.testing.expect(rig.conn.retry_ident != 0);

    // t0+119 s: still inside the lifetime; the failure re-arms, capped by
    // the remaining budget.
    test_now_ms.store(1_000_000 + 119_000, .monotonic);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    try std.testing.expect(daemon.pool.connections.get("them.example") == rig.conn);
    try std.testing.expect(rig.conn.retry_ident != 0);

    // t0+121 s: past the lifetime; the queue and the pending verify are
    // answered and the conn leaves the pool.
    test_now_ms.store(1_000_000 + 121_000, .monotonic);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    try expectInitiationFailure(&daemon, rig, "to='them.example'", "remote-server-timeout", "remote-server-timeout");
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

/// The delay staged for a retry ident: the armed EVFILT_TIMER's data
/// carries the one-shot interval in milliseconds.
fn stagedRetryDelayMs(cl: *const ChangeList, ident: usize) ?u32 {
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and
            ev.ident == ident and
            (ev.flags & std.c.EV.ADD) != 0) return @intCast(ev.data);
    }
    return null;
}

test "S2sDaemon: the retry backoff walks 5, 15, 45 s capped by the queue lifetime" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // Each temporary failure re-arms the one-shot at the next backoff
    // step; the schedule clamps at the last entry (ADR-13).
    const expected = [_]u32{ 5_000, 15_000, 45_000, 45_000 };
    for (expected) |delay| {
        cl = ChangeList.init(&scratch);
        daemon.deliverResolution(&cl, rig.conn, .failed, null);
        try std.testing.expect(rig.conn.retry_ident != 0);
        try std.testing.expectEqual(delay, stagedRetryDelayMs(&cl, rig.conn.retry_ident).?);
    }

    // Nearer the lifetime's end than the next step: the arm is capped by
    // the remaining budget (119 s in leaves 1 s, not another 45 s).
    test_now_ms.store(1_000_000 + 119_000, .monotonic);
    cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    try std.testing.expectEqual(@as(u32, 1_000), stagedRetryDelayMs(&cl, rig.conn.retry_ident).?);
}

test "S2sDaemon: a retry deadline past the queue lifetime bounces remote-server-timeout" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);
    makeBufferOnlyClient(&daemon, alloc);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    const ident = rig.conn.retry_ident;
    try std.testing.expect(ident != 0);

    // The one-shot fires after the queue already outlived its lifetime:
    // the stanzas and the pending verify are answered and the conn
    // leaves the pool instead of resolving again.
    test_now_ms.store(1_000_000 + QUEUE_LIFETIME_MS + 1, .monotonic);
    daemon.handleTimerEvent(&cl, ident);
    try expectInitiationFailure(&daemon, rig, "to='them.example'", "remote-server-timeout", "remote-server-timeout");
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: a full pending queue bounces the overflow stanza" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    makeBufferOnlyClient(&daemon, alloc);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var i: usize = 0;
    while (i < OutboundConnection.MAX_PENDING_STANZAS) : (i += 1) {
        try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message/>");
    }

    const before = outbound_queue_overflows.load(.monotonic);
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.handleDelivery(&cl, 0, "a@us.example", "b@them.example", "<message><body>overflow</body></message>");

    // The overflowing stanza is failed back, counted, and the queue is
    // otherwise untouched.
    try std.testing.expectEqual(before + 1, outbound_queue_overflows.load(.monotonic));
    try std.testing.expectEqual(OutboundConnection.MAX_PENDING_STANZAS, conn.pendingCount());
    const client = &daemon.ipc.clients[0];
    const frame = (try protocol.parseFrame(client.unsentBytes())) orelse return error.NoDeliveryFailedNotice;
    const notice = try protocol.decode(frame.payload);
    try std.testing.expectEqualStrings("resource-constraint", notice.s2s_delivery_failed.error_type);
}

test "S2sDaemon: stop" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();

    try std.testing.expect(daemon.running);
    daemon.stop();
    try std.testing.expect(!daemon.running);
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

test "S2sDaemon: IPC lane close purges staged kevent entries before closeClient (T277)" {
    // Repro of the T238-class bug: closeClient on an IPC lane queued the fd
    // at + IPC_CLIENT_UDATA_BASE in a staged changelist; the same iteration
    // could then accept a fresh core connection reusing the fd number and
    // fire these entries on it. The fix (closeIpcClientLane) calls purgeFd
    // first; this test shows the outside-observable behavior: starting
    // points are staged write events, end state is zero remaining entries
    // for the dead fd.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // Listen on a temp socket and connect an IPC client directly.
    const path = "/tmp/xmppd-s2s-ipc-test.sock";
    std.fs.cwd().deleteFile(path) catch {};
    defer std.fs.cwd().deleteFile(path) catch {};
    try daemon.ipc.listen(path);
    defer daemon.ipc.deinit();

    const cli = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    defer posix.close(cli);
    var uaddr: std.c.sockaddr.un = std.mem.zeroes(std.c.sockaddr.un);
    uaddr.family = posix.AF.UNIX;
    @memcpy(uaddr.path[0..path.len], path);
    posix.connect(cli, @ptrCast(&uaddr), @sizeOf(std.c.sockaddr.un)) catch |err| {
        if (err != error.WouldBlock) return err;
    };
    std.Thread.sleep(10 * std.time.ns_per_ms);

    const slot = (try daemon.ipc.accept()) orelse return error.NoClient;
    const client = daemon.ipc.getClient(slot) orelse return error.NoClient;
    const fd = client.fd;

    // Recreate the staged-entries state the T277 report saw: EV_ADD for the
    // IPC fd in the changelist while the lane is about to die.
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.addWriteOnce(fd, IPC_CLIENT_UDATA_BASE + slot);
    // entries.length is implementation-internal; only behavior matters.

    closeIpcClientLane(&daemon, &cl, slot);

    // The accepted client must be closed (no dangling IPC lane)...
    try std.testing.expect(daemon.ipc.getClient(slot) == null);
    // ...and no staged entries must remain pointing at its fd.
    var i: usize = 0;
    while (i < cl.len) : (i += 1) {
        try std.testing.expect(cl.buf[i].ident != @as(usize, @intCast(fd)));
    }
}

// --- Test rig: drive processInboundEvent / processOutboundEvent directly ----

/// Create an inbound session in `slot` over a UNIX socketpair. Returns the
/// session and the peer fd; the test speaks the peer side.
fn makeTestInbound(alloc: std.mem.Allocator, daemon: *S2sDaemon, slot: usize) !struct { session: *S2sSession, peer_fd: posix.fd_t } {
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
fn fillInboundOutboxForTest(alloc: std.mem.Allocator, session: *S2sSession) !void {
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
fn drainPeer(fd: posix.fd_t, buf: []u8) usize {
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

fn testAttr(name: []const u8, value: []const u8) xml.Attribute {
    return .{ .name = name, .value = value, .prefix = "", .local_name = name };
}

/// Feed a db:result key submission through processInboundEvent the way the
/// reader loop would (element_start, text, element_end). Every event can
/// close and free the session, so each one reaches it and its reader
/// through the slot table (B5).
fn submitDbResult(daemon: *S2sDaemon, session: *S2sSession, cl: *ChangeList, from: []const u8, to: []const u8, key: []const u8) void {
    const slot = session.id;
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
fn feedVerifyVerdict(daemon: *S2sDaemon, conn: *OutboundConnection, cl: *ChangeList, reader: *XmlReader, verdict: []const u8, id: []const u8, from: []const u8, to: []const u8) void {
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
fn runTestDaneHandshake(
    daemon: *S2sDaemon,
    cert_dir: std.fs.Dir,
    records: []const ssl.DaneRecord,
) !TestDaneResult {
    return runTestDaneHandshakeNamed(daemon, cert_dir, &.{"us.example"}, records);
}

/// Give a test connection the target X2b would have adopted from a
/// resolution: the TLSA records the test supplied, marked `.present`, so
/// `curTarget().tlsa_status` reads as a peer that published an RRset.
fn adoptTestTarget(conn: *OutboundConnection, records: []const ssl.DaneRecord) !void {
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

/// Connected non-blocking TCP loopback pair (AF_UNIX socketpairs do not
/// enforce SO_SNDBUF on FreeBSD).
fn makeS2sTestTcpPair() ![2]posix.fd_t {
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
    // Small protocol writes must not wait on Nagle: tests read the peer
    // immediately after a write and would race a delayed segment.
    const nodelay_one: c_int = 1;
    posix.setsockopt(client_fd, 6, 1, std.mem.asBytes(&nodelay_one)) catch {};
    posix.setsockopt(server_fd, 6, 1, std.mem.asBytes(&nodelay_one)) catch {};
    return .{ client_fd, server_fd };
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
        posix.close(attempt.fds[1]);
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
        posix.close(attempt.fds[1]);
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

/// Initialize the daemon's TLS contexts for a test link. The cert comes
/// from the openssl CLI. kTLS is off on both ends: two kTLS peers over
/// loopback hit FreeBSD PR 296498.
fn ensureTestTlsContexts(daemon: *S2sDaemon) !void {
    if (daemon.tls_ctx != null and daemon.tls_client_ctx != null) return;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(std.testing.allocator, tmp.dir);
    try initTestTlsContextsFrom(daemon, tmp.dir);
}

/// Build the loopback rig's contexts: a server context from `cert_dir`, the
/// plain client context, and the DANE client context the outbound path uses.
fn initTestTlsContextsFrom(daemon: *S2sDaemon, cert_dir: std.fs.Dir) !void {
    const alloc = std.testing.allocator;
    const base = try cert_dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_path);

    if (daemon.tls_ctx == null) {
        var server_ctx = try SslContext.initServer(cert_path, key_path);
        errdefer server_ctx.deinit();
        server_ctx.disableKtls();
        daemon.tls_ctx = server_ctx;
    }
    if (daemon.tls_client_ctx == null) {
        var client_ctx = try SslContext.initClient();
        errdefer client_ctx.deinit();
        client_ctx.disableKtls();
        daemon.tls_client_ctx = client_ctx;
    }
    if (daemon.tls_client_ctx_dane == null) {
        var dane_ctx = try SslContext.initClientDaneWithCert(null, null);
        errdefer dane_ctx.deinit();
        dane_ctx.disableKtls();
        daemon.tls_client_ctx_dane = dane_ctx;
    }
    if (daemon.tls_client_ctx_ca == null) {
        var ca_ctx = try SslContext.initClientVerified();
        errdefer ca_ctx.deinit();
        ca_ctx.disableKtls();
        daemon.tls_client_ctx_ca = ca_ctx;
    }
    if (daemon.dane_verify_ctx == null) {
        var verify_ctx = try SslContext.initDaneVerifier();
        errdefer verify_ctx.deinit();
        verify_ctx.disableKtls();
        daemon.dane_verify_ctx = verify_ctx;
    }
}

/// A client context for the test peer: it presents `cert_dir`'s certificate,
/// which the inbound side requests (SSL_VERIFY_PEER in initServer).
fn initTestPeerCtx(alloc: std.mem.Allocator, cert_dir: std.fs.Dir) !SslContext {
    const base = try cert_dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_path = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_path);
    var ctx = try SslContext.initClientWithCert(cert_path, key_path);
    ctx.disableKtls();
    return ctx;
}

/// Drive both ends of a non-blocking TLS handshake to completion.
fn completeTestTlsHandshake(client: *SslConn, server: *SslConn) !void {
    var c_done = false;
    var s_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while ((!c_done or !s_done) and std.time.milliTimestamp() < deadline) {
        if (!c_done) c_done = (try client.doHandshake()) == .complete;
        if (!s_done) s_done = (try server.doHandshake()) == .complete;
    }
    if (!c_done or !s_done) return error.TlsHandshakeTimeout;
}

/// Read decrypted bytes the peer has sent. Stops at want_read once
/// OpenSSL has nothing buffered.
fn drainTlsPeer(peer: *SslConn, buf: []u8) usize {
    var total: usize = 0;
    var idle_ms: usize = 0;
    while (total < buf.len) {
        const r = peer.read(buf[total..]) catch return total;
        switch (r) {
            .ok => |n| {
                if (n == 0) return total;
                total += n;
                idle_ms = 0;
            },
            .want_read, .want_write => {
                if (peer.pending() > 0) continue;
                // Give a slow loopback segment a moment before treating the
                // peer as drained; return early once data has arrived and
                // the stream stays idle.
                if (total > 0 and idle_ms >= 20) return total;
                if (idle_ms >= 200) return total;
                std.Thread.sleep(std.time.ns_per_ms);
                idle_ms += 1;
            },
        }
    }
    return total;
}

/// Wait for the kqueue event the daemon's loop would deliver on a conn
/// fd. A peer close lands in the socket buffer asynchronously, so a
/// handler driven right after close() can see WouldBlock where production
/// simply gets the event again; waiting on the fd first makes a single
/// drive deterministic.
fn waitFdEvent(fd: posix.fd_t, filter: i16, timeout_ms: u32) !bool {
    const kq = try posix.kqueue();
    defer posix.close(kq);
    const ch = [1]posix.Kevent{.{
        .ident = @intCast(fd),
        .filter = filter,
        .flags = std.c.EV.ADD,
        .fflags = 0,
        .data = 0,
        .udata = 0,
    }};
    var ev: [1]posix.Kevent = undefined;
    var ts: posix.timespec = .{
        .sec = @intCast(timeout_ms / 1000),
        .nsec = @intCast((timeout_ms % 1000) * std.time.ns_per_ms),
    };
    return (try posix.kevent(kq, &ch, &ev, &ts)) != 0;
}

fn waitFdReadable(fd: posix.fd_t, timeout_ms: u32) !bool {
    return waitFdEvent(fd, std.c.EVFILT.READ, timeout_ms);
}

/// Reset an established conn fd deterministically: accept its peer off
/// the listener, then linger-close the peer so the kernel sends a RST.
/// Nothing is ever written on conn_fd, so its read edge can only be that
/// reset and firing means SO_ERROR already holds ECONNRESET for the
/// consumer to read. A bound-but-not-listening port cannot be used for
/// this: FreeBSD may refuse inside connect(2) without latching SO_ERROR,
/// and requiring connect(2) to return EINPROGRESS is a timing flake.
/// Both waits bound only kernel queueing delay: the accept entry and
/// the RST are produced by the local kernel, never by a network peer.
fn latchPeerReset(listen_fd: posix.fd_t, conn_fd: posix.fd_t) !void {
    // The accept queue holds the peer only after the handshake finished,
    // so this wait also covers a conn still completing its connect.
    if (!try waitFdReadable(listen_fd, 5_000)) return error.PeerAcceptTimeout;
    try lingerCloseAccepted(listen_fd);
    if (!try waitFdReadable(conn_fd, 5_000)) return error.ResetLatchTimeout;
}

/// Accept one pending connection and close it with SO_LINGER zero, so
/// the kernel sends its peer a RST inside close(2).
fn lingerCloseAccepted(listen_fd: posix.fd_t) !void {
    const peer = try posix.accept(listen_fd, null, null, posix.SOCK.CLOEXEC);
    defer posix.close(peer);
    const lg = extern struct { onoff: c_int, linger: c_int }{ .onoff = 1, .linger = 0 };
    try posix.setsockopt(peer, posix.SOL.SOCKET, posix.SO.LINGER, std.mem.asBytes(&lg));
}

/// A TLS-protected outbound link to a test peer. The conn owns its fd;
/// deinit frees the peer SSL object and closes the peer fd.
const TestTlsLink = struct {
    conn: *OutboundConnection,
    peer: SslConn,
    peer_fd: posix.fd_t,

    fn deinit(self: *TestTlsLink) void {
        if (self.peer_fd >= 0) {
            self.peer.shutdown();
            posix.close(self.peer_fd);
            self.peer_fd = -1;
        }
        self.peer.deinit();
    }
};

/// Connect a fresh outbound conn to a loopback TLS peer, complete the
/// handshake, and return the link. The conn stays in its initial state so
/// callers drive the protocol.
fn makeTestTlsLink(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
    try ensureTestTlsContexts(daemon);
    const fds = try makeS2sTestTcpPair();
    errdefer posix.close(fds[0]);
    errdefer posix.close(fds[1]);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, origin);
    var client = try SslConn.initClient(daemon.tls_client_ctx.?, fds[0], "localhost");
    errdefer client.deinit();
    var peer = try SslConn.init(daemon.tls_ctx.?, fds[1]);
    errdefer peer.deinit();
    try completeTestTlsHandshake(&client, &peer);
    conn.fd = fds[0]; // owned by the conn now; pool.deinit closes it
    conn.tls_conn = .{ .conn = client };
    conn.tls_state = .established;
    return .{ .conn = conn, .peer = peer, .peer_fd = fds[1] };
}

/// Loopback TLS link with the outbound fd in the server role. The data path
/// does not care about the role after establishment, and resetting to
/// accept state gives tests a deterministic write-WANT_READ shape.
fn makeTestServerRoleTlsLink(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
    try ensureTestTlsContexts(daemon);
    const fds = try makeS2sTestTcpPair();
    errdefer posix.close(fds[0]);
    errdefer posix.close(fds[1]);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, origin);
    var server = try SslConn.init(daemon.tls_ctx.?, fds[0]);
    errdefer server.deinit();
    var peer = try SslConn.initClient(daemon.tls_client_ctx.?, fds[1], "localhost");
    errdefer peer.deinit();
    try completeTestTlsHandshake(&server, &peer);
    conn.fd = fds[0]; // owned by the conn now; pool.deinit closes it
    conn.tls_conn = .{ .conn = server };
    conn.tls_state = .established;
    return .{ .conn = conn, .peer = peer, .peer_fd = fds[1] };
}

/// Move the small raw TLS flight available on src to dst. Test links are
/// loopback and nonblocking; these flights are far smaller than a send buf.
fn moveRawTlsFlight(src: posix.fd_t, dst: posix.fd_t) !usize {
    if (!try waitFdReadable(src, 1000)) return 0;
    var buf: [16384]u8 = undefined;
    const n = posix.read(src, &buf) catch return error.RawFlightReadFailed;
    var sent: usize = 0;
    while (sent < n) {
        sent += posix.write(dst, buf[sent..n]) catch return error.RawFlightWriteFailed;
    }
    return n;
}

/// Start TLS on an already-connected conn and its test peer, completing
/// the handshake. Returns the peer end.
fn attachTestTls(daemon: *S2sDaemon, conn: *OutboundConnection, peer_fd: posix.fd_t) !SslConn {
    try ensureTestTlsContexts(daemon);
    var client = try SslConn.initClient(daemon.tls_client_ctx.?, conn.fd, "localhost");
    errdefer client.deinit();
    var peer = try SslConn.init(daemon.tls_ctx.?, peer_fd);
    errdefer peer.deinit();
    try completeTestTlsHandshake(&client, &peer);
    conn.tls_conn = .{ .conn = client };
    conn.tls_state = .established;
    return peer;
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

/// An established callback connection over TLS: db:verify is written to
/// the returned peer instead of the network, so no DNS happens.
fn makeTestCallbackConn(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
    var link = try makeTestTlsLink(daemon, origin);
    link.conn.handleAuthSuccess(); // skip the protocol dance
    return link;
}

/// A connected outbound conn with no TLS layer, for the pre-STARTTLS
/// downgrade tests.
fn makeTestCleartextConn(daemon: *S2sDaemon, origin: []const u8) !struct { conn: *OutboundConnection, peer_fd: posix.fd_t } {
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.SocketPairFailed;
    errdefer posix.close(fds[1]);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, origin);
    conn.fd = fds[0]; // owned by the conn now; pool.deinit closes it
    return .{ .conn = conn, .peer_fd = fds[1] };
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
    processOutboundEvent(&daemon, &cl, 0, conn, &reader, .{ .element_end = "features" });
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
    processOutboundEvent(&daemon, &cl, 0, t.conn, &reader, .{ .element_end = "features" });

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

/// A connected, TLS-protected outbound connection, still unauthenticated:
/// the test drives the dialback exchange directly, so no DNS happens. The
/// conn fd is owned by the pool (daemon.deinit closes it).
fn makeTestOutboundConn(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
    return makeTestTlsLink(daemon, origin);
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
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_end = "features" });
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
    processOutboundEvent(&daemon, &cl, 0, ob.conn, &reader, .{ .element_end = "features" });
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
    processOutboundEvent(&daemon, &cl, 0, conn, &reader, .{ .element_end = "features" });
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
    processOutboundEvent(&daemon, &cl, 0, conn, &reader, .{ .element_end = "features" });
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

fn testStreamOpenElem(from: []const u8, to: []const u8, attrs: []xml.Attribute) xml.Element {
    attrs[0] = testAttr("from", from);
    attrs[1] = testAttr("to", to);
    attrs[2] = testAttr("version", "1.0");
    return xml.Element{
        .name = "stream:stream",
        .prefix = "stream",
        .local_name = "stream",
        .namespace_uri = "http://etherx.jabber.org/streams",
        .attributes = attrs,
        .self_closing = false,
    };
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

const TargetSpec = struct {
    addr: []const u8,
    port: u16 = 5269,
    status: dns_async.TlsaStatus = .absent,
    direct_tls: bool = false,
};

/// A fabricated resolver answer with the given targets. Slices and hosts
/// are allocator-owned like a wire answer, so deliverResolution runs the
/// real adoption and connect iteration without live DNS.
fn fabricateResolution(alloc: std.mem.Allocator, specs: []const TargetSpec) !dns_async.Resolution {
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

/// Encode "a.b.c" as a wire-format DNS name into out; returns bytes used.
fn encodeDnsName(out: []u8, dotted: []const u8) usize {
    var pos: usize = 0;
    var start: usize = 0;
    while (start <= dotted.len) {
        var end = start;
        while (end < dotted.len and dotted[end] != '.') : (end += 1) {}
        out[pos] = @intCast(end - start);
        pos += 1;
        @memcpy(out[pos .. pos + end - start], dotted[start..end]);
        pos += end - start;
        if (end >= dotted.len) break;
        start = end + 1;
    }
    out[pos] = 0;
    return pos + 1;
}

/// Build a DNS reply in out: echo the question, set response flags and
/// rcode, append the pre-built answer section ("" for NODATA).
fn nsBuildReply(out: []u8, q: []const u8, rcode: u16, answers: []const u8) usize {
    @memcpy(out[0..2], q[0..2]);
    std.mem.writeInt(u16, out[2..4], 0x8180 | rcode, .big);
    std.mem.writeInt(u16, out[4..6], 1, .big);
    std.mem.writeInt(u16, out[6..8], if (answers.len > 0) 1 else 0, .big);
    std.mem.writeInt(u16, out[8..10], 0, .big);
    std.mem.writeInt(u16, out[10..12], 0, .big);
    const qlen = q.len - 12;
    @memcpy(out[12 .. 12 + qlen], q[12..]);
    @memcpy(out[12 + qlen .. 12 + qlen + answers.len], answers);
    return 12 + qlen + answers.len;
}

/// An SRV answer section for priority 10, weight 1, the given target.
fn nsSrvAnswer(a: []u8, port: u16, target: []const u8) usize {
    a[0] = 0xC0;
    a[1] = 0x0C; // compressed name: the question owner
    std.mem.writeInt(u16, a[2..4], 33, .big);
    std.mem.writeInt(u16, a[4..6], 1, .big);
    std.mem.writeInt(u32, a[6..10], 60, .big);
    std.mem.writeInt(u16, a[12..14], 10, .big); // priority
    std.mem.writeInt(u16, a[14..16], 1, .big); // weight
    std.mem.writeInt(u16, a[16..18], port, .big);
    const nlen = encodeDnsName(a[18..], target);
    std.mem.writeInt(u16, a[10..12], @intCast(6 + nlen), .big);
    return 12 + 6 + nlen;
}

/// An A answer section for one IPv4 address.
fn nsAAnswer(a: []u8, ip: [4]u8) usize {
    a[0] = 0xC0;
    a[1] = 0x0C;
    std.mem.writeInt(u16, a[2..4], 1, .big);
    std.mem.writeInt(u16, a[4..6], 1, .big);
    std.mem.writeInt(u32, a[6..10], 60, .big);
    std.mem.writeInt(u16, a[10..12], 4, .big);
    @memcpy(a[12..16], &ip);
    return 16;
}

/// Serve one DNS reply on the fixture socket: wait up to 500 ms for one
/// query and answer it per the test script; false when nothing arrived.
/// Test-only: the posix.poll wait is fine here but must never be copied
/// onto an event loop.
fn nsServeOnce(fd: posix.fd_t) !bool {
    var pkt: [512]u8 = undefined;
    var pfd = [1]posix.pollfd{.{ .fd = fd, .events = std.c.POLL.IN, .revents = 0 }};
    if (try posix.poll(&pfd, 500) == 0) return false;
    var peer: posix.sockaddr = undefined;
    var plen: posix.socklen_t = @sizeOf(posix.sockaddr);
    const n = posix.recvfrom(fd, &pkt, 0, &peer, &plen) catch return false;
    const q = pkt[0..n];
    if (q.len < 16) return false;
    const qtype = std.mem.readInt(u16, q[q.len - 4 ..][0..2], .big);
    var out: [512]u8 = undefined;
    var an: [128]u8 = undefined;
    var rcode: u16 = 0;
    var answers: []const u8 = "";
    switch (qtype) {
        33 => {
            if (std.mem.indexOf(u8, q, "_xmpps-server") != null) {
                // NODATA: no direct TLS on this domain.
            } else {
                answers = an[0..nsSrvAnswer(&an, 5269, "srv.them.example")];
            }
        },
        1 => answers = an[0..nsAAnswer(&an, .{ 127, 0, 0, 1 })],
        52 => rcode = 2, // TLSA SERVFAIL: lookup_failed, never "no TLSA"
        else => {},
    }
    const rlen = nsBuildReply(&out, q, rcode, answers);
    _ = posix.sendto(fd, out[0..rlen], 0, &peer, plen) catch return false;
    return true;
}

/// A UDP socket bound on loopback: the test's nameserver fixture, or a
/// black hole when no replies are served.
fn nsFixtureSocket() !struct { fd: posix.fd_t, port: u16 } {
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.NONBLOCK, 0);
    errdefer posix.close(fd);
    const any = try std.net.Address.parseIp("127.0.0.1", 0);
    try posix.bind(fd, &any.any, any.getOsSockLen());
    var actual: posix.sockaddr = undefined;
    var alen: posix.socklen_t = @sizeOf(posix.sockaddr);
    try posix.getsockname(fd, &actual, &alen);
    return .{ .fd = fd, .port = std.net.Address.initPosix(@alignCast(&actual)).getPort() };
}

/// A loopback TCP listener that never accepts or answers: a connect to it
/// completes or stays pending but never refuses, so a fabricated target's
/// conn stays armed while the test inspects it. A dead loopback port can
/// refuse synchronously inside connect(2), which frees the conn the test
/// is still holding.
fn silentListener(v6: bool) !struct { fd: posix.fd_t, port: u16 } {
    const addr = try std.net.Address.parseIp(if (v6) "::1" else "127.0.0.1", 0);
    const fd = try posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    errdefer posix.close(fd);
    try posix.bind(fd, &addr.any, addr.getOsSockLen());
    try posix.listen(fd, 16);
    var actual: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var alen: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    try posix.getsockname(fd, @ptrCast(&actual), &alen);
    return .{ .fd = fd, .port = std.net.Address.initPosix(@ptrCast(@alignCast(&actual))).getPort() };
}

test "S2sDaemon: a resolution connects the first TLSA-usable target" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // Target 0's TLSA lookup failed: a temporary failure of that target,
    // skipped outright. Target 1 is an IPv6 address: v6 connects too. The
    // listener keeps the connect in flight; a dead port can refuse inside
    // connect(2) and free the conn under this test's feet.
    const l6 = try silentListener(true);
    defer posix.close(l6.fd);
    const res = try fabricateResolution(alloc, &.{
        .{ .addr = "10.9.9.9", .status = .lookup_failed },
        .{ .addr = "::1", .port = l6.port },
    });
    daemon.deliverResolution(&cl, conn, .resolved, res);

    try std.testing.expectEqual(@as(usize, 1), conn.target_idx);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expect(conn.deadline_ident != 0);
    try std.testing.expectEqual(posix.AF.INET6, conn.target_addr.any.family);
    try std.testing.expectEqualStrings("::1", conn.targetHost());
    const slot = daemon.findOutboundSlot(conn).?;
    try std.testing.expect(daemon.outbound_readers[slot] != null);
}

test "S2sDaemon: a connect deadline advances to the next target" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // Both targets are live listeners: the connects never refuse, so the
    // conn stays armed for the deadline to abort.
    const l1 = try silentListener(false);
    defer posix.close(l1.fd);
    const l2 = try silentListener(false);
    defer posix.close(l2.fd);
    const res = try fabricateResolution(alloc, &.{
        .{ .addr = "127.0.0.1", .port = l1.port },
        .{ .addr = "127.0.0.1", .port = l2.port },
    });
    daemon.deliverResolution(&cl, conn, .resolved, res);
    try std.testing.expectEqual(@as(usize, 0), conn.target_idx);
    const ident0 = conn.deadline_ident;
    try std.testing.expect(conn.fd >= 0 and ident0 != 0);

    daemon.handleConnectDeadline(&cl, ident0);

    // The old fd was purged and closed; the kernel may recycle its number.
    try std.testing.expectEqual(@as(usize, 1), conn.target_idx);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expect(conn.deadline_ident != 0 and conn.deadline_ident != ident0);
    try std.testing.expectEqual(l2.port, conn.target_port);
}

test "S2sDaemon: a synchronous connect error advances to the next target" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);

    // 255.255.255.255 is the broadcast address: connect(2) fails it
    // synchronously (EACCES without SO_BROADCAST). The failure belongs
    // to that target, so the live listener behind it is tried and the
    // conn ends up armed on it.
    const live = try silentListener(false);
    defer posix.close(live.fd);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{
        .{ .addr = "255.255.255.255" },
        .{ .addr = "127.0.0.1", .port = live.port },
    }));

    try std.testing.expectEqual(@as(usize, 1), conn.target_idx);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expect(conn.deadline_ident != 0);
    try std.testing.expectEqual(live.port, conn.target_port);
    const slot = daemon.findOutboundSlot(conn).?;
    try std.testing.expect(daemon.outbound[slot] == conn);
}

test "S2sDaemon: targets that all failed TLSA lookup bounce temporary" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", "<message/>");

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const res = try fabricateResolution(alloc, &.{
        .{ .addr = "10.9.9.9", .status = .lookup_failed },
        .{ .addr = "10.9.9.8", .status = .lookup_failed },
    });
    daemon.deliverResolution(&cl, conn, .resolved, res);

    // Every target's TLSA lookup failed: a temporary failure, never "no
    // TLSA" and never a connect to an unverifiable target (ADR-13). The
    // queue survives and a backoff deadline is armed instead of a bounce.
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());
    try std.testing.expect(conn.retry_ident != 0);
    const client = &daemon.ipc.clients[0];
    try std.testing.expect((try protocol.parseFrame(client.unsentBytes())) == null);
}

test "S2sDaemon: a TLSA SERVFAIL skips the target and fails temporary" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);

    const ns = try nsFixtureSocket();
    defer posix.close(ns.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", ns.port));

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "gone.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@gone.example", "<message/>");

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.initiateOutbound(&cl, conn, "gone.example");
    try std.testing.expect(conn.dns_key != 0);
    try std.testing.expect(conn.fd < 0);

    // Drive the real wire: the fixture answers SRV (one target), A, and
    // serves TLSA SERVFAIL, which must mark the target lookup_failed. The
    // conn stays pooled through the temporary failure, so membership is
    // checked before the pointer is touched.
    var done = false;
    for (0..64) |_| {
        _ = nsServeOnce(ns.fd) catch false;
        daemon.resolver.step(25);
        if (daemon.pool.connections.get("gone.example") == null) break;
        if (conn.retry_ident != 0 or conn.fd >= 0) {
            done = true;
            break;
        }
    }
    try std.testing.expect(done);
    try std.testing.expect(daemon.pool.connections.get("gone.example") == conn);
    try std.testing.expect(conn.fd < 0);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());

    const client = &daemon.ipc.clients[0];
    try std.testing.expect((try protocol.parseFrame(client.unsentBytes())) == null);
}

test "S2sDaemon: a silent nameserver leaves the loop responsive" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);

    // Bound but never answered: queries land, nothing replies.
    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));
    daemon.resolver.chain_deadline_ms = 100;

    const conn1 = try daemon.pool.getOrCreate(daemon.local_domain, "gone.example");
    try conn1.queueStanza(alloc, 0, "a@us.example", "b@gone.example", "<message/>");
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.initiateOutbound(&cl, conn1, "gone.example");

    // The resolve is genuinely in flight on the loop: the conn waits.
    try std.testing.expect(conn1.dns_key != 0);
    try std.testing.expect(conn1.fd < 0);

    // The loop stays responsive: a synchronous literal-IP resolve for a
    // second domain completes inside the same call path, no blocking.
    const conn2 = try daemon.pool.getOrCreate(daemon.local_domain, "127.0.0.1");
    daemon.initiateOutbound(&cl, conn2, "127.0.0.1");
    try std.testing.expect(conn2.dns_key == 0);
    try std.testing.expect(conn2.fd >= 0);

    // The silent job dies on its chain deadline (temporary), not by
    // blocking the loop. The conn goes to backoff and retries rather
    // than bouncing the queue at once (ADR-13).
    daemon.resolver.step(200);
    try std.testing.expect(daemon.pool.connections.get("gone.example") == conn1);
    try std.testing.expect(conn1.retry_ident != 0);
    try std.testing.expect(conn1.dns_key == 0);

    const client = &daemon.ipc.clients[0];
    try std.testing.expect((try protocol.parseFrame(client.unsentBytes())) == null);
}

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

test "S2sDaemon: SO_ERROR on the last target backs the conn off" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);

    // The attempt runs against a live listener: a connect to it never
    // refuses, so the conn stays armed for the writable path this test
    // names.
    const live = try silentListener(false);
    defer posix.close(live.fd);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1", .port = live.port }}));
    const slot = daemon.findOutboundSlot(conn).?;
    try std.testing.expect(conn.fd >= 0);

    // Latch the connect error on the conn's own fd: the listener's
    // accepted peer is linger-closed, so SO_ERROR reads ECONNRESET on
    // every run regardless of how connect(2) returned.
    try latchPeerReset(live.fd, conn.fd);

    handleOutboundWritable(&daemon, &cl, slot);
    // Temporary (ADR-13): the attempt is torn down but the conn keeps its
    // slot entry and queue for the backoff retry.
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expect(conn.fd < 0);
    try std.testing.expect(conn.retry_ident != 0);
}

test "S2sDaemon: a deadline on the last target backs the conn off" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // A live listener keeps the connect in flight so the conn stays armed.
    const live = try silentListener(false);
    defer posix.close(live.fd);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1", .port = live.port }}));
    const slot = daemon.findOutboundSlot(conn).?;
    daemon.handleConnectDeadline(&cl, conn.deadline_ident);
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expect(conn.fd < 0);
    try std.testing.expect(conn.retry_ident != 0);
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

test "S2sDaemon: a TLSA answer with only unparsable records is lookup_failed" {
    const alloc = std.testing.allocator;
    const wire = @import("wire");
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
    // Skip the SRV hops: the rule under test is the TLSA hop's.
    in1.session.dane_phase = .tlsa;

    // One TLSA RR whose rdata is too short to parse: the resolver's rule
    // makes this lookup_failed (temporary), never proof of absence.
    const rrs = try alloc.alloc(wire.Rr, 1);
    rrs[0] = .{
        .name = try alloc.dupe(u8, "_5269._tcp.them.example"),
        .rtype = @intFromEnum(dns_async.RType.tlsa),
        .class = 3, // CH is wrong but harmless; only rtype gates the walk
        .ttl = 300,
        .rdata = try alloc.dupe(u8, &.{ 0x03, 0x01 }),
    };
    applyInboundDaneResult(&daemon, in1.session, .resolved, .{ .rrs = rrs, .ttl = 300 });
    try std.testing.expectEqual(dns_async.TlsaStatus.lookup_failed, in1.session.dane_tlsa_status);
}

test "S2sDaemon: a TLSA adoption that cannot allocate is lookup_failed" {
    const alloc = std.testing.allocator;
    const wire = @import("wire");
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
    in1.session.dane_phase = .tlsa;

    // A well-formed record: the adoption alloc is what fails. Allocation
    // order inside the hop: rdata dupe, list append, adoption slice.
    const rrs = try alloc.alloc(wire.Rr, 1);
    rrs[0] = .{
        .name = try alloc.dupe(u8, "_5269._tcp.them.example"),
        .rtype = @intFromEnum(dns_async.RType.tlsa),
        .class = 3,
        .ttl = 300,
        .rdata = try alloc.dupe(u8, &.{ 0x03, 0x01, 0x01, 0xaa }),
    };
    var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 2 });
    daemon.allocator = failing.allocator();
    applyInboundDaneResult(&daemon, in1.session, .resolved, .{ .rrs = rrs, .ttl = 300 });
    daemon.allocator = alloc;

    try std.testing.expectEqual(dns_async.TlsaStatus.lookup_failed, in1.session.dane_tlsa_status);
    try std.testing.expectEqual(@as(usize, 0), in1.session.dane_tlsa_records.len);
}

test "S2sDaemon: an oversized SRV target is skipped, not a panic" {
    const alloc = std.testing.allocator;
    const wire = @import("wire");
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

    // A peer-controlled SRV target of 383 dotted bytes: six 63-octet
    // labels, which an unbounded parseDnsName accepted (H1's remote
    // panic on the setDaneTarget assert).
    var rdata: [6 + 6 * 64 + 1]u8 = undefined;
    std.mem.writeInt(u16, rdata[0..2], 10, .big);
    std.mem.writeInt(u16, rdata[2..4], 5, .big);
    std.mem.writeInt(u16, rdata[4..6], 5269, .big);
    var rp: usize = 6;
    for (0..6) |_| {
        rdata[rp] = 63;
        @memset(rdata[rp + 1 .. rp + 64], 'a');
        rp += 64;
    }
    rdata[rp] = 0;

    // First hop: the bad record is skipped as a parse error and the
    // chain walks to _xmpp-server instead of reaching setDaneTarget.
    var rrs = try alloc.alloc(wire.Rr, 1);
    rrs[0] = .{
        .name = try alloc.dupe(u8, "_xmpps-server._tcp.them.example"),
        .rtype = @intFromEnum(dns_async.RType.srv),
        .class = 1,
        .ttl = 300,
        .rdata = try alloc.dupe(u8, &rdata),
    };
    applyInboundDaneResult(&daemon, in1.session, .resolved, .{ .rrs = rrs, .ttl = 300 });
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expect(in1.session.dane_lookup_pending);
    try std.testing.expectEqual(session_mod.InboundDanePhase.srv_plain, in1.session.dane_phase);
    try std.testing.expectEqual(@as(usize, 0), in1.session.daneTarget().len);

    // Second hop the same: both SRV names unusable, so the chain takes
    // the bare-domain TLSA fallback.
    rrs = try alloc.alloc(wire.Rr, 1);
    rrs[0] = .{
        .name = try alloc.dupe(u8, "_xmpp-server._tcp.them.example"),
        .rtype = @intFromEnum(dns_async.RType.srv),
        .class = 1,
        .ttl = 300,
        .rdata = try alloc.dupe(u8, &rdata),
    };
    applyInboundDaneResult(&daemon, in1.session, .resolved, .{ .rrs = rrs, .ttl = 300 });
    try std.testing.expectEqual(session_mod.InboundDanePhase.tlsa, in1.session.dane_phase);
    try std.testing.expectEqual(@as(usize, 0), in1.session.daneTarget().len);

    applyInboundDaneResult(&daemon, in1.session, .nxdomain, null);
    try std.testing.expect(!in1.session.dane_lookup_pending);
    try std.testing.expectEqual(dns_async.TlsaStatus.absent, in1.session.dane_tlsa_status);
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

test "S2sDaemon: a full changelist cannot stall a pending resolve" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);

    // The resolver kqueue exists before the first query so the loop can
    // register it once at startup; nothing per-resolve rides the batch.
    try std.testing.expect(daemon.resolver.kqFd() >= 0);

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));
    daemon.resolver.chain_deadline_ms = 100;

    // Fill the changelist completely: nothing further can be staged.
    var scratch: [4]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    var i: usize = 0;
    while (true) {
        cl.addTimer(4096 + i, 1, true, 0) catch break;
        i += 1;
    }

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "gone.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@gone.example", "<message/>");
    daemon.initiateOutbound(&cl, conn, "gone.example");
    try std.testing.expect(conn.dns_key != 0);

    // The resolve still completes: it depends on the fd registered at
    // startup, not on entries in this batch.
    daemon.resolver.step(200);
    try std.testing.expect(daemon.pool.connections.get("gone.example") == null);
}

test "S2sDaemon: a timer ident below the deadline base never reaches the connect path" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    makeBufferOnlyClient(&daemon, alloc);
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // A live listener keeps the connect in flight so the conn stays armed.
    const live = try silentListener(false);
    defer posix.close(live.fd);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1", .port = live.port }}));
    try std.testing.expect(conn.deadline_ident >= CONNECT_DEADLINE_IDENT_BASE);
    try std.testing.expect(conn.fd >= 0);

    // An ident in the lifecycle range must not touch the armed deadline
    // and matches no armed retry either.
    daemon.handleTimerEvent(&cl, 1);
    try std.testing.expect(conn.state == .connecting);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expect(conn.deadline_ident != 0);
    try std.testing.expect(conn.retry_ident == 0);

    // The real ident still fires; the exhausted list backs the conn off
    // (ADR-13) instead of dropping it.
    daemon.handleTimerEvent(&cl, conn.deadline_ident);
    try std.testing.expect(conn.deadline_ident == 0);
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    try std.testing.expect(conn.retry_ident != 0);
}

// ============================================================================
// lib/conf loading tests (X4 part 2a, ADR-9)
// ============================================================================

fn writeTempConfigForLoader(dir: *std.fs.Dir, name: []const u8, content: []const u8, buf: []u8) ![]const u8 {
    const f = try dir.createFile(name, .{});
    defer f.close();
    try f.writeAll(content);
    return try dir.realpath(name, buf);
}

test "s2s config: --config is honored through the shared loader" {
    // Goal: a manual or dev run loads its file (it used to be consumed
    // and ignored): file values land with .file provenance and the
    // s2s-specific fields resolve through the shared schema.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = try writeTempConfigForLoader(&tmp.dir, "s2s.ini",
        \\[server]
        \\hostname = file.test
        \\bind_address = 10.0.0.9
        \\[s2s]
        \\port = 5399
        \\socket = /run/custom-s2s.sock
        \\bind_address = 10.0.0.10
        \\[muc]
        \\host = muc.file.test
        \\
    , &path_buf);

    var diag: conf.Diag = .{};
    var l = try loadS2sConfig(std.testing.allocator, &.{ "--config", path }, &diag);
    defer l.deinit();
    try std.testing.expectEqualStrings("file.test", l.values.server.hostname);
    try std.testing.expectEqual(.file, l.provenanceOf("server", "hostname"));
    try std.testing.expectEqual(@as(u16, 5399), l.values.s2s.port);
    try std.testing.expectEqualStrings("/run/custom-s2s.sock", l.values.s2s.socket);
    try std.testing.expectEqualStrings("10.0.0.10", l.values.s2s.bind_address);
    try std.testing.expectEqualStrings("muc.file.test", l.values.muc.host);

    // A child CLI flag still wins over the file.
    var diag2: conf.Diag = .{};
    var l2 = try loadS2sConfig(std.testing.allocator, &.{ "--config", path, "--port", "5400" }, &diag2);
    defer l2.deinit();
    try std.testing.expectEqual(@as(u16, 5400), l2.values.s2s.port);
    try std.testing.expectEqual(.cli, l2.provenanceOf("s2s", "port"));
}

test "s2s config: an unknown file key is a startup error with file:line" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = try writeTempConfigForLoader(&tmp.dir, "bad.ini", "[s2s]\nprot = 5269\n", &path_buf);

    var diag: conf.Diag = .{};
    try std.testing.expectError(error.UnknownKey, loadS2sConfig(std.testing.allocator, &.{ "--config", path }, &diag));
    try std.testing.expectEqual(@as(u32, 2), diag.line);
    try std.testing.expectEqualStrings("prot", diag.key);
}

test "s2s config: an unknown argument is a startup error, not a warning" {
    var diag: conf.Diag = .{};
    try std.testing.expectError(error.UnknownArgument, loadS2sConfig(std.testing.allocator, &.{"--bogus-arg"}, &diag));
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
    const drops_before = inbound_stanza_drops.load(.monotonic);
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message from='bob@b.example' to='alice@a.example' id='m1'><body>hi</body></message>");
    try std.testing.expectEqual(drops_before + 1, inbound_stanza_drops.load(.monotonic));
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
    const error_drops_before = inbound_stanza_drops.load(.monotonic);
    try feedInboundForTest(&daemon, &batch, peer_fd, "<message type='error' from='bob@b.example' to='alice@a.example' id='e1'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></message>");
    try std.testing.expectEqual(error_drops_before + 1, inbound_stanza_drops.load(.monotonic));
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

test "S2sDaemon: a pending write-arm retry makes the next poll non-blocking" {
    try std.testing.expectEqual(@as(?u32, 0), pollTimeoutMs(true));
    try std.testing.expectEqual(@as(?u32, null), pollTimeoutMs(false));
}

test "S2sDaemon: a paused listener resumes from its deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "a.example");
    defer daemon.deinit();

    // The pause and resume only stage changelist entries, so any descriptor
    // stands in for the listener.
    const fds = try posix.pipe();
    defer posix.close(fds[0]);
    defer posix.close(fds[1]);
    daemon.listener_fd = fds[0];

    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    daemon.pauseListener(&batch);
    try std.testing.expect(daemon.listener_paused);

    // The pause arms a resume deadline: descriptor exhaustion can be
    // relieved by another process, which no close of ours would signal.
    var saw_deadline = false;
    for (batch.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == LISTENER_RESUME_IDENT) saw_deadline = true;
    }
    try std.testing.expect(saw_deadline);

    batch.reset();
    daemon.handleTimerEvent(&batch, LISTENER_RESUME_IDENT);
    try std.testing.expect(!daemon.listener_paused);
    try std.testing.expectEqual(@as(usize, 1), batch.count());
    try std.testing.expectEqual(std.c.EVFILT.READ, batch.slice()[0].filter);
    try std.testing.expectEqual(std.c.EV.ENABLE, batch.slice()[0].flags);

    // The descriptor belongs to the test: deinit must not close it.
    daemon.listener_fd = -1;
}
