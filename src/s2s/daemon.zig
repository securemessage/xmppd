//! # S2sDaemon: federation daemon state and lifecycle
//!
//! Owns the inbound session table, the outbound connection pool, the core
//! IPC server state, the resolver binding, the TLS contexts and every
//! lifecycle deadline. The lane handlers in inbound.zig, outbound.zig,
//! dialback_verify.zig and ipc.zig drive this state from kqueue events;
//! the loop pass here dispatches those events.

const std = @import("std");
const posix = std.posix;
const ipc_server_mod = @import("ipc_server");
const IpcServer = ipc_server_mod.IpcServer;
const protocol = @import("ipc_protocol");
const event_loop_mod = @import("event_loop");
const EventLoop = event_loop_mod.EventLoop;
const ChangeList = event_loop_mod.ChangeList;
const xml = @import("xml");
const XmlReader = xml.Reader;
const ssl = @import("ssl");
const SslContext = ssl.SslContext;
const dns = @import("dns");
const dns_async = @import("dns_async");
const connector_mod = @import("connector.zig");
const ConnectionPool = connector_mod.ConnectionPool;
const OutboundConnection = connector_mod.OutboundConnection;
const session_mod = @import("session.zig");
const S2sSession = session_mod.S2sSession;
const stream_mod = @import("stream.zig");
const S2sStreamAction = stream_mod.S2sStreamAction;
const dialback = @import("dialback.zig");
const handshake_pool_mod = @import("handshake_pool");

const log = std.log.scoped(.@"xmppd-s2s");

const handleDbVerifyResponse = @import("dialback_verify.zig").handleDbVerifyResponse;
const makeVerifyRig = @import("dialback_verify.zig").makeVerifyRig;
const applyInboundDaneResult = @import("inbound.zig").applyInboundDaneResult;
const drainPeer = @import("inbound.zig").drainPeer;
const executeAction = @import("inbound.zig").executeAction;
const failInboundQueueWrite = @import("inbound.zig").failInboundQueueWrite;
const handleInboundReadable = @import("inbound.zig").handleInboundReadable;
const handleInboundWritable = @import("inbound.zig").handleInboundWritable;
const makeTestInbound = @import("inbound.zig").makeTestInbound;
const onQueryDone = @import("inbound.zig").onQueryDone;
const performInboundDane = @import("inbound.zig").performInboundDane;
const closeIpcClientLane = @import("ipc.zig").closeIpcClientLane;
const handleIpcAccept = @import("ipc.zig").handleIpcAccept;
const handleIpcReadable = @import("ipc.zig").handleIpcReadable;
const handleIpcWritable = @import("ipc.zig").handleIpcWritable;
const armOutboundWriteRetry = @import("outbound.zig").armOutboundWriteRetry;
const handleOutboundHandshakeCompletions = @import("outbound.zig").handleOutboundHandshakeCompletions;
const handleOutboundReadable = @import("outbound.zig").handleOutboundReadable;
const fabricateResolution = @import("outbound.zig").fabricateResolution;
const handleOutboundWritable = @import("outbound.zig").handleOutboundWritable;
const drainTlsPeer = @import("testrig.zig").drainTlsPeer;
const ensureTestTlsContexts = @import("testrig.zig").ensureTestTlsContexts;
const latchPeerReset = @import("testrig.zig").latchPeerReset;
const makeTestTlsLink = @import("testrig.zig").makeTestTlsLink;
const nsFixtureSocket = @import("testrig.zig").nsFixtureSocket;
const nsServeOnce = @import("testrig.zig").nsServeOnce;
const silentListener = @import("testrig.zig").silentListener;

/// SO_NOSIGPIPE (FreeBSD): a reset peer must surface as EPIPE on the write
/// path instead of raising SIGPIPE.
const so_nosigpipe: c_int = 0x0800;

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
pub const LISTENER_UDATA: usize = std.math.maxInt(usize);
pub const IPC_LISTEN_UDATA: usize = LISTENER_UDATA - 1;
/// Base udata for IPC client connections (one udata per IPC slot).
pub const IPC_CLIENT_UDATA_BASE: usize = LISTENER_UDATA - (ipc_server_mod.MAX_IPC_CLIENTS + 1);

/// Base udata for inbound S2S sessions.
pub const INBOUND_UDATA_BASE: usize = 0x10000;
/// Base udata for outbound S2S connections.
pub const OUTBOUND_UDATA_BASE: usize = 0x20000;
/// Udata for the resolver's own kqueue fd: it reads ready whenever the
/// resolver has pending events (UDP replies, TCP legs, deadlines).
pub const DNS_UDATA: usize = INBOUND_UDATA_BASE - 1;
/// Udata for the s2s daemon's single F7 handshake completion endpoint.
pub const HANDSHAKE_PIPE_UDATA: usize = DNS_UDATA - 1;

/// Maximum inbound S2S sessions.
const MAX_INBOUND_SESSIONS = 256;
/// Maximum outbound S2S connections.
pub const MAX_OUTBOUND_CONNS = 128;
/// Generation modulus encoded into fd-event udata. A readiness event
/// carries the slot index times this modulus plus the low bits of the
/// slot's generation, so an event returned before the fd was closed or
/// the target replaced validates against the generation that installed
/// the knote instead of the slot alone: fd numbers recycle within one
/// iteration, and slot-only dispatch would drive the replacement socket
/// with the dead one's readiness.
pub const UDATA_GEN_MOD: usize = 256;

comptime {
    if (MAX_INBOUND_SESSIONS * UDATA_GEN_MOD > OUTBOUND_UDATA_BASE - INBOUND_UDATA_BASE)
        @compileError("inbound udata space overlaps the outbound base");
    if (OUTBOUND_UDATA_BASE + MAX_OUTBOUND_CONNS * UDATA_GEN_MOD >= IPC_CLIENT_UDATA_BASE)
        @compileError("outbound udata space overlaps the IPC client base");
}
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

/// Outbound negotiation deadlines expired: a conn went without peer
/// progress for too long before establishment and its attempt failed as
/// temporary. Process-wide; the SIGUSR1 dump exports it.
pub var outbound_negotiation_expiries = std.atomic.Value(u64).init(0);

/// Inbound lifecycle deadlines expired: a pre-authentication session went
/// without peer progress for too long and was closed. Process-wide; the
/// SIGUSR1 dump exports it.
pub var inbound_lifecycle_expiries = std.atomic.Value(u64).init(0);

/// Base ident for the shared EVFILT_TIMER deadline counter, same pattern
/// as the udata bases: connect, negotiation and inbound lifecycle
/// deadlines all draw unique idents above it, the low range is the retry
/// backoff lifecycle range (ADR-13), and the .timer arm dispatches on the
/// boundary before matching the ident against each kind's field.
const CONNECT_DEADLINE_IDENT_BASE: usize = 0x100000;

/// How long an outbound conn may go without peer progress between TCP
/// connect and establishment. Covers the stream open, features, STARTTLS,
/// the TLS handshake, DANE and the SASL/dialback exchange; meaningful
/// protocol progress re-arms the window. Expiry fails the attempt as
/// temporary (ADR-13).
const NEGOTIATION_DEADLINE_MS: u32 = 30_000;

/// Absolute bound on one target's negotiation, counted from its first
/// arm: progress refreshes the window but never extends the negotiation
/// past this cap, so a peer trickling progress cannot hold the slot and
/// queue forever. The queue lifetime bounds the initiation as a whole on
/// top of it, and is enforced at refresh time as well.
pub const NEGOTIATION_CAP_MS: i64 = 120_000;

/// How long an inbound session may go without peer progress before it has
/// authenticated. Covers the stream open, STARTTLS, the TLS handshake and
/// the SASL/dialback exchange; meaningful protocol progress re-arms the
/// window and authentication disarms it. Expiry closes the session.
const INBOUND_DEADLINE_MS: u32 = 30_000;

/// Absolute bound on an inbound session's pre-authentication life,
/// counted from its first arm: progress refreshes the window but never
/// extends the session past this cap.
const INBOUND_CAP_MS: i64 = 120_000;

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
/// Minimum spacing between re-attempts of a timer arm the kernel
/// rejected; the rejection receipt is synchronous, so an unspaced
/// re-stage spins the event loop.
const ARM_REARM_PACE_MS: i64 = 1000;
/// Changelist capacity: worst case per loop iteration is one connect
/// attempt (write arm + deadline) per outbound conn plus one DANE
/// completion (read enable, write arm) and a few stanza/IPC arms per
/// inbound session, plus one accept arm each.
pub const S2S_CHANGE_BUF: usize = 2 * MAX_OUTBOUND_CONNS + 8 * MAX_INBOUND_SESSIONS + 256;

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
    /// Loop pass counter, incremented at the start of every runLoopPass,
    /// so the first production pass is 1. Deadline refreshes stamp it: a
    /// second refresh inside one pass is covered by the add the first one
    /// staged and is coalesced. A never-driven test rig stays at pass 0
    /// and never coalesces, so unit tests see every staged re-arm.
    pass_seq: u64 = 0,
    /// Nearest outstanding paced re-arm debt (monotonic ms), published by
    /// the sweep so an otherwise idle loop still wakes when it comes due;
    /// zero when nothing is owed. Kernel timers wake the loop themselves,
    /// but a paced debt exists precisely because no kernel timer does.
    next_rearm_due_ms: i64 = 0,
    /// Clock seam: tests substitute a controlled clock for the queue
    /// lifetime. Production reads the monotonic clock: every consumer is
    /// an interval (queue lifetime, negotiation windows, paced re-arms),
    /// and a wall clock step must never stretch or mass-expire them.
    now_ms: *const fn () i64 = monotonicMs,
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
            "s2s counters: inbound_dane_lookup_failures={d} inbound_stanza_drops={d} inbound_kevent_closes={d} inbound_lifecycle_expiries={d} outbound_queue_overflows={d} outbound_kevent_closes={d} outbound_negotiation_expiries={d} delivery_failure_notice_losses={d}",
            .{
                inbound_dane_lookup_failures.load(.monotonic),
                inbound_stanza_drops.load(.monotonic),
                self.inbound_kevent_closes,
                inbound_lifecycle_expiries.load(.monotonic),
                outbound_queue_overflows.load(.monotonic),
                self.outbound_kevent_closes,
                outbound_negotiation_expiries.load(.monotonic),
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
    pub fn handleDelivery(self: *S2sDaemon, batch: *ChangeList, origin_worker: u16, from: []const u8, to: []const u8, stanza_xml: []const u8) void {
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

        // A conn past the lifecycle cap in the pool's hands is already
        // answered and torn down at completion: anything accepted now
        // would queue behind a delivery that can never happen, so bounce
        // it immediately rather than hold it past the cap.
        if (conn.queue_expired_inflight) {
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
    pub fn initiateOutbound(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, domain: []const u8) void {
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

    /// Bump the slot's generation, skipping zero: the generation validates
    /// both handshake completion tokens and the fd-event udata encoding.
    fn bumpOutboundGen(self: *S2sDaemon, slot: usize) void {
        self.outbound_gens[slot] +%= 1;
        if (self.outbound_gens[slot] == 0) self.outbound_gens[slot] = 1;
    }

    /// Tear down the current connect attempt: disarm its deadline and
    /// purge staged knote entries before closing the fd (a same-iteration
    /// socket() can reuse the number). The slot generation advances with
    /// the fd gone, so readiness events already returned for it mismatch
    /// at dispatch instead of driving the replacement attempt.
    pub fn abortConnectAttempt(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
    ) void {
        self.clearConnectDeadline(batch, conn);
        batch.purgeFd(conn.fd);
        posix.close(conn.fd);
        conn.fd = -1;
        if (self.findOutboundSlot(conn)) |slot| self.bumpOutboundGen(slot);
    }

    /// Whether an exhausted target list fails the initiation outright or
    /// keeps the queue and retries on a backoff deadline (ADR-13).
    const OutboundFailureKind = enum { temporary, permanent };

    /// Give up on the current target for a reason found before its TLS
    /// handshake began (a DANE lookup or state failure). The attempt is torn
    /// down and the next target is tried; when the list is exhausted `kind`
    /// decides whether the initiation fails with `reason` or the queue
    /// survives for a backoff retry.
    pub fn advanceOrFailOutbound(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8, kind: OutboundFailureKind) void {
        if (conn.fd >= 0) self.abortConnectAttempt(batch, conn);
        self.clearConnectDeadline(batch, conn);
        // A queue past its lifetime is undeliverable no matter how many
        // targets remain: bounce it instead of opening a replacement. The
        // negotiation cap is no part of this guard: it bounds one attempt,
        // and advancing or retrying starts a fresh one.
        if (outboundQueueExpired(conn, self.now_ms())) {
            self.failOutboundInitiation(batch, conn, "remote-server-timeout");
            return;
        }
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
    pub fn clearConnectDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
    ) void {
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
    pub fn connectNextTarget(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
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
            conn.deadline_ident = self.nextDeadlineIdent();

            log.info("connecting to {s}:{d} for domain {s} (direct_tls={any})", .{
                t.host, conn.target_port, conn.remote_domain, conn.is_direct_tls,
            });

            batch.addWriteOnce(sock, self.outboundUdata(slot)) catch {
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
                // Through the shared advance: the expired-queue guard
                // applies to a timed-out target exactly as to a refused
                // one, or the slowest attempt is the one that connects a
                // dead queue.
                self.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
                return;
            }
        }
        // Stale ident: the attempt already completed or was cancelled.
    }

    /// EVFILT_TIMER demux: the low range is the retry backoff lifecycle
    /// range (ADR-13); everything above CONNECT_DEADLINE_IDENT_BASE is a
    /// deadline ident, and each kind's handler matches it against the field
    /// that kind arms, so an ident routes to exactly one of them and a
    /// stale one is dropped by all.
    fn handleTimerEvent(self: *S2sDaemon, batch: *ChangeList, ident: usize, arm_failed: bool) void {
        // A kernel-rejected arm is not elapsed time. For the deadlines the
        // fail-closed-as-expiry treatment stands: the protective bound the
        // conn believes in does not exist, and continuing unbounded is
        // worse than tearing down. The retry backoff is different: firing
        // it early would skip the ADR-13 interval, so it re-arms instead.
        if (arm_failed and ident < CONNECT_DEADLINE_IDENT_BASE and ident != LISTENER_RESUME_IDENT) {
            self.rearmRetryDeadline(batch, ident);
            return;
        }
        if (ident == LISTENER_RESUME_IDENT) {
            self.resumeListener(batch);
            return;
        }
        if (ident >= CONNECT_DEADLINE_IDENT_BASE) {
            self.handleConnectDeadline(batch, ident);
            self.handleNegotiationDeadline(batch, ident, arm_failed);
            self.handleInboundDeadline(batch, ident);
            return;
        }
        self.handleRetryDeadline(batch, ident);
    }

    /// An outbound negotiation deadline fired: the conn went without peer
    /// progress for too long before establishment. The failure is temporary
    /// per ADR-13: remaining targets are tried, then the backoff schedule,
    /// and the queue still bounces when its lifetime ends. An ident that
    /// matches no conn's armed negotiation deadline is stale and ignored.
    /// Mark a pool-inflight conn past the lifecycle cap and bounce its
    /// queue once: answered and freed in one step, so the completion-time
    /// teardown never answers the same stanzas twice. No kernel timer is
    /// owed for the conn itself because the pool completion is guaranteed
    /// and bounded.
    fn markInflightQueueExpired(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
    ) void {
        if (conn.queue_expired_inflight) return;
        conn.queue_expired_inflight = true;
        _ = outbound_negotiation_expiries.fetchAdd(1, .monotonic);
        log.warn("outbound {s}: lifecycle cap passed during pool handoff; bouncing the queue", .{conn.remote_domain});
        for (conn.pending_stanzas.items) |*stanza| {
            self.sendDeliveryFailed(
                batch,
                stanza.origin_worker,
                stanza.from_jid,
                stanza.to_jid,
                "remote-server-timeout",
            );
            stanza.deinit(self.allocator);
        }
        conn.pending_stanzas.clearRetainingCapacity();
        conn.queue_started_ms = 0;
        for (0..conn.db_pending.len) |idx| {
            if (!conn.db_pending[idx].in_use) continue;
            handleDbVerifyResponse(self, batch, conn, idx, .error_timeout);
        }
    }

    fn handleNegotiationDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        ident: usize,
        arm_failed: bool,
    ) void {
        for (&self.outbound) |*slot_conn| {
            const conn = slot_conn.* orelse continue;
            if (conn.negotiation_ident != ident) continue;
            if (conn.tls_pool_inflight) {
                // A rejection receipt is synchronous: re-arming inline in
                // answer to it spins the loop while the kernel keeps
                // refusing. The paced sweep owns the re-staging instead;
                // the conn loses no bound because the pool completion is
                // guaranteed and its mandatory re-arm restores the timer.
                if (arm_failed) {
                    // The rejection owes a paced re-arm only while the conn
                    // still has a lifecycle window: past the cap there is
                    // nothing to re-arm for, the queue is undeliverable
                    // either way, and the mark plus bounce must happen now
                    // rather than after the pace interval.
                    const now_failed = self.now_ms();
                    if (negotiationWindowMs(conn, now_failed) == null) {
                        conn.negotiation_ident = 0;
                        markInflightQueueExpired(self, batch, conn);
                        return;
                    }
                    conn.negotiation_rearm_after_ms = self.now_ms() + ARM_REARM_PACE_MS;
                    return;
                }
                // The conn waits on the handshake pool, not the peer: the
                // work always completes off-loop and re-enters the conn.
                // Failing now would tear the conn down under the pool's
                // handoff. The re-arm window is clipped by the same
                // lifecycle bounds a refresh is: the pool timeout is
                // operator-configurable and can exceed the caps, so an
                // unclipped re-arm could extend the negotiation past them.
                // A bound already passed, or a re-arm that cannot stage,
                // leaves the conn without a kernel timer until the
                // completion, which is guaranteed and bounded by the pool's
                // own handshake timeout: the mandatory re-arm there either
                // restores the deadline or fails the attempt.
                const now = self.now_ms();
                if (negotiationWindowMs(conn, now)) |window| {
                    batch.addTimer(conn.negotiation_ident, window, true, 0) catch {
                        // The stage failure owes the paced sweep exactly as
                        // a kernel rejection does: returning without the
                        // debt would leave the conn with no live timer and
                        // no recheck until the pool completion, which can
                        // outlast the queue. The sweep's cap-first ordering
                        // keeps the pace from stretching the bounce.
                        conn.negotiation_rearm_after_ms = now + ARM_REARM_PACE_MS;
                        log.warn("outbound {s}: negotiation deadline re-arm failed during pool handoff; recheck owed", .{conn.remote_domain});
                        return;
                    };
                    conn.negotiation_refresh_pass = self.pass_seq;
                    return;
                }
                // The lifecycle cap passed while the pool owns fd and TLS:
                // the queue is undeliverable and bounces now, because the
                // completion may land arbitrarily later. The conn itself
                // cannot tear down under the pool's handoff, so it is
                // marked instead: the completion path answers the mark
                // with the teardown, and no kernel timer is owed because
                // the completion is guaranteed and bounded.
                conn.negotiation_ident = 0;
                markInflightQueueExpired(self, batch, conn);
                return;
            }
            // A progress refresh staged earlier in this very batch must not
            // survive the teardown as an ownerless one-shot: the expiry
            // wins over same-batch progress, so cancel its add. The kernel
            // timer itself is already gone (one-shot delivery), hence the
            // delete only when a refresh was staged this pass.
            if (self.pass_seq != 0 and conn.negotiation_refresh_pass == self.pass_seq) {
                batch.removeTimer(ident) catch |err| {
                    log.warn("outbound {s}: staged refresh cancel failed: {s}", .{
                        conn.remote_domain, @errorName(err),
                    });
                };
            }
            conn.negotiation_ident = 0;
            _ = outbound_negotiation_expiries.fetchAdd(1, .monotonic);
            log.warn("outbound {s}: negotiation deadline expired; failing the attempt", .{conn.remote_domain});
            // The window was clipped to the queue lifetime, so the fire can
            // mean the stanza is undeliverable no matter what targets remain:
            // fail the attempt outright for the ADR-13 bounce instead of
            // walking the list for a queue that can no longer be served.
            const now = self.now_ms();
            if (conn.queue_started_ms != 0 and now - conn.queue_started_ms >= QUEUE_LIFETIME_MS) {
                self.failOutboundAttempt(batch, conn, "remote-server-timeout");
            } else {
                self.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
            }
            return;
        }
        // Stale ident: the conn established, failed or closed first.
    }

    /// An inbound lifecycle deadline fired: a pre-authentication session
    /// went without peer progress for too long. closeInbound releases the
    /// reader and advances the slot generation, so anything the session
    /// still carried resolves as stale. An ident that matches no session's
    /// armed deadline is stale and ignored.
    fn handleInboundDeadline(self: *S2sDaemon, batch: *ChangeList, ident: usize) void {
        for (&self.inbound, 0..) |*slot_session, slot| {
            const session = slot_session.* orelse continue;
            if (session.deadline_ident != ident) continue;
            // Same-batch reconciliation, outbound rule: the expiry wins
            // over a progress refresh staged earlier in this pass, so its
            // add is cancelled instead of surviving as an ownerless timer.
            if (self.pass_seq != 0 and session.deadline_refresh_pass == self.pass_seq and
                !session.stream.authenticated)
            {
                batch.removeTimer(ident) catch |err| {
                    log.warn("inbound S2S session id={d}: staged refresh cancel failed: {s}", .{
                        session.id, @errorName(err),
                    });
                };
            }
            session.deadline_ident = 0;
            if (session.stream.authenticated) {
                // An authenticated session is established; its deadline
                // only lingers when a batchless path could not disarm it.
                continue;
            }
            _ = inbound_lifecycle_expiries.fetchAdd(1, .monotonic);
            log.warn("inbound S2S session id={d}: lifecycle deadline expired pre-authentication; closing", .{slot});
            self.closeInbound(batch, slot);
            return;
        }
        // Stale ident: the session authenticated or closed first.
    }

    /// Whether the conn's queue has already outlived its lifetime. The
    /// success paths check this before they flush: a queue at its cap is
    /// undeliverable, so it bounces rather than draining late.
    pub fn outboundQueueExpired(conn: *const OutboundConnection, now: i64) bool {
        return conn.queue_started_ms != 0 and now - conn.queue_started_ms >= QUEUE_LIFETIME_MS;
    }

    /// Whether either lifecycle cap has passed: the queue lifetime or the
    /// attempt's own negotiation cap. The two clocks are independent: a
    /// conn opened as a dialback callback can carry a negotiation stamp
    /// far older than its first queued stanza, so the success paths must
    /// test both, or a young queue flushes on a negotiation that already
    /// outlived its own cap.
    pub fn outboundLifecycleExpired(conn: *const OutboundConnection, now: i64) bool {
        if (outboundQueueExpired(conn, now)) return true;
        if (conn.negotiation_started_ms == 0) return false;
        return now - conn.negotiation_started_ms >= NEGOTIATION_CAP_MS;
    }

    /// The window a negotiation refresh may arm, bounded on both ends:
    /// the attempt's own cap and, once the queue is stamped, the queue
    /// lifetime. Null means a bound already passed and the conn must fail
    /// instead of refreshing.
    fn negotiationWindowMs(conn: *OutboundConnection, now: i64) ?u32 {
        var window: i64 = NEGOTIATION_DEADLINE_MS;
        if (conn.negotiation_started_ms != 0) {
            const remaining = NEGOTIATION_CAP_MS - (now - conn.negotiation_started_ms);
            if (remaining <= 0) return null;
            window = @min(window, remaining);
        }
        if (conn.queue_started_ms != 0) {
            const remaining = QUEUE_LIFETIME_MS - (now - conn.queue_started_ms);
            if (remaining <= 0) return null;
            window = @min(window, remaining);
        }
        return @intCast(window);
    }

    /// Arm the conn's negotiation deadline for a fresh attempt: allocate
    /// the ident when none is armed and stage the window. The mandatory
    /// arm points are TCP connect completion and TLS handshake completion.
    pub fn armNegotiationDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
    ) bool {
        if (conn.post_auth_complete or conn.state == .failed) return true;
        if (conn.negotiation_ident == 0) conn.negotiation_ident = self.nextDeadlineIdent();
        return self.touchNegotiationDeadline(batch, conn);
    }

    /// Re-arm the conn's negotiation deadline after meaningful progress.
    /// One EV_ADD resets an armed EVFILT_TIMER in place, so the refresh
    /// needs no remove. The refresh is bounded by the attempt cap and the
    /// queue lifetime: past either the conn fails exactly as the expiry
    /// would, so progress cannot extend the negotiation forever. The arm
    /// is mandatory once the conn has one: a staging failure fails the
    /// attempt and returns false, and the caller must not touch the conn
    /// afterwards. No-op once established, failed or never armed (a conn
    /// without a deadline stays unarmed, which keeps test rigs exempt),
    /// and coalesced inside one loop pass. A conn whose TLS handshake the
    /// pool owns cannot progress on its own, so the touch is also a no-op
    /// there: the completion is bounded by the pool's own timeout, and the
    /// mandatory re-arm at completion re-evaluates the lifecycle bounds
    /// once the fd and TLS objects are back under loop ownership. Tearing
    /// down here instead would reset attempt state the pool still owns.
    pub fn touchNegotiationDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
    ) bool {
        if (conn.state == .failed) return true;
        // Establishment is complete only when the post-auth features are:
        // an authenticated conn mid-restart keeps its cap checks.
        if (conn.post_auth_complete) return true;
        if (conn.negotiation_ident == 0) return true;
        if (conn.tls_pool_inflight) return true;
        const now = self.now_ms();
        if (conn.negotiation_started_ms == 0) conn.negotiation_started_ms = now;
        const window = negotiationWindowMs(conn, now) orelse {
            log.warn(
                "outbound {s}: negotiation outlived its lifecycle bound",
                .{conn.remote_domain},
            );
            // An expired queue is undeliverable now: fail the attempt
            // outright so the ADR-13 bounce applies, instead of walking
            // targets for a stanza that can no longer be delivered.
            if (conn.queue_started_ms != 0 and now - conn.queue_started_ms >= QUEUE_LIFETIME_MS) {
                self.failOutboundAttempt(batch, conn, "remote-server-timeout");
            } else {
                self.advanceOrFailOutbound(batch, conn, "remote-server-timeout", .temporary);
            }
            return false;
        };
        if (self.pass_seq != 0 and conn.negotiation_ident != 0 and
            conn.negotiation_refresh_pass == self.pass_seq) return true;
        batch.addTimer(conn.negotiation_ident, window, true, 0) catch {
            conn.negotiation_ident = 0;
            self.outbound_kevent_closes += 1;
            log.warn("outbound {s}: negotiation deadline arm failed; failing the attempt", .{conn.remote_domain});
            self.advanceOrFailOutbound(batch, conn, "internal-error", .temporary);
            return false;
        };
        conn.negotiation_refresh_pass = self.pass_seq;
        return true;
    }

    /// Disarm the conn's negotiation deadline if one is armed. A delete that
    /// cannot stage leaves the kernel timer in place: its fire matches no
    /// armed field and is dropped as stale, so the loss is one wasted scan.
    pub fn clearNegotiationDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
    ) void {
        _ = self;
        if (conn.negotiation_ident == 0) return;
        batch.removeTimer(conn.negotiation_ident) catch |err| {
            log.warn("outbound {s}: negotiation deadline disarm failed: {s}", .{ conn.remote_domain, @errorName(err) });
        };
        conn.negotiation_ident = 0;
    }

    /// Arm the session's pre-authentication lifecycle deadline at accept:
    /// allocate the ident when none is armed and stage the window.
    pub fn armInboundDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        session: *S2sSession,
    ) bool {
        if (session.stream.authenticated) return true;
        if (session.deadline_ident == 0) session.deadline_ident = self.nextDeadlineIdent();
        return self.touchInboundDeadline(batch, session);
    }

    /// The session's remaining pre-authentication lifecycle budget, or
    /// null when the cap has passed: the session is then closed exactly
    /// as the expiry would close it and the caller must not touch it
    /// afterwards. Every authentication decision shares this one check,
    /// so a verdict delivered in the batch ahead of the timer event
    /// cannot authenticate a session whose lifecycle has already ended.
    pub fn inboundLifecycleRemainingMs(
        self: *S2sDaemon,
        batch: *ChangeList,
        session: *S2sSession,
    ) ?i64 {
        const now = self.now_ms();
        if (session.deadline_started_ms == 0) session.deadline_started_ms = now;
        const remaining = INBOUND_CAP_MS - (now - session.deadline_started_ms);
        if (remaining > 0) return remaining;
        _ = inbound_lifecycle_expiries.fetchAdd(1, .monotonic);
        log.warn(
            "inbound S2S session id={d}: lifecycle bound passed pre-authentication",
            .{session.id},
        );
        self.closeInbound(batch, session.id);
        return null;
    }

    /// Re-arm the session's pre-authentication lifecycle deadline after
    /// meaningful progress. One EV_ADD resets an armed EVFILT_TIMER in
    /// place, so the refresh needs no remove. The refresh is bounded by
    /// the lifecycle cap: past it the session closes exactly as the expiry
    /// would close it, so progress cannot extend the window forever. The
    /// arm is mandatory once the session has one: a staging failure closes
    /// the session and returns false, and the caller must not touch it
    /// afterwards. No-op once authenticated or never armed (a session
    /// without a deadline stays unarmed, which keeps test rigs exempt),
    /// and coalesced inside one loop pass.
    pub fn touchInboundDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        session: *S2sSession,
    ) bool {
        if (session.stream.authenticated) return true;
        if (session.deadline_ident == 0) return true;
        const remaining = self.inboundLifecycleRemainingMs(batch, session) orelse return false;
        if (self.pass_seq != 0 and session.deadline_ident != 0 and
            session.deadline_refresh_pass == self.pass_seq) return true;
        const window: u32 = @intCast(@min(@as(i64, INBOUND_DEADLINE_MS), remaining));
        batch.addTimer(session.deadline_ident, window, true, 0) catch {
            session.deadline_ident = 0;
            self.inbound_kevent_closes += 1;
            log.warn("inbound S2S session id={d}: lifecycle deadline arm failed; closing", .{session.id});
            self.closeInbound(batch, session.id);
            return false;
        };
        session.deadline_refresh_pass = self.pass_seq;
        return true;
    }

    /// Disarm the session's lifecycle deadline if one is armed. A delete
    /// that cannot stage leaves the kernel timer in place: its fire matches
    /// no armed field and is dropped as stale, so the loss is one wasted
    /// scan.
    pub fn clearInboundDeadline(
        self: *S2sDaemon,
        batch: *ChangeList,
        session: *S2sSession,
    ) void {
        _ = self;
        if (session.deadline_ident == 0) return;
        batch.removeTimer(session.deadline_ident) catch |err| {
            log.warn("inbound S2S session id={d}: lifecycle deadline disarm failed: {s}", .{ session.id, @errorName(err) });
        };
        session.deadline_ident = 0;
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

    /// The kernel rejected the retry backoff's arm: the wait the conn is
    /// owed never started. Firing the retry now would skip the ADR-13
    /// interval entirely, so the same interval re-stages instead. The
    /// queue-lifetime bound is re-checked exactly as a real fire would,
    /// and a conn whose queue expired bounces rather than wait again.
    fn rearmRetryDeadline(self: *S2sDaemon, batch: *ChangeList, ident: usize) void {
        self.batch = batch;
        var it = self.pool.connections.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            if (conn.retry_ident != ident) continue;
            // Never stage inline: the rejection receipt is synchronous, so
            // an immediate re-arm spins the loop while the kernel keeps
            // refusing. The paced sweep owns the re-staging.
            conn.retry_rearm_after_ms = self.now_ms() + ARM_REARM_PACE_MS;
            log.warn("outbound {s}: retry backoff arm rejected; paced re-arm owed", .{conn.remote_domain});
            return;
        }
    }

    /// Settle owed retry re-arms once per loop pass. A conn whose kernel
    /// rejection is older than the pace interval gets its backoff restaged,
    /// clipped to the queue budget that remains, the same bound the
    /// initial backoff carries, because the rejection must not stretch the
    /// fire past the queue lifetime. A full changelist keeps the debt for
    /// the next pass. The cap is evaluated before the pace: a queue whose
    /// lifetime ends while its re-arm is still pacing bounces at the cap,
    /// not a pace interval late. The nearest outstanding debt is published
    /// for the poll timeout, because an idle loop must still wake for it.
    /// One conn's retry-backoff re-arm debt for the sweep: re-stage it
    /// when the pace ripens inside the queue's remaining lifetime, publish
    /// the cap-clipped wake while it paces, and report true when the queue
    /// is already past its lifetime and owed to the failure path.
    fn sweepRetryRearm(
        batch: *ChangeList,
        conn: *OutboundConnection,
        now: i64,
        next_due: *i64,
    ) bool {
        if (conn.retry_rearm_after_ms == 0 or conn.retry_ident == 0) return false;
        const remaining = QUEUE_LIFETIME_MS - (now - conn.queue_started_ms);
        if (remaining <= 0) {
            conn.retry_rearm_after_ms = 0;
            conn.retry_ident = 0;
            return true;
        }
        if (now < conn.retry_rearm_after_ms) {
            // The wake is the earlier of the pace and the cap: the
            // conn bounces at the cap even while its re-arm is still
            // pacing, so publishing the pace alone would bounce the
            // queue the difference late.
            const cap_at = conn.queue_started_ms + QUEUE_LIFETIME_MS;
            const wake = @min(conn.retry_rearm_after_ms, cap_at);
            if (next_due.* == 0 or wake < next_due.*) next_due.* = wake;
            return false;
        }
        const delay: u32 = @intCast(@min(@as(i64, conn.retry_delay_ms), remaining));
        batch.addTimer(conn.retry_ident, delay, true, 0) catch {
            if (next_due.* == 0 or conn.retry_rearm_after_ms < next_due.*) {
                next_due.* = conn.retry_rearm_after_ms;
            }
            return false;
        };
        conn.retry_rearm_after_ms = 0;
        log.warn("outbound {s}: retry backoff re-armed after kernel rejected its arm", .{conn.remote_domain});
        return false;
    }

    pub fn sweepRetryRearms(self: *S2sDaemon, batch: *ChangeList) void {
        const now = self.now_ms();
        var next_due: i64 = 0;
        var doomed: [64]*OutboundConnection = undefined;
        var doomed_len: usize = 0;
        var it = self.pool.connections.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            if (!sweepRetryRearm(batch, conn, now, &next_due)) continue;
            // destroyOutbound removes the conn from the map under
            // iteration, so the failure waits for the loop to finish.
            // Past the collection bound the conn keeps its cleared
            // debt and the next pass fails it instead.
            if (doomed_len < doomed.len) {
                doomed[doomed_len] = conn;
                doomed_len += 1;
            }
        }
        for (doomed[0..doomed_len]) |conn| {
            self.failOutboundInitiation(batch, conn, "remote-server-timeout");
        }
        var it2 = self.pool.connections.valueIterator();
        while (it2.next()) |conn_ptr| {
            self.sweepNegotiationRearm(batch, conn_ptr.*, now, &next_due);
        }
        self.next_rearm_due_ms = next_due;
    }

    /// One conn's negotiation re-arm debt for the sweep: clear it when the
    /// pool handoff ended, re-stage it when the pace ripens inside the
    /// window, bounce the queue when the window is gone, and publish the
    /// earliest wake either way.
    fn sweepNegotiationRearm(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
        now: i64,
        next_due: *i64,
    ) void {
        if (conn.negotiation_rearm_after_ms == 0 or conn.negotiation_ident == 0) return;
        if (!conn.tls_pool_inflight) {
            conn.negotiation_rearm_after_ms = 0;
            return;
        }
        // The window decides before the pace does: a conn already past
        // the cap has nothing to re-arm for, and owing the debt until
        // the pace elapsed would bounce its queue a full interval late.
        const window = negotiationWindowMs(conn, now) orelse {
            conn.negotiation_rearm_after_ms = 0;
            conn.negotiation_ident = 0;
            markInflightQueueExpired(self, batch, conn);
            return;
        };
        if (now < conn.negotiation_rearm_after_ms) {
            // The cap decides at its own time even while the pace
            // is unripe: the wake is the earlier of the two, or
            // the bounce lands the difference late.
            var wake = conn.negotiation_rearm_after_ms;
            if (conn.negotiation_started_ms != 0) {
                wake = @min(wake, conn.negotiation_started_ms + NEGOTIATION_CAP_MS);
            }
            if (conn.queue_started_ms != 0) {
                wake = @min(wake, conn.queue_started_ms + QUEUE_LIFETIME_MS);
            }
            if (next_due.* == 0 or wake < next_due.*) next_due.* = wake;
            return;
        }
        batch.addTimer(conn.negotiation_ident, window, true, 0) catch {
            if (next_due.* == 0 or conn.negotiation_rearm_after_ms < next_due.*) {
                next_due.* = conn.negotiation_rearm_after_ms;
            }
            return;
        };
        conn.negotiation_refresh_pass = self.pass_seq;
        conn.negotiation_rearm_after_ms = 0;
        log.warn("outbound {s}: negotiation watchdog re-armed after kernel rejected its arm", .{conn.remote_domain});
    }

    /// Flush queued stanzas on an established outbound connection.
    /// Every flushed PendingStanza frees all three owned slices after its
    /// bytes and provenance enter the bounded lib/net outbox. Unsent
    /// outbox bytes arm a one-shot write event so the writable edge
    /// resumes them. Outbox byte-cap overflow is fail-closed; a stanza
    /// beyond the IPC payload cap is failed to the sender instead of
    /// wedging the queue.
    /// Answer one queued stanza with delivery-failed and free it: the
    /// shared tail of the oversize and allocation-failure rejections in
    /// the flush walk.
    fn failOneOutboundStanza(
        self: *S2sDaemon,
        batch: *ChangeList,
        stanza: connector_mod.PendingStanza,
        reason: []const u8,
    ) void {
        _ = outbound_stanza_failures.fetchAdd(1, .monotonic);
        self.sendDeliveryFailed(batch, stanza.origin_worker, stanza.from_jid, stanza.to_jid, reason);
        stanza.deinit(self.allocator);
    }

    pub fn flushOutboundStanzas(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) FlushOutboundResult {
        // Stanzas never drain before establishment completes: SASL success
        // only ends authentication, and the post-auth restart and features
        // are still outstanding there.
        if (!conn.post_auth_complete) return .alive;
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
                log.warn("outbound stanza too large for {s} ({d} bytes); delivery-failed", .{ conn.remote_domain, stanza.xml.len });
                self.failOneOutboundStanza(batch, stanza, "stanza-too-large");
                continue;
            }
            if (!stalled) {
                if (conn.queueStanzaWrite(self.allocator, stanza.origin_worker, stanza.from_jid, stanza.to_jid, stanza.xml)) {
                    stanza.deinit(self.allocator);
                    continue;
                } else |err| {
                    if (err == error.OutOfMemory) {
                        self.failOneOutboundStanza(batch, stanza, "internal-error");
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

    /// Udata for an outbound slot's fd events: the slot index plus the low
    /// bits of the slot generation that owns the fd being armed.
    pub fn outboundUdata(self: *S2sDaemon, slot: usize) usize {
        const wire = slot * UDATA_GEN_MOD + self.outbound_gens[slot] % UDATA_GEN_MOD;
        return OUTBOUND_UDATA_BASE + wire;
    }

    /// Udata for an inbound slot's fd events: the slot index plus the low
    /// bits of the slot generation that owns the fd being armed.
    pub fn inboundUdata(self: *S2sDaemon, slot: usize) usize {
        return INBOUND_UDATA_BASE + slot * UDATA_GEN_MOD + self.inbound_gens[slot] % UDATA_GEN_MOD;
    }

    /// Find the outbound slot for a given connection pointer.
    pub fn findOutboundSlot(self: *S2sDaemon, conn: *OutboundConnection) ?usize {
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
        self.bumpOutboundGen(slot);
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
        self.clearNegotiationDeadline(batch, conn);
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
    pub fn closeOutboundConn(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection) void {
        const reason = if (conn.error_msg.len > 0) conn.error_msg else "remote-server-timeout";
        self.destroyOutbound(batch, conn, reason, .error_timeout);
    }

    /// Close an outbound connection slot. Purges its staged kevent entries
    /// first: a same-iteration accept can reuse the fd number (T238/T277).
    /// Every exchange the conn still carries is answered before teardown,
    /// so a read error, EOF, parse error or write failure never leaves the
    /// submitting stream waiting for a verdict that can no longer arrive.
    pub fn closeOutbound(self: *S2sDaemon, batch: *ChangeList, slot: usize) void {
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
    pub fn getOrCreateOutbound(self: *S2sDaemon, batch: *ChangeList, domain: []const u8) !*OutboundConnection {
        if (self.pool.connections.get(domain)) |existing| {
            if (existing.isFailed()) self.closeOutboundConn(batch, existing);
        }
        return self.pool.getOrCreate(self.local_domain, domain);
    }

    /// Fail an outbound connection that never reached the wire. Every
    /// stanza queued on it is failed back to the core with `reason`, every
    /// pending db:verify is answered invalid, and the conn leaves the pool
    /// so the next delivery starts a fresh attempt.
    pub fn failOutboundInitiation(self: *S2sDaemon, batch: *ChangeList, conn: *OutboundConnection, reason: []const u8) void {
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
        // The negotiation deadline belongs to the dead attempt: left armed
        // it could fire while the next target still connects, and a reuse
        // at TCP completion would carry the dead target's elapsed window.
        self.clearNegotiationDeadline(batch, conn);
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
    pub fn failOutboundAttempt(
        self: *S2sDaemon,
        batch: *ChangeList,
        conn: *OutboundConnection,
        reason: []const u8,
    ) void {
        self.cancelResolve(conn);
        if (conn.fd >= 0) self.abortConnectAttempt(batch, conn);
        self.clearConnectDeadline(batch, conn);
        self.clearNegotiationDeadline(batch, conn);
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
        conn.retry_delay_ms = delay;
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

    /// Allocate a unique deadline ident for the connect, negotiation and
    /// inbound lifecycle timers. The counter never repeats within the
    /// process, so a stale fire matches nothing and is dropped.
    fn nextDeadlineIdent(self: *S2sDaemon) usize {
        const ident = CONNECT_DEADLINE_IDENT_BASE + self.next_deadline_ident;
        self.next_deadline_ident +%= 1;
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
    pub fn sendDeliveryFailed(self: *S2sDaemon, batch: *ChangeList, origin_worker: u16, from: []const u8, to: []const u8, reason: []const u8) void {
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
            self.clearInboundDeadline(batch, session);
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
        // A pending dialback exchange keyed to this slot can never deliver
        // its verdict now: the slot holds at most one session, so every
        // record for it is dead with the session. Release them at once
        // instead of occupying the callback conn's few verify slots until
        // the callback itself tears down.
        self.releaseDialbackForInbound(slot);
        self.inbound_gens[slot] +%= 1;

        // A closed session frees a descriptor, so a listener paused on
        // exhaustion can take connections again.
        self.resumeListener(batch);
    }

    /// Clear every pending dialback record keyed to an inbound slot across
    /// all outbound callback conns. The scan covers the pool map as well
    /// as the slot table: a conn whose async DNS is still pending lives
    /// only in the pool, and a db:verify sent later for a dead stream is
    /// a leaked exchange. Bounded by the conn and table sizes; a verdict
    /// arriving later matches nothing and is discarded as unmatched.
    fn releaseDialbackForInbound(self: *S2sDaemon, slot: usize) void {
        for (&self.outbound) |*slot_conn| {
            const conn = slot_conn.* orelse continue;
            releaseDialbackOnConn(conn, slot);
        }
        var it = self.pool.connections.valueIterator();
        while (it.next()) |conn_ptr| {
            releaseDialbackOnConn(conn_ptr.*, slot);
        }
    }

    fn releaseDialbackOnConn(conn: *OutboundConnection, slot: usize) void {
        for (&conn.db_pending) |*pending| {
            if (pending.in_use and pending.inbound_slot == slot) pending.* = .{};
        }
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
    pub fn sendInboundFeaturesTail(
        self: *S2sDaemon,
        batch: *ChangeList,
        session: *S2sSession,
    ) void {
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

/// One pass of the daemon's event loop: submit the staged changelist, poll
/// for events and dispatch each to its lane handler. Tests can drive the
/// loop one pass at a time through this function; main() is only setup
/// plus `while (daemon.running) runLoopPass(...)`.
///
/// While a write-arm retry is owed, the next poll must not block: the
/// retry needs the loop to come back with the fresh changelist, and a
/// blocking wait would park it until an unrelated event arrives.
pub fn runLoopPass(daemon: *S2sDaemon, loop: *EventLoop, batch: *ChangeList) void {
    daemon.pass_seq +%= 1;
    // The flag is set during event processing, so the timeout is derived
    // from it at submit time: a blocking wait here would park the re-arm
    // until an unrelated event arrives.
    const events = loop.submitAndPoll(batch.slice(), pollWaitMs(daemon)) catch |err| {
        log.err("event loop poll failed: {}", .{err});
        daemon.stop();
        return;
    };
    batch.reset();

    if (daemon.ipc_write_arm_retry) {
        daemon.ipc_write_arm_retry = false;
        daemon.rearmIpcWrites(batch);
    }

    for (events) |ev| dispatchLoopEvent(daemon, batch, ev);

    // The sweep runs after dispatch, not before it: a rejection receipt
    // delivered this pass creates its paced debt in dispatch, and only a
    // sweep ordered behind that can publish the wake the next poll needs.
    // Ordered ahead it would publish an empty deadline, and an idle loop
    // would sleep indefinitely with the debt unstaged and unpublished.
    daemon.sweepRetryRearms(batch);
}

fn dispatchLoopEvent(daemon: *S2sDaemon, batch: *ChangeList, ev: event_loop_mod.Event) void {
    switch (ev) {
        .signal => |s| handleLoopSignal(daemon, s),
        .fd_readable => |e| dispatchLoopReadable(daemon, batch, e),
        .fd_writable => |e| dispatchLoopWritable(daemon, batch, e),
        .timer => |t| daemon.handleTimerEvent(batch, t.ident, t.arm_failed),
        else => {},
    }
}

fn handleLoopSignal(daemon: *S2sDaemon, s: event_loop_mod.SignalEvent) void {
    if (s.signo == posix.SIG.TERM or s.signo == posix.SIG.INT) {
        log.info("received signal {d}, shutting down", .{s.signo});
        daemon.stop();
    } else if (s.signo == posix.SIG.USR1) {
        daemon.dumpResolverCounters();
    }
}

fn dispatchLoopReadable(daemon: *S2sDaemon, batch: *ChangeList, e: event_loop_mod.FdEvent) void {
    if (e.udata == DNS_UDATA) {
        daemon.handleResolverEvent(batch);
    } else if (e.udata == HANDSHAKE_PIPE_UDATA) {
        handleOutboundHandshakeCompletions(daemon, batch);
    } else if (e.udata == LISTENER_UDATA) {
        acceptInboundLoop(daemon, batch);
    } else if (e.udata == IPC_LISTEN_UDATA) {
        handleIpcAccept(daemon, batch);
    } else if (e.udata >= IPC_CLIENT_UDATA_BASE and e.udata < LISTENER_UDATA) {
        const ipc_slot = e.udata - IPC_CLIENT_UDATA_BASE;
        handleIpcReadable(daemon, batch, ipc_slot);
    } else if (e.udata >= OUTBOUND_UDATA_BASE and e.udata < IPC_CLIENT_UDATA_BASE) {
        const decoded = decodeFdUdata(e.udata - OUTBOUND_UDATA_BASE);
        if (validOutboundEvent(daemon, decoded, e.fd))
            handleOutboundReadable(daemon, batch, decoded.slot);
    } else if (e.udata >= INBOUND_UDATA_BASE and e.udata < OUTBOUND_UDATA_BASE) {
        const decoded = decodeFdUdata(e.udata - INBOUND_UDATA_BASE);
        if (validInboundEvent(daemon, decoded, e.fd))
            handleInboundReadable(daemon, batch, decoded.slot);
    }
}

/// Accept inbound S2S connections until the listen backlog drains.
fn acceptInboundLoop(daemon: *S2sDaemon, batch: *ChangeList) void {
    while (true) {
        const slot = daemon.acceptInbound() catch {
            daemon.pauseListener(batch);
            break;
        };
        if (slot == null) break;

        const session = daemon.getInbound(slot.?) orelse continue;
        // A lost read arm would leave the session in the
        // table with no interest and no deadline: close it.
        batch.addRead(session.fd, daemon.inboundUdata(slot.?)) catch {
            daemon.closeInbound(batch, slot.?);
            break;
        };
        // The lifecycle deadline starts at accept: a session that never
        // authenticates cannot hold the slot past its progress window.
        if (!daemon.armInboundDeadline(batch, session)) break;
    }
}

fn dispatchLoopWritable(daemon: *S2sDaemon, batch: *ChangeList, e: event_loop_mod.FdEvent) void {
    if (e.udata >= IPC_CLIENT_UDATA_BASE and e.udata < LISTENER_UDATA) {
        const ipc_slot = e.udata - IPC_CLIENT_UDATA_BASE;
        handleIpcWritable(daemon, batch, ipc_slot);
    } else if (e.udata >= OUTBOUND_UDATA_BASE and e.udata < IPC_CLIENT_UDATA_BASE) {
        const decoded = decodeFdUdata(e.udata - OUTBOUND_UDATA_BASE);
        if (validOutboundEvent(daemon, decoded, e.fd))
            handleOutboundWritable(daemon, batch, decoded.slot);
    } else if (e.udata >= INBOUND_UDATA_BASE and e.udata < OUTBOUND_UDATA_BASE) {
        const decoded = decodeFdUdata(e.udata - INBOUND_UDATA_BASE);
        if (validInboundEvent(daemon, decoded, e.fd))
            handleInboundWritable(daemon, batch, decoded.slot);
    }
}

/// Slot index and generation low bits encoded in a returned fd event.
const FdUdataDecode = struct { slot: usize, gen: usize };

fn decodeFdUdata(wire: usize) FdUdataDecode {
    return .{ .slot = wire / UDATA_GEN_MOD, .gen = wire % UDATA_GEN_MOD };
}

/// Whether a returned readiness event still belongs to the conn in its
/// slot: the fd must be the conn's live one and the encoded generation
/// must match the slot's current one. Anything else is a stale event
/// returned before the fd was closed or the target replaced; dispatching
/// it would run the state machine on the wrong socket generation, since
/// fd numbers recycle inside one loop iteration.
fn validOutboundEvent(daemon: *S2sDaemon, decoded: FdUdataDecode, fd: posix.fd_t) bool {
    if (decoded.slot >= MAX_OUTBOUND_CONNS) return false;
    const conn = daemon.outbound[decoded.slot] orelse return false;
    if (conn.fd != fd) return false;
    return daemon.outbound_gens[decoded.slot] % UDATA_GEN_MOD == decoded.gen;
}

/// Whether a returned readiness event still belongs to the session in its
/// slot, by the same rule as the outbound side: closeInbound bumps the
/// slot generation, so an event returned before the close can never drive
/// a session accepted later on the recycled fd number.
fn validInboundEvent(daemon: *S2sDaemon, decoded: FdUdataDecode, fd: posix.fd_t) bool {
    if (decoded.slot >= MAX_INBOUND_SESSIONS) return false;
    const session = daemon.inbound[decoded.slot] orelse return false;
    if (session.fd != fd) return false;
    return daemon.inbound_gens[decoded.slot] % UDATA_GEN_MOD == decoded.gen;
}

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

/// Poll timeout for one loop pass. While a write-arm retry is owed the loop
/// must come back immediately: the re-arm runs after `batch.reset()` and a
/// blocking wait would park it until an unrelated event arrives.
/// Monotonic milliseconds for the daemon's interval clocks, matching the
/// core worker's pacing clock: a wall clock step backward must not strand
/// a paced re-arm, nor a step forward mass-expire the queues.
pub fn monotonicMs() i64 {
    const ts = std.posix.clock_gettime(.MONOTONIC) catch unreachable;
    return @intCast(@divTrunc(ts.nsec, 1_000_000) + ts.sec * 1000);
}

fn pollTimeoutMs(retry_owed: bool) ?u32 {
    return if (retry_owed) 0 else null;
}

/// The wait ceiling the next poll must carry: zero while the IPC write
/// re-arm is owed, otherwise the delta to the nearest paced re-arm debt,
/// because a debt unpaid for lack of a wake never settles at all. Null
/// only when neither exists, the true idle case.
fn pollWaitMs(daemon: *const S2sDaemon) ?u32 {
    if (daemon.ipc_write_arm_retry) return 0;
    if (daemon.next_rearm_due_ms == 0) return null;
    const delta = daemon.next_rearm_due_ms - daemon.now_ms();
    if (delta <= 0) return 0;
    return @intCast(@min(delta, std.math.maxInt(u32)));
}

/// Verdict on a pending dialback callback. The peer's valid/invalid, or a
/// dialback error (XEP-0220 2.5): a Step-3 error verdict maps to
/// remote-server-not-found and our own failure to complete verification
/// maps to remote-server-timeout.
pub const DbVerdict = enum { valid, invalid, error_not_found, error_timeout };

/// flushOutboundStanzas can close its conn on a write or re-arm failure.
/// Callers must treat .closed as terminal for that dispatch.
pub const FlushOutboundResult = enum { alive, closed };

/// Convert transport TLSA records into `ssl.DaneRecord`. Both carry the raw
/// wire fields, so this is a field copy; out-of-range values stay, and the
/// module drops them in `RecordSet.init` through `Record.isUsable`.
pub fn convertTlsaRecords(alloc: std.mem.Allocator, tlsa_records: []const dns.TlsaRecord) ![]ssl.DaneRecord {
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

/// The opaque queued-stanza bytes the lifecycle tests queue; content is
/// never parsed, only counted.
const test_stanza = "<message to='b@them.example'><body>x</body></message>";

/// A loop-dispatch writable readiness event as the kevent return would
/// deliver it, for tests that drive the production dispatch seam.
fn writableEvent(fd: posix.fd_t, udata: usize) event_loop_mod.Event {
    return .{ .fd_writable = .{ .fd = fd, .udata = udata, .data = 0 } };
}

/// As `writableEvent`, for readable readiness.
fn readableEvent(fd: posix.fd_t, udata: usize) event_loop_mod.Event {
    return .{ .fd_readable = .{ .fd = fd, .udata = udata, .data = 0 } };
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
pub const PoisonOnFreeAllocator = struct {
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

    pub fn allocator(self: *PoisonOnFreeAllocator) std.mem.Allocator {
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
    pub fn checkQuarantine(self: *PoisonOnFreeAllocator) !void {
        for (self.quarantine[0..self.quarantine_len]) |q| {
            if (!std.mem.allEqual(u8, q.ptr[0..q.len], 0xA5)) return error.FreedMemoryWasWritten;
        }
    }

    /// Return every quarantined chunk to the backing allocator.
    pub fn releaseQuarantine(self: *PoisonOnFreeAllocator) void {
        for (self.quarantine[0..self.quarantine_len]) |q| {
            self.inner.rawFree(q.ptr[0..q.len], q.alignment, q.ret_addr);
        }
        self.quarantine_len = 0;
    }
};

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
    conn.post_auth_complete = true; // the dance this test skips ends here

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

test "S2sDaemon: an oversize stanza is delivery-failed instead of wedging the queue (T275)" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();

    const conn = link.conn;
    conn.handleAuthSuccess();
    conn.post_auth_complete = true; // the dance this test skips ends here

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

/// The failed initiation answered exactly one db:result verdict on the
/// submitting peer (type='invalid' or type='error' carrying `verdict_cond`),
/// nothing on any other session, and the delivery-failed notice carries
/// the failure reason.
pub fn expectInitiationFailure(daemon: *S2sDaemon, rig: anytype, expected_to: ?[]const u8, reason: []const u8, verdict_cond: []const u8) !void {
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
pub fn makeBufferOnlyClient(daemon: *S2sDaemon, alloc: std.mem.Allocator) void {
    const client = &daemon.ipc.clients[0];
    client.* = .{};
    client.fd = -1; // buffer-only; never flushed
    client.alloc = alloc;
    client.active = true;
    daemon.ipc_slot_workers[0] = 0;
    daemon.worker_ipc_slots[0] = 0;
}

pub fn makeBufferOnlyClientAt(daemon: *S2sDaemon, alloc: std.mem.Allocator, slot: usize) void {
    const client = &daemon.ipc.clients[slot];
    client.* = .{};
    client.fd = -1;
    client.alloc = alloc;
    client.active = true;
}

/// Exactly one delivery-failed frame is queued, with the expected routing
/// provenance. `consumed == bytes.len` catches both a missing suffix notice
/// and a duplicate notice for a stanza already written.
pub fn expectSingleDeliveryFailed(bytes: []const u8, reason: []const u8, from: []const u8, to: []const u8) !void {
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
pub fn expectDeliveryFailedSequence(bytes: []const u8, reason: []const u8, expected_froms: []const []const u8, to: []const u8) !void {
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

    daemon.handleTimerEvent(&cl, ident, false);
    try std.testing.expect(rig.conn.retry_ident == 0);
    try std.testing.expect(rig.conn.dns_key != 0);
    try std.testing.expectEqual(@as(usize, 1), rig.conn.pendingCount());
}

test "S2sDaemon: a rejected retry arm re-stages the backoff instead of firing early" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);
    makeBufferOnlyClient(&daemon, alloc);

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    const ident = rig.conn.retry_ident;
    try std.testing.expect(ident != 0);
    try std.testing.expect(rig.conn.retry_delay_ms != 0);

    // The kernel rejecting the arm is not elapsed time: firing here would
    // skip the ADR-13 backoff, and re-staging inline would spin the loop
    // while the rejection persists, so the receipt itself stages nothing.
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, true);
    try std.testing.expectEqual(ident, rig.conn.retry_ident);
    try std.testing.expect(rig.conn.dns_key == 0);
    try std.testing.expect(rig.conn.retry_rearm_after_ms != 0);
    try std.testing.expectEqual(@as(usize, 0), cl.count());

    // The paced sweep re-stages the same interval under the same ident
    // once the pace elapses, and no resolve is re-initiated.
    daemon.sweepRetryRearms(&cl);
    try std.testing.expectEqual(@as(usize, 0), cl.count());
    test_now_ms.store(test_now_ms.load(.monotonic) + 1500, .monotonic);
    daemon.sweepRetryRearms(&cl);
    var saw_rearm = false;
    for (cl.slice()) |ev| {
        const is_rearm = ev.filter == std.c.EVFILT.TIMER and ev.ident == ident and
            ev.flags & std.c.EV.ADD != 0;
        if (is_rearm) saw_rearm = true;
    }
    try std.testing.expect(saw_rearm);
    try std.testing.expect(rig.conn.dns_key == 0);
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

test "S2sDaemon: the published wake never sits later than the nearest cap" {
    // The pace on a re-arm debt can outlive the queue lifetime: a debt
    // stamped late in the window is still pacing when the cap arrives.
    // Publishing only the debt's own due would sleep the daemon past the
    // cap, so the sweep clips the wake at the cap instead.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);
    makeBufferOnlyClient(&daemon, alloc);

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    try std.testing.expect(rig.conn.retry_ident != 0);
    rig.conn.queue_started_ms = daemon.now_ms();

    // An unripe debt deep inside the window publishes its own due.
    rig.conn.retry_rearm_after_ms = daemon.now_ms() + 30_000;
    cl.reset();
    daemon.sweepRetryRearms(&cl);
    try std.testing.expectEqual(daemon.now_ms() + 30_000, daemon.next_rearm_due_ms);

    // The same debt paced past the cap publishes the cap instead: the
    // queue bounces at its lifetime even while the pace is unripe.
    const near_cap = 1_000_000 + QUEUE_LIFETIME_MS - 500;
    test_now_ms.store(near_cap, .monotonic);
    rig.conn.retry_rearm_after_ms = near_cap + 1_000;
    cl.reset();
    daemon.next_rearm_due_ms = 0;
    daemon.sweepRetryRearms(&cl);
    try std.testing.expectEqual(
        rig.conn.queue_started_ms + QUEUE_LIFETIME_MS,
        daemon.next_rearm_due_ms,
    );
}

test "S2sDaemon: a rejected backoff arm in a production pass publishes its wake" {
    // Drives runLoopPass itself: the kernel rejection is real (negative
    // timer data is EINVAL), the receipt is dispatched inside the pass,
    // and the sweep ordered behind dispatch must publish the wake the
    // next poll needs. The pre-reorder pass ran the sweep first and
    // published nothing, stranding an idle daemon until unrelated traffic.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);
    makeBufferOnlyClient(&daemon, alloc);

    const dead = try nsFixtureSocket();
    defer posix.close(dead.fd);
    daemon.resolver.setServer(try std.net.Address.parseIp("127.0.0.1", dead.port));

    const rig = try makeVerifyRig(alloc, &daemon, "them.example");
    defer posix.close(rig.submitter_peer);
    defer posix.close(rig.other_peer);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, rig.conn, .failed, null);
    const ident = rig.conn.retry_ident;
    try std.testing.expect(ident != 0);

    var loop = try EventLoop.init(alloc, 8);
    defer loop.deinit();
    daemon.event_loop = &loop;
    defer daemon.event_loop = null;

    // The bad arm stands in for the backoff arm the kernel refuses: same
    // ident, negative data, rejected synchronously with EINVAL.
    cl.reset();
    cl.buf[0] = posix.Kevent{
        .ident = ident,
        .filter = std.c.EVFILT.TIMER,
        .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
        .fflags = 0,
        .data = -1,
        .udata = 0,
    };
    cl.len = 1;

    try std.testing.expectEqual(@as(i64, 0), daemon.next_rearm_due_ms);
    runLoopPass(&daemon, &loop, &cl);

    // The debt exists and the pass published it: an idle daemon now wakes
    // for the paced re-arm instead of sleeping past it.
    try std.testing.expect(rig.conn.retry_rearm_after_ms != 0);
    try std.testing.expect(daemon.next_rearm_due_ms != 0);
    try std.testing.expect(pollWaitMs(&daemon) != null);
}

pub var test_now_ms = std.atomic.Value(i64).init(0);

pub fn testNowMs() i64 {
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
    daemon.handleTimerEvent(&cl, ident, false);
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

test "S2sDaemon: a stalled outbound negotiation fails the attempt at the deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    try std.testing.expect(conn.addPendingVerify(1, 0, "sid-1", "them.example", "us.example", "aaaa") != null);

    // A live listener completes the connect but never answers, so the conn
    // stalls mid-negotiation with the stream open unanswered.
    const live = try silentListener(false);
    defer posix.close(live.fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1", .port = live.port }}));
    const slot = daemon.findOutboundSlot(conn).?;
    // Synchronize with the kernel the way the production loop does: the
    // writable edge means the connect completed, so the stream-open write
    // below cannot race an in-progress nonblocking connect(2).
    var pfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);
    handleOutboundWritable(&daemon, &cl, slot);

    // Connect completion traded the connect deadline for the negotiation
    // deadline; the conn is now mid-stream-open.
    try std.testing.expectEqual(@as(usize, 0), conn.deadline_ident);
    const neg_ident = conn.negotiation_ident;
    try std.testing.expect(neg_ident != 0);
    try std.testing.expect(neg_ident >= CONNECT_DEADLINE_IDENT_BASE);
    try std.testing.expectEqual(connector_mod.OutboundState.stream_open, conn.state);

    const before = outbound_negotiation_expiries.load(.monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, neg_ident, false);

    // The expiry is a temporary failure (ADR-13): the attempt is torn down,
    // the queue and the pending verify survive for the retry, and the
    // backoff deadline is armed.
    try std.testing.expectEqual(before + 1, outbound_negotiation_expiries.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());
    try std.testing.expect(conn.hasPendingVerify());
    try std.testing.expectEqual(connector_mod.OutboundState.connecting, conn.state);

    // A second fire of the same ident is stale and changes nothing.
    cl.reset();
    daemon.handleTimerEvent(&cl, neg_ident, false);
    try std.testing.expectEqual(before + 1, outbound_negotiation_expiries.load(.monotonic));
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
}

test "S2sDaemon: stale readiness returned beside a negotiation expiry is dropped" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    // One live target, so the expiry exhausts the list and the conn backs
    // off with fd -1: the exact state a same-batch stale readiness event
    // would corrupt through slot-only dispatch.
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    const live = try silentListener(false);
    defer posix.close(live.fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1", .port = live.port }}));
    const slot = daemon.findOutboundSlot(conn).?;
    var pfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);
    handleOutboundWritable(&daemon, &cl, slot);
    const neg_ident = conn.negotiation_ident;
    try std.testing.expect(neg_ident != 0);
    const dead_fd = conn.fd;
    const dead_udata = daemon.outboundUdata(slot);

    // The expiry fires first in the batch, exactly as a kevent return can
    // order it: the attempt is torn down and the conn backs off.
    cl.reset();
    daemon.handleTimerEvent(&cl, neg_ident, false);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(conn.retry_ident != 0);

    // The writable event the kernel had already returned for the dead fd
    // dispatches behind the expiry. Slot-only dispatch would run
    // getsockopt(-1) into the abort path and panic in posix.close(-1);
    // generation validation must drop it before any of that.
    dispatchLoopEvent(&daemon, &cl, writableEvent(dead_fd, dead_udata));
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());

    // The readable readiness of the dead fd is dropped the same way: the
    // backoff and the queue survive untouched.
    dispatchLoopEvent(&daemon, &cl, readableEvent(dead_fd, dead_udata));
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expectEqual(@as(posix.fd_t, -1), conn.fd);
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());
}

test "S2sDaemon: stale readiness never drives the replacement target" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    const live1 = try silentListener(false);
    defer posix.close(live1.fd);
    const live2 = try silentListener(false);
    defer posix.close(live2.fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{
        .{ .addr = "127.0.0.1", .port = live1.port },
        .{ .addr = "127.0.0.1", .port = live2.port },
    }));
    const slot = daemon.findOutboundSlot(conn).?;
    var pfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);
    handleOutboundWritable(&daemon, &cl, slot);
    const neg_ident = conn.negotiation_ident;
    try std.testing.expect(neg_ident != 0);
    const dead_fd = conn.fd;
    const dead_udata = daemon.outboundUdata(slot);

    // The expiry advances to the second target: a fresh socket, possibly
    // the same fd number recycled inside one iteration.
    cl.reset();
    daemon.handleTimerEvent(&cl, neg_ident, false);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expectEqual(connector_mod.OutboundState.connecting, conn.state);
    const new_fd = conn.fd;
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);

    // The dead attempt's readiness dispatches behind the expiry. Whether
    // or not the number was recycled, the encoded generation is the dead
    // one: the replacement connect must not complete off the dead event.
    dispatchLoopEvent(&daemon, &cl, writableEvent(dead_fd, dead_udata));
    try std.testing.expectEqual(connector_mod.OutboundState.connecting, conn.state);
    try std.testing.expectEqual(new_fd, conn.fd);

    // Control: the replacement's own readiness, armed with the live
    // generation, still completes its connect.
    var pfd2 = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd2, 1000) > 0);
    dispatchLoopEvent(&daemon, &cl, writableEvent(conn.fd, daemon.outboundUdata(slot)));
    try std.testing.expectEqual(connector_mod.OutboundState.stream_open, conn.state);
}

test "S2sDaemon: target failover clears the previous negotiation deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    const live1 = try silentListener(false);
    defer posix.close(live1.fd);
    const live2 = try silentListener(false);
    defer posix.close(live2.fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{
        .{ .addr = "127.0.0.1", .port = live1.port },
        .{ .addr = "127.0.0.1", .port = live2.port },
    }));
    const slot = daemon.findOutboundSlot(conn).?;
    // The production first-target arm: connect completion on the writable
    // edge trades the connect deadline for the negotiation deadline.
    var pfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);
    handleOutboundWritable(&daemon, &cl, slot);
    try std.testing.expect(conn.negotiation_ident != 0);

    // The failover path that replaces the target must disarm the dead
    // attempt's negotiation deadline: left armed it could fire while the
    // next target still connects, and a reuse at its TCP completion would
    // carry the dead target's elapsed window.
    cl.reset();
    daemon.advanceOrFailOutbound(&cl, conn, "remote-server-timeout", .temporary);
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expectEqual(connector_mod.OutboundState.connecting, conn.state);
    // The dead ident's timer delete is staged for the kernel.
    var saw_delete = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.flags & std.c.EV.DELETE != 0) saw_delete = true;
    }
    try std.testing.expect(saw_delete);
}

test "S2sDaemon: negotiation refresh dies at the attempt lifecycle cap" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));

    // A conn that keeps producing progress cannot extend the negotiation
    // past the attempt cap: at the cap the refresh fails the attempt
    // exactly as the expiry would, queue and backoff semantics included.
    conn.negotiation_started_ms = daemon.now_ms() - NEGOTIATION_CAP_MS - 1;
    cl.reset();
    try std.testing.expect(!daemon.touchNegotiationDeadline(&cl, conn));
    try std.testing.expect(conn.retry_ident != 0);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
}

test "S2sDaemon: negotiation refresh dies at the queue lifetime" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));

    // The queue lifetime is enforced at refresh time, not only at the
    // backoff after the target list exhausts: a conn whose queue outlived
    // it fails instead of re-arming, and the undeliverable stanza bounces
    // per ADR-13 instead of waiting out another backoff.
    conn.queue_started_ms = daemon.now_ms() - QUEUE_LIFETIME_MS - 1;
    cl.reset();
    try std.testing.expect(!daemon.touchNegotiationDeadline(&cl, conn));
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: inbound refresh dies at the lifecycle cap" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));

    // However much progress a peer shows, the session may not extend past
    // the cap: the refresh closes it exactly as the expiry would.
    in1.session.deadline_started_ms = daemon.now_ms() - INBOUND_CAP_MS - 1;
    const gen0 = daemon.inbound_gens[1];
    cl.reset();
    try std.testing.expect(!daemon.touchInboundDeadline(&cl, in1.session));
    try std.testing.expect(daemon.getInbound(1) == null);
    try std.testing.expectEqual(gen0 +% 1, daemon.inbound_gens[1]);
}

test "S2sDaemon: a full changelist fails the mandatory deadline arm" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // Inbound: the arm is mandatory because an unarmed session would hold
    // its slot forever, so a staging failure closes it and counts (L5).
    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [1]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.addRead(9001, 0);
    const closes0 = daemon.inbound_kevent_closes;
    try std.testing.expect(!daemon.armInboundDeadline(&cl, in1.session));
    try std.testing.expect(daemon.getInbound(1) == null);
    try std.testing.expectEqual(closes0 + 1, daemon.inbound_kevent_closes);

    // Outbound: the same mandatory arm fails the attempt instead of
    // leaving the conn untimed. The backoff retry arm cannot stage in the
    // still-full changelist either, so the failure chain ends in the
    // honest initiation failure: nothing hangs without a deadline.
    daemon.bindResolver();
    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    const closes1 = daemon.outbound_kevent_closes;
    cl.reset();
    try cl.addRead(9002, 0);
    try std.testing.expect(!daemon.armNegotiationDeadline(&cl, conn));
    try std.testing.expectEqual(closes1 + 1, daemon.outbound_kevent_closes);
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: negotiation refresh coalesces inside one pass and expiry cancels it" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    daemon.outbound[0] = conn;
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const ident = conn.negotiation_ident;

    // Inside one loop pass the first staged add already covers later
    // refreshes of the same timer: no duplicate adds accumulate.
    daemon.pass_seq = 7;
    cl.reset();
    try std.testing.expect(daemon.touchNegotiationDeadline(&cl, conn));
    const after_first = cl.count();
    try std.testing.expectEqual(@as(usize, 1), after_first);
    try std.testing.expect(daemon.touchNegotiationDeadline(&cl, conn));
    try std.testing.expectEqual(after_first, cl.count());

    // A progress refresh staged earlier in the batch the expiry returns
    // in must not survive the teardown as an ownerless one-shot: the
    // expiry wins, and its cancel removes the staged add outright. The
    // delete still goes down because the original arm lives kernel-side:
    // cancelling only the refresh would leave the old callout firing into
    // an owner that already cleared the ident.
    daemon.handleTimerEvent(&cl, ident, false);
    var adds: usize = 0;
    var deletes: usize = 0;
    for (cl.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER or ev.ident != ident) continue;
        if (ev.flags & std.c.EV.ADD != 0) adds += 1;
        if (ev.flags & std.c.EV.DELETE != 0) deletes += 1;
    }
    try std.testing.expectEqual(@as(usize, 0), adds);
    try std.testing.expectEqual(@as(usize, 1), deletes);
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);
}

test "S2sDaemon: a negotiation fire during the pool handoff restarts the window" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    daemon.outbound[0] = conn;
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const ident = conn.negotiation_ident;

    // The conn waits on the handshake pool, not the peer: the fire must
    // not tear it down under the pool's handoff (resetAttemptState asserts
    // the handoff is over), so the window starts over instead.
    conn.tls_pool_inflight = true;
    defer conn.tls_pool_inflight = false;
    const before = outbound_negotiation_expiries.load(.monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, false);
    try std.testing.expectEqual(before, outbound_negotiation_expiries.load(.monotonic));
    try std.testing.expectEqual(ident, conn.negotiation_ident);
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    var saw_rearm = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == ident and ev.flags & std.c.EV.ADD != 0)
            saw_rearm = true;
    }
    try std.testing.expect(saw_rearm);

    // A re-arm that cannot stage leaves the conn waiting on the bounded
    // pool completion, which re-arms mandatory: it must not fail the
    // attempt under the handoff.
    var full_scratch: [1]posix.Kevent = undefined;
    var full_cl = ChangeList.init(&full_scratch);
    try full_cl.addRead(9003, 0);
    daemon.handleTimerEvent(&full_cl, ident, false);
    try std.testing.expectEqual(before, outbound_negotiation_expiries.load(.monotonic));
    try std.testing.expectEqual(ident, conn.negotiation_ident);
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
}

test "S2sDaemon: negotiation expiry at the queue lifetime bounces instead of advancing targets" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    // Two silent targets: without the queue-lifetime check the expiry
    // would advance to the second target and connect it, all for a
    // stanza whose queue can no longer be served.
    const live1 = try silentListener(false);
    defer posix.close(live1.fd);
    const live2 = try silentListener(false);
    defer posix.close(live2.fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{
        .{ .addr = "127.0.0.1", .port = live1.port },
        .{ .addr = "127.0.0.1", .port = live2.port },
    }));
    const slot = daemon.findOutboundSlot(conn).?;
    var pfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);
    handleOutboundWritable(&daemon, &cl, slot);
    const neg_ident = conn.negotiation_ident;
    try std.testing.expect(neg_ident != 0);
    try std.testing.expect(conn.next_idx < conn.targets.len);

    // The fire lands past the queue lifetime: the stanza is undeliverable
    // no matter how many targets remain, so the bounce answers the queue
    // and the conn leaves the pool instead of advancing.
    test_now_ms.store(1_000_000 + 121_000, .monotonic);
    makeBufferOnlyClient(&daemon, alloc);
    cl.reset();
    daemon.handleTimerEvent(&cl, neg_ident, false);
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: the pool handoff re-arm is clipped by the lifecycle caps" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    daemon.outbound[0] = conn;
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const ident = conn.negotiation_ident;

    conn.tls_pool_inflight = true;
    defer conn.tls_pool_inflight = false;

    // 100 s into the caps: the re-arm is the 20 s the lifecycle has left,
    // not a fresh 30 s window; the pool timeout is operator-configurable
    // and can exceed the caps, so an unclipped re-arm would extend the
    // negotiation past them.
    test_now_ms.store(1_000_000 + 100_000, .monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, false);
    try std.testing.expectEqual(@as(?u32, 20_000), stagedRetryDelayMs(&cl, ident));

    // Past the caps no re-arm stages at all: the conn waits on the bounded
    // pool completion, whose mandatory re-arm fails the attempt instead.
    test_now_ms.store(1_000_000 + 121_000, .monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, false);
    try std.testing.expectEqual(@as(?u32, null), stagedRetryDelayMs(&cl, ident));
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
}

test "S2sDaemon: negotiation touch during the pool handoff never tears down the conn" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    daemon.outbound[0] = conn;
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const ident = conn.negotiation_ident;
    conn.state = .tls_handshake;

    // The proceed handoff is in flight and the queue lifetime has passed:
    // the touch must not reset attempt state the pool still owns. It is a
    // no-op instead; the completion re-evaluates the bounds once the fd
    // and TLS objects are back under loop ownership.
    conn.tls_pool_inflight = true;
    test_now_ms.store(1_000_000 + 121_000, .monotonic);
    cl.reset();
    try std.testing.expect(daemon.touchNegotiationDeadline(&cl, conn));
    try std.testing.expectEqual(ident, conn.negotiation_ident);
    try std.testing.expectEqual(connector_mod.OutboundState.tls_handshake, conn.state);
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);

    // The same no-op holds when the changelist cannot take the arm: no
    // failure path may run under the handoff either.
    var full_scratch: [1]posix.Kevent = undefined;
    var full_cl = ChangeList.init(&full_scratch);
    try full_cl.addRead(9004, 0);
    try std.testing.expect(daemon.touchNegotiationDeadline(&full_cl, conn));
    try std.testing.expectEqual(ident, conn.negotiation_ident);
    try std.testing.expectEqual(connector_mod.OutboundState.tls_handshake, conn.state);

    // Control: once the handoff is over the identical touch applies the
    // lifecycle bound and fails the attempt.
    conn.tls_pool_inflight = false;
    makeBufferOnlyClient(&daemon, alloc);
    cl.reset();
    try std.testing.expect(!daemon.touchNegotiationDeadline(&cl, conn));
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}

test "S2sDaemon: outbound negotiation refresh requires meaningful progress" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    const live = try silentListener(false);
    defer posix.close(live.fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    const res = try fabricateResolution(alloc, &.{.{ .addr = "127.0.0.1", .port = live.port }});
    daemon.deliverResolution(&cl, conn, .resolved, res);
    const slot = daemon.findOutboundSlot(conn).?;
    var pfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.OUT, .revents = 0 }};
    try std.testing.expect(try posix.poll(&pfd, 1000) > 0);
    handleOutboundWritable(&daemon, &cl, slot);
    const neg_ident = conn.negotiation_ident;
    try std.testing.expect(neg_ident != 0);

    // A silent peer refreshes nothing: a readable dispatch that receives
    // no bytes stages no EV_ADD for the deadline.
    cl.reset();
    handleOutboundReadable(&daemon, &cl, slot);
    try std.testing.expect(daemon.outbound[slot] == conn);
    for (cl.slice()) |ev| {
        try std.testing.expect(!(ev.filter == std.c.EVFILT.TIMER and ev.ident == neg_ident));
    }

    // Genuine progress refreshes the window in place under the same
    // ident: the peer answers with its stream open and features, and the
    // features decision moves the state machine forward.
    // The client's POLLOUT means its connect completed, but the final ACK
    // can still be in flight through loopback netisr: wait for the accept
    // queue entry the way the production loop would, instead of eating a
    // sporadic EAGAIN here (ReleaseSafe flake).
    var afd = [1]posix.pollfd{.{ .fd = live.fd, .events = std.c.POLL.IN, .revents = 0 }};
    try std.testing.expect(try posix.poll(&afd, 1000) > 0);
    const peer_fd = posix.accept(live.fd, null, null, posix.SOCK.NONBLOCK) catch
        return error.TestUnexpectedResult;
    defer posix.close(peer_fd);
    const reply = "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams'" ++
        " xmlns:db='jabber:server:dialback'" ++
        " from='them.example' to='us.example' version='1.0' id='sid-1'>" ++
        "<stream:features>" ++
        "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>" ++
        "</stream:features>";
    _ = try posix.write(peer_fd, reply);
    // Synchronize with the kernel the way the production loop does: the
    // readable edge means the peer's bytes are in the receive buffer, so
    // the parse below cannot race their loopback delivery.
    var prfd = [1]posix.pollfd{.{ .fd = conn.fd, .events = std.c.POLL.IN, .revents = 0 }};
    try std.testing.expect(try posix.poll(&prfd, 1000) > 0);
    cl.reset();
    handleOutboundReadable(&daemon, &cl, slot);
    try std.testing.expect(daemon.outbound[slot] == conn);
    try std.testing.expectEqual(neg_ident, conn.negotiation_ident);
    var saw_rearm = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == neg_ident) {
            try std.testing.expect(ev.flags & std.c.EV.ADD != 0);
            try std.testing.expectEqual(@as(@TypeOf(ev.data), NEGOTIATION_DEADLINE_MS), ev.data);
            saw_rearm = true;
        }
    }
    try std.testing.expect(saw_rearm);
}

test "S2sDaemon: an unauthenticated inbound session dies at the lifecycle deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));
    const ident = in1.session.deadline_ident;
    try std.testing.expect(ident != 0);
    var saw_arm = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == ident) saw_arm = true;
    }
    try std.testing.expect(saw_arm);

    // The session never opens its stream: the deadline closes it, the slot
    // generation advances, and the expiry is counted.
    const gen0 = daemon.inbound_gens[1];
    const before = inbound_lifecycle_expiries.load(.monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, false);
    try std.testing.expect(daemon.getInbound(1) == null);
    try std.testing.expectEqual(gen0 +% 1, daemon.inbound_gens[1]);
    try std.testing.expectEqual(before + 1, inbound_lifecycle_expiries.load(.monotonic));

    // A second fire matches nothing and does not close or count again.
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, false);
    try std.testing.expectEqual(before + 1, inbound_lifecycle_expiries.load(.monotonic));
}

test "S2sDaemon: inbound stream progress re-arms the lifecycle deadline" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));
    const ident = in1.session.deadline_ident;
    try std.testing.expect(ident != 0);

    // Feeding the stream open is meaningful progress, so the batch carries
    // a fresh EV_ADD for the same timer ident.
    cl.reset();
    const stream_open = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='them.example' to='us.example' version='1.0'>";
    _ = try posix.write(in1.peer_fd, stream_open);
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) != null);
    try std.testing.expectEqual(ident, in1.session.deadline_ident);
    var saw_rearm = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == ident) {
            try std.testing.expect(ev.flags & std.c.EV.ADD != 0);
            try std.testing.expectEqual(@as(@TypeOf(ev.data), INBOUND_DEADLINE_MS), ev.data);
            saw_rearm = true;
        }
    }
    try std.testing.expect(saw_rearm);

    // A peer padding the stream refreshes nothing: in-stream whitespace
    // keepalives are not part of the negotiation vocabulary, so the batch
    // carries no EV_ADD for the deadline.
    cl.reset();
    _ = try posix.write(in1.peer_fd, "   \r\n  ");
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) != null);
    for (cl.slice()) |ev| {
        const is_refresh = ev.filter == std.c.EVFILT.TIMER and ev.ident == ident and
            ev.flags & std.c.EV.ADD != 0;
        try std.testing.expect(!is_refresh);
    }
}

test "S2sDaemon: an unrecognized negotiation-namespace element refreshes nothing inbound" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));
    const ident = in1.session.deadline_ident;
    try std.testing.expect(ident != 0);

    // Post-TLS pre-authentication: SASL and dialback elements are legal
    // here, so the namespace alone cannot tell progress from noise.
    const stream_open = "<stream:stream xmlns='jabber:server'" ++
        " xmlns:stream='http://etherx.jabber.org/streams'" ++
        " xmlns:db='jabber:server:dialback'" ++
        " from='them.example' to='us.example' version='1.0'>";
    _ = try posix.write(in1.peer_fd, stream_open);
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) != null);
    in1.session.stream.tlsEstablished();

    // An element that merely borrows the SASL namespace is not part of
    // the protocol: the batch carries no EV_ADD for the deadline.
    cl.reset();
    _ = try posix.write(in1.peer_fd, "<garbage xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>");
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) != null);
    for (cl.slice()) |ev| {
        const is_refresh = ev.filter == std.c.EVFILT.TIMER and ev.ident == ident and
            ev.flags & std.c.EV.ADD != 0;
        try std.testing.expect(!is_refresh);
    }

    // Control: accepted protocol vocabulary does refresh. A db:verify
    // opening is consumed by the dispatcher, so the batch re-arms.
    cl.reset();
    _ = try posix.write(in1.peer_fd, "<db:verify from='them.example' to='us.example' id='v1'>k</db:verify>");
    handleInboundReadable(&daemon, &cl, 1);
    try std.testing.expect(daemon.getInbound(1) != null);
    var saw_rearm = false;
    for (cl.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == ident and
            ev.flags & std.c.EV.ADD != 0) saw_rearm = true;
    }
    try std.testing.expect(saw_rearm);
}

test "S2sDaemon: an authenticated inbound session's lingering deadline never fires" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    const in1 = try makeTestInbound(alloc, &daemon, 1);
    defer posix.close(in1.peer_fd);
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armInboundDeadline(&cl, in1.session));
    const ident = in1.session.deadline_ident;

    // A batchless path can leave the deadline armed past authentication;
    // the fire drops it instead of closing an established session.
    in1.session.stream.setAuthenticated();
    const before = inbound_lifecycle_expiries.load(.monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, false);
    try std.testing.expect(daemon.getInbound(1) == in1.session);
    try std.testing.expectEqual(before, inbound_lifecycle_expiries.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), in1.session.deadline_ident);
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

test "S2sDaemon: a TLSA answer with only unparsable records is present as malformed placeholders" {
    const alloc = std.testing.allocator;
    const wire = @import("wire");
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    // A present answer enters inbound verification, which needs the
    // verifier context built; the session has no TLS link, so the verify
    // itself bows out and dialback decides, exactly as in production.
    try ensureTestTlsContexts(&daemon);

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

    // One TLSA RR whose rdata is too short to parse: the record still
    // arrived, so the answer is .present, with the wire bytes carried as
    // the malformed placeholder the verifier counts but never matches.
    const rrs = try alloc.alloc(wire.Rr, 1);
    rrs[0] = .{
        .name = try alloc.dupe(u8, "_5269._tcp.them.example"),
        .rtype = @intFromEnum(dns_async.RType.tlsa),
        .class = 3, // CH is wrong but harmless; only rtype gates the walk
        .ttl = 300,
        .rdata = try alloc.dupe(u8, &.{ 0x03, 0x01 }),
    };
    applyInboundDaneResult(&daemon, in1.session, .resolved, .{ .rrs = rrs, .ttl = 300 });
    try std.testing.expectEqual(dns_async.TlsaStatus.present, in1.session.dane_tlsa_status);
    try std.testing.expectEqual(@as(usize, 1), in1.session.dane_tlsa_records.len);
    try std.testing.expectEqual(@as(u8, 255), in1.session.dane_tlsa_records[0].usage);
    try std.testing.expectEqual(
        @as(usize, 0),
        in1.session.dane_tlsa_records[0].association_data.len,
    );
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
    daemon.handleTimerEvent(&cl, 1, false);
    try std.testing.expect(conn.state == .connecting);
    try std.testing.expect(conn.fd >= 0);
    try std.testing.expect(conn.deadline_ident != 0);
    try std.testing.expect(conn.retry_ident == 0);

    // The real ident still fires; the exhausted list backs the conn off
    // (ADR-13) instead of dropping it.
    daemon.handleTimerEvent(&cl, conn.deadline_ident, false);
    try std.testing.expect(conn.deadline_ident == 0);
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    try std.testing.expect(conn.retry_ident != 0);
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
    daemon.handleTimerEvent(&batch, LISTENER_RESUME_IDENT, false);
    try std.testing.expect(!daemon.listener_paused);
    try std.testing.expectEqual(@as(usize, 1), batch.count());
    try std.testing.expectEqual(std.c.EVFILT.READ, batch.slice()[0].filter);
    try std.testing.expectEqual(std.c.EV.ENABLE, batch.slice()[0].flags);

    // The descriptor belongs to the test: deinit must not close it.
    daemon.listener_fd = -1;
}

test "S2sDaemon: stanzas never drain before post-auth negotiation completes" {
    // SASL success alone only ends authentication: the restart and the
    // post-auth features are still outstanding, so neither the flush path
    // nor a writable edge may let queued stanzas out.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    var link = try makeTestTlsLink(&daemon, "them.example");
    defer link.deinit();

    const conn = link.conn;
    conn.handleAuthSuccess();
    try std.testing.expect(!conn.post_auth_complete);

    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    _ = daemon.flushOutboundStanzas(&cl, conn);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());

    // The completed post-auth negotiation is the gate opening.
    conn.post_auth_complete = true;
    _ = daemon.flushOutboundStanzas(&cl, conn);
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
}

test "S2sDaemon: a pool-inflight conn past the lifecycle cap bounces its queue" {
    // The handshake pool owns fd and TLS when the clipped deadline fires at
    // the cap: the queue is undeliverable and bounces now, while the conn
    // stays structurally until the guaranteed completion tears it down.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    daemon.outbound[0] = conn;
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const ident = conn.negotiation_ident;

    conn.tls_pool_inflight = true;
    defer conn.tls_pool_inflight = false;

    test_now_ms.store(1_000_000 + 121_000, .monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, false);

    try std.testing.expect(conn.queue_expired_inflight);
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);
    // The conn stays in the pool only until the completion, which is
    // guaranteed and bounded; nothing re-arms a timer for it.
    try std.testing.expect(daemon.pool.connections.get("them.example") == conn);
    for (cl.slice()) |ev| {
        try std.testing.expect(!(ev.filter == std.c.EVFILT.TIMER and ev.ident == ident));
    }
}

test "S2sDaemon: a rejected negotiation arm past the cap marks and bounces at once" {
    // The arm_failed dispatch used to return before evaluating the cap:
    // the conn kept its queue, unmarked, until the pool completion, an
    // interval the operator controls and can stretch past the queue
    // lifetime. The rejection receipt must evaluate the cap first.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    daemon.outbound[0] = conn;
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const ident = conn.negotiation_ident;

    conn.tls_pool_inflight = true;
    defer conn.tls_pool_inflight = false;

    test_now_ms.store(1_000_000 + 121_000, .monotonic);
    cl.reset();
    daemon.handleTimerEvent(&cl, ident, true);

    try std.testing.expect(conn.queue_expired_inflight);
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
    try std.testing.expectEqual(@as(usize, 0), conn.negotiation_ident);
    try std.testing.expectEqual(@as(i64, 0), conn.negotiation_rearm_after_ms);
}

test "S2sDaemon: a rejected negotiation arm inside the window owes the paced sweep" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    daemon.outbound[0] = conn;
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try std.testing.expect(daemon.armNegotiationDeadline(&cl, conn));
    const ident = conn.negotiation_ident;

    conn.tls_pool_inflight = true;
    defer conn.tls_pool_inflight = false;

    cl.reset();
    daemon.handleTimerEvent(&cl, ident, true);
    // No bounce, no inline re-arm: the paced debt stands instead.
    try std.testing.expect(!conn.queue_expired_inflight);
    try std.testing.expectEqual(@as(usize, 1), conn.pendingCount());
    try std.testing.expect(conn.negotiation_rearm_after_ms != 0);
    for (cl.slice()) |ev| {
        try std.testing.expect(!(ev.filter == std.c.EVFILT.TIMER and ev.ident == ident));
    }

    // Before the pace elapses the sweep declines, but the debt feeds the
    // idle wait timeout through next_rearm_due_ms either way.
    cl.reset();
    daemon.sweepRetryRearms(&cl);
    try std.testing.expect(conn.negotiation_rearm_after_ms != 0);
    try std.testing.expectEqual(conn.negotiation_rearm_after_ms, daemon.next_rearm_due_ms);
    for (cl.slice()) |ev| {
        try std.testing.expect(!(ev.filter == std.c.EVFILT.TIMER and ev.ident == ident));
    }

    // Past the pace the sweep re-stages the watchdog, clipped by the caps.
    test_now_ms.store(1_000_000 + 1_500, .monotonic);
    cl.reset();
    daemon.sweepRetryRearms(&cl);
    try std.testing.expectEqual(@as(i64, 0), conn.negotiation_rearm_after_ms);
    var restaged = false;
    for (cl.slice()) |ev| {
        const is_rearm = ev.filter == std.c.EVFILT.TIMER and ev.ident == ident and
            ev.flags & std.c.EV.ADD != 0;
        if (is_rearm) restaged = true;
    }
    try std.testing.expect(restaged);
}

test "S2sDaemon: delivery to a marked pool-inflight conn bounces at once" {
    // Once the cap marks the conn, the completion teardown will never
    // deliver anything: a stanza accepted now would sit past the cap for
    // a delivery that cannot happen, so the bounce is immediate.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    conn.queue_expired_inflight = true;

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.handleDelivery(
        &cl,
        0,
        "a@us.example",
        "b@them.example",
        "<message to='b@them.example'><body>x</body></message>",
    );
    try std.testing.expectEqual(@as(usize, 0), conn.pendingCount());
}

test "S2sDaemon: the sweep bounces a past-cap queue even inside the pace" {
    // Pace ordering: a rejection close to the cap must not stretch the
    // bounce past the queue lifetime. The cap is evaluated before the
    // pace, so the debt being unripe never defers the expiry itself.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    conn.retry_ident = 77;
    // The debt is a full pace interval in the future...
    conn.retry_rearm_after_ms = daemon.now_ms() + 60_000;
    // ...but the queue is already at its lifetime.
    test_now_ms.store(1_000_000 + 121_000, .monotonic);

    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    daemon.sweepRetryRearms(&cl);

    // The initiation failed outright: the conn left the pool with its
    // queue, and no re-arm was staged for the dead timer. Nothing conn-
    // shaped may be dereferenced past this point.
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
    for (cl.slice()) |ev| {
        const dead_arm = ev.filter == std.c.EVFILT.TIMER and ev.ident == 77 and
            ev.flags & std.c.EV.ADD != 0;
        try std.testing.expect(!dead_arm);
    }
}

test "S2sDaemon: a paced debt bounds the idle poll wait" {
    // The debt exists because no kernel timer does: a null wait would
    // never wake to settle it. The ceiling is the delta to the published
    // due stamp, zero once due, null only when nothing is owed.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    try std.testing.expectEqual(@as(?u32, null), pollWaitMs(&daemon));

    daemon.ipc_write_arm_retry = true;
    try std.testing.expectEqual(@as(?u32, 0), pollWaitMs(&daemon));
    daemon.ipc_write_arm_retry = false;

    daemon.next_rearm_due_ms = daemon.now_ms() + 700;
    const wait1 = pollWaitMs(&daemon).?;
    try std.testing.expect(wait1 > 0 and wait1 <= 700);

    daemon.next_rearm_due_ms = daemon.now_ms() - 1;
    try std.testing.expectEqual(@as(?u32, 0), pollWaitMs(&daemon));
}

test "S2sDaemon: a replacement target never opens for a queue past its lifetime" {
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();
    daemon.bindResolver();
    daemon.now_ms = testNowMs;
    test_now_ms.store(1_000_000, .monotonic);

    const conn = try daemon.pool.getOrCreate(daemon.local_domain, "them.example");
    try conn.queueStanza(alloc, 0, "a@us.example", "b@them.example", test_stanza);
    conn.queue_started_ms = daemon.now_ms();
    var scratch: [16]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    // Real listeners: the connect neither fails synchronously nor completes,
    // so the target list stays mid-walk for the advance below.
    const live1 = try silentListener(false);
    defer posix.close(live1.fd);
    const live2 = try silentListener(false);
    defer posix.close(live2.fd);
    daemon.deliverResolution(&cl, conn, .resolved, try fabricateResolution(alloc, &.{
        .{ .addr = "127.0.0.1", .port = live1.port },
        .{ .addr = "127.0.0.1", .port = live2.port },
    }));
    try std.testing.expect(conn.next_idx < conn.targets.len);

    test_now_ms.store(1_000_000 + 121_000, .monotonic);
    cl.reset();
    daemon.advanceOrFailOutbound(&cl, conn, "remote-server-timeout", .temporary);

    // The dead queue bounces instead of walking the remaining target.
    try std.testing.expect(daemon.pool.connections.get("them.example") == null);
}
