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
const event_loop_mod = @import("event_loop");
const EventLoop = event_loop_mod.EventLoop;
const ChangeList = event_loop_mod.ChangeList;
const ssl = @import("ssl");
const SslContext = ssl.SslContext;
const conf = @import("conf");
const schema = @import("schema");
const handshake_pool_mod = @import("handshake_pool");

const log = std.log.scoped(.@"xmppd-s2s");

const daemon_mod = @import("daemon.zig");
const DNS_UDATA = daemon_mod.DNS_UDATA;
const HANDSHAKE_PIPE_UDATA = daemon_mod.HANDSHAKE_PIPE_UDATA;
const IPC_LISTEN_UDATA = daemon_mod.IPC_LISTEN_UDATA;
const LISTENER_UDATA = daemon_mod.LISTENER_UDATA;
const S2S_CHANGE_BUF = daemon_mod.S2S_CHANGE_BUF;
const S2sDaemon = daemon_mod.S2sDaemon;

// Force analysis of sibling files whose tests otherwise never run.
comptime {
    _ = @import("daemon.zig");
    _ = @import("inbound.zig");
    _ = @import("outbound.zig");
    _ = @import("dialback_verify.zig");
    _ = @import("ipc.zig");
    _ = @import("testrig.zig");
}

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

/// Load the system PKIX trust store onto one shared context at startup.
/// Never fatal: a host without CA certificates loses TLSA usages 0/1 and
/// the PKIX fallback for the connections involved, while usages 2 and 3
/// verify exactly as before, so the warning says precisely what degrades.
fn loadSystemTrustWarn(ctx: *SslContext, what: []const u8, probe_dir: []const u8) void {
    ctx.loadSystemTrust(probe_dir) catch |err| {
        log.warn("no CA trust store for the {s} context ({}): TLSA usages 0/1 and the PKIX fallback will fail; usages 2/3 are unaffected", .{ what, err });
    };
}

/// Load the system trust store onto every shared context that verifies:
/// the outbound DANE client, the outbound PKIX client and the inbound
/// DANE verifier.
fn loadDaemonTrustStores(daemon: *S2sDaemon, probe_dir: []const u8) void {
    loadSystemTrustWarn(&daemon.tls_client_ctx_dane.?, "outbound DANE client", probe_dir);
    loadSystemTrustWarn(&daemon.tls_client_ctx_ca.?, "outbound PKIX client", probe_dir);
    loadSystemTrustWarn(&daemon.dane_verify_ctx.?, "inbound DANE verifier", probe_dir);
}

/// Start the handshake pool lanes and log their shape. The pool's threads
/// share the daemon's TLS contexts, and store loads race under threads:
/// this runs only after every context is final.
fn startHandshakePoolLanes(pool: *handshake_pool_mod.Pool, v: *const schema.Sections) !void {
    try pool.start();
    log.info("outbound TLS handshake pool: {d} lanes, {d} active + {d} queued per lane, timeout {d} ms", .{
        pool.lanes.len,        v.tls.handshake_concurrency,
        v.tls.handshake_queue, v.tls.handshake_timeout_ms,
    });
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
    try initHandshakePool(&handshake_pool, allocator, v);
    defer handshake_pool.deinit();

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

    try configureDaemonTls(&daemon, cert_path, key_path);
    // TLSA usages 0 and 1 and the PKIX fallback verify against the trust
    // store; usages 2 and 3 never consult it. A host without CA
    // certificates keeps the daemon up with a loud warning rather than
    // failing startup: its usage 2/3 federation is unaffected.
    // The chain-semantics probe needs a private writable scratch
    // directory for the few milliseconds of trust loading: the IPC
    // socket's directory is the daemon's own runtime area, writable by
    // the same identity that binds the socket. A socket path without a
    // directory component leaves the probe without scratch: the chain
    // semantics probe then fails closed rather than writing into a
    // directory the operator never chose.
    loadDaemonTrustStores(&daemon, std.fs.path.dirname(v.s2s.socket) orelse "");
    try startHandshakePoolLanes(&handshake_pool, v);

    try openDaemonSockets(&daemon, listen_fd, port, address, core_socket);

    // Initialize event loop
    // The arm-failure deferral covers one batch's worst overflow: every
    // staged change is a rejected mandatory timer arm with the buffer full.
    var loop = try EventLoop.initWithArmBacklog(allocator, 64, S2S_CHANGE_BUF);
    defer loop.deinit();
    daemon.event_loop = &loop;
    defer daemon.event_loop = null;

    try registerEventSources(&daemon, &loop);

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

    // Main event loop. One pass is one poll plus dispatch; the pass lives
    // in daemon.zig so tests can drive it.
    while (daemon.running) {
        daemon_mod.runLoopPass(&daemon, &loop, &batch);
    }

    log.info("xmppd-s2s shutdown complete", .{});
}

/// Build every TLS context the daemon carries: the server context, the
/// client context, its DANE and PKIX variants and the inbound verifier.
fn configureDaemonTls(daemon: *S2sDaemon, cert_path: ?[:0]const u8, key_path: ?[:0]const u8) !void {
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
}

/// Initialize the handshake pool lanes the daemon's outbound TLS handshakes
/// run on; startHandshakePoolLanes starts them once the TLS contexts are
/// final. The pool object must not move once the lanes reference it, so the
/// caller owns the storage.
fn initHandshakePool(
    pool: *handshake_pool_mod.Pool,
    allocator: std.mem.Allocator,
    v: *const schema.Sections,
) !void {
    try pool.init(allocator, .{
        .workers = 1,
        .threads = resolveHandshakeThreads(v),
        .active_per_thread = v.tls.handshake_concurrency,
        .queue_per_thread = v.tls.handshake_queue,
        .timeout_ms = v.tls.handshake_timeout_ms,
    });
    errdefer pool.deinit();
}

/// Open the daemon's sockets: the inbound S2S listener (inherited or
/// bound here) and the IPC server the core connects to.
fn openDaemonSockets(
    daemon: *S2sDaemon,
    listen_fd: ?posix.fd_t,
    port: u16,
    address: []const u8,
    core_socket: ?[]const u8,
) !void {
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
}

/// Register the daemon's event sources on the loop: listeners, the
/// resolver, the handshake completion pipe and the signals.
fn registerEventSources(daemon: *S2sDaemon, loop: *EventLoop) !void {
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
