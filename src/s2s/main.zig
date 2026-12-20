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
const handleInboundReadable = @import("inbound.zig").handleInboundReadable;
const handleInboundWritable = @import("inbound.zig").handleInboundWritable;
const handleIpcAccept = @import("ipc.zig").handleIpcAccept;
const handleIpcReadable = @import("ipc.zig").handleIpcReadable;
const handleIpcWritable = @import("ipc.zig").handleIpcWritable;
const handleOutboundHandshakeCompletions = @import("outbound.zig").handleOutboundHandshakeCompletions;
const handleOutboundReadable = @import("outbound.zig").handleOutboundReadable;
const handleOutboundWritable = @import("outbound.zig").handleOutboundWritable;
const DNS_UDATA = daemon_mod.DNS_UDATA;
const HANDSHAKE_PIPE_UDATA = daemon_mod.HANDSHAKE_PIPE_UDATA;
const INBOUND_UDATA_BASE = daemon_mod.INBOUND_UDATA_BASE;
const IPC_CLIENT_UDATA_BASE = daemon_mod.IPC_CLIENT_UDATA_BASE;
const IPC_LISTEN_UDATA = daemon_mod.IPC_LISTEN_UDATA;
const LISTENER_UDATA = daemon_mod.LISTENER_UDATA;
const OUTBOUND_UDATA_BASE = daemon_mod.OUTBOUND_UDATA_BASE;
const S2S_CHANGE_BUF = daemon_mod.S2S_CHANGE_BUF;
const S2sDaemon = daemon_mod.S2sDaemon;
const pollTimeoutMs = daemon_mod.pollTimeoutMs;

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
