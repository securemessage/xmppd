//! Worker-side STARTTLS admission, socket ownership transfer and completion.

const std = @import("std");
const posix = std.posix;
const net = @import("net");
const Token = @import("net_token").Token;
const pool_mod = @import("handshake_pool");
const worker = @import("../worker/worker.zig");
const Server = worker.Server;
const loop_mod = @import("../worker/loop.zig");
const ChangeList = loop_mod.ChangeList;
const lifecycle = @import("lifecycle.zig");
const c2s = @import("session.zig");
const Session = c2s.Session;
const ssl = @import("ssl");

const log = std.log.scoped(.xmppd);
const batch_size = 64;
const none: u32 = 0; // Slot zero is reserved by the worker.

pub const Deferred = pool_mod.DeferredState;

fn deferredOf(server: *Server) *Deferred {
    return server.handshake_pool.?.deferredState(server.worker_id);
}

pub fn admit(server: *Server, session: *Session, changes: *ChangeList) bool {
    const fd = session.conn.fd;
    changes.removeRead(fd) catch |err| return refuse(server, session, changes, err);
    changes.removeWrite(fd) catch |err| return refuse(server, session, changes, err);
    const deadline_ms = net.monotonicMs() +| server.handshake_pool.?.options.timeout_ms;
    // An already parked head owns the next admission attempt.
    if (deferredOf(server).head == none) {
        submit(server, session) catch |err| switch (err) {
            error.PoolBusy => {
                enqueue(server, session, deadline_ms);
                return true;
            },
            else => return refuse(server, session, changes, err),
        };
    } else {
        enqueue(server, session, deadline_ms);
    }
    return true;
}

fn submit(server: *Server, session: *Session) pool_mod.Error!void {
    const released = session.conn.releaseTlsForPool() orelse return error.Unexpected;
    errdefer session.conn.restoreTlsFromPool(released.fd, released.tls);
    try server.handshake_pool.?.submit(.{
        .worker_id = server.worker_id,
        .token_udata = server.sessionToken(session.conn.id).toUdata(),
        .fd = released.fd,
        .tls = released.tls,
    });
    log.info("connection {d} starting pooled TLS handshake", .{session.conn.id});
}

fn refuse(server: *Server, session: *Session, changes: *ChangeList, err: anyerror) bool {
    log.warn("connection {d} TLS handshake admission refused: {s}", .{
        session.conn.id, @errorName(err),
    });
    lifecycle.closeSession(server, session.conn.id, changes);
    return false;
}

fn enqueue(server: *Server, session: *Session, deadline_ms: u64) void {
    const fifo = deferredOf(server);
    const id: u32 = @intCast(session.conn.id);
    std.debug.assert(id != none);
    std.debug.assert(session.tls_deferred_until_ms == 0);
    session.tls_deferred_until_ms = deadline_ms;
    session.tls_deferred_prev = fifo.tail;
    if (fifo.tail != none) {
        server.sessions[fifo.tail].?.tls_deferred_next = id;
    } else {
        fifo.head = id;
        // Callers such as the end-of-iteration dirty flush run after this
        // dispatch's retryDeferred pass. Self-wake so the worker rechecks
        // after arming instead of sleeping until a timer or external event.
        fifo.retry_ready = true;
        server.loop.selfWake() catch |err| {
            log.warn("TLS admission deferral self-wake failed: {s}", .{@errorName(err)});
        };
    }
    fifo.tail = id;
    fifo.count += 1;
}

pub fn unlink(server: *Server, session: *Session) void {
    if (session.tls_deferred_until_ms == 0) return;
    const fifo = deferredOf(server);
    const prev = session.tls_deferred_prev;
    const next = session.tls_deferred_next;
    if (prev != none) {
        server.sessions[prev].?.tls_deferred_next = next;
    } else {
        fifo.head = next;
    }
    if (next != none) {
        server.sessions[next].?.tls_deferred_prev = prev;
    } else {
        fifo.tail = prev;
    }
    session.tls_deferred_until_ms = 0;
    session.tls_deferred_prev = none;
    session.tls_deferred_next = none;
    if (fifo.head == none) server.handshake_pool.?.cancelCapacityWake(server.worker_id);
}

pub fn retryDeferred(server: *Server, changes: *ChangeList) !void {
    const pool = server.handshake_pool orelse return;
    const fifo = pool.deferredState(server.worker_id);
    if (!fifo.retry_ready) return;
    fifo.retry_ready = false;
    if (fifo.head == none) return;
    server.handshake_pool.?.armCapacityWake(server.worker_id);
    for (0..batch_size) |_| {
        const id = fifo.head;
        if (id == none) return;
        const session = server.sessions[id].?;
        if (session.conn.isClosed() or session.sm_detached) {
            unlink(server, session);
            continue;
        }
        if (net.monotonicMs() >= session.tls_deferred_until_ms) {
            fifo.timed_out += 1;
            log.info("connection {d} TLS handshake timed out", .{id});
            lifecycle.closeSession(server, id, changes);
            continue;
        }
        submit(server, session) catch |err| switch (err) {
            error.PoolBusy => return,
            else => {
                _ = refuse(server, session, changes, err);
                continue;
            },
        };
        unlink(server, session);
    }
    if (fifo.head == none) return;
    fifo.retry_ready = true;
    server.loop.selfWake() catch |err| {
        log.warn("TLS admission self-wake failed: {s}", .{@errorName(err)});
        return err;
    };
}

pub fn readable(server: *Server, token: Token, changes: *ChangeList) void {
    const session = server.sessionForEventToken(token) orelse return;
    if (session.tls_deferred_until_ms != 0) return;
    // A flush that stalled on TLS want_read gets its read event now.
    if (session.conn.flush_want_read) {
        session.conn.flush_want_read = false;
        session.conn.linkDirty();
    }
    if (session.conn.isTlsHandshaking()) {
        if (!session.conn.tls_pool_inflight) {
            c2s.continueTlsHandshake(server, token.index, session, changes);
        }
        return;
    }
    c2s.handleReadable(server, token.index, changes);
}

pub fn writable(server: *Server, token: Token, changes: *ChangeList) void {
    const session = server.sessionForEventToken(token) orelse return;
    if (session.tls_deferred_until_ms != 0) return;
    if (session.conn.isTlsHandshaking()) {
        if (!session.conn.tls_pool_inflight) {
            c2s.continueTlsHandshake(server, token.index, session, changes);
        }
        return;
    }
    c2s.handleWritable(server, token.index, changes);
}

fn drainWakePipe(fd: posix.fd_t) !void {
    var buf: [128]u8 = undefined;
    while (true) {
        const size = posix.read(fd, &buf) catch |err| switch (err) {
            error.WouldBlock => return,
            else => return err,
        };
        if (size == 0) return error.HandshakeWakePipeClosed;
    }
}

/// Drain wake bytes before results so a later producer can leave a fresh
/// edge. Retry at the dispatch tail, after all same-batch credits are freed.
pub fn drainCompletions(server: *Server, changes: *ChangeList) !void {
    const pool = server.handshake_pool orelse return;
    drainWakePipe(pool.completionFd(server.worker_id)) catch |err| {
        log.warn("TLS handshake wake read failed: {s}", .{@errorName(err)});
        return err;
    };
    while (pool.popCompletion(server.worker_id)) |comp| {
        handleCompletion(server, comp, changes);
    }
    pool.deferredState(server.worker_id).retry_ready = true;
}

fn destroyCompletion(comp: *pool_mod.Completion) void {
    comp.tls.conn.deinit();
    if (comp.fd >= 0) posix.close(comp.fd);
    comp.fd = -1;
}

fn handleCompletion(server: *Server, result: pool_mod.Completion, changes: *ChangeList) void {
    var comp = result;
    const token = Token.fromUdata(comp.token_udata);
    const live = server.validateSessionToken(token) and
        server.sessions[token.index] != null and
        server.sessions[token.index].?.conn.tls_pool_inflight;
    if (!live) {
        server.stale_token_skips += 1;
        destroyCompletion(&comp);
        return;
    }
    const id: usize = token.index;
    const session = server.sessions[id].?;
    if (comp.status != .success or comp.fd < 0) {
        switch (comp.status) {
            .timed_out => log.info("connection {d} TLS handshake timed out", .{id}),
            .local_failed => log.info("connection {d} TLS handshake pool failed locally", .{id}),
            .handshake_failed => log.info("connection {d} TLS handshake failed", .{id}),
            .verification_failed => log.info("connection {d} TLS certificate verification failed", .{id}),
            .verification_inconclusive => log.info("connection {d} TLS certificate verification inconclusive", .{id}),
            .success => log.info("connection {d} TLS handshake detach failed", .{id}),
        }
        destroyCompletion(&comp);
        session.conn.failTlsPoolHandoff();
        lifecycle.closeSession(server, id, changes);
        return;
    }

    session.conn.adoptTlsFromPool(comp.fd, comp.tls);
    c2s.completeTlsHandshake(server, id, session, changes);
    if (server.sessions[id] != null and !session.conn.isClosed()) {
        changes.addWriteDisabled(session.conn.fd, token.toUdata()) catch |err| {
            log.warn("connection {d} write arm after TLS failed: {s}", .{ id, @errorName(err) });
            lifecycle.closeSession(server, id, changes);
        };
    }
}

fn initTestServer(server: *Server, pool: *pool_mod.Pool, worker_id: u16) !void {
    const allocator = std.testing.allocator;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 128);
    errdefer server.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem = try worker.connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem);
    server.ssl_ctx = try ssl.SslContext.initServer(pem, pem);
    server.worker_id = worker_id;
    try server.configureHandshakePool(pool);
}

fn acceptTestPeer(server: *Server) !struct { session: *Session, peer: posix.fd_t } {
    const session = try server.allocator.create(Session);
    errdefer server.allocator.destroy(session);
    const fds = try c2s.makeSocketPair();
    server.free_count -= 1;
    const id = server.free_ids[server.free_count];
    session.init(fds[0], id, "localhost", false, server.allocator);
    session.stream.state = .starttls_pending;
    server.sessions[id] = session;
    return .{ .session = session, .peer = fds[1] };
}

fn watchTestPeer(server: *Server, session: *Session) !void {
    const udata = server.sessionToken(session.conn.id).toUdata();
    try server.loop.addFd(session.conn.fd, .read, udata);
    try server.loop.addFd(session.conn.fd, .write, udata);
}

fn finishTestClient(client: *ssl.SslConn, peer: posix.fd_t) !void {
    var loop = try loop_mod.EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();
    const deadline_ms = net.monotonicMs() + 5_000;
    while (net.monotonicMs() < deadline_ms) {
        const filter: loop_mod.Filter = switch (try client.doHandshake()) {
            .complete => return,
            .want_read => .read,
            .want_write => .write,
        };
        try loop.addFd(peer, filter, 0);
        const events = try loop.submitAndPoll(&.{}, 5_000);
        try loop.removeFd(peer, filter);
        if (events.len == 0) break;
    }
    return error.TestUnexpectedResult;
}

fn pumpTestWorker(
    server: *Server,
    changes: *ChangeList,
    id: usize,
    until: enum { admitted, established, closed },
) !void {
    const bound = net.monotonicMs() + 5_000;
    while (net.monotonicMs() < bound) {
        if (server.sessions[id]) |session| {
            if (until == .admitted and session.conn.tls_pool_inflight) return;
            if (until == .established and session.conn.isTlsEstablished()) return;
        } else {
            if (until == .closed) return;
            return error.TestUnexpectedResult;
        }
        const events = try server.loop.submitAndPoll(changes.slice(), 5_000);
        changes.reset();
        try server.dispatchEvents(events, changes);
    }
    return error.TestUnexpectedResult;
}

test "A2 saturated STARTTLS defers, then completes after a same-batch credit wake" {
    var pool: pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    defer pool.deinit();
    try pool.start();
    var server: Server = undefined;
    try initTestServer(&server, &pool, 0);
    defer server.deinit();
    const first = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1000, false);
    defer posix.close(first);
    try worker.waitLaneOccupancy(&pool, 0, 1, 0);
    _ = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1001, true);
    // Hold both credits until the worker handles their already-pending wake.
    try posix.shutdown(first, .both);
    try worker.waitPoolEndpointLen(&pool, 0, 2);

    const peer = try acceptTestPeer(&server);
    defer posix.close(peer.peer);
    const fd = peer.session.conn.fd;
    const token = server.sessionToken(peer.session.conn.id);
    try watchTestPeer(&server, peer.session);
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const before_ms = net.monotonicMs();
    try std.testing.expect(c2s.startTlsUpgrade(&server, peer.session, &changes));
    try std.testing.expectEqual(fd, peer.session.conn.fd);
    try std.testing.expect(peer.session.conn.tls != null);
    try std.testing.expect(!peer.session.conn.tls_pool_inflight);
    try std.testing.expect(
        peer.session.tls_deferred_until_ms >= before_ms + pool.options.timeout_ms,
    );
    try std.testing.expectEqual(@as(u64, 1), deferredOf(&server).count);

    var client_ctx = try ssl.SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();
    var client = try ssl.SslConn.initClient(client_ctx, peer.peer, null);
    defer client.deinit();
    try std.testing.expectEqual(.want_read, try client.doHandshake());
    const staged_deletes = changes.count();
    try std.testing.expectEqual(@as(usize, 2), staged_deletes);
    readable(&server, token, &changes);
    writable(&server, token, &changes);
    try std.testing.expectEqual(staged_deletes, changes.count());
    try std.testing.expectEqual(.starttls_pending, peer.session.stream.state);

    const events = try server.loop.submitAndPoll(changes.slice(), 5_000);
    changes.reset();
    try server.dispatchEvents(events, &changes);
    try std.testing.expect(peer.session.conn.tls_pool_inflight);
    try std.testing.expectEqual(@as(u64, 0), peer.session.tls_deferred_until_ms);
    try finishTestClient(&client, peer.peer);
    try pumpTestWorker(&server, &changes, token.index, .established);
    try std.testing.expectEqual(fd, peer.session.conn.fd);
    try std.testing.expect(peer.session.stream.state != .starttls_pending);
}

test "A2 shared capacity wakes a worker with no jobs, preserving FIFO through a close" {
    var pool: pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 2,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    defer pool.deinit();
    try pool.start();
    var server: Server = undefined;
    try initTestServer(&server, &pool, 1);
    defer server.deinit();

    const active = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1000, false);
    defer posix.close(active);
    try worker.waitLaneOccupancy(&pool, 0, 1, 0);
    const queued = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1001, false);
    defer posix.close(queued);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const head = try acceptTestPeer(&server);
    defer posix.close(head.peer);
    const middle = try acceptTestPeer(&server);
    defer posix.close(middle.peer);
    const tail = try acceptTestPeer(&server);
    defer posix.close(tail.peer);
    for ([_]*Session{ head.session, middle.session, tail.session }) |session| {
        try watchTestPeer(&server, session);
        try std.testing.expect(c2s.startTlsUpgrade(&server, session, &changes));
    }
    lifecycle.forceCloseSession(&server, middle.session.conn.id, &changes);
    try std.testing.expectEqual(tail.session.conn.id, head.session.tls_deferred_next);
    try std.testing.expectEqual(head.session.conn.id, tail.session.tls_deferred_prev);

    try server.dispatchEvents(&.{}, &changes);
    try std.testing.expect(!deferredOf(&server).retry_ready);
    try std.testing.expectEqual(@as(usize, 0), worker.poolEndpointState(&pool, 1).reserved);
    try posix.shutdown(active, .both);
    try pumpTestWorker(&server, &changes, head.session.conn.id, .admitted);
    try std.testing.expect(!tail.session.conn.tls_pool_inflight);
    try std.testing.expectEqual(tail.session.conn.id, deferredOf(&server).head);

    // Failure of the last lane must wake and close the still-deferred tail.
    pool.lanes[0].test_wait_error.store(true, .release);
    try pool.lanes[0].loop.waker().notify();
    try pumpTestWorker(&server, &changes, tail.session.conn.id, .closed);
    try std.testing.expect(pool.lanes[0].failed.load(.acquire));
    try std.testing.expectEqual(none, deferredOf(&server).head);
    try std.testing.expectEqual(@as(u64, 0), deferredOf(&server).timed_out);
}

test "A2 retry self-wakes after a bounded batch and expires the deferred head" {
    var pool: pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = batch_size + 2,
        .queue_per_thread = batch_size + 2,
    });
    defer pool.deinit();
    try pool.start();
    var server: Server = undefined;
    try initTestServer(&server, &pool, 0);
    defer server.deinit();
    // Isolate the continuation from capacity notifications.
    try server.loop.removeFd(pool.completionFd(0), .read);

    var peers: [batch_size + 2]posix.fd_t = undefined;
    var len: usize = 0;
    defer for (peers[0..len]) |fd| posix.close(fd);
    for (&peers) |*fd| {
        const peer = try acceptTestPeer(&server);
        fd.* = peer.peer;
        len += 1;
        try peer.session.conn.upgradeToTls(server.ssl_ctx.?);
        enqueue(&server, peer.session, net.monotonicMs() + 10_000);
    }
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try server.dispatchEvents(&.{}, &changes);
    try std.testing.expectEqual(batch_size, pool.counters.submitted.load(.monotonic));
    try std.testing.expectEqual(batch_size + 1, deferredOf(&server).head);
    server.sessions[batch_size + 1].?.tls_deferred_until_ms = net.monotonicMs();

    const events = try server.loop.submitAndPoll(&.{}, 5_000);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expectEqual(loop_mod.SELF_WAKE_IDENT, events[0].user.ident);
    try server.dispatchEvents(events, &changes);
    try std.testing.expect(server.sessions[batch_size + 1] == null);
    try std.testing.expectEqual(@as(u64, 1), deferredOf(&server).timed_out);
    try std.testing.expectEqual(batch_size + 1, pool.counters.submitted.load(.monotonic));
    try std.testing.expectEqual(none, deferredOf(&server).head);
}

fn waitTcpReady(
    loop: *loop_mod.EventLoop,
    fd: posix.fd_t,
    filter: loop_mod.Filter,
    deadline_ms: u64,
) !void {
    const now = net.monotonicMs();
    if (now >= deadline_ms) return error.TestUnexpectedResult;
    const timeout_ms: u32 = @intCast(@min(deadline_ms - now, std.math.maxInt(u32)));
    try loop.addFd(fd, filter, 0);
    const events = try loop.submitAndPoll(&.{}, timeout_ms);
    try loop.removeFd(fd, filter);
    if (events.len == 0) return error.TestUnexpectedResult;
}

fn tcpSend(fd: posix.fd_t, bytes: []const u8, deadline_ms: u64) !void {
    var loop = try loop_mod.EventLoop.init(std.testing.allocator, 8);
    defer loop.deinit();
    var written: usize = 0;
    while (written < bytes.len) {
        if (net.monotonicMs() >= deadline_ms) return error.TestUnexpectedResult;
        const n = posix.write(fd, bytes[written..]) catch |err| switch (err) {
            error.WouldBlock => {
                try waitTcpReady(&loop, fd, .write, deadline_ms);
                continue;
            },
            else => return err,
        };
        written += n;
    }
}

fn tcpExpect(fd: posix.fd_t, buf: []u8, needle: []const u8, deadline_ms: u64) !void {
    var loop = try loop_mod.EventLoop.init(std.testing.allocator, 8);
    defer loop.deinit();
    var len: usize = 0;
    while (std.mem.indexOf(u8, buf[0..len], needle) == null) {
        if (net.monotonicMs() >= deadline_ms or len == buf.len) {
            return error.TestUnexpectedResult;
        }
        const n = posix.read(fd, buf[len..]) catch |err| switch (err) {
            error.WouldBlock => {
                try waitTcpReady(&loop, fd, .read, deadline_ms);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.PeerClosed;
        len += n;
    }
}

fn openStartTlsClient(server: *Server) !posix.fd_t {
    var addr: posix.sockaddr.storage = undefined;
    var alen: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    try posix.getsockname(server.listener.fd, @ptrCast(&addr), &alen);
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    errdefer posix.close(fd);
    const deadline = net.monotonicMs() + 2_000;
    posix.connect(fd, @ptrCast(&addr), alen) catch |err| switch (err) {
        error.WouldBlock => {
            var loop = try loop_mod.EventLoop.init(std.testing.allocator, 4);
            defer loop.deinit();
            try waitTcpReady(&loop, fd, .write, deadline);
        },
        else => return err,
    };
    var buf: [4096]u8 = undefined;
    try tcpSend(fd, "<?xml version='1.0'?><stream:stream to='localhost' version='1.0' " ++
        "xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>", deadline);
    try tcpExpect(fd, &buf, "</stream:features>", deadline);
    try tcpSend(fd, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>", deadline);
    try tcpExpect(fd, &buf, "<proceed", deadline);
    return fd;
}

fn finishClientTls(fd: posix.fd_t, ctx: ssl.SslContext, deadline_ms: u64) !u64 {
    var loop = try loop_mod.EventLoop.init(std.testing.allocator, 8);
    defer loop.deinit();
    var client = try ssl.SslConn.initClient(ctx, fd, null);
    defer client.deinit();
    var timer = try std.time.Timer.start();
    while (true) {
        const filter: loop_mod.Filter = switch (try client.doHandshake()) {
            .complete => return timer.read() / std.time.ns_per_ms,
            .want_read => .read,
            .want_write => .write,
        };
        try waitTcpReady(&loop, fd, filter, deadline_ms);
    }
}

fn runDeferredWorker(server: *Server) void {
    server.run() catch |err| {
        log.err("A2 production-order test worker exited with error: {s}", .{@errorName(err)});
    };
}

fn waitDeferredCount(pool: *pool_mod.Pool, worker_id: u16, want: u64) !void {
    const deadline = net.monotonicMs() + 2_000;
    while (net.monotonicMs() < deadline) {
        if (pool.deferredState(worker_id).count == want) return;
        std.Thread.yield() catch |err| return err;
    }
    return error.TestUnexpectedResult;
}

fn waitWorkerCreditIdle(pool: *pool_mod.Pool, worker_id: u16) !void {
    const deadline = net.monotonicMs() + 2_000;
    while (net.monotonicMs() < deadline) {
        if (worker.poolEndpointState(pool, worker_id).reserved == 0) return;
        std.Thread.yield() catch |err| return err;
    }
    return error.TestUnexpectedResult;
}

test "A2 dirty-flush deferral wakes and admits before the offline timer" {
    // Goal: STARTTLS deferred during the end-of-iteration dirty flush (after
    // dispatchEvents already ran retryDeferred) is admitted promptly once pool
    // capacity frees, without relying on the 5 s offline timer or client traffic.
    // Method: real Server.run on worker 1 owning no pool jobs, lane 0 saturated by
    // worker 0 jobs, then release capacity after deferral and bound TLS to 2 s.
    var pool: pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 2,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    defer pool.deinit();
    try pool.start();
    var server: Server = undefined;
    try initTestServer(&server, &pool, 1);
    defer server.deinit();
    const dirty = worker.connection_mod.dirtyForWorker(1);
    dirty.* = .{};
    defer dirty.* = .{};

    const active = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1000, false);
    defer posix.close(active);
    try worker.waitLaneOccupancy(&pool, 0, 1, 0);
    const queued = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1001, false);
    defer posix.close(queued);
    try worker.waitLaneOccupancy(&pool, 0, 1, 1);

    const thread = try std.Thread.spawn(.{}, runDeferredWorker, .{&server});
    defer {
        server.stop();
        server.loop.selfWake() catch |err| {
            log.warn("A2 production-order test stop wake failed: {s}", .{@errorName(err)});
        };
        thread.join();
    }

    const fd = try openStartTlsClient(&server);
    defer posix.close(fd);
    try waitDeferredCount(&pool, 1, 1);
    try std.testing.expectEqual(@as(u64, 2), pool.counters.submitted.load(.monotonic));

    // Free lane 0 capacity only after the login is deferred on worker 1.
    try posix.shutdown(active, .both);
    try posix.shutdown(queued, .both);

    var client_ctx = try ssl.SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();
    const handshake_ms = try finishClientTls(fd, client_ctx, net.monotonicMs() + 2_000);
    try std.testing.expect(handshake_ms < 2_000);
    try std.testing.expectEqual(@as(u64, 3), pool.counters.submitted.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), pool.deferredState(1).count);
    try waitWorkerCreditIdle(&pool, 1);
}

fn drainPoolCompletions(pool: *pool_mod.Pool, worker_id: u16) void {
    while (pool.popCompletion(worker_id)) |comp| {
        var owned = comp;
        destroyCompletion(&owned);
    }
}

test "A2 deferred head blocks new STARTTLS admission before retry" {
    // Goal: a session deferred on the worker FIFO keeps admission priority over
    // a later STARTTLS upgrade even after pool capacity frees, until retry runs.
    // Method: saturate lane 0, defer head, release pool jobs and drain their
    // completions, then upgrade second without dispatching events first.
    var pool: pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    defer pool.deinit();
    try pool.start();
    var server: Server = undefined;
    try initTestServer(&server, &pool, 0);
    defer server.deinit();

    const active = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1000, false);
    defer posix.close(active);
    try worker.waitLaneOccupancy(&pool, 0, 1, 0);
    const queued = try worker.submitPoolServerHandshake(&pool, server.ssl_ctx.?, 1001, false);
    defer posix.close(queued);
    try worker.waitLaneOccupancy(&pool, 0, 1, 1);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const head = try acceptTestPeer(&server);
    defer posix.close(head.peer);
    try watchTestPeer(&server, head.session);
    try std.testing.expect(c2s.startTlsUpgrade(&server, head.session, &changes));
    try std.testing.expect(!head.session.conn.tls_pool_inflight);
    try std.testing.expectEqual(head.session.conn.id, deferredOf(&server).head);

    try posix.shutdown(active, .both);
    try posix.shutdown(queued, .both);
    try worker.waitPoolEndpointLen(&pool, 0, 2);
    drainPoolCompletions(&pool, 0);
    try std.testing.expectEqual(@as(usize, 0), worker.poolEndpointState(&pool, 0).reserved);

    const second = try acceptTestPeer(&server);
    defer posix.close(second.peer);
    try watchTestPeer(&server, second.session);
    // Called before dispatchEvents runs retryDeferred, with capacity now free.
    try std.testing.expect(c2s.startTlsUpgrade(&server, second.session, &changes));
    try std.testing.expect(!second.session.conn.tls_pool_inflight);
    try std.testing.expect(second.session.conn.tls != null);
    try std.testing.expect(second.session.tls_deferred_until_ms != 0);
    try std.testing.expectEqual(head.session.conn.id, deferredOf(&server).head);
    try std.testing.expectEqual(second.session.conn.id, deferredOf(&server).tail);
    try std.testing.expectEqual(second.session.conn.id, head.session.tls_deferred_next);
    try std.testing.expectEqual(head.session.conn.id, second.session.tls_deferred_prev);
    try std.testing.expectEqual(@as(u64, 2), pool.counters.submitted.load(.monotonic));

    try server.dispatchEvents(&.{}, &changes);
    try std.testing.expect(head.session.conn.tls_pool_inflight);
    try std.testing.expect(!second.session.conn.tls_pool_inflight);
    try std.testing.expectEqual(second.session.conn.id, deferredOf(&server).head);
    try std.testing.expectEqual(@as(u64, 3), pool.counters.submitted.load(.monotonic));
}
