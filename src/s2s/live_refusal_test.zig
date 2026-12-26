//! Two-server s2s refusal integration test: two real S2sDaemon instances on
//! separate kqueue loop threads, real loopback TCP listeners, real TLS 1.3 +
//! DANE-EE + SASL EXTERNAL streams over a mini UDP DNS fixture, and framed IPC
//! over real UNIX socketpairs to a fake core per server.

const std = @import("std");
const posix = std.posix;
const xml = @import("xml");
const protocol = @import("ipc_protocol");
const EventLoop = @import("event_loop").EventLoop;
const ChangeList = @import("event_loop").ChangeList;
const daemon_mod = @import("daemon.zig");
const S2sDaemon = daemon_mod.S2sDaemon;
const OutboundConnection = @import("connector.zig").OutboundConnection;
const testrig = @import("testrig.zig");
const test_support = @import("test_support");
const ssl = @import("ssl");
const SslContext = ssl.SslContext;

const a_domain = "a.example";
const b_domain = "b.example";
const sender_jid = "alice@a.example";
const target_jid = "bob@b.example";
const next_stanza = "<message from='alice@a.example' to='bob@b.example' id='next-ok' type='chat'>" ++
    "<body>after-refusal</body></message>";

const LiveShared = struct {
    stop: std.atomic.Value(bool) = .init(false),
    cmd_big: std.atomic.Value(bool) = .init(false),
    cmd_next: std.atomic.Value(bool) = .init(false),
    check_links: std.atomic.Value(bool) = .init(false),
    big_sent: std.atomic.Value(bool) = .init(false),
    a_established: std.atomic.Value(bool) = .init(false),
    a_saw_refusal: std.atomic.Value(bool) = .init(false),
    b_got_next: std.atomic.Value(bool) = .init(false),
    a_link_ok: std.atomic.Value(bool) = .init(false),
    b_link_ok: std.atomic.Value(bool) = .init(false),
    a_link_lost: std.atomic.Value(bool) = .init(false),
    b_link_lost: std.atomic.Value(bool) = .init(false),
    err_a: std.atomic.Value(u8) = .init(0),
    err_b: std.atomic.Value(u8) = .init(0),

    fn anyError(self: *const LiveShared) bool {
        return self.err_a.load(.monotonic) != 0 or self.err_b.load(.monotonic) != 0;
    }
};

fn writeFullFd(fd: posix.fd_t, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = posix.write(fd, bytes[off..]) catch |err| switch (err) {
            error.WouldBlock => {
                var pfd = [1]posix.pollfd{.{ .fd = fd, .events = std.c.POLL.OUT, .revents = 0 }};
                if (try posix.poll(&pfd, 500) == 0) return error.WriteTimeout;
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.PeerClosed;
        off += n;
    }
}

fn sendDeliverFrame(fd: posix.fd_t, frame_buf: []u8, stanza_xml: []const u8) !void {
    const msg = protocol.Message{ .s2s_deliver = .{
        .from_jid = sender_jid,
        .to_jid = target_jid,
        .stanza_xml = stanza_xml,
    } };
    const n = try protocol.encode(msg, frame_buf);
    try writeFullFd(fd, frame_buf[0..n]);
}

fn buildOversizedStanza(alloc: std.mem.Allocator) ![]u8 {
    const prefix = "<message from='alice@a.example' to='bob@b.example' id='big1' type='chat'><body>";
    const suffix = "</body></message>";
    const body_len = xml.max_item_bytes_authenticated + 4096;
    const out = try alloc.alloc(u8, prefix.len + body_len + suffix.len);
    @memcpy(out[0..prefix.len], prefix);
    @memset(out[prefix.len .. prefix.len + body_len], 'x');
    @memcpy(out[prefix.len + body_len ..], suffix);
    return out;
}

fn handleCoreFrame(role_sender: bool, shared: *LiveShared, payload: []const u8) !void {
    const msg = try protocol.decode(payload);
    switch (msg) {
        .s2s_inbound => |in| {
            if (role_sender) {
                if (std.mem.eql(u8, in.stanza_type, "error") and
                    std.mem.eql(u8, in.stanza_id, "big1") and
                    std.mem.indexOf(u8, in.stanza_xml, "policy-violation") != null and
                    std.mem.indexOf(u8, in.to_jid, "alice@a.example") != null)
                {
                    shared.a_saw_refusal.store(true, .release);
                }
            } else if (std.mem.eql(u8, in.stanza_id, "next-ok") and
                std.mem.indexOf(u8, in.stanza_xml, "after-refusal") != null)
            {
                shared.b_got_next.store(true, .release);
            }
        },
        .s2s_delivery_failed => |df| {
            std.debug.print("LIVE-S2S delivery_failed from={s} to={s} reason={s}\n", .{
                df.from_jid, df.to_jid, df.error_type,
            });
            if (role_sender) {
                shared.err_a.store(3, .monotonic);
            } else {
                shared.err_b.store(3, .monotonic);
            }
        },
        else => {},
    }
}

const PeerLoop = struct {
    alloc: std.mem.Allocator,
    role_sender: bool,
    daemon: *S2sDaemon,
    loop: *EventLoop,
    ipc_peer_fd: posix.fd_t,
    shared: *LiveShared,
    big_xml: []const u8,
    orig_out: ?*OutboundConnection = null,
    b_slot: ?usize = null,

    fn setErr(self: *PeerLoop, code: u8) void {
        if (self.role_sender) {
            self.shared.err_a.store(code, .monotonic);
        } else {
            self.shared.err_b.store(code, .monotonic);
        }
    }

    fn run(self: *PeerLoop) void {
        self.runFallible() catch |err| {
            const side: []const u8 = if (self.role_sender) "sender" else "target";
            std.debug.print("LIVE-S2S {s} loop error: {s}\n", .{ side, @errorName(err) });
            self.setErr(99);
        };
    }

    fn runFallible(self: *PeerLoop) !void {
        const frame_buf = try self.alloc.alloc(u8, protocol.MAX_FRAME_SIZE);
        defer self.alloc.free(frame_buf);
        const cl_buf = try self.alloc.alloc(posix.Kevent, 2048);
        defer self.alloc.free(cl_buf);
        var batch = ChangeList.init(cl_buf);
        self.daemon.batch = &batch;
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(self.alloc);
        var big_sent = false;

        while (!self.shared.stop.load(.acquire)) {
            const wait_ms: u32 = if (batch.slice().len > 0) 0 else 10;
            const events = self.loop.submitAndPoll(batch.slice(), wait_ms) catch |err| {
                self.setErr(1);
                return err;
            };
            batch.reset();
            for (events) |ev| daemon_mod.dispatchLoopEvent(self.daemon, &batch, ev);
            if (self.shared.stop.load(.acquire)) break;
            try self.drainCorePeer(&rx, frame_buf, &big_sent);
            self.observeLinks(big_sent);
        }
    }

    fn drainCorePeer(
        self: *PeerLoop,
        rx: *std.ArrayList(u8),
        frame_buf: []u8,
        big_sent: *bool,
    ) !void {
        var tmp: [8192]u8 = undefined;
        while (true) {
            const n = posix.read(self.ipc_peer_fd, &tmp) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            if (n == 0) return error.CorePeerClosed;
            try rx.appendSlice(self.alloc, tmp[0..n]);
        }
        var used: usize = 0;
        while (rx.items.len - used >= protocol.HEADER_SIZE) {
            const plen = std.mem.readInt(u32, rx.items[used..][0..4], .little);
            if (plen == 0 or plen > protocol.MAX_PAYLOAD_SIZE) return error.BadFrameLength;
            if (rx.items.len - used - protocol.HEADER_SIZE < plen) break;
            const body = rx.items[used + protocol.HEADER_SIZE ..][0..plen];
            try handleCoreFrame(self.role_sender, self.shared, body);
            used += protocol.HEADER_SIZE + plen;
        }
        if (used > 0) {
            const rem = rx.items.len - used;
            std.mem.copyForwards(u8, rx.items[0..rem], rx.items[used..]);
            rx.shrinkRetainingCapacity(rem);
        }

        if (!self.role_sender) return;
        if (self.shared.cmd_big.swap(false, .acq_rel)) {
            try sendDeliverFrame(self.ipc_peer_fd, frame_buf, self.big_xml);
            big_sent.* = true;
            self.shared.big_sent.store(true, .release);
        }
        if (self.shared.cmd_next.swap(false, .acq_rel)) {
            try sendDeliverFrame(self.ipc_peer_fd, frame_buf, next_stanza);
        }
    }

    fn observeLinks(self: *PeerLoop, big_sent: bool) void {
        if (self.role_sender) {
            const cur = self.daemon.pool.connections.get(b_domain);
            if (self.orig_out == null) {
                if (cur) |conn| {
                    if (conn.isEstablished()) {
                        self.orig_out = conn;
                        self.shared.a_established.store(true, .release);
                    }
                }
            }
            if (big_sent and self.orig_out != null) {
                const ok = cur == self.orig_out and cur.?.isEstablished();
                if (!ok) self.shared.a_link_lost.store(true, .release);
                if (self.shared.check_links.load(.acquire) and ok) {
                    self.shared.a_link_ok.store(true, .release);
                }
            }
            return;
        }

        if (self.b_slot == null) {
            for (self.daemon.inbound, 0..) |maybe_s, i| {
                if (maybe_s != null) {
                    self.b_slot = i;
                    break;
                }
            }
        }
        if (self.b_slot) |slot| {
            const s = self.daemon.inbound[slot];
            const r = self.daemon.readers[slot];
            const ok = s != null and r != null and r.?.discard_names == null and
                s.?.stream.isEstablished() and s.?.isAuthenticatedDomain(a_domain);
            if (self.shared.check_links.load(.acquire)) {
                if (ok) {
                    self.shared.b_link_ok.store(true, .release);
                } else {
                    self.shared.b_link_lost.store(true, .release);
                }
            }
        }
    }
};

fn makeClientDaneCtxWithCert(alloc: std.mem.Allocator, dir: std.fs.Dir) !SslContext {
    const base = try dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const cert_z = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_z);
    const key_z = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_z);
    var ctx = try SslContext.initClientDaneWithCert(cert_z.ptr, key_z.ptr);
    ctx.disableKtls();
    return ctx;
}

fn boundPort(fd: posix.fd_t) !u16 {
    var actual: posix.sockaddr = undefined;
    var alen: posix.socklen_t = @sizeOf(posix.sockaddr);
    try posix.getsockname(fd, &actual, &alen);
    return std.net.Address.initPosix(@alignCast(&actual)).getPort();
}

const LiveRig = struct {
    daemon: S2sDaemon,
    loop: EventLoop,
    ipc_peer_fd: posix.fd_t,
    leaf_der: []const u8,
    port: u16,

    fn create(alloc: std.mem.Allocator, domain: []const u8, tmp: *std.testing.TmpDir) !*LiveRig {
        const r = try alloc.create(LiveRig);
        errdefer alloc.destroy(r);
        r.ipc_peer_fd = -1;
        r.daemon = try S2sDaemon.init(alloc, domain);
        errdefer r.daemon.deinit();
        r.loop = try EventLoop.init(alloc, 256);
        errdefer r.loop.deinit();

        try test_support.genSelfSigned(alloc, tmp.dir);
        r.leaf_der = try test_support.readCertDer(alloc, tmp.dir, "cert.pem");
        errdefer alloc.free(r.leaf_der);
        try testrig.initTestTlsContextsFrom(&r.daemon, tmp.dir);
        const dane_ctx = try makeClientDaneCtxWithCert(alloc, tmp.dir);
        r.daemon.tls_client_ctx_dane.?.deinit();
        r.daemon.tls_client_ctx_dane = dane_ctx;

        try r.daemon.listen("127.0.0.1", 0);
        r.port = try boundPort(r.daemon.listener_fd);
        r.daemon.listener_port = r.port;
        r.daemon.bindResolver();

        var sv: [2]posix.fd_t = undefined;
        if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &sv) != 0)
            return error.SocketPairFailed;
        r.ipc_peer_fd = sv[1];
        errdefer posix.close(sv[1]);
        const ipc_slot = (try r.daemon.ipc.adopt(sv[0])) orelse return error.IpcAdoptFailed;

        try r.loop.addFd(r.daemon.listener_fd, .read, daemon_mod.LISTENER_UDATA);
        try r.loop.addFd(r.daemon.resolver.kqFd(), .read, daemon_mod.DNS_UDATA);
        try r.loop.addFd(sv[0], .read, daemon_mod.IPC_CLIENT_UDATA_BASE + ipc_slot);
        return r;
    }

    fn destroy(self: *LiveRig, alloc: std.mem.Allocator) void {
        self.daemon.deinit();
        self.loop.deinit();
        if (self.ipc_peer_fd >= 0) posix.close(self.ipc_peer_fd);
        alloc.free(self.leaf_der);
        alloc.destroy(self);
    }
};

const MiniDns = struct {
    fd: posix.fd_t,
    port: u16,
    port_a: u16,
    port_b: u16,
    der_a: []const u8,
    der_b: []const u8,
    stop: *std.atomic.Value(bool),

    fn run(self: *const MiniDns) void {
        while (!self.stop.load(.acquire)) {
            self.serveOne() catch |err| {
                std.debug.print("LIVE-S2S mini DNS error: {s}\n", .{@errorName(err)});
            };
        }
    }

    fn serveOne(self: *const MiniDns) !void {
        var pfd = [1]posix.pollfd{.{ .fd = self.fd, .events = std.c.POLL.IN, .revents = 0 }};
        if (try posix.poll(&pfd, 20) == 0) return;
        var pkt: [2048]u8 = undefined;
        var peer: posix.sockaddr = undefined;
        var plen: posix.socklen_t = @sizeOf(posix.sockaddr);
        const n = posix.recvfrom(self.fd, &pkt, 0, &peer, &plen) catch |err| switch (err) {
            error.WouldBlock => return,
            else => return err,
        };
        const q = pkt[0..n];
        if (q.len < 16 or q[2] & 0x80 != 0 or std.mem.readInt(u16, q[4..6], .big) != 1) return;
        if (std.mem.readInt(u16, q[10..12], .big) != 0) return;

        var an: [4096]u8 = undefined;
        const answers = self.miniAnswers(q, &an);
        var out: [8192]u8 = undefined;
        const rlen = testrig.nsBuildReply(&out, q, 0, answers);
        _ = try posix.sendto(self.fd, out[0..rlen], 0, &peer, plen);
    }

    fn miniAnswers(self: *const MiniDns, q: []const u8, an: []u8) []const u8 {
        const qname_wire = q[12 .. q.len - 4];
        const qtype = std.mem.readInt(u16, q[q.len - 4 ..][0..2], .big);
        const is_a = std.mem.endsWith(u8, qname_wire, "\x01a\x07example\x00");
        const is_b = std.mem.endsWith(u8, qname_wire, "\x01b\x07example\x00");

        if (qtype == 33) {
            const plain_srv = qname_wire.len > 13 and qname_wire[0] == 12 and
                std.mem.eql(u8, qname_wire[1..13], "_xmpp-server");
            if (plain_srv and is_a) return an[0..testrig.nsSrvAnswer(an, self.port_a, a_domain)];
            if (plain_srv and is_b) return an[0..testrig.nsSrvAnswer(an, self.port_b, b_domain)];
        } else if (qtype == 1 and (is_a or is_b)) {
            return an[0..testrig.nsAAnswer(an, .{ 127, 0, 0, 1 })];
        } else if (qtype == 52 and is_a) {
            return an[0..tlsaAnswer(an, self.der_a)];
        } else if (qtype == 52 and is_b) {
            return an[0..tlsaAnswer(an, self.der_b)];
        }
        return &.{};
    }
};

fn tlsaAnswer(buf: []u8, der: []const u8) usize {
    buf[0] = 0xC0;
    buf[1] = 0x0C;
    std.mem.writeInt(u16, buf[2..4], 52, .big);
    std.mem.writeInt(u16, buf[4..6], 1, .big);
    std.mem.writeInt(u32, buf[6..10], 60, .big);
    std.mem.writeInt(u16, buf[10..12], @intCast(3 + der.len), .big);
    buf[12] = 3;
    buf[13] = 0;
    buf[14] = 0;
    @memcpy(buf[15 .. 15 + der.len], der);
    return 15 + der.len;
}

fn waitFlags(
    shared: *LiveShared,
    flags: []const *const std.atomic.Value(bool),
    timeout_ms: i64,
) bool {
    const deadline = std.time.milliTimestamp() + timeout_ms;
    while (true) {
        if (shared.anyError()) return false;
        var all = true;
        for (flags) |flag| {
            if (!flag.load(.acquire)) {
                all = false;
                break;
            }
        }
        if (all) return true;
        if (std.time.milliTimestamp() >= deadline) return false;
        std.Thread.sleep(5 * std.time.ns_per_ms);
    }
}

fn requireFlags(
    stage: []const u8,
    shared: *LiveShared,
    flags: []const *const std.atomic.Value(bool),
    timeout_ms: i64,
) !void {
    if (waitFlags(shared, flags, timeout_ms)) return;
    std.debug.print(
        "LIVE-S2S FAILED stage={s} err_a={d} err_b={d} a_est={} ref={} link_a={} link_lost_a={} link_b={} link_lost_b={} next={}\n",
        .{
            stage,
            shared.err_a.load(.monotonic),
            shared.err_b.load(.monotonic),
            shared.a_established.load(.monotonic),
            shared.a_saw_refusal.load(.monotonic),
            shared.a_link_ok.load(.monotonic),
            shared.a_link_lost.load(.monotonic),
            shared.b_link_ok.load(.monotonic),
            shared.b_link_lost.load(.monotonic),
            shared.b_got_next.load(.monotonic),
        },
    );
    return error.LiveS2sStageTimeout;
}

test "two-server s2s refusal reaches sender, keeps first connection open and delivers next stanza" {
    const alloc = std.testing.allocator;
    var tmp_a = std.testing.tmpDir(.{});
    defer tmp_a.cleanup();
    var tmp_b = std.testing.tmpDir(.{});
    defer tmp_b.cleanup();

    const old_sigpipe = blk: {
        var old: posix.Sigaction = undefined;
        const ign: posix.Sigaction = .{
            .handler = .{ .handler = posix.SIG.IGN },
            .flags = 0,
            .mask = posix.sigemptyset(),
        };
        posix.sigaction(posix.SIG.PIPE, &ign, &old);
        break :blk old;
    };
    defer posix.sigaction(posix.SIG.PIPE, &old_sigpipe, null);

    const rig_a = try LiveRig.create(alloc, a_domain, &tmp_a);
    defer rig_a.destroy(alloc);
    const rig_b = try LiveRig.create(alloc, b_domain, &tmp_b);
    defer rig_b.destroy(alloc);

    const ns_fixture = try testrig.nsFixtureSocket();
    defer posix.close(ns_fixture.fd);
    const ns_addr = try std.net.Address.parseIp("127.0.0.1", ns_fixture.port);
    rig_a.daemon.resolver.setServer(ns_addr);
    rig_b.daemon.resolver.setServer(ns_addr);

    var shared = LiveShared{};
    const dns_ctx = MiniDns{
        .fd = ns_fixture.fd,
        .port = ns_fixture.port,
        .port_a = rig_a.port,
        .port_b = rig_b.port,
        .der_a = rig_a.leaf_der,
        .der_b = rig_b.leaf_der,
        .stop = &shared.stop,
    };
    const big_xml = try buildOversizedStanza(alloc);
    defer alloc.free(big_xml);

    std.debug.print(
        "LIVE-S2S mini DNS 127.0.0.1:{d}, A({s}) listener 127.0.0.1:{d}, B({s}) listener 127.0.0.1:{d}\n",
        .{ ns_fixture.port, a_domain, rig_a.port, b_domain, rig_b.port },
    );

    var ctx_a = PeerLoop{
        .alloc = alloc,
        .role_sender = true,
        .daemon = &rig_a.daemon,
        .loop = &rig_a.loop,
        .ipc_peer_fd = rig_a.ipc_peer_fd,
        .shared = &shared,
        .big_xml = big_xml,
    };
    var ctx_b = PeerLoop{
        .alloc = alloc,
        .role_sender = false,
        .daemon = &rig_b.daemon,
        .loop = &rig_b.loop,
        .ipc_peer_fd = rig_b.ipc_peer_fd,
        .shared = &shared,
        .big_xml = big_xml,
    };

    const frame_buf = try alloc.alloc(u8, protocol.MAX_FRAME_SIZE);
    defer alloc.free(frame_buf);
    const hello_n = try protocol.encode(.{ .s2s_worker_hello = .{ .worker_id = 0 } }, frame_buf);
    try writeFullFd(rig_a.ipc_peer_fd, frame_buf[0..hello_n]);
    const hello_b_n = try protocol.encode(.{ .s2s_worker_hello = .{ .worker_id = 0 } }, frame_buf);
    try writeFullFd(rig_b.ipc_peer_fd, frame_buf[0..hello_b_n]);

    const dns_thread = try std.Thread.spawn(.{}, MiniDns.run, .{&dns_ctx});
    const thread_a = try std.Thread.spawn(.{}, PeerLoop.run, .{&ctx_a});
    const thread_b = try std.Thread.spawn(.{}, PeerLoop.run, .{&ctx_b});
    defer {
        shared.stop.store(true, .release);
        thread_a.join();
        thread_b.join();
        dns_thread.join();
    }

    shared.cmd_big.store(true, .release);
    try requireFlags("oversized stanza refusal round trip to sender core", &shared, &.{&shared.a_saw_refusal}, 30_000);
    std.debug.print("LIVE-S2S refusal: policy-violation type=error id=big1 delivered back to sender A core over s2s\n", .{});

    shared.check_links.store(true, .release);
    try requireFlags("original A->B and B inbound sessions stay open after refusal", &shared, &.{ &shared.a_link_ok, &shared.b_link_ok }, 10_000);
    try std.testing.expect(!shared.a_link_lost.load(.acquire));
    try std.testing.expect(!shared.b_link_lost.load(.acquire));
    std.debug.print("LIVE-S2S link check: first A->B outbound connection and B inbound session still open; discard finished\n", .{});

    shared.cmd_next.store(true, .release);
    try requireFlags("next normal stanza delivery after refusal", &shared, &.{&shared.b_got_next}, 15_000);
    std.debug.print("LIVE-S2S next stanza: id=next-ok body=after-refusal delivered from A to B after refusal\n", .{});
}
