//! # s2s test fixtures: shared TLS and DNS rigs
//!
//! Integration-scale fixtures shared by the unit tests of several s2s
//! modules: socketpair links with real TLS handshakes, a miniature DNS
//! server fixture, and small encoding helpers. Not part of the daemon.

const std = @import("std");
const posix = std.posix;
const xml = @import("xml");
const ssl = @import("ssl");
const SslContext = ssl.SslContext;
const SslConn = ssl.SslConn;
const test_support = @import("test_support");
const connector_mod = @import("connector.zig");
const OutboundConnection = connector_mod.OutboundConnection;

const daemon_mod = @import("daemon.zig");
const S2sDaemon = daemon_mod.S2sDaemon;

pub fn testAttr(name: []const u8, value: []const u8) xml.Attribute {
    return .{ .name = name, .value = value, .prefix = "", .local_name = name };
}

/// Connected non-blocking TCP loopback pair (AF_UNIX socketpairs do not
/// enforce SO_SNDBUF on FreeBSD).
pub fn makeS2sTestTcpPair() ![2]posix.fd_t {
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

/// Initialize the daemon's TLS contexts for a test link. The cert comes
/// from the openssl CLI. kTLS is off on both ends: two kTLS peers over
/// loopback hit FreeBSD PR 296498.
pub fn ensureTestTlsContexts(daemon: *S2sDaemon) !void {
    if (daemon.tls_ctx != null and daemon.tls_client_ctx != null) return;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genSelfSigned(std.testing.allocator, tmp.dir);
    try initTestTlsContextsFrom(daemon, tmp.dir);
}

/// Build the loopback rig's contexts: a server context from `cert_dir`, the
/// plain client context, and the DANE client context the outbound path uses.
pub fn initTestTlsContextsFrom(daemon: *S2sDaemon, cert_dir: std.fs.Dir) !void {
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

/// Pre-seed one of the daemon's verified contexts with `pem_file` (inside
/// `cert_dir`) as its trust anchor: the DANE contexts (.client_dane,
/// .verifier), where a PKIX usage (0 or 1) needs the store to verify at
/// all, or the verified plain PKIX context (.client_ca), which the
/// fallback arms verify against. `initTestTlsContextsFrom` fills null
/// slots only, so the harness then runs with this store-loaded context.
/// Tests that do not call this keep the store empty, the missing-store
/// state.
pub fn installTrustFileCtx(
    daemon: *S2sDaemon,
    cert_dir: std.fs.Dir,
    pem_file: []const u8,
    kind: enum { client_dane, client_ca, verifier },
) !void {
    const alloc = std.testing.allocator;
    const base = try cert_dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const pem_path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ base, pem_file });
    defer alloc.free(pem_path);

    var ctx = switch (kind) {
        .client_dane => try SslContext.initClientDaneWithCert(null, null),
        .client_ca => try SslContext.initClientVerified(),
        .verifier => try SslContext.initDaneVerifier(),
    };
    errdefer ctx.deinit();
    ctx.disableKtls();
    try ctx.loadVerifyFile(pem_path);
    switch (kind) {
        .client_dane => daemon.tls_client_ctx_dane = ctx,
        .client_ca => daemon.tls_client_ctx_ca = ctx,
        .verifier => daemon.dane_verify_ctx = ctx,
    }
}

/// A client context for the test peer: it presents `cert_dir`'s certificate,
/// which the inbound side requests (SSL_VERIFY_PEER in initServer).
pub fn initTestPeerCtx(alloc: std.mem.Allocator, cert_dir: std.fs.Dir) !SslContext {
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
pub fn completeTestTlsHandshake(client: *SslConn, server: *SslConn) !void {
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
pub fn drainTlsPeer(peer: *SslConn, buf: []u8) usize {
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
pub fn waitFdEvent(fd: posix.fd_t, filter: i16, timeout_ms: u32) !bool {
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

pub fn waitFdReadable(fd: posix.fd_t, timeout_ms: u32) !bool {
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
pub fn latchPeerReset(listen_fd: posix.fd_t, conn_fd: posix.fd_t) !void {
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
pub const TestTlsLink = struct {
    conn: *OutboundConnection,
    peer: SslConn,
    peer_fd: posix.fd_t,

    pub fn deinit(self: *TestTlsLink) void {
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
pub fn makeTestTlsLink(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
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
pub fn makeTestServerRoleTlsLink(daemon: *S2sDaemon, origin: []const u8) !TestTlsLink {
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
pub fn moveRawTlsFlight(src: posix.fd_t, dst: posix.fd_t) !usize {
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
pub fn attachTestTls(daemon: *S2sDaemon, conn: *OutboundConnection, peer_fd: posix.fd_t) !SslConn {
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

pub fn testStreamOpenElem(from: []const u8, to: []const u8, attrs: []xml.Attribute) xml.Element {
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
pub fn nsBuildReply(out: []u8, q: []const u8, rcode: u16, answers: []const u8) usize {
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
pub fn nsSrvAnswer(a: []u8, port: u16, target: []const u8) usize {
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
pub fn nsAAnswer(a: []u8, ip: [4]u8) usize {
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
pub fn nsServeOnce(fd: posix.fd_t) !bool {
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
pub fn nsFixtureSocket() !struct { fd: posix.fd_t, port: u16 } {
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
pub fn silentListener(v6: bool) !struct { fd: posix.fd_t, port: u16 } {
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
