//! # xmppc socketpair test seam (T-6871B4C7)
//!
//! Drives Engine/Session over socketpair(2) against a scripted fake server —
//! no network and no PKI for the plaintext cases; the TLS case uses an
//! in-test self-signed cert written into a tmp dir. Coverage beyond what the
//! live smoke run can exercise deterministically:
//!
//!   * happy path (plain and TLS upgrade)
//!   * reads split across element boundaries
//!   * peer close mid-stream (EV_EOF path)
//!   * protocol stream error
//!   * SASL failure condition propagation
//!   * partial writes under backpressure (tiny SO_SNDBUF, oversized payload)
//!   * wrong-password teardown
//!
//! Tests run sequentially; `cur` points at the active harness for the
//! engine-thread callbacks.

const std = @import("std");
const xmppc = @import("xmppc");
const ssl_mod = @import("ssl");
const tls_mod = @import("tls");
const dns_mod = @import("dns");
const dns_async_mod = @import("dns_async");
const dane_mod = @import("dane");
const test_support = @import("test_support");
const sasl_mod = @import("sasl");

const posix = std.posix;
const Engine = xmppc.Engine;

const Session = xmppc.Session;
const SessionConfig = xmppc.SessionConfig;
const Event = xmppc.Event;
const Stanza = xmppc.Stanza;
const StanzaChild = xmppc.StanzaChild;
const Handle = xmppc.Handle;
const xml_Attribute = xmppc.parser.Attribute;

// ---------------------------------------------------------------------------
// In-test self-signed cert (CN=localhost, generated for this suite only; the
// plaintext cases don't need it — it exists solely so the TLS-upgraded fake
// server has something to present).
// ---------------------------------------------------------------------------

const TEST_PEM_CERT =
    \\-----BEGIN CERTIFICATE-----
    \\MIIDCTCCAfGgAwIBAgIUCkNVUEosKcKZi53NaWPaSvnUTP4wDQYJKoZIhvcNAQEL
    \\BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTAwMjE4MjcyMVoXDTM2MDky
    \\OTE4MjcyMVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
    \\AAOCAQ8AMIIBCgKCAQEA5Ngkn6hsJ4GQBFIkyyCOzZi2CkMv/E12kYPjOwLw0V4J
    \\KeVLd+X4e4NHjcwxlc2Cv+doW+ZGrSXtpKvEnzdxohcstPO+baLTxA8vzI27XCYd
    \\9GAKgf6MkLrvgJz2zjVIsklZnqlqPM2jkqkatYmubda4FTlBxhH9BNe010lkMrPP
    \\q0U2evOaiRNe0QnvTDhevcus63TVcl1id1LfNlJ1RPB2S9BoOLd90K9VMc+tgJiL
    \\0ulNBHIgLk75OrNMjq1iqHMvRitHmM2kRfJHYFdbkGEM9O1SBZdDTqc170lc9mfh
    \\8545cgAaBtcUi4f3RC8QjTXYJR7DiPkTC5zekmajnQIDAQABo1MwUTAdBgNVHQ4E
    \\FgQU+x5/t1SzsCC1I+L2L61ZrDQ16mEwHwYDVR0jBBgwFoAU+x5/t1SzsCC1I+L2
    \\L61ZrDQ16mEwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEASUME
    \\Xji3hJg+7k1cSUxeFm6/FRYM8TnF4qh4UWKCILWMYGo6hYyFBerHSWfBFoI7aD9a
    \\O0C+gadfVP94cHOI2ww0xWz3YEcgT89hIlzOFnMwxikJTXlOpU/MJMmRk6jkHFGf
    \\pq0ZrTT4lRsxZgZSCp/jKIut67J89gY4aImZ1FlXrc5EqdVjp+7qfMcDrUups5GG
    \\huu3sUHF4lgXUERtkxCxMTZSNTq8wY8TObnGOV9hyVX/IoPCq6mLtsKuLh174dVc
    \\ClxRr9/nK16uPc1s0Nf+Z1V2IZS1RjlsrwuPlnz6rK6Wvv6y22roSQzKMBTyQlU1
    \\JnoNdgFffifiJ/yvTg==
    \\-----END CERTIFICATE-----
    \\
;

const TEST_PEM_KEY =
    \\-----BEGIN PRIVATE KEY-----
    \\MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDk2CSfqGwngZAE
    \\UiTLII7NmLYKQy/8TXaRg+M7AvDRXgkp5Ut35fh7g0eNzDGVzYK/52hb5katJe2k
    \\q8SfN3GiFyy0875totPEDy/MjbtcJh30YAqB/oyQuu+AnPbONUiySVmeqWo8zaOS
    \\qRq1ia5t1rgVOUHGEf0E17TXSWQys8+rRTZ685qJE17RCe9MOF69y6zrdNVyXWJ3
    \\Ut82UnVE8HZL0Gg4t33Qr1Uxz62AmIvS6U0EciAuTvk6s0yOrWKocy9GK0eYzaRF
    \\8kdgV1uQYQz07VIFl0NOpzXvSVz2Z+HznjlyABoG1xSLh/dELxCNNdglHsOI+RML
    \\nN6SZqOdAgMBAAECggEAB9kPvHfyqZIsZbGJeHvX2d4kVArE0QK5D7l1p/bsWkm+
    \\x7SI14ZH9LhmUksP4kLHepxNfGVTxClaUnzfg9RLbdMcoeIABFOCrqUUrw+nPrxB
    \\57kJczbPDEGU6BS59A1ovlB8pc/KiGZG90ccVuBvXm3wJy4s/sVsJ2fcWEu4h3KJ
    \\i8jJ5EYOKEbkBnFwCqNKcVcvT7liKcIZj8zQg4K1G4xzhK0arq9+fGgm1/scQ/m2
    \\J532qVnY8RvLVoue0/j4D8uBQf6g4EVTWVy3D0qW5zAlHbhLutx2QfWZJXZBn4gS
    \\MSCwpp++9K89ej5RY0lREkjwxqOunNtO1y5hyASLkwKBgQD+nvIFdSCFNk9gOy2k
    \\iW75s5R16kYJt6+KBPJ7CQerpMoFPmAbax7+gLCb67s1gPO0lhQHdw9sRxf8SacN
    \\IDUL5McOTjhD7CUl9d2OeJfRiL73hCoHlp5YPFSwkXJ7d0zPna83A+RQihgqJMXm
    \\tf0ilInIGuyzv1xZ2TQR5D6ltwKBgQDmFXTF8hF0KvNYIhS7vtGzVYyDC8+HFfGG
    \\cnKUjJrZULH3gIZp32bQw+8XHaYuaBjH0re9HbOKnizbTRZXvVCjrTnDSEPJiaqk
    \\2Rm+M3pDYKTW+rYG0DmLoPJuPLRNGnL69nAzxZlM8NlSrsTXIsKMHbCOEN0eBWvH
    \\b6ogwMyhSwKBgQCWPRc1XS05LRidAY4m/ej7cZjyErAM39O2LsEdE/DwuKVzfqCa
    \\zRRWu3x6JBgss9AZCEz9MqVpEHH4rUTim9RxFibWLBVLDrXEtlRq0oFSY8u6pMNg
    \\AuGf0slt/gR9EaHDB5nxblxzoWgsxdH4Ff4tP1QlPK3aSdmmMmFlBTZp9QKBgHvN
    \\j8fzOPEJK2eA7ycWxj95COJ6uHA3nn55lq3X+np0sU48Ghdd3jT3OO93RLQzzyG2
    \\gKeCE9nCwuA92ofblkh8LVimydLoAKozJ2bwzBj1J72FqeyAnnZDZC9s+peCY9wm
    \\Prmc2aBM+KNE5yXbzlMWpqnK6S/+OsBVlXWKSJGBAoGBAMz2mNg1Q7ZcbUKIx+6i
    \\R2NOLtX9rZhaZTL1y2b8NulrpJiHuaEZwNS/6jDnztdyAVykRYckWhzhq2MjRO0l
    \\hhz4OfTHnQ+UuifdTsXugcr7ZyKN87WTBUbOTZ6tH7uVYI/Su3J5Gv46vCHK/GrF
    \\EHBBKb7pmLiS89UMzOKB4z2E
    \\-----END PRIVATE KEY-----
    \\
;

// ---------------------------------------------------------------------------
// Harness: engine on its own thread, scripted fake server on our end.
// ---------------------------------------------------------------------------

const Outcome = struct {
    established: bool = false,
    failed: bool = false,
    reason: []const u8 = "",
    bound_jid: []const u8 = "",
    sm_id: []const u8 = "",
    ktls_send: bool = false,
    ktls_recv: bool = false,
};

var cur_mutex: std.Thread.Mutex = .{};
var cur_cond: std.Thread.Condition = .{};
var cur_outcome: Outcome = .{};

fn onEvent(ctx: ?*anyopaque, engine: *Engine, handle: Handle, ev: Event) void {
    _ = ctx;
    switch (ev) {
        .established => if (engine.sessionAt(handle)) |session| onEstablished(session),
        .closed => |reason| onClosed(reason),
        .stanza => |st| onStanza(st),
        .sm_failed => |n| onSmFailed(n),
    }
}

var last_sm_failed: ?u32 = null;

fn onSmFailed(n: u32) void {
    // Recorded only: the .established that follows in the same drain does
    // the waiting-test wakeup.
    last_sm_failed = n;
}

fn onEstablished(session: *Session) void {
    const jid_str: []const u8 = if (session.boundJid()) |j|
        std.fmt.allocPrint(std.heap.page_allocator, "{s}@{s}/{s}", .{ j.local, j.domain, j.resource }) catch ""
    else
        "";
    const sm_id: []const u8 = std.heap.page_allocator.dupe(u8, session.smId()) catch "";
    cur_mutex.lock();
    defer cur_mutex.unlock();
    cur_outcome.established = true;
    cur_outcome.bound_jid = jid_str;
    cur_outcome.sm_id = sm_id;
    const ks = session.ktlsState();
    cur_outcome.ktls_send = ks.send;
    cur_outcome.ktls_recv = ks.recv;
    cur_cond.signal();
}

fn onClosed(reason: []const u8) void {
    const dup = std.heap.page_allocator.dupe(u8, reason) catch "";
    cur_mutex.lock();
    defer cur_mutex.unlock();
    if (!cur_outcome.established) {
        cur_outcome.failed = true;
        cur_outcome.reason = dup;
    }
    cur_cond.signal();
}

/// Inbound application stanzas land here; copies survive the callback.
var cur_stanzas: std.ArrayList(Stanza) = .empty;
fn onStanza(st: Stanza) void {
    cur_mutex.lock();
    defer cur_mutex.unlock();
    // Defensive copy: payload slices are parser-buffer borrows.
    const copy = Stanza{
        .kind = st.kind,
        .type = std.heap.page_allocator.dupe(u8, st.type) catch return,
        .id = std.heap.page_allocator.dupe(u8, st.id) catch return,
        .from = std.heap.page_allocator.dupe(u8, st.from) catch return,
        .to = std.heap.page_allocator.dupe(u8, st.to) catch return,
        .children = blk: {
            const kids = std.heap.page_allocator.alloc(StanzaChild, st.children.len) catch break :blk &.{};
            for (st.children, 0..) |child, i| {
                const attrs = std.heap.page_allocator.alloc(xml_Attribute, child.attrs.len) catch return;
                for (child.attrs, 0..) |a, j| {
                    attrs[j] = .{
                        .name = std.heap.page_allocator.dupe(u8, a.name) catch return,
                        .value = std.heap.page_allocator.dupe(u8, a.value) catch return,
                        .prefix = std.heap.page_allocator.dupe(u8, a.prefix) catch return,
                        .local_name = std.heap.page_allocator.dupe(u8, a.local_name) catch return,
                    };
                }
                kids[i] = .{
                    .name = std.heap.page_allocator.dupe(u8, child.name) catch return,
                    .local_name = std.heap.page_allocator.dupe(u8, child.local_name) catch return,
                    .ns = std.heap.page_allocator.dupe(u8, child.ns) catch return,
                    .attrs = attrs,
                    .text = std.heap.page_allocator.dupe(u8, child.text) catch return,
                };
            }
            break :blk kids;
        },
    };
    cur_stanzas.append(std.heap.page_allocator, copy) catch {};
}

fn waitTerminal(timeout_ms: u64) Outcome {
    const deadline = std.time.milliTimestamp() + @as(i64, @intCast(timeout_ms));
    cur_mutex.lock();
    defer cur_mutex.unlock();
    while (!cur_outcome.established and !cur_outcome.failed) {
        const now = std.time.milliTimestamp();
        if (now >= deadline) break;
        // timedWait takes NANOSECONDS.
        cur_cond.timedWait(&cur_mutex, @intCast((deadline - now) * std.time.ns_per_ms)) catch break;
    }
    return cur_outcome;
}

const Rig = struct {
    fake_fd: posix.fd_t,
    read_buf: [16384]u8 = undefined,
    read_len: usize = 0,
    /// Armed after the STARTTLS handshake completes on the fake side.
    tls_conn: ?ssl_mod.SslConn = null,

    fn take(self: *Rig, out: []u8) usize {
        const n = @min(out.len, self.read_len);
        @memcpy(out[0..n], self.read_buf[0..n]);
        std.mem.copyForwards(u8, self.read_buf[0..], self.read_buf[n..self.read_len]);
        self.read_len -= n;
        return n;
    }

    fn readMore(self: *Rig) !void {
        if (self.tls_conn) |*t| {
            const r = t.read(self.read_buf[self.read_len..]) catch |e| switch (e) {
                ssl_mod.SslError.ConnectionClosed => return error.PeerClosed,
                else => return, // transient (e.g. handshake renegotiation WANT): expect() retries
            };
            switch (r) {
                .ok => |n| self.read_len += n,
                else => {},
            }
            return;
        }
        const n = posix.read(self.fake_fd, self.read_buf[self.read_len..]) catch 0;
        self.read_len += n;
    }

    /// Read until `needle` appears in the accumulated buffer (or timeout).
    fn expect(self: *Rig, needle: []const u8, timeout_ms: u64) !void {
        const deadline = std.time.milliTimestamp() + @as(i64, @intCast(timeout_ms));
        while (std.mem.indexOf(u8, self.read_buf[0..self.read_len], needle) == null) {
            if (std.time.milliTimestamp() >= deadline) {
                cur_mutex.lock();
                const failed = cur_outcome.failed;
                const reason = cur_outcome.reason;
                cur_mutex.unlock();
                std.debug.print("rig timeout waiting for '{s}'; got: {s} [client failed={} reason={s}]\n", .{ needle, self.read_buf[0..@min(self.read_len, 400)], failed, reason });
                return error.RigTimeout;
            }
            var fds = [_]posix.pollfd{.{ .fd = self.fake_fd, .events = posix.POLL.IN, .revents = 0 }};
            _ = posix.poll(&fds, 20) catch {};
            self.readMore() catch |e| {
                if (e == error.PeerClosed) return error.PeerClosed;
            };
        }
    }

    fn send(self: *Rig, bytes: []const u8) !void {
        if (self.tls_conn) |*t| {
            var off: usize = 0;
            while (off < bytes.len) {
                const r = t.write(bytes[off..]) catch return error.TlsWrite;
                switch (r) {
                    .ok => |n| off += n,
                    else => std.Thread.sleep(500_000), // WANT_* — client drives concurrently
                }
            }
            return;
        }
        _ = try posix.write(self.fake_fd, bytes);
    }

    /// Dribble bytes in chunks (partial reads for the session's parse loop).
    fn sendChunked(self: *Rig, bytes: []const u8, chunk: usize) !void {
        var off: usize = 0;
        while (off < bytes.len) {
            const n = @min(chunk, bytes.len - off);
            try self.send(bytes[off .. off + n]);
            off += n;
            std.Thread.sleep(2 * std.time.ns_per_ms);
        }
    }

    /// Wait for a complete <tag ...>body</tag> from the client, consume
    /// everything through its close, and return the body text.
    fn takeElementBody(self: *Rig, tag: []const u8, timeout_ms: u64) ![]u8 {
        var close_buf: [64]u8 = undefined;
        const close = try std.fmt.bufPrint(&close_buf, "</{s}>", .{tag});
        try self.expect(close, timeout_ms);
        const buf = self.read_buf[0..self.read_len];
        var open_buf: [64]u8 = undefined;
        const open = try std.fmt.bufPrint(&open_buf, "<{s}", .{tag});
        const s = std.mem.indexOf(u8, buf, open) orelse return error.RigTimeout;
        const gt = std.mem.indexOfScalarPos(u8, buf, s, '>') orelse return error.RigTimeout;
        const e = std.mem.indexOfPos(u8, buf, gt, close) orelse return error.RigTimeout;
        const body = try std.heap.page_allocator.dupe(u8, buf[gt + 1 .. e]);
        const consume = e + close.len;
        std.mem.copyForwards(u8, self.read_buf[0..], self.read_buf[consume..self.read_len]);
        self.read_len -= consume;
        return body;
    }
};

const SetupCtx = struct { rig: Rig, engine: *Engine, handle: Handle };

fn setup(alloc: std.mem.Allocator, use_tls: bool) !SetupCtx {
    return setupPolicy(alloc, use_tls, .none, &.{});
}

/// setup with an explicit server-authentication policy (T202): lab tests
/// pass .none, the DANE/PKIX tests pass .dane_first with (or without)
/// TLSA records injected through the session's test seam.
fn setupPolicy(alloc: std.mem.Allocator, use_tls: bool, tls_policy: tls_mod.VerifyMode, dane_records: []const dns_mod.TlsaRecord) !SetupCtx {
    return setupPolicyNamed(alloc, use_tls, "localhost", tls_policy, dane_records);
}

/// setupPolicy with an explicit stream domain, for the DANE name-check
/// vectors: the peer must be dialed as a name its certificate does not carry.
fn setupPolicyNamed(
    alloc: std.mem.Allocator,
    use_tls: bool,
    domain: []const u8,
    tls_policy: tls_mod.VerifyMode,
    dane_records: []const dns_mod.TlsaRecord,
) !SetupCtx {
    const engine = try createPolicyEngine(alloc, use_tls);
    return attachPolicySession(engine, domain, tls_policy, dane_records);
}

/// The engine half of setupPolicyNamed: creation reads the trust
/// environment for the init-time store load, so tests pinning that load
/// call this under their fixture overrides and attach only after the
/// restore. Nothing here runs the loop or moves traffic.
fn createPolicyEngine(alloc: std.mem.Allocator, use_tls: bool) !*Engine {
    cur_mutex.lock();
    cur_outcome = .{};
    cur_stanzas.clearRetainingCapacity();
    cur_mutex.unlock();

    const engine = try alloc.create(Engine);
    engine.* = try xmppc.Engine.initTest(alloc);
    engine.setEventHandler(onEvent, null);
    if (use_tls) try engine.useTls(null);
    return engine;
}

/// The session half of setupPolicyNamed: attach the socketpair, apply the
/// lab rig controls and start the loop. Kept apart from creation so a
/// trust-environment test can restore the process environment before the
/// initial stream open can run on first writability.
fn attachPolicySession(
    engine: *Engine,
    domain: []const u8,
    tls_policy: tls_mod.VerifyMode,
    dane_records: []const dns_mod.TlsaRecord,
) !SetupCtx {
    var fds: [2]posix.fd_t = undefined;
    // std.posix lacks socketpair on FreeBSD in this zig version; std.c has it.
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.Socketpair;

    const idx = try engine.attachFd(fds[0], .{
        .domain = domain,
        .user = "alice",
        .password = "pass1",
        .resource = "smoke",
    });
    if (engine.sessionAt(idx)) |s| {
        // Lab rig controls (xmppc.zig documents them): the fake server either
        // has no TLS at all (plaintext scripts) or only answers PLAIN (this
        // harness does not run a fake SCRAM verifier; the real-thing SCRAM is
        // covered live by the smoke client).
        s.fsm.tls_required = false;
        s.fsm.allow_plain = true;
        // Lab policy: the in-test cert is self-signed and there is no DNS
        // here, so PKIX/DANE verification stays off unless the test asked
        // for it (T202).
        s.tls_policy = tls_policy;
        s.dane_records = dane_records;
    }

    try engine.run();
    return .{ .rig = .{ .fake_fd = fds[1] }, .engine = engine, .handle = idx };
}

fn teardown(alloc: std.mem.Allocator, rig: *Rig, engine: *Engine) void {
    if (rig.fake_fd >= 0) posix.close(rig.fake_fd);
    engine.deinit();
    alloc.destroy(engine);
}

/// setupPolicy with a resolved SRV target that differs from the stream
/// domain: the DANE reference identifiers become the domain plus that target
/// (RFC 7673 section 4). TLSA records still come from the `dane_records`
/// seam. The resolution is installed before the loop starts, so the first
/// target dial uses it.
fn setupPolicySrv(
    alloc: std.mem.Allocator,
    domain: []const u8,
    srv_target: []const u8,
    dane_records: []const dns_mod.TlsaRecord,
) !SetupCtx {
    cur_mutex.lock();
    cur_outcome = .{};
    cur_stanzas.clearRetainingCapacity();
    cur_mutex.unlock();

    const engine = try alloc.create(Engine);
    engine.* = try xmppc.Engine.initTest(alloc);
    engine.setEventHandler(onEvent, null);
    try engine.useTls(null);

    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.Socketpair;

    const idx = try engine.attachFd(fds[0], .{
        .domain = domain,
        .user = "alice",
        .password = "pass1",
        .resource = "smoke",
    });
    const s = engine.sessionAt(idx) orelse return error.NoSession;
    s.fsm.tls_required = false;
    s.fsm.allow_plain = true;
    s.tls_policy = .dane_first;
    s.dane_records = dane_records;

    const targets = try alloc.alloc(dns_async_mod.Target, 1);
    targets[0] = .{
        .addr = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 5222),
        .host = try alloc.dupe(u8, srv_target),
        .tlsa = &.{},
        .tlsa_status = .present,
        .is_direct_tls = false,
    };
    s.resolution = .{ .targets = targets };
    s.target_index = 0;

    try engine.run();
    return .{ .rig = .{ .fake_fd = fds[1] }, .engine = engine, .handle = idx };
}

// ---------------------------------------------------------------------------
// Scripted server conversations
// ---------------------------------------------------------------------------

/// Pre-TLS features advertising PLAIN only. (The client prefers SCRAM when
/// offered; this harness answers PLAIN — the SCRAM wire dance is exercised
/// for real by xmppc-smoke against a live xmppd rig.)
const pre_tls_features =
    "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-1' version='1.0'>" ++
    "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>" ++
    "<mechanism>PLAIN</mechanism></mechanisms></stream:features>";

const post_auth_features_only =
    "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>" ++
    "<session xmlns='urn:ietf:params:xml:ns:xmpp-session'><optional/></session>" ++
    "<sm xmlns='urn:xmpp:sm:3'/></stream:features>";

fn sendPostAuthFeatures(rig: *Rig) !void {
    try rig.send("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-2' version='1.0'>" ++
        post_auth_features_only);
}

/// Plain happy path: features -> PLAIN auth -> success -> features -> bind ->
/// SM enable. Returns after the session reports established.
fn scriptPlainHappy(rig: *Rig) !void {
    try rig.send(pre_tls_features);
    try rig.expect("<auth", 2000);
    try rig.send("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"); // PLAIN: empty success
    try rig.expect("<stream:stream", 2000); // post-auth re-open
    try sendPostAuthFeatures(rig);
    try rig.expect("<bind", 2000);
    try rig.send("<iq type='result' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@localhost/smoke</jid></bind></iq>");
    try rig.expect("<enable", 2000);
    try rig.send("<enabled xmlns='urn:xmpp:sm:3' id='sm-test-42' resume='true'/>");
}

// ---------------------------------------------------------------------------
// SCRAM happy path (T-7AD30E73): real lib/sasl ScramServer as the fake — the
// client's SaltedPassword derivation runs on the engine's crypto worker, so
// the exchange below is the off-loop path end to end.
// ---------------------------------------------------------------------------

const scram_features =
    "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-1' version='1.0'>" ++
    "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>" ++
    "<mechanism>SCRAM-SHA-256</mechanism><mechanism>PLAIN</mechanism></mechanisms></stream:features>";

/// Fixed salt so two logins share (password, salt, iterations) — the cache
/// test's second login must hit, not re-derive.
const SCRAM_TEST_SALT = [_]u8{0x5A} ** 32;

fn b64DecodeAlloc(b64: []const u8) ![]u8 {
    const d = std.base64.standard.Decoder;
    const out = try std.heap.page_allocator.alloc(u8, try d.calcSizeForSlice(b64));
    try d.decode(out, b64);
    return out;
}

fn b64EncodeAlloc(raw: []const u8) ![]u8 {
    const e = std.base64.standard.Encoder;
    const out = try std.heap.page_allocator.alloc(u8, e.calcSize(raw.len));
    _ = e.encode(out, raw);
    return out;
}

fn scriptScramHappy(rig: *Rig, server: *sasl_mod.ScramServer) !void {
    try rig.send(scram_features);
    const cf_raw = try b64DecodeAlloc(try rig.takeElementBody("auth", 3000));
    _ = try server.handleClientFirst(cf_raw);
    server.setCredentials(try sasl_mod.StoredCredentials.derive("pass1", SCRAM_TEST_SALT, 4096));
    const sf_b64 = try b64EncodeAlloc(try server.serverFirst());
    try rig.send(try std.fmt.allocPrint(std.heap.page_allocator, "<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{s}</challenge>", .{sf_b64}));
    // The client derives Hi() off the kqueue thread here.
    const rf_raw = try b64DecodeAlloc(try rig.takeElementBody("response", 15000));
    const sfinal_b64 = try b64EncodeAlloc(try server.handleClientFinal(rf_raw));
    if (!server.isComplete()) return error.ScramRejected;
    try rig.send(try std.fmt.allocPrint(std.heap.page_allocator, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{s}</success>", .{sfinal_b64}));
    try rig.expect("<stream:stream", 3000); // post-auth re-open
    try sendPostAuthFeatures(rig);
    try rig.expect("<bind", 3000);
    try rig.send("<iq type='result' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@localhost/smoke</jid></bind></iq>");
    try rig.expect("<enable", 3000);
    try rig.send("<enabled xmlns='urn:xmpp:sm:3' id='sm-scram-1' resume='true'/>");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "socketpair: plain happy path establishes with bound JID and SM id" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try scriptPlainHappy(&ctx.rig);
    const out = waitTerminal(5000);
    if (!out.established) std.debug.print("happy-path not established: failed={} reason='{s}'\n", .{ out.failed, out.reason });
    try std.testing.expect(out.established);
    try std.testing.expectEqualStrings("alice@localhost/smoke", out.bound_jid);
    try std.testing.expectEqualStrings("sm-test-42", out.sm_id);
}

test "socketpair: SCRAM-SHA-256 login derives off the kqueue thread" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    var server = sasl_mod.ScramServer.init(alloc);
    defer server.deinit();
    try scriptScramHappy(&ctx.rig, &server);
    const out = waitTerminal(8000);
    if (!out.established) std.debug.print("scram not established: failed={} reason='{s}'\n", .{ out.failed, out.reason });
    try std.testing.expect(out.established);
    // First login: one worker derivation, nothing cached yet.
    try std.testing.expectEqual(@as(usize, 1), ctx.engine.scram_derives);
    try std.testing.expectEqual(@as(usize, 0), ctx.engine.scram_cache_hits);
}

test "socketpair: two SCRAM logins on one engine derive once (SaltedPassword cache)" {
    const alloc = std.testing.allocator;
    cur_mutex.lock();
    cur_outcome = .{};
    cur_mutex.unlock();

    const engine = try alloc.create(Engine);
    engine.* = try xmppc.Engine.initTest(alloc);
    defer {
        engine.deinit();
        alloc.destroy(engine);
    }

    var fds_a: [2]posix.fd_t = undefined;
    var fds_b: [2]posix.fd_t = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0, &fds_a) != 0) return error.Socketpair;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0, &fds_b) != 0) return error.Socketpair;
    defer posix.close(fds_a[1]);
    defer posix.close(fds_b[1]);

    // Both sessions attach before the loop starts (attachFd is not
    // thread-safe); each runs the same lab controls as setup().
    engine.setEventHandler(onEvent, null);
    const cfg: SessionConfig = .{ .user = "alice", .password = "pass1", .domain = "localhost", .resource = "smoke" };
    const ha = try engine.attachFd(fds_a[0], cfg);
    const hb = try engine.attachFd(fds_b[0], cfg);
    for ([_]Handle{ ha, hb }) |h| {
        const s = engine.sessionAt(h).?;
        s.fsm.tls_required = false;
        s.fsm.allow_plain = true;
        s.tls_policy = .none; // lab rig, see setup()
    }

    var rig_a = Rig{ .fake_fd = fds_a[1] };
    var rig_b = Rig{ .fake_fd = fds_b[1] };
    try engine.run();

    var srv_a = sasl_mod.ScramServer.init(alloc);
    defer srv_a.deinit();
    try scriptScramHappy(&rig_a, &srv_a);
    const out_a = waitTerminal(8000);
    if (!out_a.established) std.debug.print("login A not established: failed={} reason='{s}'\n", .{ out_a.failed, out_a.reason });
    try std.testing.expect(out_a.established);

    // Same (password, salt, iterations): the second login must hit the
    // SaltedPassword cache instead of queueing a worker derivation.
    cur_mutex.lock();
    cur_outcome = .{};
    cur_mutex.unlock();
    var srv_b = sasl_mod.ScramServer.init(alloc);
    defer srv_b.deinit();
    try scriptScramHappy(&rig_b, &srv_b);
    const out_b = waitTerminal(8000);
    if (!out_b.established) std.debug.print("login B not established: failed={} reason='{s}'\n", .{ out_b.failed, out_b.reason });
    try std.testing.expect(out_b.established);

    try std.testing.expectEqual(@as(usize, 1), engine.scram_derives);
    try std.testing.expectEqual(@as(usize, 1), engine.scram_cache_hits);
}

test "socketpair: reads split across element boundaries parse identically" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    // Same happy path but every server emission arrives in 7-byte dribbles.
    try ctx.rig.sendChunked(pre_tls_features, 7);
    try ctx.rig.expect("<auth", 3000);
    try ctx.rig.sendChunked("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>", 5);
    try ctx.rig.expect("<stream:stream", 3000);
}

test "socketpair: diced stream still reaches bind and established" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try ctx.rig.sendChunked(pre_tls_features, 7);
    try ctx.rig.expect("<auth", 3000);
    try ctx.rig.sendChunked("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>", 5);
    try ctx.rig.expect("<stream:stream", 3000);
    try ctx.rig.sendChunked("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-2' version='1.0'>" ++
        "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>" ++
        "<sm xmlns='urn:xmpp:sm:3'/></stream:features>", 9);
    try ctx.rig.expect("<bind", 3000);
    try ctx.rig.send("<iq type='result' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@localhost/smoke</jid></bind></iq>");
    try ctx.rig.expect("<enable", 3000);
    try ctx.rig.send("<enabled xmlns='urn:xmpp:sm:3' id='sm-split' resume='true'/>");
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);
    try std.testing.expectEqualStrings("sm-split", out.sm_id);
}

test "socketpair: established session exchanges application stanzas" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try scriptPlainHappy(&ctx.rig);
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);

    // Outbound via the any-thread outbox (the test thread is foreign to the
    // engine thread).
    try ctx.engine.postStanza(ctx.handle, "<message to='bob@localhost' id='m1' type='chat'><body>hi bob</body><sonya xmlns='urn:sonya:message:0' kind='notice'/></message>");
    try ctx.rig.expect("<body>hi bob</body>", 2000);
    try ctx.rig.expect("<sonya xmlns='urn:sonya:message:0' kind='notice'/>", 2000);

    // Inbound: a chat message with a <body> and a flat payload child.
    try ctx.rig.send("<message from='bob@localhost/x' to='alice@localhost' type='chat' id='m9'><body>reply</body><sonya xmlns='urn:sonya:message:0' kind='directive' session='sess-1'/><thread>m1</thread></message>");
    var st: Stanza = undefined;
    const deadline = std.time.milliTimestamp() + 2000;
    while (true) {
        {
            cur_mutex.lock();
            defer cur_mutex.unlock();
            // Copy under the lock: the engine thread may append mid-assert.
            if (cur_stanzas.items.len > 0) {
                st = cur_stanzas.items[0];
                break;
            }
        }
        if (std.time.milliTimestamp() >= deadline) return error.StanzaTimeout;
        std.Thread.sleep(5 * std.time.ns_per_ms);
    }
    try std.testing.expect(st.kind == .message);
    try std.testing.expectEqualStrings("chat", st.type);
    try std.testing.expectEqualStrings("bob@localhost/x", st.from);
    try std.testing.expectEqualStrings("m9", st.id);
    try std.testing.expectEqual(@as(usize, 3), st.children.len);
    try std.testing.expectEqualStrings("body", st.children[0].local_name);
    try std.testing.expectEqualStrings("reply", st.children[0].text);
    try std.testing.expectEqualStrings("urn:sonya:message:0", st.children[1].ns);
    try std.testing.expectEqual(@as(usize, 2), st.children[1].attrs.len);
    try std.testing.expectEqualStrings("kind", st.children[1].attrs[0].local_name);
    try std.testing.expectEqualStrings("directive", st.children[1].attrs[0].value);
    try std.testing.expectEqualStrings("session", st.children[1].attrs[1].local_name);
    try std.testing.expectEqualStrings("sess-1", st.children[1].attrs[1].value);
    try std.testing.expectEqualStrings("thread", st.children[2].local_name);
    try std.testing.expectEqualStrings("m1", st.children[2].text);
}

test "socketpair: inbound stanza captured with attributes, self-closing forms covered" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try scriptPlainHappy(&ctx.rig);
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);

    // Self-closing stanza (no children at all).
    try ctx.rig.send("<presence from='bob@localhost/x' type='unavailable'/>");
    // Then a normal presence with show/status children.
    try ctx.rig.send("<presence from='bob@localhost/y'><show>away</show><status>lunch</status></presence>");
    var p1: Stanza = undefined;
    var p2: Stanza = undefined;
    const deadline = std.time.milliTimestamp() + 2000;
    while (true) {
        {
            cur_mutex.lock();
            defer cur_mutex.unlock();
            if (cur_stanzas.items.len >= 2) {
                p1 = cur_stanzas.items[0];
                p2 = cur_stanzas.items[1];
                break;
            }
        }
        if (std.time.milliTimestamp() >= deadline) return error.StanzaTimeout;
        std.Thread.sleep(5 * std.time.ns_per_ms);
    }
    try std.testing.expect(p1.kind == .presence);
    try std.testing.expectEqualStrings("unavailable", p1.type);
    try std.testing.expectEqual(@as(usize, 0), p1.children.len);
    try std.testing.expectEqual(@as(usize, 2), p2.children.len);
    try std.testing.expectEqualStrings("show", p2.children[0].local_name);
    try std.testing.expectEqualStrings("away", p2.children[0].text);
    try std.testing.expectEqualStrings("status", p2.children[1].local_name);
    try std.testing.expectEqualStrings("lunch", p2.children[1].text);
}

test "socketpair: sm_id stays valid after later stanzas (arena reset)" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try scriptPlainHappy(&ctx.rig);
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);

    // A later stanza used to invalidate Session.smId(): the FSM stored the
    // parser's slice, and the per-stanza reader arena reset freed it.
    try ctx.rig.send("<message from='bob@localhost/x' to='alice@localhost' id='z1'><body>later</body></message>");
    const deadline = std.time.milliTimestamp() + 2000;
    while (true) {
        cur_mutex.lock();
        const n = cur_stanzas.items.len;
        cur_mutex.unlock();
        if (n > 0) break;
        if (std.time.milliTimestamp() >= deadline) return error.StanzaTimeout;
        std.Thread.sleep(5 * std.time.ns_per_ms);
    }
    // A later stanza used to invalidate Session.smId(): the FSM stored the
    // parser's slice, and the per-stanza reader arena reset freed it. Read
    // the value AFTER the stanza was fully processed (the stanza event has
    // drained, so no engine mutation is in flight).
    try std.testing.expectEqualStrings("sm-test-42", ctx.engine.sessionAt(ctx.handle).?.smId());
}

test "socketpair: SM resume sends the carried h and keeps counting" {
    const alloc = std.testing.allocator;

    // Leg 1: establish with SM enabled, receive one stanza.
    var ctx = try setup(alloc, false);
    try scriptPlainHappy(&ctx.rig);
    const out1 = waitTerminal(5000);
    try std.testing.expect(out1.established);
    try ctx.rig.send("<message from='bob@localhost/x' to='alice@localhost' id='r1'><body>one</body></message>");
    {
        const deadline = std.time.milliTimestamp() + 2000;
        while (true) {
            cur_mutex.lock();
            const n = cur_stanzas.items.len;
            cur_mutex.unlock();
            if (n > 0) break;
            if (std.time.milliTimestamp() >= deadline) return error.StanzaTimeout;
            std.Thread.sleep(5 * std.time.ns_per_ms);
        }
    }
    // Tear the connection down at the transport level.
    ctx.engine.stopSession(ctx.handle, "teardown-for-resume");
    var tries: u32 = 0;
    while (ctx.engine.sessionCount() > 0 and tries < 200) : (tries += 1)
        std.Thread.sleep(10 * std.time.ns_per_ms);
    teardown(alloc, &ctx.rig, ctx.engine);

    // Leg 2: resume with the carried id and h=1. The rig must see h='1',
    // and must NOT see h='0' (the old code always sent 0 and xmppd's
    // unacked queue wraps to discardAll).
    var ctx2 = try setup(alloc, false);
    defer teardown(alloc, &ctx2.rig, ctx2.engine);
    reframeForResume(ctx2.engine, ctx2.handle, "sm-test-42", 1);
    try scriptResume(&ctx2.rig, "sm-test-42");
    const out2 = waitTerminal(5000);
    try std.testing.expect(out2.established);
}

test "socketpair: outbound stanzas tracked; server <a> drops acked (T-9BC4D065)" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try scriptPlainHappy(&ctx.rig);
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);

    try ctx.engine.postStanza(ctx.handle, "<message to='bob@localhost' id='o1'><body>one</body></message>");
    try ctx.engine.postStanza(ctx.handle, "<message to='bob@localhost' id='o2'><body>two</body></message>");
    try ctx.rig.expect("id='o1'", 2000);
    try ctx.rig.expect("id='o2'", 2000);

    // Both unacked, then the server acks the first.
    try std.testing.expectEqual(@as(usize, 2), ctx.engine.sm_queues.getPtr("sm-test-42").?.entries.items.len);
    try ctx.rig.send("<a xmlns='urn:xmpp:sm:3' h='1'/>");
    {
        const deadline = std.time.milliTimestamp() + 2000;
        while (true) {
            if (ctx.engine.sm_queues.getPtr("sm-test-42")) |q| {
                if (q.entries.items.len == 1) break;
            }
            if (std.time.milliTimestamp() >= deadline) return error.AckTimeout;
            std.Thread.sleep(5 * std.time.ns_per_ms);
        }
    }
    const q = ctx.engine.sm_queues.getPtr("sm-test-42").?;
    try std.testing.expectEqualStrings("<message to='bob@localhost' id='o2'><body>two</body></message>", q.entries.items[0].bytes);
}

test "socketpair: resumed session replays unacked stanzas in order (T-9BC4D065)" {
    const alloc = std.testing.allocator;

    // Leg 1: establish, send two stanzas, server acks only the first.
    var ctx = try setup(alloc, false);
    try scriptPlainHappy(&ctx.rig);
    const out1 = waitTerminal(5000);
    try std.testing.expect(out1.established);
    try ctx.engine.postStanza(ctx.handle, "<message to='bob@localhost' id='o1'><body>one</body></message>");
    try ctx.engine.postStanza(ctx.handle, "<message to='bob@localhost' id='o2'><body>two</body></message>");
    try ctx.rig.expect("id='o2'", 2000);
    try ctx.rig.send("<a xmlns='urn:xmpp:sm:3' h='1'/>");
    std.Thread.sleep(50 * std.time.ns_per_ms); // let the read loop drain the ack
    ctx.engine.stopSession(ctx.handle, "teardown-for-resume");
    var tries: u32 = 0;
    while (ctx.engine.sessionCount() > 0 and tries < 200) : (tries += 1)
        std.Thread.sleep(10 * std.time.ns_per_ms);
    posix.close(ctx.rig.fake_fd);
    ctx.rig.fake_fd = -1;
    // Loop fully stopped before leg 2 mutates engine/session state from this
    // thread (attachFd/reframe race a still-unwinding old loop otherwise).
    ctx.engine.waitLoopExit();

    // Leg 2 on the SAME engine: resume; the rig must see only o2 replayed,
    // then an <r/> ack request, before any new consumer stanza.
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.Socketpair;
    ctx.rig = .{ .fake_fd = fds[1] };
    ctx.handle = try ctx.engine.attachFd(fds[0], .{
        .domain = "localhost",
        .user = "alice",
        .password = "pass1",
        .resource = "smoke",
    });
    // The engine thread exited when leg 1's session count hit zero; leg 2
    // needs it running again (same pattern a real consumer's reconnect uses).
    try ctx.engine.run();
    defer teardown(alloc, &ctx.rig, ctx.engine);
    if (ctx.engine.sessionAt(ctx.handle)) |s| {
        s.fsm.tls_required = false;
        s.fsm.allow_plain = true;
        s.tls_policy = .none;
    }
    reframeForResume(ctx.engine, ctx.handle, "sm-test-42", 0);

    try ctx.rig.send(pre_tls_features);
    try ctx.rig.expect("<auth", 2000);
    try ctx.rig.send("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>");
    try ctx.rig.expect("<stream:stream", 2000);
    try sendPostAuthFeatures(&ctx.rig);
    try ctx.rig.expect("sm-test-42", 2000);
    // Server handled only the first of our two (already acked anyway): h='1'.
    cur_mutex.lock();
    cur_outcome = .{};
    cur_mutex.unlock();
    try ctx.rig.send("<resumed xmlns='urn:xmpp:sm:3' previd='sm-test-42' h='1'/>");
    // Replay: o2 re-sent (o1 must NOT appear again), then <r/>.
    try ctx.rig.expect("id='o2'", 2000);
    try ctx.rig.expect("<r xmlns='urn:xmpp:sm:3'/>", 2000);
    const out2 = waitTerminal(5000);
    try std.testing.expect(out2.established);
    try std.testing.expect(ctx.rig.read_buf[0..ctx.rig.read_len].len == 0 or
        std.mem.indexOf(u8, ctx.rig.read_buf[0..ctx.rig.read_len], "id='o1'") == null);
}

test "socketpair: rejected resume surfaces sm_failed and drops the queue (T-9BC4D065)" {
    const alloc = std.testing.allocator;

    // Leg 1: one unacked stanza left behind.
    var ctx = try setup(alloc, false);
    try scriptPlainHappy(&ctx.rig);
    const out1 = waitTerminal(5000);
    try std.testing.expect(out1.established);
    try ctx.engine.postStanza(ctx.handle, "<message to='bob@localhost' id='o1'><body>one</body></message>");
    try ctx.rig.expect("id='o1'", 2000);
    ctx.engine.stopSession(ctx.handle, "teardown-for-resume");
    var tries: u32 = 0;
    while (ctx.engine.sessionCount() > 0 and tries < 200) : (tries += 1)
        std.Thread.sleep(10 * std.time.ns_per_ms);
    posix.close(ctx.rig.fake_fd);
    ctx.rig.fake_fd = -1;
    // Loop fully stopped before leg 2 mutates engine/session state from this
    // thread (attachFd/reframe race a still-unwinding old loop otherwise).
    ctx.engine.waitLoopExit();

    // Leg 2: server answers <failed/>; the resume ran pre-bind so the
    // stream still has no JID: the client binds, does a fresh SM enable,
    // drops the dead id's queue and surfaces sm_failed(1) (V19).
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.Socketpair;
    ctx.rig = .{ .fake_fd = fds[1] };
    ctx.handle = try ctx.engine.attachFd(fds[0], .{
        .domain = "localhost",
        .user = "alice",
        .password = "pass1",
        .resource = "smoke",
    });
    // The engine thread exited when leg 1's session count hit zero; leg 2
    // needs it running again (same pattern a real consumer's reconnect uses).
    try ctx.engine.run();
    defer teardown(alloc, &ctx.rig, ctx.engine);
    if (ctx.engine.sessionAt(ctx.handle)) |s| {
        s.fsm.tls_required = false;
        s.fsm.allow_plain = true;
        s.tls_policy = .none;
    }
    reframeForResume(ctx.engine, ctx.handle, "sm-test-42", 0);

    last_sm_failed = null;
    try ctx.rig.send(pre_tls_features);
    try ctx.rig.expect("<auth", 2000);
    try ctx.rig.send("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>");
    try ctx.rig.expect("<stream:stream", 2000);
    try sendPostAuthFeatures(&ctx.rig);
    try ctx.rig.expect("sm-test-42", 2000);
    cur_mutex.lock();
    cur_outcome = .{};
    cur_mutex.unlock();
    try ctx.rig.send("<failed xmlns='urn:xmpp:sm:3'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>");
    try ctx.rig.expect("<bind", 2000);
    try ctx.rig.send("<iq type='result' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@localhost/smoke</jid></bind></iq>");
    try ctx.rig.expect("<enable", 2000);
    try ctx.rig.send("<enabled xmlns='urn:xmpp:sm:3' id='sm-test-99' resume='true'/>");
    const out2 = waitTerminal(5000);
    try std.testing.expect(out2.established);
    try std.testing.expectEqual(@as(?u32, 1), last_sm_failed);
    try std.testing.expect(ctx.engine.sm_queues.getPtr("sm-test-42") == null);
}

/// Flip the attached session into its resume configuration (test seam:
/// the real consumer restarts with SessionConfig.sm_resume_*; attachFd
/// already stored a config, so re-set it through the public surface).
fn reframeForResume(engine: *Engine, handle: Handle, sm_id: []const u8, h: u32) void {
    const s = engine.sessionAt(handle).?;
    s.fsm.resume_id = std.heap.page_allocator.dupe(u8, sm_id) catch "";
    s.resume_h = h;
}

/// Minimal script for a resumed stream: pre-TLS features without SM enable,
/// the client sends <resume ..> which must carry the given h.
fn scriptResume(rig: *Rig, previd: []const u8) !void {
    try rig.send(pre_tls_features);
    try rig.expect("<auth", 2000);
    try rig.send("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>");
    try rig.expect("<stream:stream", 2000);
    try sendPostAuthFeatures(rig);
    // Client sends <resume .../> once bind is skipped? The FSM resumes
    // INSTEAD of bind when it has a resume id and features advertise SM.
    try rig.expect(previd, 2000);
    try rig.expect("h='1'", 2000); // carried count, not a hard-coded 0
    try rig.send("<resumed xmlns='urn:xmpp:sm:3' previd='sm-test-42' h='0'/>");
}

test "socketpair: SM ack request gets an <a> with the stanza count" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try scriptPlainHappy(&ctx.rig);
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);

    // One application stanza inbound, then the server's ack request.
    try ctx.rig.send("<message from='bob@localhost/x' to='alice@localhost' id='m1'><body>hi</body></message>");
    try ctx.rig.send("<r xmlns='urn:xmpp:sm:3'/>");
    try ctx.rig.expect("<a xmlns='urn:xmpp:sm:3' h='1'/>", 2000);
}

test "socketpair: peer close mid-stream fails the session as peer-closed" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    // Wait for the client's stream open, THEN hang up — with no write in
    // flight the only observation is EV_EOF (closing earlier races the open
    // write against EPIPE and the reason becomes write-error instead).
    try rig_expect_open(&ctx.rig);
    posix.close(ctx.rig.fake_fd);
    ctx.rig.fake_fd = -1;
    const out = waitTerminal(3000);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("peer-closed", out.reason);
    ctx.rig.fake_fd = -1; // teardown: already closed
}

test "socketpair: protocol stream error propagates the condition" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try rig_expect_open(&ctx.rig);
    try ctx.rig.send("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-9' version='1.0'>" ++
        "<stream:error><policy-violation xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>");
    const out = waitTerminal(3000);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("policy-violation", out.reason);
}

fn rig_expect_open(rig: *Rig) !void {
    try rig.expect("<stream:stream", 2000);
}

test "socketpair: SASL failure carries the condition" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try rig_expect_open(&ctx.rig);
    try ctx.rig.send(pre_tls_features);
    try ctx.rig.expect("<auth", 2000);
    // Wrong-credential answer, both levels.
    try ctx.rig.send("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/></failure>");
    const out = waitTerminal(3000);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("not-authorized", out.reason);
}

test "socketpair: partial writes under a tiny send buffer all arrive" {
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    // Shrink the client send buffer to force WANT_WRITE loops on a 100 KiB blob.
    const big = try alloc.alloc(u8, 100 * 1024);
    defer alloc.free(big);
    @memset(big, 'x');

    try scriptPlainHappy(&ctx.rig);
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);

    const engine = ctx.engine;
    if (engine.sessionAt(ctx.handle)) |s| {
        // Tiny sndbuf on the paired fd.
        const small: c_int = 1024;
        try posix.setsockopt(s.fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&small));
        try s.testQueue(big);
    } else return error.NoSession;

    // Read the whole thing on the fake side, slowly.
    var got: usize = 0;
    var rbuf: [4096]u8 = undefined;
    const deadline = std.time.milliTimestamp() + 5000;
    while (got < big.len and std.time.milliTimestamp() < deadline) {
        const n = posix.read(ctx.rig.fake_fd, &rbuf) catch 0;
        if (n > 0) {
            for (rbuf[0..n]) |byte| try std.testing.expectEqual(@as(u8, 'x'), byte);
            got += n;
        } else {
            std.Thread.sleep(1 * std.time.ns_per_ms);
        }
    }
    try std.testing.expectEqual(big.len, got);
}

// ---------------------------------------------------------------------------
// TLS test scaffolding (in-test PKI + scripted STARTTLS upgrade)
// ---------------------------------------------------------------------------

const TlsServer = struct {
    /// Only set when this rig owns a tmp dir (the embedded-cert case); a
    /// caller-generated rig owns its directory and passes an empty one.
    tmp: ?std.testing.TmpDir,
    server_ctx: ssl_mod.SslContext,

    fn deinit(self: *TlsServer) void {
        self.server_ctx.deinit();
        if (self.tmp) |*t| t.cleanup();
    }
};

/// In-test PKI: write the embedded throwaway cert where SslContext can read
/// it and build the fake server's TLS context.
fn makeTlsServer(alloc: std.mem.Allocator) !TlsServer {
    var tmp = std.testing.tmpDir(.{});
    errdefer tmp.cleanup();
    {
        const cf = try tmp.dir.createFile("cert.pem", .{});
        defer cf.close();
        try cf.writeAll(TEST_PEM_CERT);
    }
    {
        const kf = try tmp.dir.createFile("key.pem", .{});
        defer kf.close();
        try kf.writeAll(TEST_PEM_KEY);
    }
    const cert_pre = try tmp.dir.realpathAlloc(alloc, "cert.pem");
    defer alloc.free(cert_pre);
    const key_pre = try tmp.dir.realpathAlloc(alloc, "key.pem");
    defer alloc.free(key_pre);
    const cert_path = try alloc.dupeZ(u8, cert_pre);
    defer alloc.free(cert_path);
    const key_path = try alloc.dupeZ(u8, key_pre);
    defer alloc.free(key_path);
    return .{ .tmp = tmp, .server_ctx = try ssl_mod.SslContext.initServer(cert_path, key_path) };
}

/// As `makeTlsServer`, over a cert/key pair the caller generated (the DANE
/// chain rigs, which need a CA the client's TLSA record can name).
fn makeTlsServerFrom(alloc: std.mem.Allocator, dir: std.fs.Dir) !TlsServer {
    const cert_pre = try dir.realpathAlloc(alloc, "cert.pem");
    defer alloc.free(cert_pre);
    const key_pre = try dir.realpathAlloc(alloc, "key.pem");
    defer alloc.free(key_pre);
    const cert_path = try alloc.dupeZ(u8, cert_pre);
    defer alloc.free(cert_path);
    const key_path = try alloc.dupeZ(u8, key_pre);
    defer alloc.free(key_path);
    return .{ .tmp = null, .server_ctx = try ssl_mod.SslContext.initServer(cert_path, key_path) };
}

/// SHA-256 of the whole cert, as a TLSA 3 0 1 association.
fn testCertSha256(buf: *[32]u8, der: []const u8) []const u8 {
    std.crypto.hash.sha2.Sha256.hash(der, buf, .{});
    return buf;
}

/// SHA-256 of the cert's SubjectPublicKeyInfo, as a TLSA 3 1 1 association.
fn testSpkiSha256(buf: *[32]u8, der: []const u8) ![]const u8 {
    const spki = try dane_mod.extractSpki(der);
    std.crypto.hash.sha2.Sha256.hash(spki, buf, .{});
    return buf;
}

/// Base64-decode the embedded throwaway cert's DER (association data for
/// the DANE tests' TLSA records).
fn testCertDer(buf: []u8) ![]const u8 {
    const hdr = "-----BEGIN CERTIFICATE-----";
    const ftr = "-----END CERTIFICATE-----";
    const s = std.mem.indexOf(u8, TEST_PEM_CERT, hdr).? + hdr.len;
    const e = std.mem.indexOf(u8, TEST_PEM_CERT, ftr).?;
    var b64: [4096]u8 = undefined;
    var n: usize = 0;
    for (TEST_PEM_CERT[s..e]) |ch| {
        if (ch == '\n' or ch == '\r') continue;
        b64[n] = ch;
        n += 1;
    }
    const dec = std.base64.standard.Decoder;
    const out_len = try dec.calcSizeForSlice(b64[0..n]);
    try dec.decode(buf[0..out_len], b64[0..n]);
    return buf[0..out_len];
}

/// Script the STARTTLS negotiation and drive the server side of the
/// handshake (the client side runs on the engine's kqueue concurrently).
/// `tolerate_abort` is for the PKIX-fallback test, where the client is
/// expected to kill the handshake on seeing the self-signed cert.
fn driveTlsUpgrade(server: *TlsServer, rig: *Rig, tolerate_abort: bool) !void {
    // Pre-TLS features advertise STARTTLS as required (mirrors xmppd).
    try rig.send("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-t1' version='1.0'>" ++
        "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>");
    try rig.expect("<starttls", 2000);
    try rig.send("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");

    rig.tls_conn = try ssl_mod.SslConn.init(server.server_ctx, rig.fake_fd);
    var done = false;
    const hs_deadline = std.time.milliTimestamp() + 5000;
    while (!done and std.time.milliTimestamp() < hs_deadline) {
        const res = rig.tls_conn.?.doHandshake() catch |err| {
            if (tolerate_abort) return; // client aborted, as expected
            return err;
        };
        done = res == .complete;
        std.Thread.sleep(1 * std.time.ns_per_ms);
    }
    if (!done and !tolerate_abort) return error.TlsHandshakeTimeout;
}

/// Post-TLS happy path: PLAIN auth, bind, SM enable (id 'sm-tls').
fn drivePostAuthPlain(rig: *Rig) !void {
    try rig.send(pre_tls_features); // mechanisms over TLS now
    try rig.expect("<auth", 3000);
    try rig.send("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>");
    try rig.expect("<stream:stream", 3000);
    try sendPostAuthFeatures(rig);
    try rig.expect("<bind", 3000);
    try rig.send("<iq type='result' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@localhost/smoke</jid></bind></iq>");
    try rig.expect("<enable", 3000);
    try rig.send("<enabled xmlns='urn:xmpp:sm:3' id='sm-tls' resume='true'/>");
}

test "socketpair: TLS upgrade, full happy path, kTLS flags verified false" {
    const alloc = std.testing.allocator;
    var server = try makeTlsServer(alloc);
    defer server.deinit();

    const ctx_use_tls = true;
    var ctx = try setup(alloc, ctx_use_tls);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, false);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();
    try drivePostAuthPlain(&ctx.rig);

    const out = waitTerminal(5000);
    try std.testing.expect(out.established);
    try std.testing.expectEqualStrings("alice@localhost/smoke", out.bound_jid);
    try std.testing.expectEqualStrings("sm-tls", out.sm_id);
    // Default rig path is userland TLS on the client; assert the offload
    // flags were actually observed (guardrails rule 3), both directions.
    try std.testing.expect(!out.ktls_send);
    try std.testing.expect(!out.ktls_recv);
}

test "socketpair: stale read cursor after mid-parse stream restart (T-41BBBA06)" {
    // T412: the v0.9.1 M5 baseline panicked parseAll when the handshake
    // completed inside the same handler chain that consumed <proceed/>:
    // the plaintext cursor (pos=50) survived the completion's read_len=0
    // and the compaction sliced read_buf[50..0]. The scheduler race behind
    // the inline completion is not deterministic from the rig side, so
    // loop the full upgrade: a stale-cursor compaction aborts the run
    // under ReleaseSafe the moment it recurs.
    const alloc = std.testing.allocator;
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        var server = try makeTlsServer(alloc);
        defer server.deinit();
        var ctx = try setup(alloc, true);
        defer teardown(alloc, &ctx.rig, ctx.engine);
        try driveTlsUpgrade(&server, &ctx.rig, false);
        defer if (ctx.rig.tls_conn) |*t| t.deinit();
        try drivePostAuthPlain(&ctx.rig);
        const out = waitTerminal(5000);
        try std.testing.expect(out.established);
    }
}

test "socketpair: plaintext bytes past <proceed/> are a protocol error (T-41BBBA06)" {
    // STARTTLS hygiene: nothing may follow <proceed/> in the plaintext
    // stream (the peer's TLS flight cannot precede our ClientHello), so
    // trailing bytes are a protocol error and never silently discarded.
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, true);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try ctx.rig.send("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-t1' version='1.0'>" ++
        "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>");
    try ctx.rig.expect("<starttls", 2000);
    try ctx.rig.send("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><presence/>");
    const out = waitTerminal(2000);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("protocol-error", out.reason);
}

test "socketpair: pipelined SASL success + new stream header in one segment" {
    // The mid-parse restart after SASL success must keep parsing the
    // remainder of the current buffer with the reset reader (the buffer
    // is NOT zeroed there); losing it would wedge the session waiting
    // for a header that already arrived.
    const alloc = std.testing.allocator;
    var ctx = try setup(alloc, false);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try ctx.rig.send(pre_tls_features);
    try ctx.rig.expect("<auth", 2000);
    try ctx.rig.send("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>" ++
        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='srv-2' version='1.0'>");
    try ctx.rig.send(post_auth_features_only);
    try ctx.rig.expect("<bind", 3000);
    try ctx.rig.send("<iq type='result' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@localhost/smoke</jid></bind></iq>");
    try ctx.rig.expect("<enable", 3000);
    try ctx.rig.send("<enabled xmlns='urn:xmpp:sm:3' id='sm-piped' resume='true'/>");
    const out = waitTerminal(5000);
    try std.testing.expect(out.established);
    try std.testing.expectEqualStrings("sm-piped", out.sm_id);
}

test "socketpair: DANE-EE TLSA match authenticates the TLS peer" {
    const alloc = std.testing.allocator;
    var server = try makeTlsServer(alloc);
    defer server.deinit();

    // TLSA 3 0 1: DANE-EE, full cert, SHA-256 of the throwaway cert's DER.
    var der_buf: [4096]u8 = undefined;
    const der = try testCertDer(&der_buf);
    var hash_buf: [32]u8 = undefined;
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 3, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, der) },
    };

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, false);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();
    try drivePostAuthPlain(&ctx.rig);

    const out = waitTerminal(5000);
    if (!out.established) std.debug.print("dane-ee not established: failed={} reason='{s}'\n", .{ out.failed, out.reason });
    try std.testing.expect(out.established);
    try std.testing.expectEqualStrings("alice@localhost/smoke", out.bound_jid);
    try std.testing.expectEqualStrings("sm-tls", out.sm_id);
}

test "socketpair: DANE-EE TLSA SPKI (selector 1) match authenticates the TLS peer" {
    const alloc = std.testing.allocator;
    var server = try makeTlsServer(alloc);
    defer server.deinit();

    // TLSA 3 1 1: DANE-EE, SPKI, SHA-256 — the selector used for
    // cert-rotation-friendly records.
    var der_buf: [4096]u8 = undefined;
    const der = try testCertDer(&der_buf);
    var hash_buf: [32]u8 = undefined;
    const spki_hash = try testSpkiSha256(&hash_buf, der);
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 3, .selector = 1, .matching_type = 1, .association_data = spki_hash },
    };

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, false);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();
    try drivePostAuthPlain(&ctx.rig);

    const out = waitTerminal(5000);
    if (!out.established) std.debug.print("dane-ee-spki not established: failed={} reason='{s}'\n", .{ out.failed, out.reason });
    try std.testing.expect(out.established);
    try std.testing.expectEqualStrings("alice@localhost/smoke", out.bound_jid);
}

test "socketpair: DANE mismatch fails closed" {
    const alloc = std.testing.allocator;
    var server = try makeTlsServer(alloc);
    defer server.deinit();

    // Same shape as the matching test, but the hash belongs to no cert.
    var wrong_hash: [32]u8 = [_]u8{0xAB} ** 32;
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 3, .selector = 0, .matching_type = 1, .association_data = &wrong_hash },
    };

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    // DANE now runs inside the handshake, so the client aborts it and the
    // server side sees the alert: tolerate that here.
    try driveTlsUpgrade(&server, &ctx.rig, true);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();

    // The client must refuse before any post-TLS traffic: the handshake
    // itself carries the verdict, so it never establishes.
    const out = waitTerminal(5000);
    try std.testing.expect(!out.established);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("tls-dane-mismatch", out.reason);
}

test "socketpair: an RRset with no usable record falls back to PKIX" {
    const alloc = std.testing.allocator;
    var server = try makeTlsServer(alloc);
    defer server.deinit();

    // A present RRset whose only record is unusable (SHA-256 must be 32
    // bytes). The module reports `.pkix`, so the client must verify against
    // the system store instead of the empty-store DANE context, which could
    // never match. The rig cert is self-signed, so PKIX rejects it:
    // a DANE refusal would say tls-dane-mismatch instead.
    var short_hash: [31]u8 = undefined;
    @memset(&short_hash, 0xa5);
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 3, .selector = 0, .matching_type = 1, .association_data = &short_hash },
    };

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, true); // client aborts mid-handshake
    defer if (ctx.rig.tls_conn) |*t| t.deinit();

    const out = waitTerminal(5000);
    try std.testing.expect(!out.established);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("tls-handshake-failed", out.reason);
}

test "socketpair: no TLSA falls back to PKIX and rejects the self-signed rig cert" {
    const alloc = std.testing.allocator;
    var server = try makeTlsServer(alloc);
    defer server.deinit();

    // dane_first with no records: PKIX path (system CA + hostname). The
    // in-test cert is self-signed, so the handshake must die.
    var ctx = try setupPolicy(alloc, true, .dane_first, &.{});
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, true); // client aborts mid-handshake
    defer if (ctx.rig.tls_conn) |*t| t.deinit();

    const out = waitTerminal(5000);
    try std.testing.expect(!out.established);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("tls-handshake-failed", out.reason);
}

test "socketpair: DANE-TA match on a real chain authenticates the TLS peer" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);
    var hash_buf: [32]u8 = undefined;
    // TLSA 2 0 1: DANE-TA over the issuing CA, not the leaf.
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 2, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, ca_der) },
    };

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, false);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();
    try drivePostAuthPlain(&ctx.rig);

    const out = waitTerminal(5000);
    if (!out.established) std.debug.print("dane-ta not established: failed={} reason='{s}'\n", .{ out.failed, out.reason });
    try std.testing.expect(out.established);
    try std.testing.expectEqualStrings("alice@localhost/smoke", out.bound_jid);
}

test "socketpair: DANE refuses a forged anchor (case 6)" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genForgedAnchorRig(alloc, tmp.dir);

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);
    var hash_buf: [32]u8 = undefined;
    // The record names the real CA and the peer presents it, but the leaf
    // was signed by another key under the same subject DN. Only the
    // signature check can tell them apart, so the handshake must die.
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 2, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, ca_der) },
    };

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, true);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();

    const out = waitTerminal(5000);
    try std.testing.expect(!out.established);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("tls-dane-mismatch", out.reason);
}

test "socketpair: the forged-anchor rig is otherwise a valid DANE peer" {
    // Guard for the test above: rejection must come from the signature, not
    // from a rig that presents the wrong bytes. The same server, authenticated
    // as DANE-EE over the leaf it actually sends, must be accepted.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genForgedAnchorRig(alloc, tmp.dir);

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "leaf.pem");
    defer alloc.free(leaf_der);
    var hash_buf: [32]u8 = undefined;
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 3, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, leaf_der) },
    };

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, false);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();
    try drivePostAuthPlain(&ctx.rig);

    const out = waitTerminal(5000);
    try std.testing.expect(out.established);
}

test "socketpair: DANE-TA name mismatch on a matching anchor fails (vector 8)" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);
    var hash_buf: [32]u8 = undefined;
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 2, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, ca_der) },
    };

    // The TLSA record matches the issuing CA, so the anchor is right, but the
    // stream is dialed as a domain the leaf does not carry. A DANE-TA match
    // still runs the name check (RFC 7671 section 5.1).
    var ctx = try setupPolicyNamed(alloc, true, "other.example", .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, true);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();

    const out = waitTerminal(5000);
    try std.testing.expect(!out.established);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("tls-dane-mismatch", out.reason);
}

test "socketpair: DANE-TA accepts a leaf named only for the SRV target (vector 24)" {
    // RFC 7673 section 4: the SRV target is a reference identifier in its
    // own right. The leaf carries only that name, so the handshake passes
    // only if the client hands both identifiers to the module.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRigNamed(alloc, tmp.dir, "srv.example");

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);
    var hash_buf: [32]u8 = undefined;
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 2, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, ca_der) },
    };

    var ctx = try setupPolicySrv(alloc, "localhost", "srv.example", &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, false);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();
    try drivePostAuthPlain(&ctx.rig);

    const out = waitTerminal(5000);
    if (!out.established) std.debug.print("srv-target not established: failed={} reason='{s}'\n", .{ out.failed, out.reason });
    try std.testing.expect(out.established);
}

test "socketpair: DANE-TA refuses a leaf named only for the SRV target when only the domain is offered" {
    // Same rig and same anchor, one identifier short: with the SRV target
    // equal to the stream domain the only identifier is `localhost`, which
    // the leaf does not carry.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRigNamed(alloc, tmp.dir, "srv.example");

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);
    var hash_buf: [32]u8 = undefined;
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 2, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, ca_der) },
    };

    var ctx = try setupPolicySrv(alloc, "localhost", "localhost", &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, true);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();

    const out = waitTerminal(5000);
    try std.testing.expect(!out.established);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("tls-dane-mismatch", out.reason);
}

test "socketpair: DANE-TA no match never falls back to PKIX (vector 23)" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    const ca_der = try test_support.readCertDer(alloc, tmp.dir, "ca.pem");
    defer alloc.free(ca_der);
    var hash_buf: [32]u8 = undefined;
    const ca_hash = testCertSha256(&hash_buf, ca_der);

    // A usable record over a different CA: the chain itself is well formed,
    // so only the failed TLSA match stands between the peer and the session.
    // Nothing may quietly re-anchor it on traditional trust.
    var other_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("not a certificate", &other_hash, .{});
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 2, .selector = 0, .matching_type = 1, .association_data = &other_hash },
    };
    // Guard: the record above is not the CA's digest, so the test cannot pass
    // by accidentally matching.
    try std.testing.expect(!std.mem.eql(u8, ca_hash, &other_hash));

    var ctx = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &ctx.rig, ctx.engine);

    try driveTlsUpgrade(&server, &ctx.rig, true);
    defer if (ctx.rig.tls_conn) |*t| t.deinit();

    const out = waitTerminal(5000);
    try std.testing.expect(!out.established);
    try std.testing.expect(out.failed);
    try std.testing.expectEqualStrings("tls-dane-mismatch", out.reason);
}

// ---------------------------------------------------------------------------
// Engine consumer timers (T-A9AE7D9C): one-shot EVFILT_TIMER on the engine
// loop so consumers can drive reconnect backoff without std.Thread.sleep.
// ---------------------------------------------------------------------------

const TimerProbe = struct {
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    fired: usize = 0,
    long_token: usize = 0,
    canceled_fired: bool = false,
};

fn timerCb(ctx: ?*anyopaque, engine: *Engine) void {
    _ = engine;
    const probe: *TimerProbe = @ptrCast(@alignCast(ctx orelse return));
    probe.mutex.lock();
    probe.fired += 1;
    probe.cond.signal();
    probe.mutex.unlock();
}

fn canceledTimerCb(ctx: ?*anyopaque, engine: *Engine) void {
    _ = engine;
    const probe: *TimerProbe = @ptrCast(@alignCast(ctx orelse return));
    probe.mutex.lock();
    probe.canceled_fired = true;
    probe.cond.signal();
    probe.mutex.unlock();
}

fn cancelingTimerCb(ctx: ?*anyopaque, engine: *Engine) void {
    const probe: *TimerProbe = @ptrCast(@alignCast(ctx orelse return));
    engine.cancelTimer(probe.long_token);
    timerCb(ctx, engine);
}

fn timerProbeWait(probe: *TimerProbe, want: usize, timeout_ms: u64) void {
    const deadline = std.time.milliTimestamp() + @as(i64, @intCast(timeout_ms));
    probe.mutex.lock();
    defer probe.mutex.unlock();
    while (probe.fired < want) {
        const now = std.time.milliTimestamp();
        if (now >= deadline) break;
        probe.cond.timedWait(&probe.mutex, @intCast((deadline - now) * std.time.ns_per_ms)) catch break;
    }
}

test "engine: consumer timer fires with no sessions and the loop exits" {
    const alloc = std.testing.allocator;
    var probe: TimerProbe = .{};
    const engine = try alloc.create(Engine);
    engine.* = try xmppc.Engine.initTest(alloc);
    // Scheduling before run(): the map entry must keep the loop alive.
    _ = try engine.schedule(25, timerCb, &probe);
    try engine.run();
    timerProbeWait(&probe, 1, 2000);
    try std.testing.expectEqual(@as(usize, 1), probe.fired);
    // No sessions and no pending timers: the loop thread exits by itself
    // (deinit joins it; a stuck loop would hang the suite here).
    engine.deinit();
    alloc.destroy(engine);
}

test "engine: cancelTimer drops a pending timer" {
    const alloc = std.testing.allocator;
    var probe: TimerProbe = .{};
    const engine = try alloc.create(Engine);
    engine.* = try xmppc.Engine.initTest(alloc);
    probe.long_token = try engine.schedule(10_000, canceledTimerCb, &probe);
    _ = try engine.schedule(10, cancelingTimerCb, &probe);
    try engine.run();
    timerProbeWait(&probe, 1, 2000);
    try std.testing.expectEqual(@as(usize, 1), probe.fired);
    try std.testing.expectEqual(@as(usize, 0), engine.timersPending());
    engine.deinit();
    alloc.destroy(engine);
    try std.testing.expect(!probe.canceled_fired);
}

fn timerHammer(engine: *Engine, probe: *TimerProbe) void {
    var i: usize = 0;
    while (i < 500) : (i += 1) {
        const t = engine.schedule(60_000, canceledTimerCb, probe) catch return;
        engine.cancelTimer(t);
    }
}

test "engine: schedule/cancelTimer from foreign threads while the loop runs" {
    const alloc = std.testing.allocator;
    var probe: TimerProbe = .{};
    const engine = try alloc.create(Engine);
    engine.* = try xmppc.Engine.initTest(alloc);
    // Keep-alive so the loop is running while foreign threads touch timers.
    const keepalive = try engine.schedule(60_000, canceledTimerCb, &probe);
    try engine.run();

    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, timerHammer, .{ engine, &probe });
    for (threads) |t| t.join();
    try std.testing.expectEqual(@as(usize, 1), engine.timersPending());

    // A timer scheduled from this (foreign) thread fires on the loop, even
    // when its EV_ADD is staged behind the hammer's >64-entry backlog.
    _ = try engine.schedule(10, timerCb, &probe);
    timerProbeWait(&probe, 1, 2000);
    try std.testing.expectEqual(@as(usize, 1), probe.fired);

    // Cancelling the last pending timer lets the loop exit (deinit joins).
    engine.cancelTimer(keepalive);
    engine.deinit();
    alloc.destroy(engine);
    try std.testing.expect(!probe.canceled_fired);
}

// Trust-environment control for the trust-load test: the load reads
// SSL_CERT_FILE/SSL_CERT_DIR once at Engine.init, so the test points them
// at its fixture before init and restores them right after. Tests run
// sequentially in one process, and the restore completes before any other
// engine is built.
extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;

/// Snapshot one environment variable so a test can restore it exactly:
/// getenv's slice aliases the environment block, so the value is copied
/// before any setenv runs.
fn snapshotEnv(alloc: std.mem.Allocator, name: [*:0]const u8) !?[:0]u8 {
    const val = std.posix.getenv(std.mem.span(name)) orelse return null;
    return try alloc.dupeZ(u8, val);
}

fn setEnvOrFail(name: [*:0]const u8, value: [*:0]const u8) !void {
    if (setenv(name, value, 1) != 0) return error.SetEnvFailed;
}

fn restoreEnv(name: [*:0]const u8, saved: ?[:0]u8) !void {
    if (saved) |val| {
        if (setenv(name, val.ptr, 1) != 0) return error.SetEnvFailed;
    } else {
        if (unsetenv(name) != 0) return error.UnsetEnvFailed;
    }
}

test "engine: the verified TLS contexts are trust-loaded at init, never on the loop" {
    // The system trust store load walks the CA certificate directory;
    // doing it in Engine.init keeps that file I/O off the event loop for
    // every later begin_tls, so a first verified session cannot stall the
    // sessions that never consult the store. A non-null context says
    // nothing about the store, so the trust environment points at a
    // fixture CA and a real handshake runs through the engine's context:
    // dropping the load from init fails the chain, and the never-loaded
    // control refuses the same peer, so completion cannot come from a
    // verification-less context.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);
    try tmp.dir.makeDir("empty-certs");

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const ca_z = try std.fmt.allocPrintSentinel(alloc, "{s}/ca.pem", .{base}, 0);
    defer alloc.free(ca_z);
    const dirs_z = try std.fmt.allocPrintSentinel(alloc, "{s}/empty-certs", .{base}, 0);
    defer alloc.free(dirs_z);
    const cert_z = try std.fmt.allocPrintSentinel(alloc, "{s}/cert.pem", .{base}, 0);
    defer alloc.free(cert_z);
    const key_z = try std.fmt.allocPrintSentinel(alloc, "{s}/key.pem", .{base}, 0);
    defer alloc.free(key_z);

    const saved_file = try snapshotEnv(alloc, "SSL_CERT_FILE");
    defer if (saved_file) |v| alloc.free(v);
    const saved_dir = try snapshotEnv(alloc, "SSL_CERT_DIR");
    defer if (saved_dir) |v| alloc.free(v);
    // The overrides must not outlive setup even when init fails: the
    // restore defer is scoped to setup and init and armed before the
    // first mutation, so an Engine.initTest failure cannot leak the
    // fixture paths into the next test in this process, and the scope
    // exits before any handshake so verification never rereads them.
    // Setup errors are captured rather than propagated inside the block,
    // so a restore failure surfacing at the same time is still observed;
    // and cleanup registers before either error is returned, so a restore
    // failure cannot strand the initialized engine.
    var restore_err: ?anyerror = null;
    var setup_err: ?anyerror = null;
    var eng: Engine = undefined;
    var eng_live = false;
    {
        defer {
            restoreEnv("SSL_CERT_FILE", saved_file) catch |e| {
                restore_err = e;
            };
            restoreEnv("SSL_CERT_DIR", saved_dir) catch |e| {
                restore_err = e;
            };
        }
        setup: {
            setEnvOrFail("SSL_CERT_FILE", ca_z.ptr) catch |e| {
                setup_err = e;
                break :setup;
            };
            setEnvOrFail("SSL_CERT_DIR", dirs_z.ptr) catch |e| {
                setup_err = e;
                break :setup;
            };
            eng = Engine.initTest(alloc) catch |e| {
                setup_err = e;
                break :setup;
            };
            eng_live = true;
        }
    }
    defer if (eng_live) eng.deinit();
    if (setup_err) |e| {
        if (restore_err) |re| std.debug.print(
            "trust-environment restore also failed: {s}\n",
            .{@errorName(re)},
        );
        return e;
    }
    if (restore_err) |e| return e;
    try std.testing.expect(eng.tls_ctx_ca != null);
    try std.testing.expect(eng.tls_ctx_dane != null);

    // The positive: the leaf chains to the fixture CA alone, so only the
    // anchors loaded at init can satisfy it.
    var server_ctx = try ssl_mod.SslContext.initServer(cert_z, key_z);
    defer server_ctx.deinit();
    server_ctx.disableKtls();
    try expectHandshakeVerifies(&eng.tls_ctx_ca.?, &server_ctx);

    // The control: a verified context whose store was never loaded must
    // refuse the same peer, or the positive proves nothing.
    var bare_ctx = try ssl_mod.SslContext.initClientVerified();
    defer bare_ctx.deinit();
    bare_ctx.disableKtls();
    try expectHandshakeRefused(&bare_ctx, cert_z, key_z);
}

test "engine: the DANE TLS context is trust-loaded at init" {
    // tls_ctx_dane's store is consulted only by the PKIX-constrained
    // usages (0 and 1); usages 2 and 3 anchor on TLSA-matched
    // certificates alone, never on a store anchor, so they cannot prove
    // the init-time load. A PKIX-EE record pins it instead: the leaf
    // matches the TLSA either way, but the chain validates only when the
    // fixture CA reached the context's store at init, so removing the
    // load from Engine.init fails the session. The control dials the
    // same peer through a context carrying the host's default store,
    // which has never heard of the throwaway CA, and must be refused.
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try test_support.genDaneTaRig(alloc, tmp.dir);
    try tmp.dir.makeDir("empty-certs");

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const ca_z = try std.fmt.allocPrintSentinel(alloc, "{s}/ca.pem", .{base}, 0);
    defer alloc.free(ca_z);
    const dirs_z = try std.fmt.allocPrintSentinel(alloc, "{s}/empty-certs", .{base}, 0);
    defer alloc.free(dirs_z);

    var server = try makeTlsServerFrom(alloc, tmp.dir);
    defer server.deinit();

    // TLSA 1 0 1: PKIX-EE, full cert, SHA-256 of the leaf's DER.
    const leaf_der = try test_support.readCertDer(alloc, tmp.dir, "leaf.pem");
    defer alloc.free(leaf_der);
    var hash_buf: [32]u8 = undefined;
    const records = [_]dns_mod.TlsaRecord{
        .{ .usage = 1, .selector = 0, .matching_type = 1, .association_data = testCertSha256(&hash_buf, leaf_der) },
    };

    const saved_file = try snapshotEnv(alloc, "SSL_CERT_FILE");
    defer if (saved_file) |v| alloc.free(v);
    const saved_dir = try snapshotEnv(alloc, "SSL_CERT_DIR");
    defer if (saved_dir) |v| alloc.free(v);

    // The trust environment must cover exactly the engine creation inside
    // setupPolicy: the restore defer is armed before the first mutation
    // and scoped to setup, so a setup failure cannot leak the overrides
    // and the scope exits before any session traffic runs.
    // The positive runs in its own scope so its engine is fully torn
    // down before the control starts: the harness globals track one
    // active session at a time.
    {
        // Only engine creation happens under the overrides: setup errors
        // are captured rather than propagated inside the block so a
        // simultaneous restore failure is still observed, and the engine
        // cleanup registers before either error is returned. Attachment
        // and the loop start wait until the environment is restored, so
        // the initial stream open on first writability can never run
        // under the overrides either.
        var restore_err: ?anyerror = null;
        var setup_err: ?anyerror = null;
        var engine: ?*Engine = null;
        {
            defer {
                restoreEnv("SSL_CERT_FILE", saved_file) catch |e| {
                    restore_err = e;
                };
                restoreEnv("SSL_CERT_DIR", saved_dir) catch |e| {
                    restore_err = e;
                };
            }
            setup: {
                setEnvOrFail("SSL_CERT_FILE", ca_z.ptr) catch |e| {
                    setup_err = e;
                    break :setup;
                };
                setEnvOrFail("SSL_CERT_DIR", dirs_z.ptr) catch |e| {
                    setup_err = e;
                    break :setup;
                };
                engine = createPolicyEngine(alloc, true) catch |e| {
                    setup_err = e;
                    break :setup;
                };
            }
        }
        var engine_pending = engine != null;
        defer if (engine_pending) {
            engine.?.deinit();
            alloc.destroy(engine.?);
        };
        if (setup_err) |e| {
            if (restore_err) |re| std.debug.print(
                "trust-environment restore also failed: {s}\n",
                .{@errorName(re)},
            );
            return e;
        }
        if (restore_err) |e| return e;

        var ctx = try attachPolicySession(engine.?, "localhost", .dane_first, &records);
        defer teardown(alloc, &ctx.rig, ctx.engine);
        engine_pending = false;

        try driveTlsUpgrade(&server, &ctx.rig, false);
        defer if (ctx.rig.tls_conn) |*t| t.deinit();
        try drivePostAuthPlain(&ctx.rig);

        const out = waitTerminal(5000);
        if (!out.established) std.debug.print("pkix-ee not established: failed={} reason='{s}'\n", .{ out.failed, out.reason });
        try std.testing.expect(out.established);
    }

    // The control: the host store has never heard of this throwaway CA,
    // so the same TLSA-constrained chain must fail there. A session that
    // establishes here would mean verification never consulted the store
    // at all and the positive above proves nothing.
    var control = try setupPolicy(alloc, true, .dane_first, &records);
    defer teardown(alloc, &control.rig, control.engine);
    try driveTlsUpgrade(&server, &control.rig, true); // client aborts mid-handshake
    defer if (control.rig.tls_conn) |*t| t.deinit();
    const control_out = waitTerminal(5000);
    try std.testing.expect(!control_out.established);
    try std.testing.expect(control_out.failed);
}

/// Drive a socketpair handshake between a client on `client_ctx` and a
/// server on `server_ctx` and require both ends to complete. AF_UNIX never
/// offloads kTLS, and both contexts disable it regardless.
fn expectHandshakeVerifies(client_ctx: *ssl_mod.SslContext, server_ctx: *ssl_mod.SslContext) !void {
    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.SocketPairFailed;
    defer posix.close(fds[0]);
    defer posix.close(fds[1]);

    client_ctx.disableKtls();
    var server = try ssl_mod.SslConn.init(server_ctx.*, fds[1]);
    defer {
        server.shutdown();
        server.deinit();
    }
    var client = try ssl_mod.SslConn.initClient(client_ctx.*, fds[0], "localhost");
    defer {
        client.shutdown();
        client.deinit();
    }
    try client.setHostname("localhost");

    var c_done = false;
    var s_done = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while ((!c_done or !s_done) and std.time.milliTimestamp() < deadline) {
        if (!c_done) c_done = (try client.doHandshake()) == .complete;
        if (!s_done) s_done = (try server.doHandshake()) == .complete;
    }
    try std.testing.expect(c_done);
    try std.testing.expect(s_done);
}

/// The refusal counterpart of expectHandshakeVerifies: a client on
/// `client_ctx` must fail the chain built from `cert_z`/`key_z`, while the
/// server side is driven so the client's alert is what ends the exchange.
fn expectHandshakeRefused(
    client_ctx: *ssl_mod.SslContext,
    cert_z: [*:0]const u8,
    key_z: [*:0]const u8,
) !void {
    var server_ctx = try ssl_mod.SslContext.initServer(cert_z, key_z);
    defer server_ctx.deinit();
    server_ctx.disableKtls();

    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.SocketPairFailed;
    defer posix.close(fds[0]);
    defer posix.close(fds[1]);

    var server = try ssl_mod.SslConn.init(server_ctx, fds[1]);
    defer {
        server.shutdown();
        server.deinit();
    }
    var client = try ssl_mod.SslConn.initClient(client_ctx.*, fds[0], "localhost");
    defer {
        client.shutdown();
        client.deinit();
    }
    try client.setHostname("localhost");

    var refused = false;
    const deadline = std.time.milliTimestamp() + 5000;
    while (!refused and std.time.milliTimestamp() < deadline) {
        _ = server.doHandshake() catch {};
        _ = client.doHandshake() catch {
            refused = true;
            break;
        };
        if (server.fatal) break;
    }
    try std.testing.expect(refused);
}
