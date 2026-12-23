//! Smoke client — end-to-end validation of the xmppc client-core against a
//! live xmppd rig (T-91E96A28). Drives the full stack —
//! TCP → STARTTLS → SASL SCRAM-SHA-256 → resource bind → session/SM — on ONE kqueue
//! loop (N client sessions in one process; the load-driver shape).
//!
//! Uses only the public `xmppc` module API, so it also proves that surface is
//! sufficient for a real client. Not installed: build with
//! `zig build xmppc-smoke`, binary at zig-out/bin/xmppc-smoke (doc/TESTING.md).
//!
//! Usage:
//!   xmppc-smoke -host H [-domain D] -port P -user U -password W -resource R
//!               [-n N] [-resume PREV_SMID] [-max-wait S] [-quiet] [-ktls]
//!
//! Exit 0 once every session is established (SM enabled or resumed); 1 on
//! failure. Emits one machine-readable `ESTABLISHED …` / `FAILED …` line;
//! `sm_id=` and `reason=` are always present (empty when not applicable).

const std = @import("std");
const xmppc = @import("xmppc");
const Engine = xmppc.Engine;

/// The trust probe's scratch for a standalone tool: the configured
/// TMPDIR, fail-closed empty when unset, never a hardcoded temp path.
fn probeScratch() []const u8 {
    return std.posix.getenv("TMPDIR") orelse "";
}
const Session = xmppc.Session;
const SessionConfig = xmppc.SessionConfig;
const Event = xmppc.Event;
const Handle = xmppc.Handle;
const Mutex = std.Thread.Mutex;
const Condition = std.Thread.Condition;

// ---------------------------------------------------------------------------
// CLI options
// ---------------------------------------------------------------------------

fn eqKey(key: []const u8, k: []const u8) bool {
    return std.mem.eql(u8, key, k);
}

const Options = struct {
    host: []const u8 = "127.0.0.1",
    domain: []const u8 = "localhost",
    port: u16 = 15222,
    user: []const u8 = "alice@localhost",
    password: []const u8 = "pass1",
    resource: []const u8 = "smoke",
    count: usize = 1,
    resume_id: []const u8 = "",
    max_wait: u64 = 15,
    quiet: bool = false,
    // Keep KTLS armed on the smoke client (default off: the server arms KTLS,
    // and two KTLS-armed endpoints desync across lo0 — FreeBSD PR 296498).
    // Only useful against non-KTLS peers or over a real NIC (IFCAP_MEXTPG).
    ktls: bool = false,
    // Server authentication (T202): smoke targets lab rigs with self-signed
    // certs, so verification defaults off. Use dane|pkix against rigs with
    // TLSA records or real CA certs.
    tls_policy: []const u8 = "none",

    fn parse(o: *Options, args: []const [:0]u8) !void {
        var i: usize = 1;
        while (i < args.len) : (i += 1) {
            const a = args[i];
            if (a.len < 2 or a[0] != '-') {
                std.debug.print("smoke: unexpected positional arg {s}\n", .{a});
                return error.BadOption;
            }
            // `-key value`, `--key value`, or `--key=value`.
            var key: []const u8 = a[1..];
            if (std.mem.indexOfScalar(u8, key, '=')) |p| {
                key = key[0..p];
            }
            // Flag-only options (no following value).
            if (std.mem.eql(u8, key, "quiet")) {
                o.quiet = true;
                continue;
            }
            if (std.mem.eql(u8, key, "ktls")) {
                o.ktls = true;
                continue;
            }
            if (std.mem.eql(u8, key, "help") or std.mem.eql(u8, key, "h")) {
                std.debug.print(
                    "smoke: xmppc client-core end-to-end smoke\n" ++
                        "  -host H          (TCP target; default 127.0.0.1)\n" ++
                        "  -domain D        (stream to= domain; default localhost)\n" ++
                        "  -port P          (default 15222)\n" ++
                        "  -user JID        (default alice@localhost)\n" ++
                        "  -password W      (default pass1)\n" ++
                        "  -resource R      (default smoke; -n N uses smoke-0..N-1)\n" ++
                        "  -resume SMID     (session 0 attempts SM resume of a prior session)\n" ++
                        "  -max-wait S      (seconds; default 15)\n" ++
                        "  -quiet           (suppress the per-event log lines)\n" ++
                        "  -tls-policy P    (server auth: none|dane_first|pkix_only;\n" ++
                        "                    default none — lab rigs are self-signed)\n" ++
                        "  -ktls            (keep KTLS armed on the client; only safe vs\n" ++
                        "                    non-KTLS peers or over a real NIC)\n",
                    .{},
                );
                return error.Help;
            }
            var val: []const u8 = "";
            if (std.mem.indexOfScalar(u8, a, '=')) |p| {
                val = a[p + 1 ..];
            } else {
                if (i + 1 >= args.len) {
                    std.debug.print("smoke: -{s} needs a value\n", .{key});
                    return error.BadOption;
                }
                i += 1;
                val = args[i];
            }
            if (eqKey(key, "host")) {
                o.host = val;
            } else if (eqKey(key, "domain")) {
                o.domain = val;
            } else if (eqKey(key, "port")) {
                o.port = parseOpt(u16, val);
            } else if (eqKey(key, "user")) {
                o.user = val;
            } else if (eqKey(key, "password")) {
                o.password = val;
            } else if (eqKey(key, "resource")) {
                o.resource = val;
            } else if (eqKey(key, "n")) {
                o.count = parseOpt(usize, val);
            } else if (eqKey(key, "resume")) {
                o.resume_id = val;
            } else if (eqKey(key, "max-wait")) {
                o.max_wait = parseOpt(u64, val);
            } else if (eqKey(key, "tls-policy")) {
                o.tls_policy = val;
            } else {
                std.debug.print("smoke: unknown option -{s}\n", .{key});
                return error.BadOption;
            }
        }
    }
};

fn parseOpt(comptime T: type, val: []const u8) T {
    return std.fmt.parseUnsigned(T, val, 10) catch {
        std.debug.print("smoke: bad value {s} for {s}\n", .{ val, @typeName(T) });
        @panic("smoke: bad option value");
    };
}

// ---------------------------------------------------------------------------
// Shared outcome (engine-thread callbacks write, main reads; guarded by lock).
// Strings are heap-duped because the source (session state / stack buffers)
// does not outlive the callback.
// ---------------------------------------------------------------------------

const Outcome = struct {
    established: bool = false,
    reason: []const u8 = "",
    bound_jid: []const u8 = "",
    sm_id: []const u8 = "",
    sm_enabled: bool = false,
    sm_resumed: bool = false,
};

var g = struct {
    lock: Mutex = .{},
    cond: Condition = .{},
    outcome: Outcome = .{},
    done: usize = 0,
    established: usize = 0,
    total: usize = 0,
    quiet: bool = false,
}{};

// --- engine-thread event sink (T-25A16875 funnel) ---
fn onEvent(ctx: ?*anyopaque, engine: *Engine, handle: Handle, ev: Event) void {
    _ = ctx;
    switch (ev) {
        .established => if (engine.sessionAt(handle)) |session| onEstablished(session),
        .closed => |reason| {
            const al = blk: {
                g.lock.lock();
                defer g.lock.unlock();
                break :blk g.outcome.established;
            };
            onClosed(reason);
            if (!al) engine.requestWake();
        },
        .stanza => {},
        .sm_failed => |n| {
            g.lock.lock();
            defer g.lock.unlock();
            if (!g.quiet) std.debug.print("[sm] resume rejected, {d} unacked stanza(s) discarded\n", .{n});
        },
    }
}

// --- engine-thread callbacks ---
fn onEstablished(session: *Session) void {
    const jid_str: []const u8 = if (session.boundJid()) |j| blk: {
        break :blk std.fmt.allocPrint(std.heap.page_allocator, "{s}@{s}/{s}", .{ j.local, j.domain, j.resource }) catch "";
    } else "";
    const sm_id: []const u8 = std.heap.page_allocator.dupe(u8, session.smId()) catch "";
    g.lock.lock();
    defer g.lock.unlock();
    g.outcome.established = true;
    g.outcome.bound_jid = jid_str;
    g.outcome.sm_id = sm_id;
    g.outcome.sm_enabled = session.smEnabled();
    g.outcome.sm_resumed = session.smResumed();
    g.established += 1;
    g.done += 1;
    if (!g.quiet) {
        const ks = session.ktlsState();
        std.debug.print(
            "smoke: established {d}/{d} bound={s} sm_enabled={d} sm_resumed={d} ktls_send={d} ktls_recv={d} sm_id={s}\n",
            .{ g.established, g.total, jid_str, @intFromBool(g.outcome.sm_enabled), @intFromBool(g.outcome.sm_resumed), @intFromBool(ks.send), @intFromBool(ks.recv), sm_id },
        );
    }
    g.cond.signal();
}

fn onClosed(reason: []const u8) void {
    g.lock.lock();
    defer g.lock.unlock();
    if (g.outcome.established) return;
    g.outcome.reason = reason;
    g.done += 1;
    if (!g.quiet) {
        std.debug.print("smoke: failed: {s}\n", .{reason});
    }
    // Wake the main waiter like onEstablished does; without this a
    // failed run sleeps out the full max-wait deadline.
    g.cond.signal();
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

pub fn main() !void {
    var o = Options{};
    const args = try std.process.argsAlloc(std.heap.page_allocator);
    defer std.process.argsFree(std.heap.page_allocator, args);
    o.parse(args) catch |err| switch (err) {
        error.Help => std.c._exit(0),
        else => std.c._exit(2),
    };
    if (o.count == 0) o.count = 1;

    var engine = try Engine.init(std.heap.page_allocator, probeScratch());
    defer engine.deinit();
    try engine.useTls(if (o.ktls) true else null);
    engine.default_tls_policy = std.meta.stringToEnum(@TypeOf(engine.default_tls_policy), o.tls_policy) orelse {
        std.debug.print("smoke: bad -tls-policy {s} (none|dane_first|pkix_only)\n", .{o.tls_policy});
        std.c._exit(2);
    };

    g.total = o.count;
    g.quiet = o.quiet;

    // Register N sessions (one per client). N>1 gets per-session resources so
    // the rig sees N distinct bind results on one loop.
    engine.setEventHandler(onEvent, null);
    var idxs: std.ArrayList(Handle) = .empty;
    defer idxs.deinit(std.heap.page_allocator);
    for (0..o.count) |i| {
        const res: []const u8 = if (o.count == 1) o.resource else blk: {
            break :blk try std.fmt.allocPrint(
                std.heap.page_allocator,
                "{s}-{d}",
                .{ o.resource, i },
            );
        };
        const resume_id: []const u8 = if (o.resume_id.len > 0 and i == 0) o.resume_id else "";
        const id = engine.startSession(.{
            .host = o.host,
            .port = o.port,
            .domain = o.domain,
            .user = o.user,
            .password = o.password,
            .resource = res,
            .sm_resume_id = resume_id,
        }) catch |err| {
            std.debug.print("smoke: startSession: {any}\n", .{err});
            std.c._exit(1);
        };
        try idxs.append(std.heap.page_allocator, id);
    }

    engine.run() catch {
        std.debug.print("smoke: engine.run failed\n", .{});
        std.c._exit(1);
    };

    // Wait until every session reaches a terminal state (established or
    // failed) or the deadline.
    const deadline = std.time.nanoTimestamp() + @as(i128, o.max_wait) * @as(i128, std.time.ns_per_s);
    g.lock.lock();
    while (g.done < g.total) {
        const now = std.time.nanoTimestamp();
        if (now >= deadline) break;
        g.cond.timedWait(&g.lock, @intCast(deadline - now)) catch break;
    }
    const ok = g.outcome.established and g.established == g.total;
    const reason = g.outcome.reason;
    const bound = g.outcome.bound_jid;
    const sm_id = g.outcome.sm_id;
    const sm_enabled = g.outcome.sm_enabled;
    const sm_resumed = g.outcome.sm_resumed;
    g.lock.unlock();

    // Stop any still-alive sessions and let the engine thread drain before
    // engine.deinit() joins it.
    for (idxs.items) |id| engine.stopSession(id, "smoke-done");
    var tries: u32 = 0;
    while (engine.sessionCount() > 0 and tries < 500) : (tries += 1) {
        std.Thread.sleep(10 * 1000 * 1000); // 10 ms
    }

    std.debug.print(
        "smoke: {s} established={d}/{d} bound={s} sm_enabled={d} sm_resumed={d} sm_id={s} reason={s}\n",
        .{ if (ok) "ESTABLISHED" else "FAILED", g.established, g.total, bound, @intFromBool(sm_enabled), @intFromBool(sm_resumed), sm_id, if (ok) "" else reason },
    );
    std.c._exit(if (ok) 0 else 1);
}
