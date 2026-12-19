//! M1 (doc §5.2): per-worker instrumentation for the core event loop.
//!
//! One Counters block per worker thread, padded to whole cache lines so
//! two workers never share a line. The owning thread is the only writer
//! and, because SIGUSR1 arrives as EVFILT_SIGNAL on its own kqueue, also
//! the only reader: bumps are plain load+store (no lock prefix) and the
//! dump reads with plain loads. Idle cost is zero: counters move only
//! when work happens and the dump runs only on SIGUSR1.
//!
//! Counters that live behind build-module boundaries (delivery_queue,
//! room_mailbox) keep module-local atomics of their own (the S16
//! mailbox_drops pattern); the dump takes them as `Externals`.
//! delivery_queue counts nothing per-envelope itself: the server hooks
//! `DeliverySystem.envelope_hook` to `noteEnvelope` so each envelope lands
//! in the producing worker's own block.

const std = @import("std");
const atomic = std.atomic;
const posix = std.posix;

const log = std.log.scoped(.metrics);

/// Worker counters bound: core MAX_LISTEN_FDS is comptime-asserted
/// against this and the room-registry bound in core main, so every
/// spawned worker id has a counters slot the SIGUSR1 dump reads (gate R5).
pub const MAX_WORKERS = 64;

/// log2 microsecond buckets: bucket k holds iterations in [2^k, 2^(k+1)) us.
pub const HIST_BUCKETS = 32;

const Counter = atomic.Value(u64);

/// Counters that live in other build modules and are passed to dump().
/// Includes the counters master already keeps (S4 jid_overflow_drops,
/// S14 cross_worker_drops, the offline and s2s delivery outcomes) so the
/// SIGUSR1 dump is the one place every drop reason is visible.
pub const Externals = struct {
    room_mailbox_drops: u64 = 0,
    ring_drops_full: u64 = 0,
    ring_drops_payload: u64 = 0,
    jid_overflow_drops: u64 = 0,
    cross_worker_drops: u64 = 0,
    s2s_bounces: u64 = 0,
    offline_not_stored: u64 = 0,
    offline_hold_bounces: u64 = 0,
    offline_drain_drops: u64 = 0,
    /// Presence fan-out skipped because a roster scan failed.
    presence_scan_drops: u64 = 0,
    /// PEP notifications skipped for a subscriber on a remote domain.
    pep_remote_skips: u64 = 0,
    /// C11 SM unacked drain outcomes (T430).
    sm_unacked_stored: u64 = 0,
    sm_unacked_bounced: u64 = 0,
    sm_unacked_dropped: u64 = 0,
    sm_unacked_bounce_failed: u64 = 0,
    sm_offline_refused: u64 = 0,
    /// Queues that skipped parking for the retention bound and drained
    /// inline instead.
    sm_drain_park_overflow: u64 = 0,
    /// Stanzas bulk-dropped when the overload drain's per-turn credit
    /// ran out (subset of sm_unacked_dropped).
    sm_drain_overload_drops: u64 = 0,
};

pub const Counters = struct {
    stanzas_message: Counter = .init(0),
    stanzas_presence: Counter = .init(0),
    stanzas_iq: Counter = .init(0),
    bytes_in: Counter = .init(0),
    bytes_out: Counter = .init(0),
    wakes: Counter = .init(0),
    loop_iterations: Counter = .init(0),
    kevent_events: Counter = .init(0),
    kevent_changes: Counter = .init(0),
    /// Cross-worker envelopes this worker produced (hooked from
    /// delivery_queue; see noteEnvelope).
    envelopes_xworker: Counter = .init(0),
    /// Session slots retired at the u24 generation ceiling in
    /// releaseSessionSlot: capacity lost permanently, never reissued.
    slots_retired: Counter = .init(0),
    // Appendix C drop reasons counted at their central choke points.
    drop_send_buffer_full: Counter = .init(0),
    drop_send_alloc: Counter = .init(0),
    drop_send_closed: Counter = .init(0),
    drop_changelist_full: Counter = .init(0),
    drop_no_route: Counter = .init(0),
    /// SCRAM exchange-pool acquires refused because every slot was live;
    /// the attempt answers temporary-auth-failure (ADR-6).
    scram_exchange_full: Counter = .init(0),
    /// scram_stale answers: the daemon's stored params moved past our
    /// cache entry (password change); counted per eviction.
    scram_stale: Counter = .init(0),
    loop_hist_us: [HIST_BUCKETS]Counter = @splat(.init(0)),
};

/// One worker block occupying whole cache lines: back-to-back Counters
/// (~360 B) would put worker i's last line and worker i+1's first on the
/// same line, so every bump would ping it between cores.
const Slot = struct {
    counters: Counters align(std.atomic.cache_line) = .{},
    comptime {
        std.debug.assert(@sizeOf(Slot) % std.atomic.cache_line == 0);
    }
};

pub var workers: [MAX_WORKERS]Slot align(std.atomic.cache_line) = @splat(.{ .counters = .{} });

/// Set once per worker thread at run() start; null elsewhere, so bumps
/// from producer threads or tests without a bound worker are no-ops.
pub threadlocal var current: ?*Counters = null;

pub fn bind(worker_id: u16) void {
    if (worker_id < MAX_WORKERS) current = &workers[worker_id].counters;
}

/// Block SIGUSR1 on the calling thread. main() calls this before any
/// thread exists so every spawned thread inherits the mask: a
/// process-directed USR1 can never take its default terminate, and each
/// worker's EVFILT_SIGNAL knote still records it for the dump.
pub fn blockUsr1() void {
    var mask = posix.sigemptyset();
    posix.sigaddset(&mask, posix.SIG.USR1);
    posix.sigprocmask(posix.SIG.BLOCK, &mask, null);
}

pub inline fn get() ?*Counters {
    return current;
}

/// Single-writer bump for the owning worker's block only: a monotonic
/// load plus store compiles to mov/add/mov with no lock prefix, and no
/// other thread writes the block so nothing can tear. Never use on a
/// counter written by more than one thread (delivery_queue's module
/// globals keep fetchAdd for that reason).
pub inline fn bump(c: *Counter, n: u64) void {
    c.store(c.load(.monotonic) + n, .monotonic);
}

/// DeliverySystem.envelope_hook target: counts one cross-worker envelope
/// in the producing worker's block. Registered in main() because
/// delivery_queue is its own build module and cannot see this file.
pub fn noteEnvelope() void {
    const c = current orelse return;
    bump(&c.envelopes_xworker, 1);
}

/// Record one loop iteration's event-processing time (nanoseconds).
pub fn recordIteration(ns: u64) void {
    const c = current orelse return;
    bump(&c.loop_iterations, 1);
    const us = ns / 1000;
    const bucket: usize = if (us == 0) 0 else @min(63 - @clz(us), HIST_BUCKETS - 1);
    bump(&c.loop_hist_us[bucket], 1);
}

fn read(c: *const Counter) u64 {
    return c.load(.monotonic);
}

/// Log the worker's counters and loop-time histogram. Called from the
/// worker's own EVFILT_SIGNAL handler, so plain relaxed loads suffice.
/// noinline: the dump path is cold and must stay out of the dispatch
/// and run frames (ReleaseSafe caps).
pub noinline fn dump(worker_id: u16, ext: Externals) void {
    if (worker_id >= MAX_WORKERS) return;
    const c = &workers[worker_id].counters;
    log.info("worker {d} counters: stanzas msg={d} pres={d} iq={d} bytes in={d} out={d} wakes={d}", .{
        worker_id,         read(&c.stanzas_message), read(&c.stanzas_presence), read(&c.stanzas_iq),
        read(&c.bytes_in), read(&c.bytes_out),       read(&c.wakes),
    });
    log.info("worker {d} loop: iterations={d} kevent events={d} changes={d} envelopes xworker={d} slots_retired={d}", .{
        worker_id, read(&c.loop_iterations), read(&c.kevent_events), read(&c.kevent_changes), read(&c.envelopes_xworker), read(&c.slots_retired),
    });
    log.info("worker {d} drops (App. C): send_buf_full={d} send_alloc={d} send_closed={d} changelist_full={d} no_route={d} ring_full={d} ring_payload={d} room_mailbox={d}", .{
        worker_id,                     read(&c.drop_send_buffer_full), read(&c.drop_send_alloc), read(&c.drop_send_closed),
        read(&c.drop_changelist_full), read(&c.drop_no_route),         ext.ring_drops_full,      ext.ring_drops_payload,
        ext.room_mailbox_drops,
    });
    log.info("worker {d} drops (module-global): jid_overflow={d} xworker={d} s2s_bounces={d} offline_not_stored={d} offline_hold_bounces={d} offline_drain={d} presence_scan={d} pep_remote={d}", .{
        worker_id,              ext.jid_overflow_drops,   ext.cross_worker_drops,  ext.s2s_bounces,
        ext.offline_not_stored, ext.offline_hold_bounces, ext.offline_drain_drops, ext.presence_scan_drops,
        ext.pep_remote_skips,
    });
    log.info("worker {d} scram: exchange_pool_full={d} stale_evictions={d}", .{
        worker_id, read(&c.scram_exchange_full), read(&c.scram_stale),
    });
    log.info("worker {d} sm unacked drain: stored={d} bounced={d} dropped={d} bounce_failed={d} offline_refused={d} park_overflow={d} overload_drops={d}", .{
        worker_id,                  ext.sm_unacked_stored,        ext.sm_unacked_bounced,
        ext.sm_unacked_dropped,     ext.sm_unacked_bounce_failed, ext.sm_offline_refused,
        ext.sm_drain_park_overflow, ext.sm_drain_overload_drops,
    });
    var buf: [HIST_BUCKETS * 24]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var first = true;
    for (&c.loop_hist_us, 0..) |*b, k| {
        const n = read(b);
        if (n == 0) continue;
        if (!first) w.writeAll(" ") catch break;
        first = false;
        if (k == 0)
            w.print("<2us:{d}", .{n}) catch break
        else
            w.print("{d}us:{d}", .{ @as(u64, 1) << @intCast(k), n }) catch break;
    }
    log.info("worker {d} loop us histogram (log2 buckets): {s}", .{ worker_id, w.buffered() });
}

test "recordIteration assigns log2 buckets" {
    bind(MAX_WORKERS - 1);
    defer current = null;
    const c = get().?;
    const base_iter = read(&c.loop_iterations);

    recordIteration(0); // <1us -> bucket 0
    recordIteration(1500); // 1us -> bucket 0
    recordIteration(2500); // 2us -> bucket 1
    recordIteration(1_000_000); // 1000us -> bucket 9
    recordIteration(std.math.maxInt(u64)); // saturates at last bucket

    try std.testing.expectEqual(base_iter + 5, read(&c.loop_iterations));
    try std.testing.expectEqual(@as(u64, 2), read(&c.loop_hist_us[0]));
    try std.testing.expectEqual(@as(u64, 1), read(&c.loop_hist_us[1]));
    try std.testing.expectEqual(@as(u64, 1), read(&c.loop_hist_us[9]));
    try std.testing.expectEqual(@as(u64, 1), read(&c.loop_hist_us[HIST_BUCKETS - 1]));
}

test "blockUsr1 masks SIGUSR1 and spawned threads inherit the mask" {
    // Without the block a process-directed USR1 terminates the core on
    // whichever thread did not mask it.
    blockUsr1();

    var empty = posix.sigemptyset();
    var probe: posix.sigset_t = undefined;
    posix.sigprocmask(posix.SIG.BLOCK, &empty, &probe);
    try std.testing.expect(posix.sigismember(&probe, posix.SIG.USR1));

    var inherited = false;
    const t = try std.Thread.spawn(.{}, struct {
        fn run(ok: *bool) void {
            var e = posix.sigemptyset();
            var m: posix.sigset_t = undefined;
            posix.sigprocmask(posix.SIG.BLOCK, &e, &m);
            ok.* = posix.sigismember(&m, posix.SIG.USR1);
        }
    }.run, .{&inherited});
    t.join();
    try std.testing.expect(inherited);
}

test "bind rejects out-of-range worker ids" {
    current = null;
    bind(MAX_WORKERS);
    try std.testing.expect(current == null);
    bind(3);
    try std.testing.expect(get() == &workers[3].counters);
    current = null;
}

test "worker blocks are cache-line aligned and bump is single-writer" {
    comptime {
        std.debug.assert(@alignOf(@TypeOf(workers[0])) >= std.atomic.cache_line);
        std.debug.assert(@sizeOf(@TypeOf(workers[0])) % std.atomic.cache_line == 0);
    }
    bind(MAX_WORKERS - 2);
    defer current = null;
    const c = get().?;
    const base = read(&c.envelopes_xworker);
    bump(&c.envelopes_xworker, 5);
    noteEnvelope();
    try std.testing.expectEqual(base + 6, read(&c.envelopes_xworker));
}
