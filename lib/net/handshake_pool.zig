//! HandshakePool: bounded TLS handshake lanes (ADR-11, F7).
//!
//! Each lane is one thread with one lib/net Loop. A handoff moves the fd and
//! its Tls object into a fixed-capacity job; completion moves both back to
//! the owning worker through that worker's bounded completion ring. Neither
//! object is shared concurrently: ownership transfers with the job.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const net = @import("net");

const log = std.log.scoped(.handshake_pool);

pub const test_hooks = if (builtin.is_test) struct {
    /// Return true to make the next lane spawn fail. Test-only fault
    /// injection for startup cleanup; never present in production binaries.
    pub var spawn_hook: ?*const fn (lane_index: usize) bool = null;
    /// Return true to fail a lane wake notification before it is issued.
    /// Test-only fault injection; notified with the lane mutex unlocked.
    pub var notify_hook: ?*const fn (lane_mutex: *std.Thread.Mutex) bool = null;
    /// Called while the lane mutex is held when promotion stops at an
    /// uncommitted tail. Test-only observation seam.
    pub var promote_blocked_hook: ?*const fn () void = null;
} else struct {};

pub const Error = error{
    PoolBusy,
    PoolStopped,
    SystemResources,
    Unexpected,
    OutOfMemory,
};

pub const Options = struct {
    workers: usize,
    threads: usize,
    active_per_thread: usize = 32,
    queue_per_thread: usize = 128,
    timeout_ms: u64 = 10_000,
};

pub const Job = struct {
    worker_id: u16,
    token_udata: usize,
    fd: posix.fd_t,
    tls: net.Tls,
    /// Absolute CLOCK_MONOTONIC deadline stamped at admission. Queue time
    /// spends the same budget as handshake time; the pool overwrites this
    /// field when the job is accepted.
    deadline_ms: u64 = 0,
};

pub const CompletionStatus = enum {
    success,
    /// OpenSSL ran and the handshake did not complete for a transport or
    /// protocol reason: EOF, a peer alert, a network failure or malformed
    /// TLS. Certificate verification either did not run or did not reject.
    handshake_failed,
    /// OpenSSL certificate verification produced positive proof of a peer
    /// chain, certificate or TLSA rejection. This is distinct from transport/
    /// protocol failure: the caller may treat a DANE rejection as permanent
    /// while retrying the rest.
    verification_failed,
    /// OpenSSL reported a nonzero verify result attributable to local verifier
    /// state or an internal/inconclusive backend error. It is not positive
    /// evidence about the peer and belongs on the caller's retry path.
    verification_inconclusive,
    timed_out,
    /// The local pool could not run or detach the job. OpenSSL may never
    /// have run, so this carries no information about the peer.
    local_failed,
};

pub const Completion = struct {
    worker_id: u16,
    token_udata: usize,
    fd: posix.fd_t,
    tls: net.Tls,
    status: CompletionStatus,
};

pub const Counters = struct {
    submitted: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    refused: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    completed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    failed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    timed_out: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    completion_ring_full: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    completion_wake_failed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};

const lane_kind: u8 = 90;

const Active = struct {
    used: bool = false,
    gen: u24 = 1,
    job: Job = undefined,
    handle: net.Handle = net.Token.none,
    timer: ?net.TimerId = null,
};

const Lane = struct {
    gpa: std.mem.Allocator,
    timeout_ms: u64,
    queue: []Job,
    qhead: usize = 0,
    qlen: usize = 0,
    mutex: std.Thread.Mutex = .{},
    /// Serializes submissions so the uncommitted tail is unique.
    submit_mutex: std.Thread.Mutex = .{},
    /// The tail job is waiting for its wake result and cannot be popped.
    tail_uncommitted: bool = false,
    /// The lane reached the uncommitted tail after consuming the wake;
    /// the submitter must notify again.
    tail_rewake: bool = false,
    active: []Active,
    active_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    loop: net.Loop = undefined,
    ready: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    failed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// Test seam: a lane consumes this once before wait() and takes the
    /// runtime wait-failure drain. Never set in production.
    test_wait_error: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    stopping: *std.atomic.Value(bool),
    pool: *Pool,
    thread: ?std.Thread = null,

    fn wakePtr(self: *Lane) *net.Wake {
        return &self.loop.wake_state;
    }
};

const Endpoint = struct {
    mutex: std.Thread.Mutex = .{},
    ring: []Completion,
    head: usize = 0,
    len: usize = 0,
    /// Accepted jobs whose terminal completion belongs to this worker. A
    /// credit is held from submit until the completion is popped, or until
    /// the job is rolled back locally before a completion exists.
    reserved: usize = 0,
    read_fd: posix.fd_t = -1,
    write_fd: posix.fd_t = -1,
};

pub const Pool = struct {
    gpa: std.mem.Allocator,
    options: Options,
    lanes: []Lane,
    endpoints: []Endpoint,
    stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    inflight_submits: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    started: bool = false,
    loops_initialized: usize = 0,
    next_lane: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    counters: Counters = .{},

    pub fn init(self: *Pool, gpa: std.mem.Allocator, options: Options) Error!void {
        if (options.workers == 0 or options.threads == 0 or options.active_per_thread == 0) return error.Unexpected;
        const lanes = try gpa.alloc(Lane, options.threads);
        errdefer gpa.free(lanes);
        const endpoints = try gpa.alloc(Endpoint, options.workers);
        errdefer gpa.free(endpoints);

        self.* = .{
            .gpa = gpa,
            .options = options,
            .lanes = lanes,
            .endpoints = endpoints,
        };

        const completion_cap = options.threads * (options.active_per_thread + options.queue_per_thread);
        var endpoints_init: usize = 0;
        errdefer for (endpoints[0..endpoints_init]) |*ep| {
            closePipe(ep);
            gpa.free(ep.ring);
        };
        for (endpoints, 0..) |*ep, i| {
            _ = i;
            ep.* = .{ .ring = try gpa.alloc(Completion, completion_cap) };
            errdefer gpa.free(ep.ring);
            try makePipe(ep);
            endpoints_init += 1;
        }

        var lanes_init: usize = 0;
        errdefer for (lanes[0..lanes_init]) |*lane| {
            gpa.free(lane.queue);
            gpa.free(lane.active);
        };
        for (lanes) |*lane| {
            const queue = try gpa.alloc(Job, options.queue_per_thread);
            const active = gpa.alloc(Active, options.active_per_thread) catch |err| {
                gpa.free(queue);
                return err;
            };
            lane.* = .{
                .gpa = gpa,
                .timeout_ms = options.timeout_ms,
                .queue = queue,
                .active = active,
                .stopping = &self.stopping,
                .pool = self,
            };
            for (lane.active) |*a| a.* = .{};
            lanes_init += 1;
        }
    }

    pub fn start(self: *Pool) Error!void {
        if (self.started) return;
        if (self.loops_initialized == 0) {
            for (self.lanes) |*lane| {
                initLaneLoop(lane) catch |err| {
                    self.deinitLoops();
                    return err;
                };
                self.loops_initialized += 1;
            }
        }

        var spawned: usize = 0;
        errdefer {
            self.stopping.store(true, .release);
            for (self.lanes[0..spawned]) |*lane| lane.wakePtr().notify() catch {};
            for (self.lanes[0..spawned]) |*lane| {
                if (lane.thread) |t| {
                    t.join();
                    lane.thread = null;
                }
            }
            self.deinitLoops();
            self.stopping.store(false, .release);
        }
        for (self.lanes, 0..) |*lane, i| {
            lane.ready.store(false, .release);
            lane.failed.store(false, .release);
            lane.thread = spawnLaneThread(lane, i) catch return error.SystemResources;
            spawned = i + 1;
        }
        // Thread startup latency is scheduler-dependent; an iteration count
        // is meaningless when a loaded test binary is running many pools in
        // parallel. Bound startup by wall clock instead.
        const deadline_ms = net.monotonicMs() + 10_000;
        while (true) {
            var ready_count: usize = 0;
            for (self.lanes) |*lane| {
                if (lane.ready.load(.acquire)) ready_count += 1;
            }
            if (ready_count == self.lanes.len) break;
            if (net.monotonicMs() >= deadline_ms) return error.SystemResources;
            std.Thread.yield() catch {};
        }
        self.started = true;
    }

    pub fn deinit(self: *Pool) void {
        if (self.loops_initialized != 0) {
            self.stopping.store(true, .release);
            for (self.lanes[0..self.loops_initialized]) |*lane| lane.wakePtr().notify() catch {};
            for (self.lanes) |*lane| {
                if (lane.thread) |t| {
                    t.join();
                    lane.thread = null;
                }
            }
        }
        // In-flight submitters may still reference lanes until their wake
        // path resolves; wait before tearing the loops down.
        while (self.inflight_submits.load(.acquire) != 0) std.Thread.yield() catch {};
        if (self.loops_initialized != 0) self.deinitLoops();
        for (0..self.options.workers) |worker_id| {
            while (self.popCompletion(@intCast(worker_id))) |comp| {
                var owned = comp;
                destroyOwned(owned.fd, &owned.tls);
            }
            std.debug.assert(self.endpoints[worker_id].reserved == 0);
        }
        for (self.lanes) |*lane| {
            self.gpa.free(lane.queue);
            self.gpa.free(lane.active);
        }
        for (self.endpoints) |*ep| {
            closePipe(ep);
            self.gpa.free(ep.ring);
        }
        self.gpa.free(self.lanes);
        self.gpa.free(self.endpoints);
        self.* = undefined;
    }

    fn deinitLoops(self: *Pool) void {
        while (self.loops_initialized > 0) {
            self.loops_initialized -= 1;
            self.lanes[self.loops_initialized].loop.deinit(self.gpa);
        }
    }

    pub fn completionFd(self: *const Pool, worker_id: u16) posix.fd_t {
        return self.endpoints[worker_id].read_fd;
    }

    /// Move one fd/Tls pair into the pool. On success the caller no longer
    /// owns either object. On PoolBusy or any error the caller keeps both.
    pub fn submit(self: *Pool, job: Job) Error!void {
        _ = self.inflight_submits.fetchAdd(1, .acq_rel);
        defer _ = self.inflight_submits.fetchSub(1, .release);
        if (!self.started or self.stopping.load(.acquire)) {
            _ = self.counters.refused.fetchAdd(1, .monotonic);
            return error.PoolStopped;
        }
        if (job.worker_id >= self.endpoints.len) {
            _ = self.counters.refused.fetchAdd(1, .monotonic);
            return error.Unexpected;
        }
        var accepted = job;
        accepted.deadline_ms = net.monotonicMs() +| self.options.timeout_ms;
        if (!self.reserveCompletionCredit(job.worker_id)) {
            _ = self.counters.refused.fetchAdd(1, .monotonic);
            return error.PoolBusy;
        }

        const base = self.next_lane.fetchAdd(1, .monotonic) % self.lanes.len;
        var live_lane_seen = false;
        for (0..self.lanes.len) |off| {
            const lane = &self.lanes[(base + off) % self.lanes.len];
            lane.submit_mutex.lock();
            const admission = submitToLane(lane, accepted) catch |err| {
                lane.submit_mutex.unlock();
                self.releaseCompletionCredit(job.worker_id);
                _ = self.counters.refused.fetchAdd(1, .monotonic);
                return err;
            };
            lane.submit_mutex.unlock();
            switch (admission) {
                .accepted => {
                    _ = self.counters.submitted.fetchAdd(1, .monotonic);
                    return;
                },
                .busy => live_lane_seen = true,
                .unavailable => {},
            }
        }
        self.releaseCompletionCredit(job.worker_id);
        _ = self.counters.refused.fetchAdd(1, .monotonic);
        return if (live_lane_seen) error.PoolBusy else error.PoolStopped;
    }

    /// Pop one completion for a worker. The caller owns fd and tls in the
    /// returned record exactly once.
    pub fn popCompletion(self: *Pool, worker_id: u16) ?Completion {
        const ep = &self.endpoints[worker_id];
        ep.mutex.lock();
        defer ep.mutex.unlock();
        if (ep.len == 0) return null;
        const out = ep.ring[ep.head];
        ep.head = (ep.head + 1) % ep.ring.len;
        ep.len -= 1;
        std.debug.assert(ep.reserved > 0);
        ep.reserved -= 1;
        return out;
    }

    fn reserveCompletionCredit(self: *Pool, worker_id: u16) bool {
        const ep = &self.endpoints[worker_id];
        ep.mutex.lock();
        defer ep.mutex.unlock();
        if (ep.reserved == ep.ring.len) return false;
        ep.reserved += 1;
        return true;
    }

    fn releaseCompletionCredit(self: *Pool, worker_id: u16) void {
        const ep = &self.endpoints[worker_id];
        ep.mutex.lock();
        defer ep.mutex.unlock();
        std.debug.assert(ep.reserved > 0);
        ep.reserved -= 1;
    }

    /// Post the terminal result reserved for one accepted job. Credit
    /// accounting makes space a structural invariant: a completion still
    /// owns its endpoint slot until popCompletion releases the credit.
    fn pushCompletion(self: *Pool, completion: Completion) void {
        const ep = &self.endpoints[completion.worker_id];
        ep.mutex.lock();
        std.debug.assert(ep.len < ep.ring.len);
        std.debug.assert(ep.len < ep.reserved);
        const at = (ep.head + ep.len) % ep.ring.len;
        ep.ring[at] = completion;
        ep.len += 1;
        ep.mutex.unlock();
        const byte = [_]u8{1};
        _ = posix.write(ep.write_fd, &byte) catch |err| blk: {
            switch (err) {
                error.WouldBlock => {},
                else => _ = self.counters.completion_wake_failed.fetchAdd(1, .monotonic),
            }
            break :blk 0;
        };
    }
};

fn makePipe(ep: *Endpoint) Error!void {
    const flags: posix.O = .{ .NONBLOCK = true, .CLOEXEC = true };
    const fds = posix.pipe2(flags) catch |err| switch (err) {
        error.SystemFdQuotaExceeded,
        error.ProcessFdQuotaExceeded,
        => return error.SystemResources,
        else => return error.Unexpected,
    };
    ep.read_fd = fds[0];
    ep.write_fd = fds[1];
}

fn closePipe(ep: *Endpoint) void {
    if (ep.read_fd >= 0) posix.close(ep.read_fd);
    if (ep.write_fd >= 0) posix.close(ep.write_fd);
    ep.read_fd = -1;
    ep.write_fd = -1;
}

fn destroyOwned(fd: posix.fd_t, tls: *net.Tls) void {
    tls.conn.deinit();
    if (fd >= 0) posix.close(fd);
}

fn destroyAcceptedJob(lane: *Lane, job: Job) void {
    var tls = job.tls;
    destroyOwned(job.fd, &tls);
    lane.pool.releaseCompletionCredit(job.worker_id);
}

fn completeQueuedJob(lane: *Lane, job: Job, status: CompletionStatus) void {
    if (status == .timed_out) _ = lane.pool.counters.timed_out.fetchAdd(1, .monotonic);
    if (status != .success) _ = lane.pool.counters.failed.fetchAdd(1, .monotonic);
    lane.pool.pushCompletion(.{
        .worker_id = job.worker_id,
        .token_udata = job.token_udata,
        .fd = job.fd,
        .tls = job.tls,
        .status = status,
    });
}

fn initLaneLoop(lane: *Lane) Error!void {
    const options: net.LoopOptions = .{
        .handles_max = @intCast(lane.active.len),
        .timers_max = @intCast(lane.active.len),
        .events_max = @intCast(@min(lane.active.len * 2 + 2, 256)),
    };
    try lane.loop.init(lane.gpa, &options);
}

fn spawnLaneThread(lane: *Lane, lane_index: usize) error{SystemResources}!std.Thread {
    if (builtin.is_test) {
        if (test_hooks.spawn_hook) |hook| {
            if (hook(lane_index)) return error.SystemResources;
        }
    }
    return std.Thread.spawn(.{}, laneMain, .{lane}) catch return error.SystemResources;
}

fn laneMain(lane: *Lane) void {
    lane.loop.adoptForCurrentThread();
    lane.ready.store(true, .release);

    var runtime_wait_failure = false;
    while (!lane.stopping.load(.acquire) or lane.active_count.load(.acquire) != 0 or queuedLen(lane) != 0) {
        if (builtin.is_test and lane.test_wait_error.swap(false, .acq_rel)) {
            lane.loop.internal_failure = .timer;
        }
        lane.loop.wait() catch |err| {
            runtime_wait_failure = !lane.stopping.load(.acquire);
            lane.failed.store(true, .release);
            log.warn("handshake lane wait failed: {s}", .{@errorName(err)});
            break;
        };
        while (lane.loop.next()) |ev| {
            switch (ev) {
                .wake => promoteQueued(lane),
                .readable, .writable => |io| stepToken(lane, io.ctx),
                .deadline => |d| timeoutToken(lane, d.ctx),
                .change_failed => |cf| failToken(lane, cf.ctx),
                else => {},
            }
        }
        promoteQueued(lane);
    }

    // A runtime wait failure is not process shutdown: every accepted job
    // still owes its worker a terminal failure result. Ordinary shutdown
    // destroys remaining jobs locally because the workers are stopping or
    // already stopped and cannot consume completions.
    for (lane.active, 0..) |*a, idx| {
        if (!a.used) continue;
        finishActive(lane, idx, if (runtime_wait_failure) .local_failed else null);
    }
    while (popQueued(lane)) |job| {
        if (runtime_wait_failure) {
            completeQueuedJob(lane, job, .local_failed);
        } else {
            destroyAcceptedJob(lane, job);
        }
    }
}

fn laneToken(idx: usize, gen: u24) net.Token {
    return .{ .index = @intCast(idx), .gen = gen, .kind = lane_kind };
}

fn validActive(lane: *Lane, token: net.Token) ?usize {
    if (token.kind != lane_kind or token.index >= lane.active.len) return null;
    const a = &lane.active[token.index];
    if (!a.used or a.gen != token.gen) return null;
    return token.index;
}

fn stepToken(lane: *Lane, token: net.Token) void {
    const idx = validActive(lane, token) orelse return;
    stepActive(lane, idx);
}

fn failToken(lane: *Lane, token: net.Token) void {
    const idx = validActive(lane, token) orelse return;
    finishActive(lane, idx, .local_failed);
}

fn timeoutToken(lane: *Lane, token: net.Token) void {
    const idx = validActive(lane, token) orelse return;
    finishActive(lane, idx, .timed_out);
}

/// Jobs the lane may consume; an uncommitted tail belongs to submit().
fn queuedLen(lane: *Lane) usize {
    lane.mutex.lock();
    defer lane.mutex.unlock();
    return if (lane.tail_uncommitted) lane.qlen - 1 else lane.qlen;
}

fn popQueued(lane: *Lane) ?Job {
    lane.mutex.lock();
    defer lane.mutex.unlock();
    if (lane.qlen == 0) return null;
    if (lane.qlen == 1 and lane.tail_uncommitted) return null;
    const job = lane.queue[lane.qhead];
    lane.qhead = (lane.qhead + 1) % lane.queue.len;
    lane.qlen -= 1;
    return job;
}

/// Move one queued job into a reserved active slot. The queue decrement and
/// active-count increment are one mutex-held transfer so submitters cannot
/// observe the job in neither class and admit work past active plus queue.
fn popQueuedForActivation(lane: *Lane) ?Job {
    lane.mutex.lock();
    defer lane.mutex.unlock();
    if (lane.active_count.load(.acquire) >= lane.active.len or lane.qlen == 0) return null;
    if (lane.qlen == 1 and lane.tail_uncommitted) {
        lane.tail_rewake = true;
        if (builtin.is_test) {
            if (test_hooks.promote_blocked_hook) |hook| hook();
        }
        return null;
    }
    const job = lane.queue[lane.qhead];
    lane.qhead = (lane.qhead + 1) % lane.queue.len;
    lane.qlen -= 1;
    lane.active_count.store(lane.active_count.load(.acquire) + 1, .release);
    return job;
}

const LaneAdmission = enum { accepted, busy, unavailable };

fn notifyLane(lane: *Lane) net.Wake.NotifyError!void {
    if (builtin.is_test) {
        if (test_hooks.notify_hook) |hook| {
            if (hook(&lane.mutex)) return error.LoopClosed;
        }
    }
    return lane.wakePtr().notify();
}

/// Remove the uncommitted tail after a failed wake. Caller holds lane.mutex.
fn discardUncommittedTail(lane: *Lane) void {
    std.debug.assert(lane.tail_uncommitted);
    std.debug.assert(lane.qlen > 0);
    const tail = (lane.qhead + lane.qlen - 1) % lane.queue.len;
    lane.queue[tail] = undefined;
    lane.qlen -= 1;
    lane.tail_uncommitted = false;
    lane.tail_rewake = false;
}

/// Queue one job without holding lane.mutex across notify. The tail stays
/// uncommitted until the wake succeeds, so a failed wake can discard it while
/// the caller still owns the job. If the lane consumes the wake first, it
/// marks the tail for another notify instead of dropping the wake.
fn submitToLane(lane: *Lane, job: Job) Error!LaneAdmission {
    const pool = lane.pool;
    lane.mutex.lock();
    if (lane.failed.load(.acquire)) {
        lane.mutex.unlock();
        return .unavailable;
    }
    const cap = pool.options.active_per_thread + pool.options.queue_per_thread;
    const occupied = lane.active_count.load(.acquire) + lane.qlen;
    if (occupied >= cap or lane.qlen >= lane.queue.len) {
        lane.mutex.unlock();
        return .busy;
    }
    const at = (lane.qhead + lane.qlen) % lane.queue.len;
    lane.queue[at] = job;
    lane.qlen += 1;
    lane.tail_uncommitted = true;
    lane.tail_rewake = false;
    lane.mutex.unlock();

    while (true) {
        notifyLane(lane) catch {
            lane.mutex.lock();
            discardUncommittedTail(lane);
            lane.mutex.unlock();
            return error.PoolStopped;
        };
        lane.mutex.lock();
        if (pool.stopping.load(.acquire) or lane.failed.load(.acquire)) {
            discardUncommittedTail(lane);
            lane.mutex.unlock();
            return error.PoolStopped;
        }
        if (!lane.tail_rewake) {
            lane.tail_uncommitted = false;
            lane.mutex.unlock();
            return .accepted;
        }
        lane.tail_rewake = false;
        lane.mutex.unlock();
    }
}

fn releaseActivationCredit(lane: *Lane) void {
    lane.active_count.store(lane.active_count.load(.acquire) - 1, .release);
}

fn promoteQueued(lane: *Lane) void {
    while (lane.active_count.load(.acquire) < lane.active.len) {
        const job = popQueuedForActivation(lane) orelse break;
        if (net.monotonicMs() >= job.deadline_ms) {
            releaseActivationCredit(lane);
            completeQueuedJob(lane, job, .timed_out);
            continue;
        }
        var idx: ?usize = null;
        for (lane.active, 0..) |*a, i| {
            if (!a.used) {
                idx = i;
                break;
            }
        }
        const i = idx orelse {
            // No free slot: the worker still owns a terminal result for this
            // job, so post one instead of destroying it silently.
            releaseActivationCredit(lane);
            completeQueuedJob(lane, job, .local_failed);
            continue;
        };
        var a = &lane.active[i];
        a.job = job;
        a.used = true;
        a.timer = null;
        const ctx = laneToken(i, a.gen);
        a.handle = lane.loop.attach(job.fd, ctx, .{ .read = true, .write = true }) catch {
            // The slot's handle still names the previous job's token, so
            // finishActive's detach would fail and its error path closes a
            // descriptor this job still owns. Release the slot without
            // touching the handle and post a terminal completion: the worker
            // closes the fd and the TLS object exactly once.
            a.used = false;
            a.gen +%= 1;
            if (a.gen == 0) a.gen = 1;
            releaseActivationCredit(lane);
            completeQueuedJob(lane, job, .local_failed);
            continue;
        };
        a.timer = lane.loop.scheduleAt(job.deadline_ms, ctx) catch {
            finishActive(lane, i, .local_failed);
            continue;
        };
        stepActive(lane, i);
    }
}

fn stepActive(lane: *Lane, idx: usize) void {
    const a = &lane.active[idx];
    if (!a.used) return;
    const result = a.job.tls.conn.doHandshake() catch {
        const status: CompletionStatus = switch (a.job.tls.conn.certificateVerification()) {
            .peer_rejected => .verification_failed,
            .inconclusive => .verification_inconclusive,
            .not_rejected => .handshake_failed,
        };
        finishActive(lane, idx, status);
        return;
    };
    switch (result) {
        .complete => finishActive(lane, idx, .success),
        .want_read => lane.loop.setInterest(a.handle, .{ .read = true }) catch finishActive(lane, idx, .local_failed),
        .want_write => lane.loop.setInterest(a.handle, .{ .read = true, .write = true }) catch finishActive(lane, idx, .local_failed),
    }
}

/// Finish one active job. A null outcome means shutdown destruction: the fd
/// and TLS object are destroyed locally and no completion is posted.
fn finishActive(lane: *Lane, idx: usize, outcome: ?CompletionStatus) void {
    const a = &lane.active[idx];
    if (!a.used) return;
    var job = a.job;
    if (a.timer) |timer| _ = lane.loop.cancelTimer(timer);

    var fd: posix.fd_t = -1;
    var detached = false;
    if (outcome != null) {
        // detach() closes the descriptor itself when an EV_DELETE fails and
        // then returns the error, so fd = -1 here means "already closed".
        fd = lane.loop.detach(a.handle) catch -1;
        detached = fd >= 0;
    } else {
        lane.loop.close(a.handle) catch {};
    }

    a.used = false;
    a.gen +%= 1;
    if (a.gen == 0) a.gen = 1;
    lane.active_count.store(lane.active_count.load(.acquire) - 1, .release);

    if (outcome) |initial_status| {
        var status = initial_status;
        if (!detached) status = .local_failed;
        if (status == .success) {
            job.tls.ktls_tx = job.tls.conn.ktlsSend();
            job.tls.ktls_rx = job.tls.conn.ktlsRecv();
        }
        const completion: Completion = .{
            .worker_id = job.worker_id,
            .token_udata = job.token_udata,
            .fd = fd,
            .tls = job.tls,
            .status = status,
        };
        switch (status) {
            .success => _ = lane.pool.counters.completed.fetchAdd(1, .monotonic),
            .timed_out => {
                _ = lane.pool.counters.timed_out.fetchAdd(1, .monotonic);
                _ = lane.pool.counters.failed.fetchAdd(1, .monotonic);
            },
            .handshake_failed, .verification_failed, .verification_inconclusive, .local_failed => _ = lane.pool.counters.failed.fetchAdd(1, .monotonic),
        }
        lane.pool.pushCompletion(completion);
    } else {
        var tls = job.tls;
        tls.conn.deinit();
        lane.pool.releaseCompletionCredit(job.worker_id);
    }
}
