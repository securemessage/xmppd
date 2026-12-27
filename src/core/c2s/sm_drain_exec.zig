//! Off-loop executor for the section-5 unacked drain's offline stores.
//!
//! The worker loop hands the drain's offline stores to a ring as one job per
//! chunk: a job carries up to `MAX_BATCH_ENTRIES` held stanzas and the writer
//! thread commits it with a single `storeHeldBatch` call, so a parked tail
//! costs one store lock, one quota count and one commit instead of one per
//! stanza. The writer wakes on its own kqueue (a one-byte wake pipe written on
//! the empty-to-non-empty edge), takes the store's compound lock and commits,
//! then pushes each job onto the owning worker's completion stack and triggers
//! that loop's self-wake knote. LMDB write latency therefore never reaches an
//! event batch: submission admits a chunk within `MAX_JOBS` ring slots and the
//! `MAX_RETAINED_ENTRIES` bound or fails, and a refused submission is counted
//! and bounced by the caller - the loop never falls back to an inline
//! commit on allocation failure or queue pressure.
//!
//! Threads: `submitBatch`, `pending`, `retainedEntries`, `releaseJob`, `start`,
//! `stop` and `deinit` run on the owning loop thread; `writerMain` and
//! `pumpStore` run on the executor thread (tests drive `pumpStore` on the test
//! thread when no thread was started). Completions are popped and settled back
//! on the loop, which releases the job's entries through `releaseJob`. A
//! queued or settled job owns one blob reference per entry, so off-loop
//! retained stanza bytes stay bounded by `MAX_RETAINED_ENTRIES` times the
//! queue's blob size cap. The release CAS that publishes a completion is the
//! executor's last access to the job - the loop may free it immediately - so
//! the worker wake handle is captured beforehand; `stop()` joins the writer
//! before the owning loop's memory can go away.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const log = std.log.scoped(.sm_drain_exec);

const TestFailStart = if (builtin.is_test) bool else void;
const test_fail_start_zero: TestFailStart = if (builtin.is_test) false else {};

const Blob = @import("delivery_queue").Blob;
const router = @import("../routing/router.zig");
const EventLoop = @import("../worker/loop.zig").EventLoop;

/// Entries one job carries. The drain submits one chunk per job, so this is
/// `lifecycle.SM_DRAIN_CHUNK`; a lifecycle change to that chunk size has to
/// move this value with it (asserted where the two are used together).
pub const MAX_BATCH_ENTRIES: usize = 32;

/// Blob references the executor may hold at once, queued plus settled. This is
/// the off-loop memory bound: at most this many drain stanzas stay alive
/// because a job references them, whatever their chunk layout.
pub const MAX_RETAINED_ENTRIES: usize = 256;

/// One held stanza of a batch job. `from_jid` and `stanza_id` point into
/// `blob` bytes, which the job keeps retained until the loop settles it.
pub const Entry = struct {
    blob: *Blob,
    from_jid: []const u8,
    stanza_id: []const u8,
    timestamp: u64,
};

/// Signature the executor uses to commit one job: store the leading entries in
/// one write batch and return how many it took. The adapter folds the store's
/// error set and a full quota into a smaller count, so a failed commit reports
/// zero stored and the loop settles every entry.
pub const StoreFn = *const fn (
    ctx: *anyopaque,
    recipient: []const u8,
    entries: []const Entry,
) usize;

/// One batch store job: the chunk's entries and where its completion lands.
pub const Job = struct {
    /// Intrusive link on the completion stack.
    next: ?*Job = null,
    /// Completion stack of the owning worker.
    completed: *std.atomic.Value(?*Job),
    /// Loop the executor wakes after pushing the completion. Borrowed:
    /// the owning worker stops (joins) the executor before its loop is
    /// deinitialized, so the handle outlives every in-flight completion.
    wake: *EventLoop,
    store_ctx: *anyopaque,
    store_fn: StoreFn,
    recipient_len: u16 = 0,
    recipient: [router.BARE_JID_MAX]u8 = undefined,
    /// The chunk's entries, copied by `submitBatch` so the caller may reuse its
    /// own array. Each one carries a blob reference the job owns.
    entries: []Entry = &.{},
    /// Filled by the executor thread before the completion push: how many
    /// leading entries the store took.
    stored_count: usize = 0,
};

/// Arguments to `Executor.submitBatch` (the store call, the chunk's entries and
/// where its completion lands).
pub const BatchSubmit = struct {
    completed: *std.atomic.Value(?*Job),
    wake: *EventLoop,
    store_ctx: *anyopaque,
    store_fn: StoreFn,
    recipient: []const u8,
    entries: []const Entry,
};

pub const Executor = struct {
    /// Ring slots, i.e. chunks queued plus in flight at once. Retained blob
    /// references are bounded separately by MAX_RETAINED_ENTRIES.
    pub const MAX_JOBS: usize = 256;

    ring: [MAX_JOBS]?*Job = .{null} ** MAX_JOBS,
    /// Index of the oldest queued job, the append point, and live count;
    /// all three move under `mutex`.
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    /// Blob references held by queued and settled jobs, one per entry; moves
    /// under `mutex` alongside `count`.
    retained_entries: usize = 0,
    mutex: std.Thread.Mutex = .{},

    pipe_rd: posix.fd_t = -1,
    pipe_wr: posix.fd_t = -1,

    /// Set by stop(); the writer drains and exits.
    stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// Wake coalescing: true while a wake byte is queued or in flight
    /// (same discipline as the archive write queue).
    wake_pending: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    started: bool = false,
    thread: ?std.Thread = null,

    /// Ops visibility: submissions, refused submissions, commits handed
    /// to completions, and wake-pipe write failures.
    submitted: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    queue_full: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    completed_jobs: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    wake_failed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    /// Test hook: invoked on the executor thread between the completion
    /// CAS and the worker self-wake, so a test can settle the job while
    /// the writer still owes the wake. Set by the owning loop before
    /// start/submit; never written cross-thread.
    test_after_publish: ?*const fn (ctx: ?*anyopaque) void = null,
    test_after_publish_ctx: ?*anyopaque = null,
    test_fail_start: TestFailStart = test_fail_start_zero,

    /// Queue one drain chunk as a single store job. Non-blocking: fails with
    /// error.Full when the ring is at MAX_JOBS, the retained-entry bound has no
    /// room for the whole chunk, or the job allocation fails, so the caller
    /// settles every entry as refused-and-bounced instead of committing inline.
    ///
    /// Ownership: on success the job adopts the blob reference each entry
    /// already carries, and `releaseJob` drops it when the completion settles.
    /// On error nothing is adopted and the caller still owns every reference.
    pub fn submitBatch(self: *Executor, req: BatchSubmit) error{Full}!void {
        std.debug.assert(req.entries.len > 0);
        std.debug.assert(req.entries.len <= MAX_BATCH_ENTRIES);
        std.debug.assert(req.recipient.len <= router.BARE_JID_MAX);

        const entries = std.heap.c_allocator.alloc(Entry, req.entries.len) catch {
            _ = self.queue_full.fetchAdd(1, .monotonic);
            return error.Full;
        };
        const job = std.heap.c_allocator.create(Job) catch {
            std.heap.c_allocator.free(entries);
            _ = self.queue_full.fetchAdd(1, .monotonic);
            return error.Full;
        };
        @memcpy(entries, req.entries);
        job.* = .{
            .completed = req.completed,
            .wake = req.wake,
            .store_ctx = req.store_ctx,
            .store_fn = req.store_fn,
            .recipient_len = @intCast(req.recipient.len),
            .entries = entries,
        };
        @memcpy(job.recipient[0..req.recipient.len], req.recipient);

        self.mutex.lock();
        if (self.count >= MAX_JOBS or self.retained_entries + entries.len > MAX_RETAINED_ENTRIES) {
            self.mutex.unlock();
            // The chunk keeps every reference it came in with.
            std.heap.c_allocator.free(job.entries);
            std.heap.c_allocator.destroy(job);
            _ = self.queue_full.fetchAdd(1, .monotonic);
            return error.Full;
        }
        self.ring[self.tail] = job;
        self.tail = (self.tail + 1) % MAX_JOBS;
        self.count += 1;
        self.retained_entries += entries.len;
        _ = self.submitted.fetchAdd(1, .monotonic);
        self.mutex.unlock();

        // Coalesced wake: only the wake_pending false->true edge writes
        // the pipe. With no writer thread running (tests) there is no
        // edge to coalesce against and nothing to wake.
        if (self.pipe_wr >= 0 and !self.wake_pending.swap(true, .seq_cst)) {
            _ = posix.write(self.pipe_wr, "\x00") catch |err| switch (err) {
                error.WouldBlock => {},
                else => {
                    self.wake_pending.store(false, .seq_cst);
                    _ = self.wake_failed.fetchAdd(1, .monotonic);
                },
            };
        }
    }

    /// Drop a settled job: release the blob reference each entry carries, then
    /// free the entry copy and the job. Callable from the owning loop once the
    /// job is off every queue; the executor never touches a published job.
    pub fn releaseJob(self: *Executor, job: *Job) void {
        for (job.entries) |entry| entry.blob.releaseRetention();
        self.mutex.lock();
        self.retained_entries -= job.entries.len;
        self.mutex.unlock();
        std.heap.c_allocator.free(job.entries);
        std.heap.c_allocator.destroy(job);
    }

    /// Blob references held by queued and settled jobs, which the drain checks
    /// before submitting another chunk.
    pub fn retainedEntries(self: *Executor) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.retained_entries;
    }

    /// Queued jobs waiting for the executor thread (test assertion and
    /// the writer's empty check share it).
    pub fn pending(self: *Executor) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.count;
    }

    /// Executor-side work: commit up to `limit` queued chunks and post each
    /// completion to its worker's stack plus self-wake. The writer
    /// thread drives this; tests drive it directly when no thread runs.
    /// Returns the number of jobs completed.
    pub fn pumpStore(self: *Executor, limit: usize) usize {
        var n: usize = 0;
        while (n < limit) {
            const job = self.pop() orelse break;
            // The adapter reports the leading entries it stored; a count past
            // the chunk would claim entries the store never saw.
            const recipient = job.recipient[0..job.recipient_len];
            const stored = job.store_fn(job.store_ctx, recipient, job.entries);
            job.stored_count = @min(stored, job.entries.len);
            self.pushCompleted(job);
            n += 1;
        }
        return n;
    }

    /// Create the wake pipe and spawn the writer thread. The loop calls
    /// it once at run start; without a thread, `submitBatch` still queues and
    /// `pumpStore` steps the queue synchronously.
    pub fn start(self: *Executor) !void {
        std.debug.assert(!self.started);
        if (builtin.is_test and self.test_fail_start) {
            self.test_fail_start = false;
            return error.SystemResources;
        }
        const fds = try posix.pipe();
        _ = std.c.fcntl(fds[0], std.c.F.SETFL, @as(c_int, @bitCast(std.c.O{ .NONBLOCK = true })));
        _ = std.c.fcntl(fds[1], std.c.F.SETFL, @as(c_int, @bitCast(std.c.O{ .NONBLOCK = true })));

        self.stopping.store(false, .release);
        self.pipe_rd = fds[0];
        self.pipe_wr = fds[1];
        self.thread = std.Thread.spawn(.{}, writerMain, .{self}) catch |err| {
            posix.close(fds[0]);
            posix.close(fds[1]);
            self.pipe_rd = -1;
            self.pipe_wr = -1;
            return err;
        };
        self.started = true;
    }

    /// Signal the writer to drain and exit, then join it. Completions
    /// for the final jobs sit on the workers' stacks for the drain tick
    /// or the deinit sweep to settle.
    pub fn stop(self: *Executor) void {
        if (!self.started) return;
        self.stopping.store(true, .seq_cst);
        _ = posix.write(self.pipe_wr, "\x00") catch {
            _ = self.wake_failed.fetchAdd(1, .monotonic);
        };
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.started = false;
    }

    /// Free every job still queued (unstarted executor or jobs submitted
    /// after the writer stopped), releasing each entry's blob reference, and
    /// close the pipe. Completions already posted belong to the owning
    /// worker's sweep, not here.
    pub fn deinit(self: *Executor) void {
        std.debug.assert(!self.started);
        while (self.pop()) |job| self.releaseJob(job);
        if (self.pipe_rd >= 0) posix.close(self.pipe_rd);
        if (self.pipe_wr >= 0) posix.close(self.pipe_wr);
    }

    fn pop(self: *Executor) ?*Job {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.count == 0) return null;
        const job = self.ring[self.head];
        self.ring[self.head] = null;
        self.head = (self.head + 1) % MAX_JOBS;
        self.count -= 1;
        return job;
    }

    /// Push the job onto its worker's completion stack and wake that
    /// loop. Treiber push: release so the stack top the loop pops
    /// carries the committed `stored_count`. The publishing CAS hands
    /// the job to the worker, which may settle and free it on the same
    /// tick, so the wake handle is captured first and the CAS is
    /// the final access to job-owned memory.
    fn pushCompleted(self: *Executor, job: *Job) void {
        const wake = job.wake;
        var top = job.completed.load(.monotonic);
        while (true) {
            job.next = top;
            if (job.completed.cmpxchgWeak(top, job, .release, .monotonic)) |t| {
                top = t;
                continue;
            }
            break;
        }
        _ = self.completed_jobs.fetchAdd(1, .monotonic);
        if (self.test_after_publish) |hook| hook(self.test_after_publish_ctx);
        wake.selfWake() catch {
            _ = self.wake_failed.fetchAdd(1, .monotonic);
            log.err("SM drain executor: completion self-wake failed", .{});
        };
    }

    /// Drain the wake pipe (after EVFILT_READ on pipe_rd). Clears
    /// wake_pending after the byte drain and before the writer's empty
    /// check so no wake is lost to the flag race (same ordering the
    /// archive queue documents).
    fn drainPipe(self: *Executor) void {
        var buf: [64]u8 = undefined;
        while (true) {
            const n = posix.read(self.pipe_rd, &buf) catch break;
            if (n <= 0) break;
            if (n < buf.len) break;
        }
        _ = self.wake_pending.swap(false, .seq_cst);
    }

    /// Writer-thread main loop: kqueue-wait on the pipe, commit all
    /// queued jobs per wake, exit once stopping and empty.
    fn writerMain(self: *Executor) void {
        const kq = posix.kqueue() catch {
            // No wait primitive left: settle what is queued so no
            // submission is stranded, then exit.
            _ = self.pumpStore(MAX_JOBS);
            return;
        };
        defer posix.close(kq);

        const change = [1]posix.Kevent{.{
            .ident = @intCast(self.pipe_rd),
            .filter = std.c.EVFILT.READ,
            .flags = std.c.EV.ADD | std.c.EV.ENABLE,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        }};
        var events: [1]posix.Kevent = undefined;
        _ = posix.kevent(kq, &change, &events, null) catch |err| {
            // Without the pipe knote a plain kevent wait never returns
            // and stop() would hang in join: settle the queue and exit.
            log.err("SM drain executor: pipe registration failed: {s} - exiting writer thread", .{@errorName(err)});
            _ = self.pumpStore(MAX_JOBS);
            return;
        };

        while (true) {
            _ = self.pumpStore(MAX_JOBS);

            self.drainPipe();
            // Check flags after drainPipe: a stop or wake byte consumed
            // there is not re-deliverable, so its effect must be observed
            // before kevent arms. Sleep only on an empty ring: a job
            // pushed after this check is an empty-to-non-empty edge, so
            // its wake byte lands before the wait.
            if (self.stopping.load(.acquire) and self.pending() == 0) return;
            if (self.pending() != 0) continue;
            _ = posix.kevent(kq, &.{}, &events, null) catch |err| {
                log.err("SM drain executor kevent failed: {s} - exiting writer thread", .{@errorName(err)});
                return;
            };
        }
    }
};

// ============================================================================
// Tests
// ============================================================================

const MockStore = struct {
    calls: u32 = 0,
    /// Entries the last call carried and their ids in arrival order, so a test
    /// can prove one call per chunk with the chunk's order intact.
    seen_entries: usize = 0,
    seen_ids: [MAX_BATCH_ENTRIES][]const u8 = undefined,
    /// Leading entries reported as stored: a partial value replays a full quota
    /// and zero replays a failed commit, without a real store.
    take: usize = std.math.maxInt(usize),
    last_stanza: []u8 = &.{},

    fn store(ctx: *anyopaque, _: []const u8, entries: []const Entry) usize {
        const self: *MockStore = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        self.seen_entries = entries.len;
        for (entries, 0..) |entry, i| {
            if (i < self.seen_ids.len) self.seen_ids[i] = entry.stanza_id;
        }
        if (self.last_stanza.len > 0) std.heap.c_allocator.free(self.last_stanza);
        const n = @min(self.take, entries.len);
        self.last_stanza = std.heap.c_allocator.dupe(u8, entries[0].blob.bytes()) catch &.{};
        return n;
    }
};

/// Claims one entry more than the chunk holds; no real store can do that.
fn overStore(_: *anyopaque, _: []const u8, entries: []const Entry) usize {
    return entries.len + 1;
}

const Fixture = struct {
    payload: []const u8,
    id: []const u8,
};

/// Stanza literals with their ids, so an entry's slices can point at static
/// bytes the way the drain's point into blob bytes.
const fixtures = [_]Fixture{
    .{ .payload = "<message id='m1'><body>one</body></message>", .id = "m1" },
    .{ .payload = "<message id='m2'><body>two</body></message>", .id = "m2" },
    .{ .payload = "<message id='m3'><body>three</body></message>", .id = "m3" },
};

/// One blob per entry, so a test can follow each reference from submission to
/// release. `offset` picks which fixture each entry uses.
fn makeChunk(allocator: std.mem.Allocator, entries: []Entry, offset: usize) !void {
    for (entries, 0..) |*entry, i| {
        const fixture = fixtures[(offset + i) % fixtures.len];
        const blob = try Blob.createUncharged(allocator, fixture.payload);
        errdefer blob.releaseRetention();
        entry.* = .{
            .blob = blob,
            .from_jid = "bob@localhost/res",
            .stanza_id = fixture.id,
            .timestamp = @intCast(offset + i),
        };
    }
}

fn testLoop(allocator: std.mem.Allocator) !EventLoop {
    return EventLoop.init(allocator, 8);
}

fn submitOne(
    exec: *Executor,
    completed: *std.atomic.Value(?*Job),
    loop: *EventLoop,
    store: *MockStore,
    blob: *Blob,
) error{Full}!void {
    const entry = Entry{
        .blob = blob,
        .from_jid = "bob@localhost/res",
        .stanza_id = "m1",
        .timestamp = 1,
    };
    return exec.submitBatch(.{
        .completed = completed,
        .wake = loop,
        .store_ctx = store,
        .store_fn = MockStore.store,
        .recipient = "alice@localhost",
        .entries = &.{entry},
    });
}

test "Executor: one chunk is one store call and carries the stored count" {
    const allocator = std.testing.allocator;
    var exec: Executor = .{};
    defer exec.deinit();

    var loop = try testLoop(allocator);
    defer loop.deinit();
    var completed: std.atomic.Value(?*Job) = std.atomic.Value(?*Job).init(null);
    // A quota that takes two of three stanzas: the tail is settled as refused.
    var store: MockStore = .{ .take = 2 };

    var entries: [3]Entry = undefined;
    try makeChunk(allocator, &entries, 0);
    try exec.submitBatch(.{
        .completed = &completed,
        .wake = &loop,
        .store_ctx = &store,
        .store_fn = MockStore.store,
        .recipient = "alice@localhost",
        .entries = &entries,
    });

    // The commit did not run on the submitting thread, and the job adopted the
    // entries' references rather than taking a second set.
    try std.testing.expectEqual(@as(u32, 0), store.calls);
    try std.testing.expectEqual(@as(usize, 1), exec.pending());
    try std.testing.expectEqual(@as(usize, 3), exec.retainedEntries());
    for (entries) |entry| {
        try std.testing.expectEqual(@as(u32, 1), entry.blob.refs.load(.monotonic));
    }

    try std.testing.expectEqual(@as(usize, 1), exec.pumpStore(Executor.MAX_JOBS));
    try std.testing.expectEqual(@as(u32, 1), store.calls);
    try std.testing.expectEqual(@as(usize, 3), store.seen_entries);
    try std.testing.expectEqualStrings("m1", store.seen_ids[0]);
    try std.testing.expectEqualStrings("m2", store.seen_ids[1]);
    try std.testing.expectEqualStrings("m3", store.seen_ids[2]);
    try std.testing.expectEqualStrings(fixtures[0].payload, store.last_stanza);

    const job = completed.load(.monotonic).?;
    try std.testing.expectEqual(@as(usize, 2), job.stored_count);
    // Releasing the settled job drops one reference per entry, stored or not;
    // the testing allocator reports any entry left retained.
    exec.releaseJob(job);
    try std.testing.expectEqual(@as(usize, 0), exec.retainedEntries());
    std.heap.c_allocator.free(store.last_stanza);
}

test "Executor: a stored count beyond the chunk is clamped to it" {
    const allocator = std.testing.allocator;
    var exec: Executor = .{};
    defer exec.deinit();

    var loop = try testLoop(allocator);
    defer loop.deinit();
    var completed: std.atomic.Value(?*Job) = std.atomic.Value(?*Job).init(null);
    var store: MockStore = .{};
    var entries: [2]Entry = undefined;
    try makeChunk(allocator, &entries, 0);
    try exec.submitBatch(.{
        .completed = &completed,
        .wake = &loop,
        .store_ctx = &store,
        .store_fn = overStore,
        .recipient = "alice@localhost",
        .entries = &entries,
    });

    _ = exec.pumpStore(Executor.MAX_JOBS);
    const job = completed.load(.monotonic).?;
    try std.testing.expectEqual(@as(usize, 2), job.stored_count);
    exec.releaseJob(job);
    try std.testing.expectEqual(@as(usize, 0), exec.retainedEntries());
}

test "Executor: a full ring refuses instead of growing" {
    const allocator = std.testing.allocator;
    var exec: Executor = .{};
    defer exec.deinit();

    var loop = try testLoop(allocator);
    defer loop.deinit();
    var completed: std.atomic.Value(?*Job) = std.atomic.Value(?*Job).init(null);
    var store: MockStore = .{};

    // One entry per job: the ring is the bound that binds first at this shape.
    var blobs: [Executor.MAX_JOBS]*Blob = undefined;
    for (&blobs) |*b| {
        b.* = try Blob.createUncharged(allocator, "<m/>");
        try submitOne(&exec, &completed, &loop, &store, b.*);
    }
    const refused = try Blob.createUncharged(allocator, "<m/>");
    defer refused.releaseRetention();
    try std.testing.expectError(error.Full, submitOne(&exec, &completed, &loop, &store, refused));
    try std.testing.expectEqual(@as(usize, Executor.MAX_JOBS), exec.pending());
    try std.testing.expectEqual(@as(u64, 1), exec.queue_full.load(.monotonic));
    // A refusal adopts nothing: the caller still holds the only reference.
    try std.testing.expectEqual(@as(u32, 1), refused.refs.load(.monotonic));

    _ = exec.pumpStore(Executor.MAX_JOBS);
    try std.testing.expectEqual(@as(u32, Executor.MAX_JOBS), store.calls);
    while (completed.load(.monotonic)) |job| {
        completed.store(job.next, .monotonic);
        exec.releaseJob(job);
    }
    try std.testing.expectEqual(@as(usize, 0), exec.retainedEntries());
}

test "Executor: the retained-entry bound refuses a chunk the ring has room for" {
    const allocator = std.testing.allocator;
    var exec: Executor = .{};
    defer exec.deinit();

    var loop = try testLoop(allocator);
    defer loop.deinit();
    var completed: std.atomic.Value(?*Job) = std.atomic.Value(?*Job).init(null);
    var store: MockStore = .{};

    // Full chunks reach the entry bound long before the ring is tight.
    const chunk = MAX_BATCH_ENTRIES;
    const retained_max = MAX_RETAINED_ENTRIES;
    const full_chunks = retained_max / chunk;
    std.debug.assert(full_chunks < Executor.MAX_JOBS);
    var chunks: [full_chunks][chunk]Entry = undefined;
    for (&chunks, 0..) |*entry_chunk, c| try makeChunk(allocator, entry_chunk, c * chunk);
    for (&chunks) |*entry_chunk| {
        try exec.submitBatch(.{
            .completed = &completed,
            .wake = &loop,
            .store_ctx = &store,
            .store_fn = MockStore.store,
            .recipient = "alice@localhost",
            .entries = entry_chunk,
        });
    }
    try std.testing.expectEqual(@as(usize, full_chunks), exec.pending());
    try std.testing.expectEqual(@as(usize, retained_max), exec.retainedEntries());

    var one: [1]Entry = undefined;
    try makeChunk(allocator, &one, 0);
    defer one[0].blob.releaseRetention();
    try std.testing.expectError(error.Full, exec.submitBatch(.{
        .completed = &completed,
        .wake = &loop,
        .store_ctx = &store,
        .store_fn = MockStore.store,
        .recipient = "alice@localhost",
        .entries = &one,
    }));
    try std.testing.expectEqual(@as(u64, 1), exec.queue_full.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 1), one[0].blob.refs.load(.monotonic));
    try std.testing.expectEqual(@as(usize, retained_max), exec.retainedEntries());

    _ = exec.pumpStore(Executor.MAX_JOBS);
    while (completed.load(.monotonic)) |job| {
        completed.store(job.next, .monotonic);
        exec.releaseJob(job);
    }
    try std.testing.expectEqual(@as(usize, 0), exec.retainedEntries());
}

test "Executor: deinit releases a chunk the writer never ran" {
    const allocator = std.testing.allocator;
    var exec: Executor = .{};
    var loop = try testLoop(allocator);
    defer loop.deinit();
    var completed: std.atomic.Value(?*Job) = std.atomic.Value(?*Job).init(null);
    var store: MockStore = .{};

    var entries: [3]Entry = undefined;
    try makeChunk(allocator, &entries, 0);
    try exec.submitBatch(.{
        .completed = &completed,
        .wake = &loop,
        .store_ctx = &store,
        .store_fn = MockStore.store,
        .recipient = "alice@localhost",
        .entries = &entries,
    });
    try std.testing.expectEqual(@as(usize, 3), exec.retainedEntries());

    // Shutdown with a batch in flight and no writer thread: deinit drops the
    // reference of every entry, which the leak check would otherwise report.
    exec.deinit();
    try std.testing.expectEqual(@as(usize, 0), exec.retainedEntries());
    try std.testing.expectEqual(@as(usize, 0), exec.pending());
    try std.testing.expectEqual(@as(u32, 0), store.calls);
}

test "Executor: the writer thread commits chunks and stop drains the queue" {
    const allocator = std.testing.allocator;
    var exec: Executor = .{};
    defer exec.deinit();

    var loop = try testLoop(allocator);
    defer loop.deinit();
    var completed: std.atomic.Value(?*Job) = std.atomic.Value(?*Job).init(null);
    var store: MockStore = .{};

    const Publish = struct {
        event: std.Thread.ResetEvent = .{},
        fn afterPublish(ctx: ?*anyopaque) void {
            const publish: *@This() = @ptrCast(@alignCast(ctx.?));
            publish.event.set();
        }
    };
    var publish: Publish = .{};
    exec.test_after_publish = Publish.afterPublish;
    exec.test_after_publish_ctx = &publish;

    try exec.start();
    defer exec.stop();
    var entries: [2]Entry = undefined;
    try makeChunk(allocator, &entries, 0);
    const req = BatchSubmit{
        .completed = &completed,
        .wake = &loop,
        .store_ctx = &store,
        .store_fn = MockStore.store,
        .recipient = "alice@localhost",
        .entries = &entries,
    };
    try exec.submitBatch(req);

    // The publish hook is the completion barrier: a loaded host may not
    // schedule the writer inside any fixed spin count.
    try publish.event.timedWait(5 * std.time.ns_per_s);
    const job = completed.swap(null, .acq_rel).?;
    try std.testing.expectEqual(@as(usize, 2), job.stored_count);
    // Two stanzas reached the store as one call, in chunk order.
    try std.testing.expectEqual(@as(u32, 1), store.calls);
    try std.testing.expectEqual(@as(usize, 2), store.seen_entries);
    exec.releaseJob(job);
    // The mock frees the previous capture on its next call; freeing it
    // here would leave a stale slice for that free to hit a second time.

    // stop() joins the writer after it drains whatever is queued. Reusing the
    // caller's array is safe because the job copied the entries.
    try makeChunk(allocator, &entries, 1);
    try exec.submitBatch(req);
    exec.stop();
    try std.testing.expectEqual(@as(u32, 2), store.calls);
    const job2 = completed.swap(null, .acq_rel).?;
    exec.releaseJob(job2);
    std.heap.c_allocator.free(store.last_stanza);
}

test "Executor: a completion may settle before the writer reaches the wake" {
    // A worker that pops its completion stack on the same tick can
    // settle and free the job before the executor thread runs the
    // self-wake. The wake handle is captured before the publish CAS, so
    // the stale read the gate makes possible cannot happen: a writer
    // that still read job.wake would self-wake the dead loop and count
    // a failure.
    const allocator = std.testing.allocator;
    var exec: Executor = .{};
    defer exec.deinit();

    var loop = try testLoop(allocator);
    defer loop.deinit();
    // Stand-in for a post-publish job.wake read: an EventLoop whose
    // kqueue is invalid, so self-waking it fails deterministically and
    // increments wake_failed.
    var dead: EventLoop = undefined;
    dead.kq = -1;

    var completed: std.atomic.Value(?*Job) = std.atomic.Value(?*Job).init(null);
    var store: MockStore = .{};

    const Gate = struct {
        published: std.Thread.ResetEvent = .{},
        release_writer: std.Thread.ResetEvent = .{},
        fn afterPublish(ctx: ?*anyopaque) void {
            const gate: *@This() = @ptrCast(@alignCast(ctx.?));
            gate.published.set();
            gate.release_writer.wait();
        }
    };
    var gate: Gate = .{};
    exec.test_after_publish = Gate.afterPublish;
    exec.test_after_publish_ctx = &gate;

    try exec.start();
    defer exec.stop();
    defer gate.release_writer.set();
    var entries: [2]Entry = undefined;
    try makeChunk(allocator, &entries, 0);
    try exec.submitBatch(.{
        .completed = &completed,
        .wake = &loop,
        .store_ctx = &store,
        .store_fn = MockStore.store,
        .recipient = "alice@localhost",
        .entries = &entries,
    });
    try std.testing.expectEqual(@as(usize, 2), exec.retainedEntries());

    // Wait for the publish CAS, then settle the way the drain tick
    // would: consume the outcome and poison the stale wake handle while
    // the writer still owes the wake.
    try gate.published.timedWait(5 * std.time.ns_per_s);
    const settled = completed.swap(null, .acq_rel).?;
    try std.testing.expectEqual(@as(usize, 2), settled.stored_count);
    settled.wake = &dead;
    gate.release_writer.set();

    // stop() joins the writer after it pushes through the gate; the job
    // is only freed afterwards so a stale read would observe the dead
    // loop deterministically.
    exec.stop();
    exec.releaseJob(settled);
    try std.testing.expectEqual(@as(usize, 0), exec.retainedEntries());
    try std.testing.expectEqual(@as(u32, 1), store.calls);
    try std.testing.expectEqual(@as(u64, 0), exec.wake_failed.load(.monotonic));
    std.heap.c_allocator.free(store.last_stanza);
}
