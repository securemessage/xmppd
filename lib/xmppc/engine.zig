//! # xmppc Engine — ONE kqueue loop driving N client sessions
//!
//! Owns the kqueue, the session slot map, the cross-thread wake pipe, and the
//! connect/registration helpers. Session lifecycle and protocol handling
//! live in session.zig; protocol parsing in parser.zig; the stream FSM in
//! stream.zig; I/O in transport.zig.
//!
//! ## Slot map (T-80EFEC29)
//! Sessions live in stable slots behind generational `Handle`s — the public
//! session id and the kqueue `udata`. A freed slot bumps its generation, so
//! a stale event or a stale handle is dropped by a cheap check; removal
//! never moves a live session, never invalidates a `*Session` handed to a
//! callback, and never touches kqueue.
//!
//! ## Thread ownership
//! The kqueue loop owns every Session: callbacks (setEventHandler) run on
//! the engine thread and may touch session state directly (e.g. sendStanza
//! via sessionAt). Foreign threads interact ONLY through the engine's
//! thread-safe entry points — startSession (slots the session, the loop
//! launches it), postStanza and stopSession — never through *Session
//! itself.
//!
//! ## Changelist (T-65F61479)
//! kqueue registrations are STAGED into a buffer and applied by the ONE
//! `kevent()` wait per loop iteration (project kqueue rule: never a kevent
//! call without an eventlist). The wake pipe is created with the Engine and
//! its first READ registration is staged before the loop starts.

const std = @import("std");
const ssl = @import("ssl");
const sasl = @import("sasl");
const tls = @import("tls");

const Session = @import("session.zig").Session;
const SessionConfig = @import("session.zig").SessionConfig;
const Event = @import("session.zig").Event;
const Transport = @import("transport.zig").Transport;
const dns_async = @import("dns_async");
const Resolver = dns_async.Resolver;
const Resolution = dns_async.Resolution;
const DnsStatus = dns_async.Status;
const wire = @import("wire");

const log = std.log.scoped(.xmppc);

const Kevent = std.posix.Kevent;
const posix = std.posix;

fn kev(ident: usize, filter: i16, flags: u16, udata: usize) Kevent {
    return .{ .ident = ident, .filter = filter, .flags = flags, .fflags = 0, .data = 0, .udata = udata };
}

/// Load the system PKIX trust store onto a shared context. Never fatal: a
/// host without CA certificates loses TLSA usages 0/1 and the PKIX
/// fallback, while usages 2 and 3 verify exactly as before.
fn loadSystemTrustWarn(ctx: *ssl.SslContext, what: []const u8, probe_dir: []const u8) void {
    ctx.loadSystemTrust(probe_dir) catch |err| {
        log.warn("no CA trust store for the {s} context ({}): TLSA usages 0/1 and the PKIX fallback will fail; usages 2/3 are unaffected", .{ what, err });
    };
}

/// A generationally-tagged session slot. Stale handles fail `Engine.get`
/// and late kqueue events fail the same check — the slot was reused.
pub const Handle = packed struct {
    index: u32,
    generation: u32,

    pub fn encode(h: Handle) usize {
        return @intCast(@as(u64, @bitCast(h)));
    }
    pub fn decode(v: usize) Handle {
        return @bitCast(@as(u64, v));
    }
};

/// One kqueue registration change, staged until the waiting kevent() call.
const Change = Kevent;
// ======================================================================
// Engine
// ======================================================================

pub const Engine = struct {
    const WAKE_UDATA: usize = std.math.maxInt(usize);
    const DNS_UDATA: usize = std.math.maxInt(usize) - 1;
    /// Consumer-timer udata range base: token N rides as TIMER_UDATA - N.
    /// The range sits below the reserved sentinels and far above any Handle
    /// encode, so loopOnce routes it to onTimerEvent before Handle decode.
    const TIMER_UDATA: usize = std.math.maxInt(usize) - 3;
    const TIMER_MAX = 65536;

    /// One queued command for a session. `start` launches a session slotted
    /// by a foreign-thread startSession; `stanza` is application payload
    /// bytes; `stop` carries the failure reason.
    pub const Command = union(enum) {
        start,
        stanza: []u8,
        stop: []u8,
    };

    /// One-shot timer callback; runs on the engine thread like session
    /// events (it may startSession/postStanza/stopSession inline).
    pub const TimerFn = *const fn (ctx: ?*anyopaque, engine: *Engine) void;
    const Timer = struct { cb: TimerFn, ctx: ?*anyopaque };

    const CmdPool = enum { data, control };

    const QueuedCmd = struct {
        next: ?*QueuedCmd = null,
        pool: CmdPool,
        handle: Handle,
        cmd: Command,
    };

    /// Drop bound for the command mailbox; a flooded consumer gets drops,
    /// not unbounded memory. Data nodes are capped at the data queue depth.
    /// Control nodes have their own reserved cap: one start plus one stop per
    /// slot generation, so a full data queue cannot consume teardown storage.
    const CMD_QUEUE_MAX = 4096;
    const CMD_NODE_CHUNK = 64;
    const CMD_DATA_NODE_MAX = CMD_QUEUE_MAX;
    const CMD_CONTROL_NODE_MAX = 2 * SLOT_COUNT;
    const CMD_CONTROL_STOP_POSTED: u64 = 1;
    const CmdNodeChunk = struct {
        next: ?*CmdNodeChunk,
        nodes: [CMD_NODE_CHUNK]QueuedCmd,
    };

    const Slot = struct {
        session: Session,
        generation: u32,
        live: bool,
        /// Coalescing marker for the newest committed stop generation. It is
        /// never the command target: every queued stop carries its own handle.
        control_state: std.atomic.Value(u64) = .init(0),
    };

    const SCRAM_CACHE_MAX = 128;

    /// Driver-facing cumulative counters (T32 load-driver). Written ONLY on
    /// the engine thread; atomic so a consumer thread may statsSnapshot()
    /// mid-run without a lock.
    pub const Stats = struct {
        /// TCP connect()s that completed with SO_ERROR == 0.
        connects_completed: std.atomic.Value(u64) = .init(0),
        /// Sessions that reached .established (bind + SM done, or resumed).
        sessions_established: std.atomic.Value(u64) = .init(0),
        /// Transport bytes read/written (application path; the TLS
        /// handshake's own wire bytes are not included).
        bytes_rx: std.atomic.Value(u64) = .init(0),
        bytes_tx: std.atomic.Value(u64) = .init(0),
        /// Longest single loopOnce processing time in µs — everything the
        /// iteration does (drains + event dispatch) excluding the kevent
        /// wait itself. The event-loop stall metric.
        max_iter_us: std.atomic.Value(u64) = .init(0),
        /// ns epoch of the first/last completed connect / establishment
        /// (0 = none yet) for driver-side rate computation.
        first_connect_ns: std.atomic.Value(u64) = .init(0),
        last_connect_ns: std.atomic.Value(u64) = .init(0),
        first_established_ns: std.atomic.Value(u64) = .init(0),
        last_established_ns: std.atomic.Value(u64) = .init(0),
        /// Session.fail() calls and reapDead() destroys (teardown forensics,
        /// T237/T244). A stop command for a session the slot map no longer
        /// owns is counted separately — that is a lost teardown signal.
        sessions_failed: std.atomic.Value(u64) = .init(0),
        sessions_reaped: std.atomic.Value(u64) = .init(0),
        stops_dropped: std.atomic.Value(u64) = .init(0),
        /// Mailbox/wake-pipe forensics: commands appended by ANY thread,
        /// commands actually dispatched, wake bytes written, and pipe bytes
        /// drained (teardown-hang instrumentation, T237).
        cmds_posted: std.atomic.Value(u64) = .init(0),
        cmds_drained: std.atomic.Value(u64) = .init(0),
        wakes_written: std.atomic.Value(u64) = .init(0),
        wakes_read: std.atomic.Value(u64) = .init(0),
    };

    /// Plain (non-atomic) copy returned by statsSnapshot().
    pub const StatsFlat = struct {
        connects_completed: u64 = 0,
        sessions_established: u64 = 0,
        bytes_rx: u64 = 0,
        bytes_tx: u64 = 0,
        max_iter_us: u64 = 0,
        first_connect_ns: u64 = 0,
        last_connect_ns: u64 = 0,
        first_established_ns: u64 = 0,
        last_established_ns: u64 = 0,
        sessions_failed: u64 = 0,
        sessions_reaped: u64 = 0,
        stops_dropped: u64 = 0,
        cmds_posted: u64 = 0,
        cmds_drained: u64 = 0,
        wakes_written: u64 = 0,
        wakes_read: u64 = 0,
        wake_pending: bool = false,
    };

    pub fn statsSnapshot(self: *Engine) StatsFlat {
        return .{
            .connects_completed = self.stats.connects_completed.load(.monotonic),
            .sessions_established = self.stats.sessions_established.load(.monotonic),
            .bytes_rx = self.stats.bytes_rx.load(.monotonic),
            .bytes_tx = self.stats.bytes_tx.load(.monotonic),
            .max_iter_us = self.stats.max_iter_us.load(.monotonic),
            .first_connect_ns = self.stats.first_connect_ns.load(.monotonic),
            .last_connect_ns = self.stats.last_connect_ns.load(.monotonic),
            .first_established_ns = self.stats.first_established_ns.load(.monotonic),
            .last_established_ns = self.stats.last_established_ns.load(.monotonic),
            .sessions_failed = self.stats.sessions_failed.load(.monotonic),
            .sessions_reaped = self.stats.sessions_reaped.load(.monotonic),
            .stops_dropped = self.stats.stops_dropped.load(.monotonic),
            .cmds_posted = self.stats.cmds_posted.load(.monotonic),
            .cmds_drained = self.stats.cmds_drained.load(.monotonic),
            .wakes_written = self.stats.wakes_written.load(.monotonic),
            .wakes_read = self.stats.wakes_read.load(.monotonic),
            .wake_pending = self.wake_pending.load(.acquire),
        };
    }

    pub fn statsReset(self: *Engine) void {
        self.stats.connects_completed.store(0, .monotonic);
        self.stats.sessions_established.store(0, .monotonic);
        self.stats.bytes_rx.store(0, .monotonic);
        self.stats.bytes_tx.store(0, .monotonic);
        self.stats.max_iter_us.store(0, .monotonic);
        self.stats.first_connect_ns.store(0, .monotonic);
        self.stats.last_connect_ns.store(0, .monotonic);
        self.stats.first_established_ns.store(0, .monotonic);
        self.stats.last_established_ns.store(0, .monotonic);
        self.stats.sessions_failed.store(0, .monotonic);
        self.stats.sessions_reaped.store(0, .monotonic);
        self.stats.stops_dropped.store(0, .monotonic);
        self.stats.cmds_posted.store(0, .monotonic);
        self.stats.cmds_drained.store(0, .monotonic);
        self.stats.wakes_written.store(0, .monotonic);
        self.stats.wakes_read.store(0, .monotonic);
    }

    /// Publish from the engine thread after resolver activity, or from a
    /// quiesced test. The packet path itself only touches plain counters.
    fn publishResolverCounters(self: *Engine) void {
        if (self.resolver) |*resolver| self.resolver_public.store(resolver.counters());
    }

    pub fn resolverCounterDump(self: *const Engine) dns_async.CounterDump {
        return self.resolver_public.counterDump("xmppc");
    }

    /// Safe from consumer threads: reads the last engine publication.
    pub noinline fn dumpResolverCounters(self: *const Engine) void {
        log.info("{f}", .{self.resolverCounterDump()});
    }

    pub fn noteFail(self: *Engine) void {
        _ = self.stats.sessions_failed.fetchAdd(1, .monotonic);
    }
    pub fn noteReap(self: *Engine) void {
        _ = self.stats.sessions_reaped.fetchAdd(1, .monotonic);
    }
    fn noteStopDropped(self: *Engine) void {
        _ = self.stats.stops_dropped.fetchAdd(1, .monotonic);
    }

    fn nowNs() u64 {
        return @intCast(@max(0, std.time.nanoTimestamp()));
    }

    // --- engine-thread hooks (Sessions call these) ---

    pub fn noteConnect(self: *Engine) void {
        const now = nowNs();
        _ = self.stats.connects_completed.fetchAdd(1, .monotonic);
        if (self.stats.first_connect_ns.load(.monotonic) == 0)
            self.stats.first_connect_ns.store(now, .monotonic);
        self.stats.last_connect_ns.store(now, .monotonic);
    }

    pub fn noteEstablished(self: *Engine) void {
        const now = nowNs();
        _ = self.stats.sessions_established.fetchAdd(1, .monotonic);
        if (self.stats.first_established_ns.load(.monotonic) == 0)
            self.stats.first_established_ns.store(now, .monotonic);
        self.stats.last_established_ns.store(now, .monotonic);
    }

    pub fn noteRx(self: *Engine, n: usize) void {
        _ = self.stats.bytes_rx.fetchAdd(@intCast(n), .monotonic);
    }

    pub fn noteTx(self: *Engine, n: usize) void {
        _ = self.stats.bytes_tx.fetchAdd(@intCast(n), .monotonic);
    }

    fn noteIterUs(self: *Engine, us: u64) void {
        // Single writer (engine thread): read-modify-write is race-free here.
        if (us > self.stats.max_iter_us.load(.monotonic))
            self.stats.max_iter_us.store(us, .monotonic);
    }

    const DeriveJob = struct {
        handle: Handle,
        /// Owned copies: the session (and its caller-owned strings) may die
        /// while the worker runs. Allocated AND freed on the engine thread —
        /// the worker never touches the allocator.
        password: []u8,
        salt: []u8,
        iterations: u32,
        /// SCRAM hash family (SHA-256 or SHA-1); the worker derives with it
        /// and the completion carries it back so the session can verify.
        hash: sasl.scram.Hash,
    };
    const DeriveJobNode = struct {
        next: ?*DeriveJobNode = null,
        job: DeriveJob,
    };
    const DeriveDone = struct { job: DeriveJob, salted: sasl.scram.SaltedPassword, node: *DeriveJobNode };
    /// Fixed-capacity completion ring: the worker never touches the
    /// allocator. The engine allocator itself must still be thread-safe
    /// because foreign-thread entry points allocate through it. Job nodes
    /// are reclaimed by the engine thread when their completion drains.
    const DONE_CAP = 64;
    /// Hard bound for queued + active + completed-but-undrained derivations.
    /// Refusing admission at this point is visible to the submitting session;
    /// the worker and completion ring never allocate to absorb overload.
    const CRYPTO_OUTSTANDING_MAX = DONE_CAP * 4;

    // --- generational session slots (T-80EFEC29), foreign-thread safe (T237) ---
    // Slots live in fixed CHUNK-entry chunks: a published chunk pointer never
    // changes until deinit, so an engine-thread reader (sessionAt, event
    // dispatch) never chases a realloc while a foreign-thread startSession
    // reserves a slot. Only allocSlot/freeSlot mutate the free list and the
    // watermark, under slots_lock.
    pub const CHUNK = 1024;
    /// 64 chunks = 65536 sessions — at/above the process fd limit anyway.
    pub const MAX_CHUNKS = 64;
    const SLOT_COUNT = CHUNK * MAX_CHUNKS;
    const FREE_WORDS = SLOT_COUNT / 64;
    const Chunk = [CHUNK]Slot;

    chunks: [MAX_CHUNKS]std.atomic.Value(?*Chunk) = @splat(.init(null)),
    /// Next never-issued slot index. Read lock-free for the early-out in
    /// sessionAt; written only under slots_lock.
    hi: std.atomic.Value(usize) = .init(0),
    slots_lock: std.Thread.Mutex = .{},
    /// Fixed bitmap of recycled slots. This replaces a heap-backed free
    /// list: slot teardown must never allocate while holding slots_lock.
    free_bits: [FREE_WORDS]u64 = @splat(0),
    free_count: usize = 0,
    live_count: std.atomic.Value(usize) = .init(0),

    kq: posix.fd_t,
    allocator: std.mem.Allocator,
    /// XMPPC_EVTRACE snapshot taken at init — getenv() walks the whole
    /// environment, far too expensive per event/flush on the engine thread.
    trace: bool,
    /// Async DNS engine (lazy-open on first resolve).
    resolver: ?Resolver = null,
    /// Set once the resolver's kqueue fd is registered on this loop.
    resolver_watch_armed: bool = false,
    /// Latest engine-thread snapshot, published after each resolver call or
    /// event batch so consumer threads can dump it without racing the owner.
    resolver_public: dns_async.AtomicCounters = .{},

    tls_ctx: ?ssl.SslContext = null,
    /// PKIX-verifying client context, built and trust-loaded in init so the
    /// loop never loads the store: system CA store, per-connection hostname
    /// check. Fallback when DANE brought no TLSA records (T202).
    tls_ctx_ca: ?ssl.SslContext = null,
    /// DANE-verifying client context, built and trust-loaded in init:
    /// SSL_VERIFY_PEER. The store authenticates only TLSA usages 0 and 1;
    /// usages 2 and 3 anchor on TLSA-matched certificates only.
    tls_ctx_dane: ?ssl.SslContext = null,
    /// Server-authentication policy seeded into each new session
    /// (dane_first default; lab rigs set .none — see xmppc.zig).
    default_tls_policy: tls.VerifyMode = .dane_first,
    thread: ?std.Thread = null,

    /// The single event sink for all sessions (T-25A16875 c): established,
    /// closed, stanza. Always delivered on the engine thread.
    on_event: ?@import("session.zig").EventHandler = null,
    on_event_ctx: ?*anyopaque = null,

    /// One-shot consumer timers: reconnect backoff and other delayed
    /// actions. The kqueue timer (EV_ONESHOT) is the single source of a
    /// firing; the map entry is consumed when it dispatches. The loop keeps
    /// running while timers are pending even with no live sessions.
    /// `timers` and `next_timer` are guarded by `timers_lock` (schedule and
    /// cancelTimer may run on any thread); callbacks run outside the lock.
    timers: std.AutoHashMapUnmanaged(usize, Timer) = .empty,
    next_timer: usize = 0,
    timers_lock: std.Thread.Mutex = .{},

    /// Cross-thread command mailbox (postStanza / stopSession): the ONLY
    /// way foreign threads touch a session. Nodes are reserved under cmd_lock,
    /// allocated outside it, and recycled through per-pool free lists, so the
    /// locked sections are pointer surgery only. One intrusive FIFO preserves
    /// the post order; the engine detaches it before draining.
    cmd_head: ?*QueuedCmd = null,
    cmd_tail: ?*QueuedCmd = null,
    cmd_len: usize = 0,
    cmd_data_len: usize = 0,
    cmd_data_free_nodes: ?*QueuedCmd = null,
    cmd_control_free_nodes: ?*QueuedCmd = null,
    cmd_data_nodes_total: usize = 0,
    cmd_control_nodes_total: usize = 0,
    cmd_node_chunks: ?*CmdNodeChunk = null,
    cmd_lock: std.Thread.Mutex = .{},
    // Self-pipe for cross-thread wake-up (N-worker shutdown / stopSession
    // from a foreign thread). EVFILT_SIGNAL is unreliable across threads;
    // a real kqueue event on the pipe read-end is not.
    //
    // Wake discipline (T236/T237): BOTH ends are O_NONBLOCK and writers post
    // one byte UNCONDITIONALLY (the canonical self-pipe pattern). A full
    // pipe turns a write into EAGAIN — which is safe by construction: full
    // implies nonempty, which arms the level-triggered READ and wakes the
    // loop, whose drain empties it. The T236 coalescing FLAG was removed:
    // clearing it before the drain let a swap(true) win and write a byte
    // that was then drained while the flag stayed set, suppressing every
    // later wake (live-locked teardown, observed 2026-10-03).
    /// Created once in init and never republished; foreign writers only
    /// write one byte, so there is no lazy-create race or torn fd pair.
    wake_pipe: [2]posix.fd_t = .{ -1, -1 },
    /// Kept only as observability (read by statsSnapshot().wake_pending):
    /// true while the loop has not yet drained the pipe this iteration.
    wake_pending: std.atomic.Value(bool) = .init(false),
    /// Kernel tid of the thread executing the loop (0 = not running). The
    /// engine thread must never write to the wake pipe: its staged changes
    /// fold into the kevent() it is about to call, and a blocking pipe
    /// write would self-deadlock. FreeBSD tids start at 100000, so 0 never
    /// aliases a live thread.
    loop_tid: std.atomic.Value(std.Thread.Id) = .init(0),

    /// Staged kqueue registration changes, folded into the next waiting
    /// kevent() call. Mutex-guarded: attachFromThreadFd callers may stage
    /// from foreign threads.
    changes: std.ArrayList(Change) = .empty,
    changes_lock: std.Thread.Mutex = .{},

    // --- SCRAM SaltedPassword cache + off-loop derivation (T-7AD30E73) ---
    // Hi() (4096..1M PBKDF2 iterations) must not run on the kqueue thread:
    // it stalls every session of the Engine during each login. Cache lookups
    // and inserts happen ONLY on the engine thread (no lock); the worker
    // touches just the two queues. SaltedPassword is password-equivalent
    // material: kept in memory only, zeroed on eviction/deinit.

    /// Worker derivations run (cache misses). Tests and the load driver
    /// assert N sessions of one account derive once.
    scram_derives: usize = 0,
    /// Cache hits served without touching the worker.
    scram_cache_hits: usize = 0,

    scram_cache: std.StringHashMapUnmanaged(sasl.scram.SaltedPassword) = .empty,

    crypto_mutex: std.Thread.Mutex = .{},
    /// Signaled on: job queued, done-ring room freed, stop requested.
    crypto_cond: std.Thread.Condition = .{},
    /// Intrusive FIFO. Nodes are allocated before taking crypto_mutex, so
    /// the critical section is pointer surgery only; the engine thread
    /// reclaims each node after its completion leaves the fixed ring.
    crypto_jobs_head: ?*DeriveJobNode = null,
    crypto_jobs_tail: ?*DeriveJobNode = null,
    crypto_done: [DONE_CAP]?DeriveDone = @splat(null),
    crypto_done_head: usize = 0, // worker writes
    crypto_done_tail: usize = 0, // engine reads
    crypto_done_len: usize = 0,
    /// Jobs admitted but not yet drained by the engine thread: queued,
    /// active on the worker, or waiting in the done ring. Guarded by
    /// crypto_mutex and decremented only by drainCryptoDone.
    crypto_outstanding: usize = 0,
    crypto_thread: ?std.Thread = null,
    crypto_stop: bool = false,

    sm_queues: std.StringHashMapUnmanaged(SmQueue) = .empty,

    /// Driver-facing cumulative counters (T32). Written only on the engine
    /// thread through the note*() helpers; read via statsSnapshot().
    stats: Stats = .{},

    /// Set by Session.fail() (engine thread). Sessions failed during the
    /// drain phase must be reaped BEFORE this iteration's kevent(): once
    /// every session is dead nothing remains armed on the kqueue, so the
    /// wait would never return to reach the runLoop's reap.
    reap_pending: bool = false,

    /// Bumped on every run() and once by deinit(): a thread reading a stale
    /// generation must exit. deinit() bumps it so a loop parked in kevent()
    /// with live sessions unwinds on the wake instead of re-parking: a wake
    /// alone would merely re-run the generation check (T252).
    run_gen: std.atomic.Value(u32) = .init(0),

    // --- XEP-0198 outbound unacked queues (T-9BC4D065) ---
    // Keyed by SM id; a queue outlives the Session that produced it because
    // resume spins up a NEW Session (SessionConfig.sm_resume_id) that must
    // find the old queue to drop acked entries and replay the rest.
    // Engine-thread only: every entry point is the read loop, sendStanza,
    // or the established action.

    pub const SmEntry = struct {
        /// Owned copy of the raw stanza bytes.
        bytes: []u8,
        /// Wire sequence of the most recent send (1-based to match 'h').
        seq: u32,
    };
    pub const SmQueue = struct {
        entries: std.ArrayList(SmEntry) = .empty,
        next_seq: u32 = 1,
    };
    /// Backpressure bound: a server that never acks stops the send path
    // with error.SmBacklog instead of growing memory without limit.
    pub const SM_UNACKED_MAX = 512;

    /// Wrap-aware a <= b in XEP-0198 sequence space (u32, wraps at 2^32).
    fn smSeqLte(a: u32, b: u32) bool {
        return (b -% a) < (@as(u32, 1) << 31);
    }

    /// Fresh `<enabled id=...>`: start (or reset) the queue for `sm_id`.
    pub fn smRegisterFresh(self: *Engine, sm_id: []const u8) !void {
        if (self.sm_queues.getPtr(sm_id)) |q| {
            self.smQueueClear(q);
            q.next_seq = 1;
            return;
        }
        _ = try self.smQueueCreate(sm_id);
    }

    fn smQueueCreate(self: *Engine, sm_id: []const u8) !*SmQueue {
        const key = try self.allocator.dupe(u8, sm_id);
        errdefer self.allocator.free(key);
        try self.sm_queues.put(self.allocator, key, .{});
        return self.sm_queues.getPtr(key).?;
    }

    fn smQueueClear(self: *Engine, q: *SmQueue) void {
        for (q.entries.items) |e| self.allocator.free(e.bytes);
        q.entries.clearRetainingCapacity();
    }

    /// Track one outbound stanza while SM is active. Returns the unacked
    /// depth (the Session uses it to pace `<r/>` ack requests).
    pub fn smTrackSend(self: *Engine, sm_id: []const u8, stanza: []const u8) !usize {
        const bytes = try self.allocator.dupe(u8, stanza);
        errdefer self.allocator.free(bytes);
        return self.smTrackSendOwned(sm_id, bytes);
    }

    /// Track an owned outbound stanza allocation while SM is active. On
    /// success the SM queue owns `stanza`; on error ownership stays with the
    /// caller. Returns the unacked depth.
    pub fn smTrackSendOwned(self: *Engine, sm_id: []const u8, stanza: []u8) !usize {
        const q = self.sm_queues.getPtr(sm_id) orelse try self.smQueueCreate(sm_id);
        if (q.entries.items.len >= SM_UNACKED_MAX) return error.SmBacklog;
        try q.entries.append(self.allocator, .{ .bytes = stanza, .seq = q.next_seq });
        q.next_seq +%= 1;
        return q.entries.items.len;
    }

    /// Server `<a h=.../>`: drop everything up to and including seq h.
    pub fn smAck(self: *Engine, sm_id: []const u8, h: u32) void {
        const q = self.sm_queues.getPtr(sm_id) orelse return;
        var n: usize = 0;
        while (n < q.entries.items.len and smSeqLte(q.entries.items[n].seq, h)) : (n += 1)
            self.allocator.free(q.entries.items[n].bytes);
        if (n > 0) std.mem.copyForwards(SmEntry, q.entries.items[0 .. q.entries.items.len - n], q.entries.items[n..]);
        q.entries.shrinkRetainingCapacity(q.entries.items.len - n);
    }

    /// Drop the queue for `sm_id` (resume `<failed/>`, consumer giving up on
    /// resume). Returns how many unacked stanzas were discarded.
    pub fn smDrop(self: *Engine, sm_id: []const u8) u32 {
        const kv = self.sm_queues.fetchRemove(sm_id) orelse return 0;
        const count: u32 = @intCast(kv.value.entries.items.len);
        var q = kv.value;
        self.smQueueClear(&q);
        q.entries.deinit(self.allocator);
        self.allocator.free(kv.key);
        return count;
    }

    /// Replay on `<resumed h=.../>`: drop acked entries, hand the queue back
    /// for the Session to re-queue remaining bytes in order (each gets a
    /// fresh wire sequence). Null when there is nothing to replay.
    pub fn smReplayQueue(self: *Engine, sm_id: []const u8, h: u32) ?*SmQueue {
        self.smAck(sm_id, h);
        const q = self.sm_queues.getPtr(sm_id) orelse return null;
        if (q.entries.items.len == 0) return null;
        return q;
    }

    /// Engine for tests: the trust probe's scratch is the cache area,
    /// never a system temp. Shared by the xmppc test suites. The cache
    /// root exists in every zig-driven test run, so nothing creates it.
    pub fn initTest(a: std.mem.Allocator) !Engine {
        return init(a, ".zig-cache");
    }

    /// probe_dir is a private writable scratch directory for the trust
    /// store's chain-semantics probe during setup, supplied by the
    /// embedding application.
    pub fn init(allocator: std.mem.Allocator, probe_dir: []const u8) !Engine {
        const kq = posix.kqueue() catch return error.KqueueInit;
        errdefer posix.close(kq);
        const wake_pipe = posix.pipe2(.{ .NONBLOCK = true, .CLOEXEC = true }) catch return error.WakePipeInit;
        errdefer posix.close(wake_pipe[0]);
        errdefer posix.close(wake_pipe[1]);
        var self = Engine{
            .kq = kq,
            .allocator = allocator,
            .trace = std.posix.getenv("XMPPC_EVTRACE") != null,
            .wake_pipe = wake_pipe,
        };
        // Stage the wake registration before any thread can run the loop.
        // Foreign wakers then only write the pipe; no foreign thread calls
        // kevent for registration or republishes the fd pair.
        {
            self.changes_lock.lock();
            defer self.changes_lock.unlock();
            try self.changes.append(allocator, kev(@intCast(wake_pipe[0]), std.c.EVFILT.READ, std.c.EV.ADD | std.c.EV.ENABLE, WAKE_UDATA));
        }
        // The resolver reads resolv.conf at construction: create it
        // here, off the event loop, so a first session's launchSession
        // never does file I/O inline.
        self.resolver = Resolver.init(allocator);
        // The verified client contexts load the system trust store, which
        // walks the CA certificate directory: build and load them here,
        // off the event loop, so a first session's begin_tls never stalls
        // every session on the engine (same rule as the resolver above;
        // usages 2 and 3 never consult the store but share the loop). A
        // creation failure leaves the context null, and verified sessions
        // fail per-session exactly as a TLS misconfiguration does.
        self.tls_ctx_ca = ssl.SslContext.initClientVerified() catch null;
        if (self.tls_ctx_ca) |*ctx| loadSystemTrustWarn(ctx, "PKIX client", probe_dir);
        self.tls_ctx_dane = ssl.SslContext.initClientDane() catch null;
        if (self.tls_ctx_dane) |*ctx| loadSystemTrustWarn(ctx, "DANE client", probe_dir);
        return self;
    }

    pub fn deinit(self: *Engine) void {
        if (self.thread) |*t| {
            // T252: the loop thread may be parked in kevent() with live
            // sessions. Bump run_gen first so the wake does not re-park on
            // the generation check, then wake and join.
            _ = self.run_gen.fetchAdd(1, .acq_rel);
            self.requestWake();
            t.join();
            self.thread = null;
        }
        self.stopAll();
        if (self.resolver) |*r| {
            self.publishResolverCounters();
            r.deinit();
        }
        // Stop the crypto worker, then reclaim its buffers (all on this
        // thread: the worker is joined before any free happens).
        self.crypto_mutex.lock();
        self.crypto_stop = true;
        self.crypto_cond.signal();
        self.crypto_mutex.unlock();
        if (self.crypto_thread) |t| {
            t.join();
            self.crypto_thread = null;
        }
        var pending_job = self.crypto_jobs_head;
        while (pending_job) |node| {
            const next = node.next;
            self.allocator.free(node.job.password);
            self.allocator.free(node.job.salt);
            self.allocator.destroy(node);
            pending_job = next;
        }
        for (&self.crypto_done) |*slot| {
            if (slot.*) |d| {
                self.allocator.free(d.job.password);
                self.allocator.free(d.job.salt);
                self.allocator.destroy(d.node);
                slot.* = null;
            }
        }
        self.scramCacheClear();
        self.scram_cache.deinit(self.allocator);
        var sm_it = self.sm_queues.iterator();
        while (sm_it.next()) |kv| {
            self.smQueueClear(kv.value_ptr);
            kv.value_ptr.entries.deinit(self.allocator);
            self.allocator.free(kv.key_ptr.*);
        }
        self.sm_queues.deinit(self.allocator);
        for (&self.chunks) |*c| {
            if (c.load(.acquire)) |chunk| self.allocator.destroy(chunk);
        }
        self.changes.deinit(self.allocator);
        self.timers.deinit(self.allocator);
        if (self.tls_ctx) |*c| c.deinit();
        if (self.tls_ctx_ca) |*c| c.deinit();
        if (self.tls_ctx_dane) |*c| c.deinit();
        // Leftover posted-but-never-applied commands. Nodes themselves are
        // chunk-owned; free payloads first, then the backing chunks.
        var queued = self.cmd_head;
        while (queued) |node| {
            const next = node.next;
            self.cmdFree(node);
            queued = next;
        }
        var node_chunk = self.cmd_node_chunks;
        while (node_chunk) |chunk| {
            const next = chunk.next;
            self.allocator.destroy(chunk);
            node_chunk = next;
        }
        if (self.wake_pipe[0] >= 0) posix.close(self.wake_pipe[0]);
        if (self.wake_pipe[1] >= 0) posix.close(self.wake_pipe[1]);
        posix.close(self.kq);
    }

    /// Look up a cached SaltedPassword for (password, salt, iterations).
    /// Engine thread only (cache is unsynchronized by design).
    pub fn scramCached(self: *Engine, password: []const u8, salt: []const u8, iterations: u32, hash: sasl.scram.Hash) ?sasl.scram.SaltedPassword {
        var kbuf: [1024]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "{d}\x00{s}\x00{s}\x00{d}", .{ @intFromEnum(hash), password, salt, iterations }) catch return null;
        return self.scram_cache.get(key);
    }

    fn reserveCryptoJob(self: *Engine) !void {
        self.crypto_mutex.lock();
        if (self.crypto_outstanding >= CRYPTO_OUTSTANDING_MAX) {
            self.crypto_mutex.unlock();
            return error.CryptoQueueFull;
        }
        self.crypto_outstanding += 1;
        self.crypto_mutex.unlock();
    }

    fn cancelCryptoJobReservation(self: *Engine) void {
        self.crypto_mutex.lock();
        std.debug.assert(self.crypto_outstanding > 0);
        self.crypto_outstanding -= 1;
        self.crypto_mutex.unlock();
    }

    /// Queue a SaltedPassword derivation for the crypto worker; the session
    /// parks until onSaslDerived fires from the loopOnce drain. Engine
    /// thread only. Admission is reserved before allocating the copies or
    /// node, so overload is refused before memory is committed.
    pub fn queueDerive(self: *Engine, h: Handle, password: []const u8, salt: []const u8, iterations: u32, hash: sasl.scram.Hash) !void {
        try self.reserveCryptoJob();
        errdefer self.cancelCryptoJobReservation();

        const pw_copy = try self.allocator.dupe(u8, password);
        errdefer self.allocator.free(pw_copy);
        const salt_copy = try self.allocator.dupe(u8, salt);
        errdefer self.allocator.free(salt_copy);
        const node = try self.allocator.create(DeriveJobNode);
        errdefer self.allocator.destroy(node);
        node.* = .{ .job = .{
            .handle = h,
            .password = pw_copy,
            .salt = salt_copy,
            .iterations = iterations,
            .hash = hash,
        } };

        // queueDerive is single-producer (the engine thread), so the lazy
        // worker spawn happens before the mutex: thread creation must not
        // extend the worker's critical section.
        if (self.crypto_thread == null) {
            self.crypto_thread = std.Thread.spawn(.{}, Engine.cryptoWorkerMain, .{self}) catch null;
            if (self.crypto_thread == null) return error.WorkerSpawn;
        }

        self.crypto_mutex.lock();
        defer self.crypto_mutex.unlock();
        if (self.crypto_jobs_tail) |tail| {
            tail.next = node;
        } else {
            self.crypto_jobs_head = node;
        }
        self.crypto_jobs_tail = node;
        self.crypto_cond.signal();
    }

    fn scramCacheClear(self: *Engine) void {
        var it = self.scram_cache.iterator();
        while (it.next()) |e| {
            std.crypto.secureZero(u8, std.mem.asBytes(e.value_ptr));
            self.allocator.free(e.key_ptr.*);
        }
        self.scram_cache.clearRetainingCapacity();
    }

    fn cryptoWorkerMain(self: *Engine) void {
        while (true) {
            self.crypto_mutex.lock();
            // Pop only when completion is guaranteed: ring room was checked,
            // and the worker is the ring's sole producer.
            while ((self.crypto_jobs_head == null or self.crypto_done_len == DONE_CAP) and !self.crypto_stop)
                self.crypto_cond.wait(&self.crypto_mutex);
            if (self.crypto_stop) {
                self.crypto_mutex.unlock();
                return; // queued jobs are reclaimed by deinit
            }
            const node = self.crypto_jobs_head.?;
            self.crypto_jobs_head = node.next;
            if (self.crypto_jobs_head == null) self.crypto_jobs_tail = null;
            node.next = null;
            self.crypto_mutex.unlock();

            const salted = sasl.scram.deriveSalted(node.job.hash, node.job.password, node.job.salt, node.job.iterations);

            self.crypto_mutex.lock();
            self.crypto_done[self.crypto_done_head] = .{ .job = node.job, .salted = salted, .node = node };
            self.crypto_done_head = (self.crypto_done_head + 1) % DONE_CAP;
            self.crypto_done_len += 1;
            self.crypto_mutex.unlock();
            self.requestWake();
        }
    }

    /// Engine-thread drain of completed derivations (top of loopOnce):
    /// adopt each result into the cache, free the job's copies, resume the
    /// parked session (generation-checked; dead sessions are skipped).
    fn drainCryptoDone(self: *Engine) void {
        while (true) {
            self.crypto_mutex.lock();
            if (self.crypto_done_len == 0) {
                self.crypto_mutex.unlock();
                return;
            }
            const done = self.crypto_done[self.crypto_done_tail].?;
            self.crypto_done[self.crypto_done_tail] = null;
            self.crypto_done_tail = (self.crypto_done_tail + 1) % DONE_CAP;
            self.crypto_done_len -= 1;
            std.debug.assert(self.crypto_outstanding > 0);
            self.crypto_outstanding -= 1;
            self.crypto_mutex.unlock();
            // Ring room freed: wake a worker blocked on DONE_CAP.
            self.crypto_cond.signal();

            defer self.allocator.free(done.job.password);
            defer self.allocator.free(done.job.salt);
            defer self.allocator.destroy(done.node);
            self.scram_derives += 1;

            const key = std.fmt.allocPrint(self.allocator, "{d}\x00{s}\x00{s}\x00{d}", .{ @intFromEnum(done.job.hash), done.job.password, done.job.salt, done.job.iterations }) catch null;
            if (key) |k| {
                if (self.scram_cache.contains(k)) {
                    self.allocator.free(k);
                } else {
                    if (self.scram_cache.count() >= SCRAM_CACHE_MAX) self.scramCacheClear();
                    self.scram_cache.put(self.allocator, k, done.salted) catch self.allocator.free(k);
                }
            }
            if (self.sessionAt(done.job.handle)) |s| s.onSaslDerived(self, done.salted);
        }
    }

    /// Wake the kqueue loop from any foreign thread (no-op if the loop is
    /// not blocked, e.g. between run() iterations). The engine thread never
    /// needs a wake: everything it staged folds into the kevent() it is
    /// about to call.
    pub fn requestWake(self: *Engine) void {
        if (self.loop_tid.load(.acquire) == std.Thread.getCurrentId()) return;
        self.wake_pending.store(true, .release);
        // Unconditional nonblocking byte: full? then a wake is pending by
        // definition (the level-triggered READ on a nonempty pipe always
        // re-fires the wait). The drain side empties the pipe fully.
        const n = posix.write(self.wake_pipe[1], &.{1}) catch 0;
        if (n == 1) _ = self.stats.wakes_written.fetchAdd(1, .monotonic);
    }

    pub fn stopAll(self: *Engine) void {
        var i: usize = 0;
        while (i < self.hi.load(.monotonic)) : (i += 1) {
            const slot = self.slotAt(@intCast(i)) orelse continue;
            if (slot.live) slot.session.destroy(self.allocator);
            slot.live = false;
        }
        self.live_count.store(0, .monotonic);
    }

    /// Install a client TLS context (DANE-first: PKIX verify disabled, so
    /// self-signed / DANE-validated certs both work).
    ///
    /// The shared initializers arm KTLS unconditionally (battle-tested server
    /// behavior), but a client must not offload when its peer might: two
    /// KTLS-armed endpoints desync across lo0/epair/bridge (FreeBSD PR
    /// 296498). Offload is therefore disabled here unless `ktls` is true —
    /// opt in only against non-KTLS peers or real-NIC paths (IFCAP_MEXTPG).
    pub fn useTls(self: *Engine, ktls: ?bool) !void {
        if (self.tls_ctx) |_| return;
        self.tls_ctx = ssl.SslContext.initClient() catch return error.TlsInit;
        if (!(ktls orelse false)) self.tls_ctx.?.disableKtls();
    }

    pub fn sessionCount(self: *const Engine) usize {
        return self.live_count.load(.monotonic);
    }

    /// Slot storage for a handle index, or null when the index is past the
    /// watermark (guard against fabricated handles aliasing the undefined
    /// tail of the newest chunk). Lock-free: chunk pointers are append-only
    /// until deinit.
    fn slotAt(self: *Engine, index: u32) ?*Slot {
        const i: usize = @intCast(index);
        if (i >= self.hi.load(.acquire)) return null;
        const chunk = self.chunks[i / CHUNK].load(.acquire) orelse return null;
        return &chunk[i % CHUNK];
    }

    /// Access a live session by its handle (from startSession/attachFd).
    /// Returns null for dead/reaped sessions and for stale handles.
    pub fn sessionAt(self: *Engine, h: Handle) ?*Session {
        const slot = self.slotAt(h.index) orelse return null;
        if (!slot.live or slot.generation != h.generation) return null;
        if (!slot.session.alive) return null;
        return &slot.session;
    }

    fn controlStateBase(generation: u32) u64 {
        return @as(u64, generation) << 32;
    }

    fn generationNewer(a: u32, b: u32) bool {
        return a != b and (a -% b) < 0x8000_0000;
    }

    fn handleGenerationCurrent(self: *Engine, h: Handle) bool {
        self.slots_lock.lock();
        defer self.slots_lock.unlock();
        const slot = self.slotAt(h.index) orelse return false;
        return slot.generation == h.generation;
    }

    const StopPublish = enum { published, duplicate, stale };

    /// Publish a fully allocated stop node unless an identical one is already
    /// committed. The control state is only a coalescing marker for the
    /// newest generation: queued nodes always keep their own handle, so a
    /// reused slot never retargets an older FIFO position.
    fn publishStopNode(self: *Engine, node: *QueuedCmd) StopPublish {
        self.cmd_lock.lock();
        const slot = self.slotAt(node.handle.index).?;
        const desired = controlStateBase(node.handle.generation) | CMD_CONTROL_STOP_POSTED;
        const cur = slot.control_state.load(.monotonic);
        if (cur & CMD_CONTROL_STOP_POSTED != 0) {
            const cur_generation: u32 = @intCast(cur >> 32);
            if (cur_generation == node.handle.generation) {
                self.cmd_lock.unlock();
                return .duplicate;
            }
            if (generationNewer(cur_generation, node.handle.generation)) {
                self.cmd_lock.unlock();
                return .stale;
            }
        }
        slot.control_state.store(desired, .release);
        self.appendCmdNodeLocked(node);
        self.cmd_lock.unlock();

        _ = self.stats.cmds_posted.fetchAdd(1, .monotonic);
        self.requestWake();
        return .published;
    }

    /// Clear the coalescing marker only when it still belongs to the stop
    /// that just ran. A newer generation may have committed its own node
    /// while the older one waited in the drain batch.
    fn clearStopPending(self: *Engine, h: Handle) void {
        const slot = self.slotAt(h.index) orelse return;
        const expected = controlStateBase(h.generation) | CMD_CONTROL_STOP_POSTED;
        self.cmd_lock.lock();
        if (slot.control_state.load(.monotonic) == expected)
            slot.control_state.store(0, .release);
        self.cmd_lock.unlock();
    }

    /// Stop a session. Safe from ANY thread: the stop is posted to the
    /// command mailbox and executed on the engine thread. Reason and node
    /// allocation complete before the coalescing marker is claimed, so a
    /// failed producer cannot discard a stop another caller already coalesced.
    pub fn stopSession(self: *Engine, h: Handle, reason: []const u8) void {
        if (!self.handleGenerationCurrent(h)) {
            self.noteStopDropped();
            return;
        }
        const copy = self.allocator.dupe(u8, reason) catch return;
        const node = self.acquireCmdNode(.control) catch {
            self.allocator.free(copy);
            log.err("unable to post stop command for a session", .{});
            return;
        };
        node.* = .{ .pool = .control, .handle = h, .cmd = .{ .stop = copy } };
        switch (self.publishStopNode(node)) {
            .published => {},
            .duplicate => {
                self.allocator.free(copy);
                self.recycleCmdNode(node);
            },
            .stale => {
                self.allocator.free(copy);
                self.recycleCmdNode(node);
                self.noteStopDropped();
            },
        }
    }

    // ---- consumer timers ------------------------------------------------

    /// Run `cb(ctx, engine)` once on the engine thread after `delay_ms`
    /// (>= 0; 0 fires on the next loop pass). Returns a cancel token.
    /// Callable from any thread. As with foreign-thread startSession, a
    /// foreign caller must ensure the loop is running with work pending (or
    /// schedule before run()): a loop that already exited is not restarted.
    /// The callback may touch engine state directly; it runs on the loop.
    pub fn schedule(self: *Engine, delay_ms: i64, cb: TimerFn, ctx: ?*anyopaque) !usize {
        if (delay_ms < 0) return error.InvalidDelay;
        self.timers_lock.lock();
        defer self.timers_lock.unlock();
        // Tokens wrap through the TIMER window; a pending-timer collision scans
        // forward to the next free token (TIMER_MAX bounds concurrency, not
        // lifetime count).
        var tries: usize = 0;
        while (tries < TIMER_MAX) : (tries += 1) {
            const token = TIMER_UDATA - self.next_timer;
            self.next_timer = @mod(self.next_timer + 1, TIMER_MAX);
            if (self.timers.contains(token)) continue;
            try self.timers.put(self.allocator, token, .{ .cb = cb, .ctx = ctx });
            var tev = kev(token, std.c.EVFILT.TIMER, std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.ONESHOT, token);
            tev.data = delay_ms; // EVFILT_TIMER expiry sits in data (ms)
            // A map entry without a staged registration would keep the loop
            // alive forever with nothing to fire it.
            self.stageOrFail(tev) catch |err| {
                _ = self.timers.remove(token);
                return err;
            };
            return token;
        }
        return error.TimerLimit;
    }

    /// Cancel a pending timer from any thread. No-op for a fired or unknown
    /// token. A cancel racing a callback that is already running is lost,
    /// matching EV_ONESHOT semantics.
    pub fn cancelTimer(self: *Engine, token: usize) void {
        self.timers_lock.lock();
        defer self.timers_lock.unlock();
        if (self.timers.remove(token)) {
            self.stage(kev(token, std.c.EVFILT.TIMER, std.c.EV.DELETE, token));
        }
    }

    /// Pending consumer timers (keep-alive for the loop when every session
    /// is dead; e.g. reconnect backoff).
    pub fn timersPending(self: *Engine) usize {
        self.timers_lock.lock();
        defer self.timers_lock.unlock();
        return self.timers.count();
    }

    /// Dispatch one kevent from the consumer-timer udata window. An EV_ERROR
    /// receipt means the kernel rejected the change (errno in `data`): a
    /// failed EV_ADD drops the timer without running it and is logged; a
    /// failed EV_DELETE (entry already gone) is ignored.
    fn onTimerEvent(self: *Engine, ev: Kevent) void {
        if (ev.filter != std.c.EVFILT.TIMER) return;
        self.timers_lock.lock();
        const entry = self.timers.fetchRemove(ev.udata);
        self.timers_lock.unlock();
        const kv = entry orelse return;
        if (ev.flags & std.c.EV.ERROR != 0) {
            log.warn("consumer timer {d} rejected by kqueue (errno {d}); dropped without firing", .{ TIMER_UDATA - ev.udata, ev.data });
            return;
        }
        kv.value.cb(kv.value.ctx, self);
    }

    fn reserveDataCommand(self: *Engine) !void {
        self.cmd_lock.lock();
        if (self.cmd_data_len >= CMD_QUEUE_MAX) {
            self.cmd_lock.unlock();
            return error.CommandQueueFull;
        }
        self.cmd_data_len += 1;
        self.cmd_lock.unlock();
    }

    fn releaseDataCommand(self: *Engine) void {
        self.cmd_lock.lock();
        std.debug.assert(self.cmd_data_len > 0);
        self.cmd_data_len -= 1;
        self.cmd_lock.unlock();
    }

    /// Send one application stanza from ANY thread. Admission is reserved
    /// before payload or node allocation, so racing producers divide the
    /// fixed data budget instead of over-allocating before the cap check.
    pub fn postStanza(self: *Engine, h: Handle, stanza: []const u8) !void {
        try self.reserveDataCommand();
        const copy = self.allocator.dupe(u8, stanza) catch |err| {
            self.releaseDataCommand();
            return err;
        };
        const node = self.acquireCmdNode(.data) catch |err| {
            self.allocator.free(copy);
            self.releaseDataCommand();
            return if (err == error.CommandNodeLimit) error.CommandQueueFull else err;
        };
        node.* = .{ .pool = .data, .handle = h, .cmd = .{ .stanza = copy } };
        self.enqueueCmdNode(node);
    }

    fn cmdFreeList(self: *Engine, pool: CmdPool) *?*QueuedCmd {
        return switch (pool) {
            .data => &self.cmd_data_free_nodes,
            .control => &self.cmd_control_free_nodes,
        };
    }

    fn cmdNodeTotal(self: *Engine, pool: CmdPool) *usize {
        return switch (pool) {
            .data => &self.cmd_data_nodes_total,
            .control => &self.cmd_control_nodes_total,
        };
    }

    fn cmdNodeMax(pool: CmdPool) usize {
        return switch (pool) {
            .data => CMD_DATA_NODE_MAX,
            .control => CMD_CONTROL_NODE_MAX,
        };
    }

    fn acquireCmdNode(self: *Engine, pool: CmdPool) !*QueuedCmd {
        self.cmd_lock.lock();
        const initial_free = self.cmdFreeList(pool);
        if (initial_free.*) |node| {
            initial_free.* = node.next;
            node.next = null;
            node.pool = pool;
            self.cmd_lock.unlock();
            return node;
        }
        const total = self.cmdNodeTotal(pool);
        if (total.* + CMD_NODE_CHUNK > cmdNodeMax(pool)) {
            self.cmd_lock.unlock();
            return error.CommandNodeLimit;
        }
        // Reserve before releasing the mutex. Racing producers therefore
        // divide the fixed budget instead of each linking a permanent chunk
        // before discovering the queue cap.
        total.* += CMD_NODE_CHUNK;
        self.cmd_lock.unlock();

        const chunk = self.allocator.create(CmdNodeChunk) catch |err| {
            self.cmd_lock.lock();
            self.cmdNodeTotal(pool).* -= CMD_NODE_CHUNK;
            self.cmd_lock.unlock();
            return err;
        };
        chunk.next = null;
        for (&chunk.nodes, 0..) |*node, i| {
            node.next = if (i + 1 < CMD_NODE_CHUNK) &chunk.nodes[i + 1] else null;
            node.pool = pool;
        }

        self.cmd_lock.lock();
        chunk.next = self.cmd_node_chunks;
        self.cmd_node_chunks = chunk;
        const free_list = self.cmdFreeList(pool);
        const first = &chunk.nodes[0];
        const last = &chunk.nodes[CMD_NODE_CHUNK - 1];
        last.next = free_list.*;
        free_list.* = first;
        const node = first;
        free_list.* = node.next;
        node.next = null;
        node.pool = pool;
        self.cmd_lock.unlock();
        return node;
    }

    fn recycleCmdNode(self: *Engine, node: *QueuedCmd) void {
        self.cmd_lock.lock();
        const free_list = self.cmdFreeList(node.pool);
        node.next = free_list.*;
        free_list.* = node;
        self.cmd_lock.unlock();
    }

    fn appendCmdNodeLocked(self: *Engine, node: *QueuedCmd) void {
        if (self.cmd_tail) |tail| {
            tail.next = node;
        } else {
            self.cmd_head = node;
        }
        self.cmd_tail = node;
        self.cmd_len += 1;
    }

    fn enqueueCmdNode(self: *Engine, node: *QueuedCmd) void {
        self.cmd_lock.lock();
        self.appendCmdNodeLocked(node);
        self.cmd_lock.unlock();

        _ = self.stats.cmds_posted.fetchAdd(1, .monotonic);
        self.requestWake();
    }

    /// Post session control work. Stanzas use postStanza so their admission
    /// is reserved before payload or node allocation.
    fn postCommand(self: *Engine, h: Handle, cmd: Command) !void {
        std.debug.assert(cmd != .stanza);
        const node = try self.acquireCmdNode(.control);
        node.* = .{ .pool = .control, .handle = h, .cmd = cmd };
        self.enqueueCmdNode(node);
    }

    /// Engine-thread: apply every posted command. Starts launch a slotted
    /// session's connect/DNS phase; stanzas route through Session.sendStanza
    /// (established guard lives there); stops fail the session. Drops are
    /// logged, never silent.
    fn drainCommands(self: *Engine) void {
        self.cmd_lock.lock();
        var pending = self.cmd_head;
        self.cmd_head = null;
        self.cmd_tail = null;
        self.cmd_len = 0;
        self.cmd_lock.unlock();

        while (pending) |queued| {
            const next = queued.next;
            _ = self.stats.cmds_drained.fetchAdd(1, .monotonic);
            switch (queued.cmd) {
                .start => self.launchSession(queued.handle),
                .stanza => |bytes| {
                    if (self.sessionAt(queued.handle)) |s| {
                        // sendStanzaOwned always consumes the mailbox allocation:
                        // with SM it becomes the unacked entry, otherwise it is
                        // freed after queueing or on a send error.
                        _ = s.sendStanzaOwned(bytes) catch |err| {
                            log.debug("posted stanza dropped: {}", .{err});
                        };
                    } else {
                        self.allocator.free(bytes);
                        log.debug("posted stanza dropped: dead session", .{});
                    }
                    self.releaseDataCommand();
                },
                .stop => |reason| {
                    if (self.sessionAt(queued.handle)) |s|
                        s.fail(reason)
                    else
                        self.noteStopDropped();
                    self.clearStopPending(queued.handle);
                    self.allocator.free(reason);
                },
            }
            self.recycleCmdNode(queued);
            pending = next;
        }
    }

    fn cmdFree(self: *Engine, c: *QueuedCmd) void {
        switch (c.cmd) {
            .stanza => |b| self.allocator.free(b),
            .stop => |r| self.allocator.free(r),
            .start => {},
        }
    }

    /// Install the single event handler receiving every session Event
    /// (established / closed / stanza). Null clears it.
    pub fn setEventHandler(self: *Engine, cb: ?@import("session.zig").EventHandler, ctx: ?*anyopaque) void {
        self.on_event = cb;
        self.on_event_ctx = ctx;
    }

    /// Fire an Event at the consumer. Called by Session internals on the
    /// engine thread; safe to call with no handler (event drops silently).
    pub fn dispatchEvent(self: *Engine, handle: Handle, ev: Event) void {
        if (self.on_event) |cb| cb(self.on_event_ctx, self, handle, ev);
    }

    /// Begin a client session — callable from ANY thread (T237). All config
    /// fields are arena-copied into the Session, so the caller's storage may
    /// be reused or freed immediately. Returns the session handle.
    ///
    /// The session is slotted (prepareSession) on the CALLER's thread. On
    /// the engine thread the launch runs inline (startSession before
    /// engine.run() keeps its old behavior); from any other thread the
    /// launch is posted to the command mailbox and executed by the loop —
    /// this is what lets consumers add sessions to a running engine, and
    /// what lets the load driver pace a ramp instead of herding.
    ///
    /// Connect/DNS failures surface as `.closed` events for the returned
    /// handle (a foreign-thread caller has no synchronous failure path).
    /// Hard errors (OOM, mailbox full, session-cap reached) are returned.
    pub fn startSession(self: *Engine, config: SessionConfig) !Handle {
        const h = try self.prepareSession(config);
        if (self.loop_tid.load(.acquire) == std.Thread.getCurrentId()) {
            self.launchSession(h);
            return h;
        }
        self.postCommand(h, .start) catch |err| {
            // Never reached the loop: nothing else knows the slot, reclaim it.
            if (self.sessionAt(h)) |s| s.destroy(self.allocator);
            self.freeSlot(h);
            return err;
        };
        return h;
    }

    /// Caller-thread prologue of startSession: build the Session, arena-copy
    /// the config, slot it live. The returned handle becomes observable to
    /// the engine through the command mailbox's lock ordering.
    fn prepareSession(self: *Engine, config: SessionConfig) !Handle {
        var s = try Session.init(self.allocator);
        errdefer s.destroy(self.allocator);
        s.engine = self;
        s.setConfig(config) catch return error.OutOfMemory;
        s.port = config.port;
        s.tls_policy = self.default_tls_policy;

        const h = try self.allocSlot();
        const slot = self.slotAt(h.index).?;
        slot.session = s;
        slot.session.handle = h;
        slot.live = true;
        _ = self.live_count.fetchAdd(1, .monotonic);
        return h;
    }

    /// Engine-thread continuation of startSession (inline, or the `.start`
    /// mailbox command). `host` as a literal IP connects immediately;
    /// otherwise DNS resolution runs asynchronously (SRV chain -> A/AAAA ->
    /// TLSA) on this loop and the session continues when the answer lands.
    fn launchSession(self: *Engine, h: Handle) void {
        const s = self.sessionAt(h) orelse return; // stopped before launch

        // Literal IP: skip DNS entirely (lab rigs, explicit endpoints).
        if (std.net.Address.parseIp(s.host, 0)) |_| {
            self.connectPrepared(s) catch {
                s.fail("connect-failed");
            };
            return;
        } else |_| {}

        // Hostname: park the session in .resolving and hand the lookup to
        // the engine's resolver (built at init). Nothing blocks.
        self.resolver.?.setCallback(.{ .ctx = self, .fun = onDnsResult });
        s.phase = .resolving;
        defer self.publishResolverCounters();
        self.resolver.?.resolve(s.host, .client, s.port, h.encode(), s.tls_policy == .dane_first) catch {
            s.fail("resolve-error");
            return;
        };
        self.armResolverWatch();
    }

    /// Wire a connected fd into an already-slotted session (engine thread):
    /// plain transport, both filters staged, bookkeeping in step
    /// (disarm/arm are idempotent guards).
    fn wireFd(self: *Engine, h: Handle, fd: posix.fd_t) void {
        const s = self.sessionAt(h).?;
        s.fd = fd;
        s.tport = Transport.initPlain(fd);
        s.phase = .connecting;
        s.write_registered = true;
        s.read_registered = true;
        self.addRead(fd, h);
        self.addWrite(fd, h);
    }

    /// Wire a newly dialed fd. Only WRITE is registered until SO_ERROR
    /// proves the connect, so a fast peer cannot re-fire a level-triggered
    /// connecting-phase READ ahead of the connect completion.
    fn wireConnectingFd(self: *Engine, h: Handle, fd: posix.fd_t) void {
        const s = self.sessionAt(h).?;
        s.fd = fd;
        s.tport = Transport.initPlain(fd);
        s.phase = .connecting;
        s.write_registered = true;
        s.read_registered = false;
        self.addWrite(fd, h);
    }

    /// Direct connect for a slotted session whose host is a literal IP (the
    /// launch path already parseIp'd it, build the sockaddr directly: no
    /// blocking getaddrinfo on the engine thread, and IPv6 literals work
    /// (T251). Engine thread only.
    fn connectPrepared(self: *Engine, s: *Session) !void {
        var addr = std.net.Address.parseIp(s.host, s.port) catch
            return error.NameResolutionFailed;
        const fd = posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0) catch |serr| {
            log.warn("socket() failed: {}", .{serr});
            return error.SocketCreate;
        };
        posix.connect(fd, &addr.any, addr.getOsSockLen()) catch |err| {
            if (err != error.WouldBlock) {
                log.warn("connect() to {s}:{d} failed immediately: {}", .{ s.host, s.port, err });
                posix.close(fd);
                return error.ConnectFailed;
            }
        };
        self.wireConnectingFd(s.handle, fd);
    }

    // ---- DNS completion ---------------------------------------------------

    /// Register the resolver's kqueue on this loop: the child kqueue
    /// reports readable while it has pending knotes, covering the DNS
    /// socket, TCP fallbacks and every resolver deadline in one fd.
    /// All resolver progress reaches the loop through that one fd.
    fn armResolverWatch(self: *Engine) void {
        if (self.resolver == null or self.resolver_watch_armed) return;
        self.resolver_watch_armed = true;
        const kq_fd = self.resolver.?.kqFd();
        if (kq_fd >= 0) {
            const dev = kev(@intCast(kq_fd), std.c.EVFILT.READ, std.c.EV.ADD | std.c.EV.ENABLE, DNS_UDATA);
            self.stage(dev);
        }
    }

    /// Drop a dead session's resolve interest so its job is freed
    /// instead of completing into a reaped slot.
    pub fn cancelResolve(self: *Engine, h: Handle) void {
        if (self.resolver) |*r| r.cancel(h.encode());
    }

    /// Completion callback for the resolver (engine thread). static per Cb.
    fn onDnsResult(ctx: ?*anyopaque, session_key: usize, status: DnsStatus, res: ?Resolution) void {
        const self: *Engine = @ptrCast(@alignCast(ctx orelse return));
        const h = Handle.decode(session_key);
        const s = self.sessionAt(h) orelse {
            // The session was reaped before the answer landed; the
            // resolver still delivers it, so the orphan is freed here.
            if (res) |*r| {
                var v = r.*;
                v.deinitOn(self.allocator);
            }
            return;
        };
        if (s.isDead()) {
            if (res) |*r| {
                var v = r.*;
                v.deinitOn(self.allocator);
            }
            return;
        }
        s.onResolution(res, status);
    }

    /// Attach a pre-connected fd — the test seam for driving a Session over
    /// socketpair(2) with a scripted fake server (no network, no certs for
    /// the plaintext cases). The fd must be non-blocking and connected (or a
    /// socketpair/stream fd); the session then runs the same post-connect
    /// path as startSession (stream open on first writability). config.host
    /// and config.port are unused here.
    pub fn attachFd(self: *Engine, fd: posix.fd_t, config: SessionConfig) !Handle {
        const h = try self.prepareSession(config);
        self.wireFd(h, fd);
        return h;
    }

    fn allocSlot(self: *Engine) !Handle {
        // Chunk storage is large enough that allocating it inside slots_lock
        // needlessly serializes every foreign-thread startSession behind the
        // allocator. Keep an initialized spare outside the lock and retry:
        // the lock only publishes pointers and mutates the small bitmap.
        var spare: ?*Chunk = null;
        defer if (spare) |chunk| self.allocator.destroy(chunk);
        while (true) {
            self.slots_lock.lock();
            if (self.free_count > 0) {
                var word_index: usize = 0;
                while (word_index < FREE_WORDS) : (word_index += 1) {
                    const word = self.free_bits[word_index];
                    if (word == 0) continue;
                    const bit: usize = @intCast(@ctz(word));
                    const idx: u32 = @intCast(word_index * 64 + bit);
                    self.free_bits[word_index] = word & (word - 1);
                    self.free_count -= 1;
                    const slot = &self.chunks[@intCast(idx / CHUNK)].load(.acquire).?[@intCast(idx % CHUNK)];
                    const generation = slot.generation;
                    self.slots_lock.unlock();
                    return .{ .index = idx, .generation = generation };
                }
                unreachable; // free_count and the bitmap are updated together
            }
            const hi = self.hi.load(.monotonic);
            if (hi >= SLOT_COUNT) {
                self.slots_lock.unlock();
                return error.TooManySessions;
            }
            const c = hi / CHUNK;
            if (self.chunks[c].load(.acquire) == null) {
                if (spare) |chunk| {
                    // Slots beyond the watermark stay live=false; publish the
                    // chunk before the watermark moves.
                    self.chunks[c].store(chunk, .release);
                    spare = null;
                } else {
                    self.slots_lock.unlock();
                    const chunk = try self.allocator.create(Chunk);
                    chunk.* = @splat(.{ .session = undefined, .generation = 0, .live = false });
                    spare = chunk;
                    continue;
                }
            }
            self.hi.store(hi + 1, .release);
            self.slots_lock.unlock();
            return .{ .index = @intCast(hi), .generation = 0 };
        }
    }

    fn freeSlot(self: *Engine, h: Handle) void {
        self.slots_lock.lock();
        defer self.slots_lock.unlock();
        const slot = self.slotAt(h.index) orelse return;
        slot.live = false;
        slot.generation +%= 1;
        const idx: usize = @intCast(h.index);
        self.free_bits[idx / 64] |= @as(u64, 1) << @intCast(idx % 64);
        self.free_count += 1;
        _ = self.live_count.fetchSub(1, .monotonic);
    }

    /// Join the loop thread without respawning it: the deterministic "loop
    /// fully stopped" point a consumer needs before re-attaching a session
    /// from its control thread (attachFd only stages; a still-running old
    /// loop would otherwise drive the fresh session concurrently).
    pub fn waitLoopExit(self: *Engine) void {
        if (self.thread) |*t| {
            self.requestWake();
            t.join();
            self.thread = null;
        }
    }

    /// Run the kqueue loop on a dedicated thread. The loop lives while any
    /// session is live or any consumer timer is pending, so backoff timers
    /// keep the engine up after its last session dies. Consumers adding
    /// sessions from other threads (thread-safe startSession) must have a
    /// session or timer pending before calling run().
    pub fn run(self: *Engine) !void {
        // The generation is snapshotted HERE and handed to the thread: a
        // deinit racing the thread start bumps run_gen before the loop's
        // first read, and a loop that read the bumped value itself would
        // never see the mismatch and hang the join (T252).
        const gen = self.run_gen.fetchAdd(1, .acq_rel) +% 1;
        self.waitLoopExit();
        const t = std.Thread.spawn(.{}, Engine.runLoop, .{ self, gen }) catch return error.ThreadSpawn;
        self.thread = t;
    }

    /// Run the kqueue loop inline on the caller thread until all sessions die.
    pub fn runSync(self: *Engine) !void {
        self.loop_tid.store(std.Thread.getCurrentId(), .release);
        defer self.loop_tid.store(0, .release);
        const gen = self.run_gen.load(.acquire);
        while (self.live_count.load(.monotonic) > 0 or self.timersPending() > 0) {
            self.loopOnce(gen) catch |e| {
                if (e != error.Stopping) {
                    // kevent error: fail every session and stop rather than spin.
                    var i: usize = 0;
                    while (i < self.hi.load(.monotonic)) : (i += 1) {
                        const slot = self.slotAt(@intCast(i)) orelse continue;
                        if (slot.live) slot.session.fail("kqueue-error");
                    }
                }
                self.reapDead();
                break;
            };
            self.reapDead();
        }
    }

    fn runLoop(self: *Engine, gen: u32) void {
        self.loop_tid.store(std.Thread.getCurrentId(), .release);
        defer self.loop_tid.store(0, .release);
        while ((self.live_count.load(.monotonic) > 0 or self.timersPending() > 0) and self.run_gen.load(.acquire) == gen) {
            self.loopOnce(gen) catch break;
            self.reapDead();
        }
    }

    fn loopOnce(self: *Engine, gen: u32) !void {
        const t_iter_start = std.time.nanoTimestamp();
        // Drain the self-pipe first: a wake is a "re-examine" request, not
        // data. Clear the coalescing flag BEFORE reading so a concurrent
        // writer's false->true transition always lands its byte
        // (post-write the level-triggered READ re-fires the wait anyway).
        // The read end is non-blocking, so the drain terminates on EAGAIN.
        if (self.wake_pipe[0] >= 0) {
            self.wake_pending.store(false, .release);
            var wbuf: [128]u8 = undefined;
            while (true) {
                const r = posix.read(self.wake_pipe[0], &wbuf) catch break;
                _ = self.stats.wakes_read.fetchAdd(@intCast(r), .monotonic);
            }
        }
        // A run/deinit generation bump whose wake landed while the drain
        // above ran is consumed here, so re-check before waiting: without
        // this the loop parks in kevent() past the stop and the join on it
        // hangs until some unrelated event fires (T252).
        if (self.run_gen.load(.acquire) != gen) return error.Stopping;
        self.drainCommands();

        // Resume sessions whose off-loop SaltedPassword derivation finished.
        self.drainCryptoDone();

        // Sessions killed by the drains above (stopSession commands, dead
        // resumes) are reaped now, not after the wait: with no live session
        // left armed, kevent() would block forever and runLoop's own reap
        // never runs. No-op when nothing died.
        if (self.reap_pending) self.reapDead();
        // Nothing armed: never wait.
        if (self.live_count.load(.monotonic) == 0 and self.timersPending() == 0) return;
        // Fold everything staged since the last iteration into THIS kevent:
        // snapshot the buffer, then release the lock — event handlers stage
        // new changes during dispatch (they'd otherwise self-deadlock).
        var evbuf: [64]Kevent = undefined;
        var staged: [64]Change = undefined;
        self.changes_lock.lock();
        const staged_count = @min(self.changes.items.len, staged.len);
        @memcpy(staged[0..staged_count], self.changes.items[0..staged_count]);
        // Compact the tail: `len -= n` alone discards everything past slot
        // 64 (the leftover entries sit at HIGHER indices; the shortened
        // array then exposes the already-consumed head as valid and the
        // tail is dropped — observed under burst load as lost EV_DELETEs
        // and a level-triggered WRITE livelock at ~32 sessions).
        std.mem.copyForwards(Change, self.changes.items, self.changes.items[staged_count..]);
        self.changes.items.len -= staged_count;
        // Wakes are coalesced, so changes left past this batch have no wake
        // of their own and would wait for an unrelated event. While a
        // backlog remains, this kevent() still applies its batch and returns
        // ready events, but does not block.
        const backlog = self.changes.items.len > 0;
        self.changes_lock.unlock();
        const no_block = posix.timespec{ .sec = 0, .nsec = 0 };

        const t_wait_start = std.time.nanoTimestamp();
        const n = posix.kevent(self.kq, staged[0..staged_count], &evbuf, if (backlog) &no_block else null) catch {
            return error.SystemResources;
        };
        const t_wait_end = std.time.nanoTimestamp();
        if (self.trace) {
            std.debug.print("[engine] staged={d} returned={d}\n", .{ staged_count, n });
            for (evbuf[0..n]) |ev| std.debug.print("  ev fd={d} filter={d} flags=0x{x} udata=0x{x}\n", .{ ev.ident, ev.filter, ev.flags, ev.udata });
        }

        for (evbuf[0..n]) |ev| {
            if (ev.udata == WAKE_UDATA) continue;
            if (ev.udata == DNS_UDATA) {
                if (self.resolver) |*r| {
                    r.step(0);
                    self.publishResolverCounters();
                }
                continue;
            }
            // Consumer timer window: dispatch the callback and consume the
            // map entry (EV_ONESHOT already dropped the registration). A
            // cancelled timer whose event raced the DELETE finds no entry.
            if (ev.udata <= TIMER_UDATA and ev.udata > TIMER_UDATA - TIMER_MAX) {
                self.onTimerEvent(ev);
                continue;
            }
            const h = Handle.decode(ev.udata);
            const s = self.sessionAt(h) orelse continue;
            switch (ev.filter) {
                std.c.EVFILT.READ => s.onRead(self) catch s.fail("read-error"),
                std.c.EVFILT.WRITE => s.onWritable(self) catch s.fail("write-error"),
                else => {},
            }
            // EV_EOF lives in ev.flags (not fflags): the peer shut down the
            // read direction. Checked after dispatch so any last buffered
            // data is drained before the session is failed. sys/event.h
            // EV_EOF — not exposed as std.c.EV.EOF for FreeBSD in this zig
            // std; the value is stable ABI.
            if (ev.flags & 0x8000 != 0) s.fail("peer-closed");
            if (ev.flags & std.c.EV.ERROR != 0) {
                if (self.trace) std.debug.print("[engine] EV_ERROR fd={d} filter={d} data={d}\n", .{ ev.ident, ev.filter, ev.data });
                s.fail("socket-error");
            }
        }
        // Stall bookkeeping: everything EXCEPT the kevent wait counts —
        // drains at the top plus event dispatch below it.
        const t_done = std.time.nanoTimestamp();
        const work_ns = (t_wait_start - t_iter_start) + (t_done - t_wait_end);
        self.noteIterUs(@intCast(@max(0, @divTrunc(work_ns, 1000))));
    }

    /// Destroy + release dead sessions. Slots stay; generations advance.
    fn reapDead(self: *Engine) void {
        self.reap_pending = false;
        var i: usize = 0;
        while (i < self.hi.load(.monotonic)) : (i += 1) {
            const slot = self.slotAt(@intCast(i)) orelse continue;
            if (!slot.live) continue;
            if (slot.session.alive) continue;
            slot.session.destroy(self.allocator);
            self.noteReap();
            self.freeSlot(.{ .index = @intCast(i), .generation = slot.generation });
        }
    }

    // --- kqueue helpers: stage registration changes (applied at the wait) ---

    pub fn addRead(self: *Engine, fd: posix.fd_t, h: Handle) void {
        self.stage(kev(@intCast(fd), std.c.EVFILT.READ, std.c.EV.ADD | std.c.EV.ENABLE, h.encode()));
    }
    pub fn addWrite(self: *Engine, fd: posix.fd_t, h: Handle) void {
        self.stage(kev(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.ADD | std.c.EV.ENABLE, h.encode()));
    }
    pub fn removeRead(self: *Engine, fd: posix.fd_t) void {
        self.stage(kev(@intCast(fd), std.c.EVFILT.READ, std.c.EV.DELETE, 0));
    }
    pub fn removeWrite(self: *Engine, fd: posix.fd_t) void {
        self.stage(kev(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.DELETE, 0));
    }

    /// Stage a registration change for the next loop iteration's kevent(),
    /// then wake the loop: a kevent() blocked on a drained changelist would
    /// otherwise not apply the registration until an unrelated fd event.
    /// Never calls kevent for registration alone (project kqueue rule).
    fn stage(self: *Engine, ev: Change) void {
        self.stageOrFail(ev) catch {};
    }

    /// `stage` for callers that must not lose the change (consumer timers).
    fn stageOrFail(self: *Engine, ev: Change) !void {
        self.changes_lock.lock();
        defer self.changes_lock.unlock();
        try self.changes.append(self.allocator, ev);
        self.requestWake();
    }
};

const BlockingAlloc = struct {
    inner: std.mem.Allocator,
    enabled: std.atomic.Value(bool) = .init(false),
    entered: std.atomic.Value(usize) = .init(0),
    target: std.atomic.Value(usize) = .init(0),
    target_hit: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    fail_target: bool = false,

    fn allocator(self: *BlockingAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = allocFn,
            .resize = resizeFn,
            .remap = remapFn,
            .free = freeFn,
        } };
    }

    fn arm(self: *BlockingAlloc, target: usize) void {
        self.entered.store(0, .monotonic);
        self.target.store(target, .monotonic);
        self.target_hit.store(false, .monotonic);
        self.release.store(false, .monotonic);
        self.enabled.store(true, .monotonic);
    }

    fn armFailure(self: *BlockingAlloc, target: usize) void {
        self.fail_target = true;
        self.arm(target);
    }

    fn waitTarget(self: *BlockingAlloc) bool {
        const deadline = std.time.milliTimestamp() + 2000;
        while (std.time.milliTimestamp() < deadline) {
            if (self.target_hit.load(.monotonic)) return true;
            std.Thread.sleep(std.time.ns_per_ms);
        }
        return false;
    }

    fn allocFn(ctx: *anyopaque, len: usize, align_: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *BlockingAlloc = @ptrCast(@alignCast(ctx));
        if (self.enabled.load(.monotonic)) {
            const n = self.entered.fetchAdd(1, .monotonic) + 1;
            if (n == self.target.load(.monotonic)) {
                self.target_hit.store(true, .monotonic);
                while (!self.release.load(.monotonic)) std.atomic.spinLoopHint();
                if (self.fail_target) return null;
            }
        }
        return self.inner.rawAlloc(len, align_, ret_addr);
    }
    fn resizeFn(ctx: *anyopaque, memory: []u8, align_: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *BlockingAlloc = @ptrCast(@alignCast(ctx));
        return self.inner.rawResize(memory, align_, new_len, ret_addr);
    }
    fn remapFn(ctx: *anyopaque, memory: []u8, align_: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *BlockingAlloc = @ptrCast(@alignCast(ctx));
        return self.inner.rawRemap(memory, align_, new_len, ret_addr);
    }
    fn freeFn(ctx: *anyopaque, memory: []u8, align_: std.mem.Alignment, ret_addr: usize) void {
        const self: *BlockingAlloc = @ptrCast(@alignCast(ctx));
        self.inner.rawFree(memory, align_, ret_addr);
    }
};

const SlotThreadResult = struct {
    handle: ?Handle = null,
    err: ?anyerror = null,
};

fn allocSlotThread(engine: *Engine, result: *SlotThreadResult) void {
    if (engine.allocSlot()) |h| {
        result.handle = h;
    } else |err| {
        result.err = err;
    }
}

test "engine: slot chunk allocation does not hold slots_lock (T290)" {
    var blocking = BlockingAlloc{ .inner = std.testing.allocator };
    var engine = try Engine.initTest(blocking.allocator());
    defer engine.deinit();

    blocking.arm(1);
    var result = SlotThreadResult{};
    const thread = try std.Thread.spawn(.{}, allocSlotThread, .{ &engine, &result });
    const hit = blocking.waitTarget();
    const can_lock = if (hit) engine.slots_lock.tryLock() else false;
    if (can_lock) engine.slots_lock.unlock();
    blocking.release.store(true, .monotonic);
    thread.join();

    try std.testing.expect(hit);
    try std.testing.expect(can_lock);
    try std.testing.expect(result.err == null);
    try std.testing.expect(result.handle != null);
}

const ErrorThreadResult = struct { err: ?anyerror = null };

fn postStartThread(engine: *Engine, result: *ErrorThreadResult) void {
    engine.postCommand(.{ .index = 0, .generation = 0 }, .start) catch |err| {
        result.err = err;
    };
}

test "engine: command node allocation does not hold cmd_lock (T290)" {
    var blocking = BlockingAlloc{ .inner = std.testing.allocator };
    var engine = try Engine.initTest(blocking.allocator());
    defer engine.deinit();

    blocking.arm(1);
    var result = ErrorThreadResult{};
    const thread = try std.Thread.spawn(.{}, postStartThread, .{ &engine, &result });
    const hit = blocking.waitTarget();
    const can_lock = if (hit) engine.cmd_lock.tryLock() else false;
    if (can_lock) engine.cmd_lock.unlock();
    blocking.release.store(true, .monotonic);
    thread.join();

    try std.testing.expect(hit);
    try std.testing.expect(can_lock);
    try std.testing.expect(result.err == null);
}

fn queueDeriveThread(engine: *Engine, result: *ErrorThreadResult) void {
    engine.queueDerive(.{ .index = 0, .generation = 0 }, "pw", "salt", 1, .sha256) catch |err| {
        result.err = err;
    };
}

test "engine: crypto job allocation does not hold crypto_mutex (T290)" {
    var blocking = BlockingAlloc{ .inner = std.testing.allocator };
    var engine = try Engine.initTest(blocking.allocator());
    defer engine.deinit();

    // Allocation order in queueDerive: password copy, salt copy, then the
    // job node. The third allocation must be outside crypto_mutex.
    blocking.arm(3);
    var result = ErrorThreadResult{};
    const thread = try std.Thread.spawn(.{}, queueDeriveThread, .{ &engine, &result });
    const hit = blocking.waitTarget();
    const can_lock = if (hit) engine.crypto_mutex.tryLock() else false;
    if (can_lock) engine.crypto_mutex.unlock();
    blocking.release.store(true, .monotonic);
    thread.join();

    try std.testing.expect(hit);
    try std.testing.expect(can_lock);
    try std.testing.expect(result.err == null);
}

test "engine: repeated stops coalesce and control survives a full data queue" {
    const alloc = std.testing.allocator;
    var engine = try Engine.initTest(alloc);
    defer engine.deinit();

    const h = try engine.allocSlot();
    var i: usize = 0;
    while (i < Engine.CMD_QUEUE_MAX) : (i += 1) {
        try engine.postStanza(h, "x");
    }
    var full_err: ?anyerror = null;
    engine.postStanza(h, "x") catch |err| {
        full_err = err;
    };
    try std.testing.expectEqual(error.CommandQueueFull, full_err.?);

    i = 0;
    while (i < 128) : (i += 1) engine.stopSession(h, "done");

    try std.testing.expectEqual(Engine.CMD_QUEUE_MAX, engine.cmd_data_len);
    try std.testing.expectEqual(Engine.CMD_QUEUE_MAX + 1, engine.cmd_len);
    try std.testing.expectEqual(Engine.CMD_DATA_NODE_MAX, engine.cmd_data_nodes_total);
    try std.testing.expectEqual(@as(usize, Engine.CMD_NODE_CHUNK), engine.cmd_control_nodes_total);
    try std.testing.expectEqual(@as(u64, Engine.CMD_QUEUE_MAX + 1), engine.statsSnapshot().cmds_posted);

    engine.drainCommands();
    try std.testing.expectEqual(@as(usize, 0), engine.cmd_data_len);
    i = 0;
    while (i < 128) : (i += 1) engine.stopSession(h, "done");
    try std.testing.expectEqual(@as(usize, 1), engine.cmd_len);
    engine.drainCommands();
    try std.testing.expectEqual(@as(usize, 0), engine.cmd_len);
}

const CloseProbe = struct {
    const Record = struct {
        index: u32,
        generation: u32,
        reason_len: usize,
        reason: [128]u8,
        resolver_armed: bool,
    };

    records: [4]Record = undefined,
    count: usize = 0,

    fn reset(self: *CloseProbe) void {
        self.count = 0;
    }

    fn onEvent(ctx: ?*anyopaque, engine: *Engine, handle: Handle, ev: Event) void {
        const self: *CloseProbe = @ptrCast(@alignCast(ctx.?));
        const reason = switch (ev) {
            .closed => |r| r,
            else => return,
        };
        if (self.count >= self.records.len) return;
        const rec = &self.records[self.count];
        rec.index = handle.index;
        rec.generation = handle.generation;
        const n = @min(reason.len, rec.reason.len);
        @memcpy(rec.reason[0..n], reason[0..n]);
        rec.reason_len = n;
        rec.resolver_armed = engine.resolver_watch_armed;
        self.count += 1;
    }
};

test "engine: slot reuse preserves stop order and close reason" {
    const alloc = std.testing.allocator;
    var engine = try Engine.initTest(alloc);
    defer engine.deinit();
    engine.resolver.?.setServer(try std.net.Address.parseIp("127.0.0.1", 9));

    var probe = CloseProbe{};
    engine.setEventHandler(CloseProbe.onEvent, &probe);
    const config: SessionConfig = .{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "slot-reuse.test",
        .port = 5222,
    };

    const old_h = try engine.prepareSession(config);
    engine.stopSession(old_h, "old-stop");
    engine.sessionAt(old_h).?.fail("old-close");
    engine.reapDead();
    probe.reset();

    const new_h = try engine.prepareSession(config);
    try std.testing.expectEqual(old_h.index, new_h.index);
    try std.testing.expectEqual(old_h.generation +% 1, new_h.generation);

    try engine.postCommand(new_h, .start);
    try engine.postStanza(new_h, "<presence/>");
    engine.stopSession(new_h, "new-stop");

    try std.testing.expectEqual(@as(usize, 4), engine.cmd_len);
    const q0 = engine.cmd_head.?;
    const q1 = q0.next.?;
    const q2 = q1.next.?;
    const q3 = q2.next.?;
    try std.testing.expectEqual(old_h, q0.handle);
    try std.testing.expect(q0.cmd == .stop);
    try std.testing.expectEqual(new_h, q1.handle);
    try std.testing.expect(q1.cmd == .start);
    try std.testing.expectEqual(new_h, q2.handle);
    try std.testing.expect(q2.cmd == .stanza);
    try std.testing.expectEqual(new_h, q3.handle);
    switch (q3.cmd) {
        .stop => |reason| try std.testing.expectEqualStrings("new-stop", reason),
        else => return error.TestUnexpectedResult,
    }

    engine.drainCommands();
    try std.testing.expectEqual(@as(usize, 1), probe.count);
    const close = probe.records[0];
    try std.testing.expectEqual(new_h.index, close.index);
    try std.testing.expectEqual(new_h.generation, close.generation);
    try std.testing.expectEqualStrings("new-stop", close.reason[0..close.reason_len]);
    try std.testing.expect(close.resolver_armed);
    try std.testing.expectEqual(@as(u64, 0), engine.slotAt(new_h.index).?.control_state.load(.acquire));
    engine.reapDead();
}

fn stopSessionThread(engine: *Engine, h: Handle, reason: []const u8) void {
    engine.stopSession(h, reason);
}

test "engine: failed stop allocation cannot discard a coalesced stop" {
    var blocking = BlockingAlloc{ .inner = std.testing.allocator };
    var engine = try Engine.initTest(std.testing.allocator);
    defer engine.deinit();

    const h = try engine.allocSlot();
    const warm = try engine.acquireCmdNode(.control);
    engine.recycleCmdNode(warm);
    engine.allocator = blocking.allocator();

    blocking.armFailure(1);
    const thread = try std.Thread.spawn(.{}, stopSessionThread, .{ &engine, h, "first" });
    const hit = blocking.waitTarget();
    engine.stopSession(h, "second");
    blocking.release.store(true, .monotonic);
    thread.join();
    blocking.enabled.store(false, .monotonic);

    try std.testing.expect(hit);
    try std.testing.expectEqual(@as(usize, 1), engine.cmd_len);
    const queued = engine.cmd_head.?;
    try std.testing.expectEqual(h, queued.handle);
    switch (queued.cmd) {
        .stop => |reason| try std.testing.expectEqualStrings("second", reason),
        else => return error.TestUnexpectedResult,
    }
    engine.drainCommands();
    try std.testing.expectEqual(@as(usize, 0), engine.cmd_len);
}

const StanzaPressureResult = struct {
    accepted: std.atomic.Value(usize) = .init(0),
    rejected: std.atomic.Value(usize) = .init(0),
};

const StanzaPressureCtx = struct {
    engine: *Engine,
    handle: Handle,
    attempts: usize,
    result: *StanzaPressureResult,
};

fn postStanzaPressureThread(ctx: *StanzaPressureCtx) void {
    var i: usize = 0;
    while (i < ctx.attempts) : (i += 1) {
        ctx.engine.postStanza(ctx.handle, "x") catch {
            _ = ctx.result.rejected.fetchAdd(1, .monotonic);
            continue;
        };
        _ = ctx.result.accepted.fetchAdd(1, .monotonic);
    }
}

test "engine: concurrent stanza pressure respects node cap and leaves control headroom" {
    const alloc = std.testing.allocator;
    var engine = try Engine.initTest(alloc);
    defer engine.deinit();

    const h = try engine.allocSlot();
    var result = StanzaPressureResult{};
    const thread_count = 8;
    const attempts_each = Engine.CMD_QUEUE_MAX / 4;
    var contexts: [thread_count]StanzaPressureCtx = undefined;
    var threads: [thread_count]std.Thread = undefined;
    for (&contexts, 0..) |*ctx, i| {
        ctx.* = .{ .engine = &engine, .handle = h, .attempts = attempts_each, .result = &result };
        threads[i] = try std.Thread.spawn(.{}, postStanzaPressureThread, .{ctx});
    }
    for (threads) |t| t.join();

    try std.testing.expectEqual(@as(usize, Engine.CMD_QUEUE_MAX), result.accepted.load(.monotonic));
    try std.testing.expectEqual(@as(usize, thread_count * attempts_each - Engine.CMD_QUEUE_MAX), result.rejected.load(.monotonic));
    try std.testing.expectEqual(Engine.CMD_DATA_NODE_MAX, engine.cmd_data_nodes_total);
    try std.testing.expect(engine.cmd_data_nodes_total <= Engine.CMD_DATA_NODE_MAX);

    try engine.postCommand(h, .start);
    try std.testing.expectEqual(Engine.CMD_QUEUE_MAX + 1, engine.cmd_len);
    try std.testing.expect(engine.cmd_control_nodes_total <= Engine.CMD_CONTROL_NODE_MAX);
}

fn parkedCryptoWorker(release: *std.atomic.Value(bool)) void {
    while (!release.load(.acquire)) std.Thread.sleep(std.time.ns_per_ms);
}

test "engine: crypto derivation admission is capped with a visible refusal" {
    const alloc = std.testing.allocator;
    var engine = try Engine.initTest(alloc);
    defer engine.deinit();

    // Park a dummy in the worker slot so the admission path is deterministic:
    // jobs accumulate instead of racing a real PBKDF2 worker that drains them.
    var release = std.atomic.Value(bool).init(false);
    engine.crypto_thread = try std.Thread.spawn(.{}, parkedCryptoWorker, .{&release});
    defer release.store(true, .release);

    const h = Handle{ .index = 0, .generation = 0 };
    var accepted: usize = 0;
    while (accepted < Engine.CRYPTO_OUTSTANDING_MAX) : (accepted += 1) {
        try engine.queueDerive(h, "pw", "salt", 1, .sha256);
    }

    try std.testing.expectError(error.CryptoQueueFull, engine.queueDerive(h, "pw", "salt", 1, .sha256));
    try std.testing.expectEqual(Engine.CRYPTO_OUTSTANDING_MAX, engine.crypto_outstanding);
}

test "engine: SM unacked queue track/ack/drop incl. sequence wrap (T-9BC4D065)" {
    const alloc = std.testing.allocator;
    var engine = try Engine.initTest(alloc);
    defer engine.deinit();

    try engine.smRegisterFresh("s1");
    _ = try engine.smTrackSend("s1", "<m1/>");
    _ = try engine.smTrackSend("s1", "<m2/>");
    _ = try engine.smTrackSend("s1", "<m3/>");
    engine.smAck("s1", 2);
    const q = engine.sm_queues.getPtr("s1").?;
    try std.testing.expectEqual(@as(usize, 1), q.entries.items.len);
    try std.testing.expectEqualStrings("<m3/>", q.entries.items[0].bytes);

    // Wrap: with only near-wrap entries in flight (the realistic case —
    // h advances as the peer handles our stanzas), acks across the 2^32
    // boundary must drop the right prefix.
    engine.smAck("s1", 3);
    try std.testing.expectEqual(@as(usize, 0), q.entries.items.len);
    q.next_seq = 0xFFFF_FFFE;
    _ = try engine.smTrackSend("s1", "<m4/>"); // seq FFFE
    _ = try engine.smTrackSend("s1", "<m5/>"); // seq FFFF
    _ = try engine.smTrackSend("s1", "<m6/>"); // seq 0 (wrapped)
    engine.smAck("s1", 0xFFFF_FFFF);
    try std.testing.expectEqual(@as(usize, 1), q.entries.items.len);
    try std.testing.expectEqualStrings("<m6/>", q.entries.items[0].bytes);
    engine.smAck("s1", 0); // wrapped h acks the m6 entry too
    try std.testing.expectEqual(@as(usize, 0), q.entries.items.len);

    try std.testing.expectEqual(@as(u32, 0), engine.smDrop("s1"));
    try std.testing.expect(engine.sm_queues.getPtr("s1") == null);
}

test "engine: startSession from a foreign thread launches via the mailbox (T237)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    const Probe = struct {
        closes: std.atomic.Value(u32) = .init(0),
        fn onEvent(ctx: ?*anyopaque, _: *Engine, _: Handle, ev: Event) void {
            const p: *@This() = @ptrCast(@alignCast(ctx.?));
            if (ev == .closed) _ = p.closes.fetchAdd(1, .monotonic);
        }
    };
    var probe = Probe{};
    eng.setEventHandler(Probe.onEvent, &probe);

    // Started from the main thread while the loop is not ours: the session
    // must be slotted synchronously but launched by the loop thread.
    const h = try eng.startSession(.{
        .host = "127.0.0.1", // nothing listens here: the launch fails fast
        .port = 1,
        .domain = "localhost",
        .user = "u",
        .password = "p",
        .resource = "r",
    });
    try std.testing.expect(eng.slotAt(h.index) != null);

    try eng.run();
    eng.waitLoopExit(); // joins once the refused session has been reaped
    try std.testing.expectEqual(@as(u32, 1), probe.closes.load(.monotonic));
}

test "engine: deinit with one live session never hangs (T252)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);

    // A live, never-touched session: the loop thread parks in kevent.
    var fds: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.Socketpair;
    const h = try eng.attachFd(fds[0], .{
        .domain = "localhost",
        .user = "u",
        .password = "p",
        .resource = "r",
    });
    _ = h;
    try eng.run();
    std.Thread.sleep(20 * std.time.ns_per_ms); // let the loop park

    // deinit wakes the loop and joins it; the wake re-checks run_gen
    // against the loop's snapshot, so the loop exits instead of re-parking.
    eng.deinit();
    std.posix.close(fds[1]);
}

test "engine: the wake pipe is created and staged at init (T286/T291)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    try std.testing.expect(eng.wake_pipe[0] >= 0);
    try std.testing.expect(eng.wake_pipe[1] >= 0);
    var staged_wake = false;
    for (eng.changes.items) |ch| {
        if (ch.ident == @as(usize, @intCast(eng.wake_pipe[0])) and
            ch.filter == std.c.EVFILT.READ and
            ch.flags & std.c.EV.ADD != 0 and
            ch.udata == Engine.WAKE_UDATA) staged_wake = true;
    }
    try std.testing.expect(staged_wake);

    var wbuf: [1]u8 = undefined;
    try std.testing.expectError(error.WouldBlock, posix.read(eng.wake_pipe[0], &wbuf));
}

test "engine: wake pipe never blocks on un-read staged changes (T236)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    // No loop is running: with a blocking write end the 16 KiB pipe fills
    // after ~8192 of these and the caller hangs forever (pre-fix behavior).
    // Nonblocking unconditional writes may fill the pipe — that is safe by
    // construction (a nonempty pipe keeps READ armed; EAGAIN is a no-op).
    const h = Handle{ .index = 0, .generation = 0 };
    var i: usize = 0;
    while (i < 20000) : (i += 1) eng.addRead(999_999, h);

    var wbuf: [128]u8 = undefined;
    try std.testing.expect((try posix.read(eng.wake_pipe[0], &wbuf)) > 0);
    eng.requestWake();
    // Drain to empty; a post-drain wake must leave exactly one byte.
    var drained: usize = 0;
    while (posix.read(eng.wake_pipe[0], &wbuf)) |r| {
        drained += r;
        if (drained >= 1 << 20) break;
    } else |_| {}
    const before = eng.stats.wakes_written.load(.monotonic);
    eng.requestWake();
    try std.testing.expect(eng.stats.wakes_written.load(.monotonic) > before);
    try std.testing.expectEqual(@as(usize, 1), try posix.read(eng.wake_pipe[0], &wbuf));

    // requestWake from the thread the loop runs on must not write.
    eng.loop_tid.store(std.Thread.getCurrentId(), .release);
    defer eng.loop_tid.store(0, .release);
    eng.requestWake();
    try std.testing.expectError(error.WouldBlock, posix.read(eng.wake_pipe[0], &wbuf));
}

fn countingTimerCb(ctx: ?*anyopaque, engine: *Engine) void {
    _ = engine;
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
}

test "engine: a connecting fd arms write before read (T297)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds) != 0)
        return error.Socketpair;
    const fd = fds[0];
    defer posix.close(fds[1]);
    const h = try eng.prepareSession(.{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "127.0.0.1",
        .port = 5222,
    });
    eng.wireConnectingFd(h, fd);

    var saw_read = false;
    var saw_write = false;
    for (eng.changes.items) |ch| {
        if (ch.ident != @as(usize, @intCast(fd))) continue;
        if (ch.filter == std.c.EVFILT.READ) saw_read = true;
        if (ch.filter == std.c.EVFILT.WRITE) saw_write = true;
    }
    try std.testing.expect(!saw_read);
    try std.testing.expect(saw_write);
    const s = eng.sessionAt(h).?;
    try std.testing.expect(!s.read_registered);
    try std.testing.expect(s.write_registered);

    try s.onWritable(&eng);
    try std.testing.expect(s.read_registered);
    try std.testing.expect(!s.write_registered);
    var saw_read_add = false;
    var saw_write_delete = false;
    for (eng.changes.items) |ch| {
        if (ch.ident != @as(usize, @intCast(fd))) continue;
        if (ch.filter == std.c.EVFILT.READ and ch.flags & std.c.EV.ADD != 0) saw_read_add = true;
        if (ch.filter == std.c.EVFILT.WRITE and ch.flags & std.c.EV.DELETE != 0) saw_write_delete = true;
    }
    try std.testing.expect(saw_read_add);
    try std.testing.expect(saw_write_delete);

    s.fail("test-done");
    eng.reapDead();
}

test "engine: schedule rejects a negative delay without arming anything" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();
    var fired: usize = 0;
    eng.changes_lock.lock();
    const initial_changes = eng.changes.items.len;
    eng.changes_lock.unlock();
    try std.testing.expectError(error.InvalidDelay, eng.schedule(-1, countingTimerCb, &fired));
    try std.testing.expectEqual(@as(usize, 0), eng.timersPending());
    eng.changes_lock.lock();
    defer eng.changes_lock.unlock();
    try std.testing.expectEqual(initial_changes, eng.changes.items.len);
}

test "engine: timer EV_ERROR receipt drops the timer without firing it" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();
    var fired: usize = 0;
    const rejected = try eng.schedule(10, countingTimerCb, &fired);
    const ok = try eng.schedule(10, countingTimerCb, &fired);

    // Kernel rejection of the EV_ADD: flags EV_ERROR, errno in data.
    var receipt = kev(rejected, std.c.EVFILT.TIMER, std.c.EV.ERROR, rejected);
    receipt.data = @intFromEnum(posix.E.NOMEM);
    eng.onTimerEvent(receipt);
    try std.testing.expectEqual(@as(usize, 0), fired);
    try std.testing.expectEqual(@as(usize, 1), eng.timersPending());

    // Receipt for a token with no entry (e.g. EV_DELETE after dispatch): inert.
    eng.onTimerEvent(receipt);
    try std.testing.expectEqual(@as(usize, 0), fired);

    // A real expiry still fires the other timer exactly once.
    const expiry = kev(ok, std.c.EVFILT.TIMER, 0, ok);
    eng.onTimerEvent(expiry);
    eng.onTimerEvent(expiry);
    try std.testing.expectEqual(@as(usize, 1), fired);
    try std.testing.expectEqual(@as(usize, 0), eng.timersPending());
}

test "engine: the resolver is built at init, never on the loop" {
    // Resolver construction reads resolv.conf from disk; doing it in
    // Engine.init keeps that file I/O off the event loop for every
    // later launchSession.
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();
    try std.testing.expect(eng.resolver != null);
}

test "engine: the verified TLS contexts are trust-loaded at init, never on the loop" {
    // The system trust store load walks the CA certificate directory;
    // doing it in Engine.init keeps that file I/O off the event loop for
    // every later begin_tls, so a first verified session cannot stall the
    // sessions that never consult the store (same rule as the resolver).
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();
    try std.testing.expect(eng.tls_ctx_ca != null);
    try std.testing.expect(eng.tls_ctx_dane != null);
}

test "engine: a full slot map releases the prepared session (T283)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    eng.hi.store(Engine.CHUNK * Engine.MAX_CHUNKS, .monotonic);
    defer eng.hi.store(0, .monotonic);
    try std.testing.expectError(error.TooManySessions, eng.prepareSession(.{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "full.test",
        .port = 5222,
    }));
    try std.testing.expectEqual(@as(usize, 0), eng.live_count.load(.monotonic));
}

test "engine: resolver counters reach the xmppc dump after a lookup" {
    // Goal: a hostname launch publishes every resolver counter for consumer
    // readers without exposing the engine-owned plain fields. Method: seed
    // the resolver, run the real launch path, and format the public dump.
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();
    eng.resolver.?.setServer(try std.net.Address.parseIp("127.0.0.1", 9));
    eng.resolver.?.stale_serves = 1;
    eng.resolver.?.evict_scans = 2;
    eng.resolver.?.too_many_jobs = 3;
    eng.resolver.?.malformed_replies = 4;
    eng.resolver.?.unmatched_replies = 5;
    eng.resolver.?.stale_icmp = 6;
    eng.resolver.?.kevent_errors = 7;
    eng.resolver.?.udp_errors = 8;

    const h = try eng.prepareSession(.{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "publish.test",
        .port = 5222,
    });
    eng.launchSession(h);
    defer {
        eng.sessionAt(h).?.fail("test-done");
        eng.reapDead();
    }

    var buf: [512]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buf);
    try writer.print("{f}", .{eng.resolverCounterDump()});
    try std.testing.expectEqualStrings(
        "xmppc dns counters: stale_serves=1 evict_scans=2 too_many_jobs=3 " ++
            "malformed_replies=4 unmatched_replies=5 stale_icmp=6 " ++
            "kevent_errors=7 udp_errors=8",
        writer.buffered(),
    );
}

test "engine: the resolver watch registers its kqueue, not a tick" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    eng.resolver = Resolver.init(alloc);
    eng.resolver.?.setServer(try std.net.Address.parseIp("127.0.0.1", 9));
    eng.resolver.?.setCallback(.{ .ctx = &eng, .fun = Engine.onDnsResult });

    const h = try eng.prepareSession(.{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "watchme.invalid",
        .port = 5222,
    });
    eng.launchSession(h);
    try std.testing.expect(eng.resolver_watch_armed);

    const kq_fd = eng.resolver.?.kqFd();
    var saw_kq = false;
    var saw_timer = false;
    for (eng.changes.items) |ch| {
        if (ch.filter == std.c.EVFILT.TIMER) saw_timer = true;
        if (ch.filter == std.c.EVFILT.READ and ch.ident == @as(usize, @intCast(kq_fd))) saw_kq = true;
    }
    try std.testing.expect(saw_kq);
    try std.testing.expect(!saw_timer);

    eng.sessionAt(h).?.fail("test-done");
    eng.reapDead();
}
test "engine: a session that dies mid-resolve frees the resolver job" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    eng.resolver = Resolver.init(alloc);
    eng.resolver.?.setServer(try std.net.Address.parseIp("127.0.0.1", 9));
    eng.resolver.?.setCallback(.{ .ctx = &eng, .fun = Engine.onDnsResult });

    const h = try eng.prepareSession(.{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "resolveme.invalid",
        .port = 5222,
    });
    eng.launchSession(h);
    const s = eng.sessionAt(h).?;
    try std.testing.expect(s.phase == .resolving);
    try std.testing.expectEqual(@as(usize, 1), eng.resolver.?.jobs.items.len);

    s.fail("test-stop");
    try std.testing.expectEqual(@as(usize, 0), eng.resolver.?.jobs.items.len);
    eng.reapDead();
}

test "engine: a DNS answer for a reaped session is freed, not leaked" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    eng.resolver = Resolver.init(alloc);
    eng.resolver.?.setServer(try std.net.Address.parseIp("127.0.0.1", 9));
    eng.resolver.?.setCallback(.{ .ctx = &eng, .fun = Engine.onDnsResult });

    const h = try eng.prepareSession(.{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "gone.invalid",
        .port = 5222,
    });
    eng.launchSession(h);
    eng.sessionAt(h).?.fail("test-stop");
    eng.reapDead();

    // The slot is reaped and its generation advanced; a late answer
    // decodes to no session. If the orphan path forgot deinitOn the
    // testing allocator reports the leaked host and slice.
    const host = try alloc.dupe(u8, "gone.invalid");
    const targets = try alloc.alloc(@import("dns_async").Target, 1);
    targets[0] = .{
        .addr = try std.net.Address.parseIp("127.0.0.1", 5222),
        .host = host,
        .tlsa = &.{},
        .tlsa_status = .absent,
        .is_direct_tls = false,
    };
    Engine.onDnsResult(&eng, h.encode(), .resolved, .{ .targets = targets });
}

test "engine: a generation bump right after run stops the loop (T252)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    var fired: usize = 0;
    // A long pending timer keeps the loop alive: a loop that snapshots the
    // generation after the bump below parks in kevent() until the timer
    // expires, so the race would hang the join.
    _ = try eng.schedule(60_000, countingTimerCb, &fired);

    try eng.run();
    // Reproduce the T252 window on this thread: the deinit-style bump lands
    // before the freshly spawned loop thread reads run_gen. The loop must
    // exit because its generation ARGUMENT is stale; a loop that snapshots
    // run_gen after the bump never sees a mismatch.
    _ = eng.run_gen.fetchAdd(1, .acq_rel);
    eng.requestWake();

    const Ctx = struct {
        eng: *Engine,
        done: std.atomic.Value(bool) = .init(false),
        fn joinThread(self: *@This()) void {
            if (self.eng.thread) |*t| {
                t.join();
                self.eng.thread = null;
            }
            self.done.store(true, .release);
        }
    };
    var ctx = Ctx{ .eng = &eng };
    const jt = try std.Thread.spawn(.{}, Ctx.joinThread, .{&ctx});

    // Watchdog: a hung loop fails the test instead of hanging the suite.
    const deadline = std.time.milliTimestamp() + 5000;
    while (!ctx.done.load(.acquire) and std.time.milliTimestamp() < deadline) {
        std.Thread.sleep(5 * std.time.ns_per_ms);
    }
    if (!ctx.done.load(.acquire)) {
        // The loop consumed the wake above and re-parked. One more wake
        // always releases it (level-triggered READ on the wake pipe) and
        // the generation bump is seen at the next loop condition, so the
        // joiner is joined and the engine torn down before the test fails;
        // detaching would strand the joiner on this stack frame.
        eng.requestWake();
        jt.join();
        eng.deinit();
        return error.WatchdogLoopDidNotExit;
    }
    jt.join();

    eng.deinit();
    try std.testing.expectEqual(@as(usize, 0), fired);
}

test "engine: loopOnce with a stale generation returns before the wait (T252)" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();

    // A pending timer keeps the call eligible to wait.
    var fired: usize = 0;
    _ = try eng.schedule(250, countingTimerCb, &fired);

    const gen = eng.run_gen.fetchAdd(1, .acq_rel) +% 1; // run()'s snapshot
    // The stop bump and its wake land before loopOnce drains: the drain
    // consumes the wake byte, so only the post-drain generation re-check
    // returns before kevent(). Without it the call waits out the timer and
    // reports success instead of Stopping. The wake read is the order
    // proof: a re-check moved before the drain returns Stopping without
    // consuming the byte, which reopens the race (a bump landing while
    // the drain runs is then never seen).
    const wakes_before = eng.stats.wakes_read.load(.monotonic);
    _ = eng.run_gen.fetchAdd(1, .acq_rel);
    eng.requestWake();
    try std.testing.expectError(error.Stopping, eng.loopOnce(gen));
    try std.testing.expect(eng.stats.wakes_read.load(.monotonic) > wakes_before);
    try std.testing.expectEqual(@as(usize, 0), fired);
}

/// Minimal UDP DNS fake for the policy tests: answers _xmpps SRV with
/// NODATA, _xmpp SRV with one t.test:target_port target, A with 127.0.0.1, and
/// everything else (AAAA, TLSA) NODATA. TLSA queries are only counted.
const PolicyDns = struct {
    udp_fd: posix.fd_t,
    port: u16,
    target_port: std.atomic.Value(u16) = std.atomic.Value(u16).init(5222),
    alive: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    tlsa_recvd: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    thread: std.Thread = undefined,

    fn run(self: *PolicyDns) void {
        var buf: [2048]u8 = undefined;
        var out: [2048]u8 = undefined;
        while (self.alive.load(.acquire)) {
            var pfd = [1]posix.pollfd{.{ .fd = self.udp_fd, .events = std.c.POLL.IN, .revents = 0 }};
            _ = posix.poll(&pfd, 50) catch return;
            if (pfd[0].revents == 0) continue;
            var peer: posix.sockaddr = undefined;
            var plen: posix.socklen_t = @sizeOf(posix.sockaddr);
            const n = posix.recvfrom(self.udp_fd, &buf, 0, &peer, &plen) catch continue;
            const resp_len = self.answer(&out, buf[0..n]);
            if (resp_len > 0) _ = posix.sendto(self.udp_fd, out[0..resp_len], 0, &peer, plen) catch {};
        }
    }

    fn answer(self: *PolicyDns, out: []u8, pkt: []const u8) usize {
        // Question name in dotted form; query packets carry one question.
        var name_buf: [255]u8 = undefined;
        var name_len: usize = 0;
        var i: usize = 12;
        while (i < pkt.len and pkt[i] != 0) {
            const llen: usize = pkt[i];
            i += 1;
            if (i + llen > pkt.len or name_len + llen + 1 > name_buf.len) return 0;
            if (name_len != 0) {
                name_buf[name_len] = '.';
                name_len += 1;
            }
            @memcpy(name_buf[name_len..][0..llen], pkt[i..][0..llen]);
            name_len += llen;
            i += llen;
        }
        i += 1; // root zero
        if (i + 4 > pkt.len) return 0;
        const qname = name_buf[0..name_len];
        const qtype = std.mem.readInt(u16, pkt[i..][0..2], .big);
        const q_end = i + 4;
        if (qtype == wire.TYPE_TLSA) _ = self.tlsa_recvd.fetchAdd(1, .monotonic);

        @memcpy(out[0..12], pkt[0..12]);
        out[2] = 0x81; // standard response, NOERROR
        out[3] = 0x80;
        @memset(out[8..12], 0);
        @memcpy(out[12..q_end], pkt[12..q_end]);
        var pos = q_end;
        var ancount: u16 = 0;
        if (qtype == wire.TYPE_SRV and !std.mem.startsWith(u8, qname, "_xmpps")) {
            const rr = [_]u8{
                0xC0, 0x0C, // name -> question
                0, wire.TYPE_SRV, 0, 1, // type, class IN
                0, 0, 0, 60, // ttl
                0, 14, // rdlength
                0, 0, // priority
                0, 0, // weight
                0x14, 0x76, // port, overwritten below
                1,    't',
                4,    't',
                'e',  's',
                't',  0,
            };
            @memcpy(out[pos..][0..rr.len], &rr);
            std.mem.writeInt(u16, out[pos + 16 ..][0..2], self.target_port.load(.monotonic), .big);
            pos += rr.len;
            ancount = 1;
        } else if (qtype == wire.TYPE_A) {
            const rr = [_]u8{
                0xC0, 0x0C, 0, 1,  0, 1,
                0,    0,    0, 60, 0, 4,
                127,  0,    0, 1,
            };
            @memcpy(out[pos..][0..rr.len], &rr);
            pos += rr.len;
            ancount = 1;
        }
        std.mem.writeInt(u16, out[6..8], ancount, .big);
        return pos;
    }
};

fn startPolicyDns() !*PolicyDns {
    const srv = try std.testing.allocator.create(PolicyDns);
    srv.* = .{
        .udp_fd = try posix.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.NONBLOCK, 0),
        .port = 0,
    };
    const bind_addr = try std.net.Address.parseIp("127.0.0.1", 0);
    try posix.bind(srv.udp_fd, &bind_addr.any, bind_addr.getOsSockLen());
    var actual: posix.sockaddr = undefined;
    var slen: posix.socklen_t = @sizeOf(posix.sockaddr);
    try posix.getsockname(srv.udp_fd, &actual, &slen);
    srv.port = std.net.Address.initPosix(@alignCast(&actual)).getPort();
    srv.thread = try std.Thread.spawn(.{}, PolicyDns.run, .{srv});
    return srv;
}

fn stopPolicyDns(srv: *PolicyDns) void {
    srv.alive.store(false, .release);
    srv.thread.join();
    posix.close(srv.udp_fd);
    std.testing.allocator.destroy(srv);
}

test "engine: pkix_only resolution sends zero TLSA queries" {
    const alloc = std.testing.allocator;
    var eng = try Engine.initTest(alloc);
    defer eng.deinit();
    eng.default_tls_policy = .pkix_only;

    const srv = try startPolicyDns();
    defer stopPolicyDns(srv);

    // The session dials the SRV target's port: use an ephemeral
    // listener, not 5222 where a live xmppd answers on this host.
    const lfd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    defer posix.close(lfd);
    try posix.bind(lfd, &(try std.net.Address.parseIp("127.0.0.1", 0)).any, @sizeOf(posix.sockaddr.in));
    var laddr: posix.sockaddr = undefined;
    var llen: posix.socklen_t = @sizeOf(posix.sockaddr);
    try posix.getsockname(lfd, &laddr, &llen);
    try posix.listen(lfd, 1);
    srv.target_port.store(std.net.Address.initPosix(@alignCast(&laddr)).getPort(), .monotonic);

    eng.resolver = Resolver.init(alloc);
    eng.resolver.?.setServer(try std.net.Address.parseIp("127.0.0.1", srv.port));
    eng.resolver.?.setCallback(.{ .ctx = &eng, .fun = Engine.onDnsResult });

    const h = try eng.prepareSession(.{
        .domain = "probe.test",
        .user = "u",
        .password = "p",
        .host = "x.test",
        .port = 5222,
    });
    eng.launchSession(h);
    const s = eng.sessionAt(h).?;

    // Resolve through the real chain (_xmpps NODATA -> _xmpp SRV -> A/AAAA).
    var spins: usize = 0;
    while (s.phase == .resolving and spins < 400) : (spins += 1)
        eng.resolver.?.step(10);

    try std.testing.expect(s.resolution != null);
    try std.testing.expectEqual(@as(u32, 0), srv.tlsa_recvd.load(.monotonic));
    // The resolved target must carry the ephemeral listener's port,
    // not the rdata's placeholder; the session dials what it resolved.
    try std.testing.expect(s.resolution.?.targets.len >= 1);
    try std.testing.expectEqual(srv.target_port.load(.monotonic), s.resolution.?.targets[0].addr.getPort());
}
