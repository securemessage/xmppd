//! # EventLoop — kqueue/kevent wrapper for event-driven daemons
//!
//! A thin, reusable abstraction over FreeBSD's kqueue(2) event notification system.
//! Designed for high-concurrency servers that manage thousands of persistent connections
//! (XMPP, WebSocket, IRC) without dedicating a thread or process to each one.
//!
//! ## Design Rationale
//!
//! XMPP connections are **persistent** — a user stays connected for hours or days, not
//! seconds like HTTP. A server with 10,000 online users needs 10,000 concurrent TCP streams.
//! Thread-per-connection would consume gigabytes of stack space and suffer context-switch
//! overhead. kqueue provides O(1) event dispatch regardless of connection count.
//!
//! ## Architecture
//!
//! - **Zero allocations in the hot path** — the event buffer is pre-allocated at init time.
//!   `poll()` returns a slice into this buffer; no allocation per call.
//! - **No global state** — multiple independent `EventLoop` instances are allowed.
//!   This enables future multi-threaded designs where each thread owns its own loop.
//! - **Typed event union** — consumers pattern-match on `Event` variants instead of
//!   interpreting raw `kevent` struct fields. This eliminates a class of bugs where
//!   filter type and data interpretation are mismatched.
//! - **Automatic signal masking** — `addSignal()` calls `sigprocmask()` to block the
//!   signal from default delivery, ensuring it's only received via kqueue.
//!
//! ## Future Portability
//!
//! This module targets FreeBSD's kqueue exclusively. A future `epoll` backend for Linux
//! would implement the same public API using `epoll_create1`, `epoll_ctl`, `epoll_wait`,
//! `signalfd`, and `timerfd_create`. The consumer code would not change.
//!
//! ## Example Usage
//!
//! ```zig
//! var loop = try EventLoop.init(std.heap.page_allocator, 256);
//! defer loop.deinit();
//!
//! // Register a listening socket for incoming connections
//! try loop.addFd(listen_fd, .read, @intFromPtr(my_listener));
//!
//! // Register graceful shutdown signal
//! try loop.addSignal(std.posix.SIG.TERM);
//!
//! // Main event loop
//! while (running) {
//!     const events = try loop.poll(null);
//!     for (events) |ev| {
//!         switch (ev) {
//!             .fd_readable => |e| handleRead(e),
//!             .fd_writable => |e| handleWrite(e),
//!             .timer => |t| handleTimeout(t),
//!             .signal => |s| if (s.signo == std.posix.SIG.TERM) running = false,
//!             .process_exit => |p| handleChildExit(p),
//!         }
//!     }
//! }
//! ```

const std = @import("std");
const posix = std.posix;
const metrics = @import("metrics.zig");
const token_kinds = @import("token_kinds");
const Token = @import("net_token").Token;

// ============================================================================
// Public Types
// ============================================================================

/// An event returned by `poll()`. Consumers switch on the active variant to
/// determine what happened and which resource it concerns.
pub const Event = union(enum) {
    /// A file descriptor (socket, pipe, etc.) has data available to read,
    /// or a listening socket has a new connection ready to accept.
    /// The `data` field contains the number of bytes available (for sockets)
    /// or the backlog count (for listeners).
    fd_readable: FdEvent,

    /// A file descriptor is ready for writing (buffer space available in the
    /// kernel send buffer). Register this when a non-blocking `write()` returns
    /// `EAGAIN`, and unregister when the write buffer is fully drained.
    fd_writable: FdEvent,

    /// A timer has fired. For one-shot timers, the timer is automatically
    /// removed after firing. For repeating timers, it will fire again after
    /// the configured interval.
    timer: TimerEvent,

    /// A signal was received. The signal was previously registered with
    /// `addSignal()` and is blocked from default delivery.
    signal: SignalEvent,

    /// A monitored child process has exited. The exit status is available
    /// in the `status` field.
    process_exit: ProcessEvent,

    /// An error occurred on a file descriptor (e.g., connection reset).
    /// The fd should be closed and cleaned up.
    fd_error: FdEvent,

    /// An EVFILT_USER knote fired. The loop owns one self-wake knote
    /// (SELF_WAKE_IDENT), registered at init, for intra-thread re-drives.
    user: UserEvent,
};

/// Ident of the loop's self-wake knote (EVFILT_USER): an intra-thread
/// re-drive that exists on every loop regardless of worker topology.
pub const SELF_WAKE_IDENT: usize = std.math.maxInt(usize);

/// Information about a file descriptor event.
pub const FdEvent = struct {
    /// The file descriptor that triggered the event.
    fd: posix.fd_t,
    /// Opaque user data associated with this fd (set during `addFd()`).
    /// Typically used to store a pointer to the connection object.
    udata: usize,
    /// Number of bytes available (read) or buffer space available (write).
    /// For listener sockets, this is the number of pending connections.
    data: i64,
};

/// Information about a timer event.
pub const TimerEvent = struct {
    /// The timer identifier (set during `addTimer()`).
    ident: usize,
    /// Opaque user data associated with this timer (set during `addTimer()`).
    /// Core registrations carry a Token here.
    udata: usize,
    /// Number of times the timer has fired since last `poll()` call.
    /// Normally 1, but can be >1 if the event loop was delayed.
    overrun: i64,
    /// True when this event is not a firing but the kernel's rejection of
    /// the timer's own registration: the EV_ERROR receipt for its EV_ADD,
    /// surfaced here instead of being dropped so the owner learns that the
    /// deadline it believes in does not exist. The owner must not treat it
    /// as elapsed time: a retry or backoff re-armed through its ordinary
    /// deferral path keeps its interval, while an immediate fire would
    /// spin the loop as every re-arm fails the same way.
    arm_failed: bool,
};

/// Information about a signal event.
pub const SignalEvent = struct {
    /// The signal number (e.g., `std.posix.SIG.TERM`).
    signo: u32,
};

/// Information about a child process exit event.
pub const ProcessEvent = struct {
    /// The PID of the child process that exited.
    pid: posix.pid_t,
    /// The raw exit status (use `std.posix.W` helpers to interpret).
    status: u32,
};

/// Information about an EVFILT_USER event.
pub const UserEvent = struct {
    /// The knote identifier (SELF_WAKE_IDENT for the loop's own re-drive).
    ident: usize,
    /// The knote's data payload.
    data: i64,
};

/// Which I/O direction to monitor on a file descriptor.
pub const Filter = enum {
    /// Monitor for readability (data available, or new connection on listener).
    read,
    /// Monitor for writability (send buffer has space).
    write,
};

/// A descriptor for registering an fd with the event loop in bulk.
/// Used with `addFds()` and `removeFds()` to batch multiple fd
/// registrations into a single `kevent()` syscall.
pub const FdRegistration = struct {
    /// The file descriptor to register.
    fd: posix.fd_t,
    /// Which direction to monitor.
    filter: Filter,
    /// Opaque user data returned with events for this fd.
    udata: usize,
};

/// Accumulates a mixed batch of kqueue changes (adds, removes, enables,
/// disables, timers, signals) for submission in a single `kevent()` syscall.
///
/// This is the idiomatic way to use kqueue — build up a changelist during
/// your event processing loop, then flush everything (and wait) in one call.
///
/// ## Example
///
/// ```zig
/// var batch = ChangeList.init(&scratch_buf);
///
/// // Process events, accumulate changes
/// for (events) |ev| {
///     switch (ev) {
///         .fd_readable => |e| {
///             // Accepted a new connection — register it
///             batch.addRead(new_fd, conn_id) catch break;
///             // Done writing to old connection — stop monitoring writes
///             batch.removeWrite(old_fd) catch break;
///         },
///     }
/// }
///
/// // Flush all changes AND wait for next events — single syscall
/// const next_events = try loop.submitAndPoll(batch.slice(), null);
/// ```
pub const ChangeList = struct {
    buf: []posix.Kevent,
    len: usize = 0,
    /// fds purged via purgeFd() in this flush cycle (closed or about to be).
    /// A subsequent addRead/addWrite for the same number clears the mark —
    /// that is the fd number legitimately reused by a fresh connection.
    purged: [64]posix.fd_t = undefined,
    purged_len: usize = 0,

    /// Slots held back for the per-iteration IPC reconcile (S10), which must
    /// be able to stage its own changes even when the batch is otherwise full.
    /// Ordinary appends stop at buf.len - reserved.
    reserved: usize = 0,
    /// Set while the reconciler stages, letting it spend the reserved tail.
    spending_reserved: bool = false,

    /// Stages skipped because the fd was closed (S28). Counted and logged at
    /// debug level so a caller repeatedly staging a dead fd is observable.
    closed_fd_skips: u64 = 0,

    /// Initialize a changelist backed by the given scratch buffer.
    /// The buffer determines the maximum number of changes per batch.
    pub fn init(buf: []posix.Kevent) ChangeList {
        return .{ .buf = buf };
    }

    /// Guard for every fd-keyed stage. A closed connection keeps fd = -1, so
    /// @intCast(-1) would panic in a safe build, and even a valid-looking
    /// number could land on an unrelated connection that reused the fd this
    /// iteration. Skips are counted and logged at debug rather than swallowed
    /// silently, so a caller staging dead fds in a loop is visible (S28).
    fn skipClosedFd(self: *ChangeList, fd: posix.fd_t, comptime op: []const u8) bool {
        if (fd >= 0) return false;
        self.closed_fd_skips += 1;
        std.log.scoped(.xmppd).debug("changelist: skipped {s} on a closed fd", .{op});
        return true;
    }

    /// Hold back `n` slots for the reconciler. Must be smaller than the buffer.
    pub fn reserve(self: *ChangeList, n: usize) void {
        self.reserved = n;
    }

    /// Let the following appends spend the reserved tail. Bracket with
    /// endReserved(); the reconciler is the only intended caller.
    pub fn beginReserved(self: *ChangeList) void {
        self.spending_reserved = true;
    }

    pub fn endReserved(self: *ChangeList) void {
        self.spending_reserved = false;
    }

    /// Reset the changelist for reuse (zero-cost — just resets the length).
    /// The reservation survives: it is set once per loop, not per batch.
    pub fn reset(self: *ChangeList) void {
        self.len = 0;
        self.purged_len = 0;
        self.spending_reserved = false;
    }

    /// Returns the accumulated changes as a slice for `submitAndPoll()`.
    pub fn slice(self: *const ChangeList) []const posix.Kevent {
        return self.buf[0..self.len];
    }

    /// Number of changes accumulated so far.
    pub fn count(self: *const ChangeList) usize {
        return self.len;
    }

    /// Add an fd for read monitoring.
    pub fn addRead(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "addRead")) return;
        self.untrackPurged(fd); // fd number legitimately reused by a new owner
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.ADD | std.c.EV.ENABLE, udata));
    }

    /// Add an fd for write monitoring.
    pub fn addWrite(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "addWrite")) return;
        self.untrackPurged(fd);
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.ADD | std.c.EV.ENABLE, udata));
    }

    /// Remove read monitoring for an fd.
    pub fn removeRead(self: *ChangeList, fd: posix.fd_t) !void {
        if (self.skipClosedFd(fd, "removeRead")) return;
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.DELETE, 0));
    }

    /// Remove write monitoring for an fd.
    pub fn removeWrite(self: *ChangeList, fd: posix.fd_t) !void {
        if (self.skipClosedFd(fd, "removeWrite")) return;
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.DELETE, 0));
    }

    /// Add a one-shot read monitor (fires once when readable, then auto-removes).
    pub fn addReadOnce(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "addReadOnce")) return;
        self.untrackPurged(fd);
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.ONESHOT, udata));
    }

    /// Add a one-shot write monitor (fires once when writable, then auto-removes).
    /// Idiomatic for flush-on-demand: register when data is queued, fires once
    /// kernel send buffer has space.
    pub fn addWriteOnce(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "addWriteOnce")) return;
        self.untrackPurged(fd);
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.ONESHOT, udata));
    }

    /// Enable read monitoring for an fd (must be previously added).
    ///
    /// `udata` must repeat the registration's tag. FreeBSD rewrites an
    /// existing knote's udata on every change to it (kern_event.c,
    /// kqueue_register), so a toggle that omits the tag leaves the filter
    /// enabled but delivering 0: the loop can no longer route the event.
    pub fn enableRead(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "enableRead")) return;
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.ENABLE, udata));
    }

    /// Disable read monitoring for an fd without removing it. `udata` must
    /// repeat the registration's tag, for the reason given on `enableRead`.
    pub fn disableRead(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "disableRead")) return;
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.DISABLE, udata));
    }

    /// Add an fd's write filter registered but disabled, in DISPATCH
    /// mode: every delivery auto-disables the knote, so arming after a
    /// real EAGAIN is a bare `enableWrite` and a drained flush needs no
    /// EV_DELETE (ADR-2). Registered once at accept for the fd's life;
    /// a second registration for the same fd updates udata and keeps
    /// the disabled+dispatch flags.
    pub fn addWriteDisabled(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "addWriteDisabled")) return;
        self.untrackPurged(fd);
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.ADD | std.c.EV.DISABLE | std.c.EV.DISPATCH, udata));
    }

    /// Enable write monitoring for an fd (must be previously added).
    /// On a DISPATCH knote this is the only arm needed after EAGAIN:
    /// one delivery auto-disables it again. `udata` must repeat the
    /// registration's tag, for the reason given on `enableRead`.
    pub fn enableWrite(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "enableWrite")) return;
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.ENABLE, udata));
    }

    /// Disable write monitoring for an fd without removing it. `udata` must
    /// repeat the registration's tag, for the reason given on `enableRead`.
    pub fn disableWrite(self: *ChangeList, fd: posix.fd_t, udata: usize) !void {
        if (self.skipClosedFd(fd, "disableWrite")) return;
        try self.append(makeKevent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.DISABLE, udata));
    }

    /// Add a one-shot or repeating timer. `udata` is returned with every
    /// firing event; core registrations carry a Token there (ADR-4).
    /// Cancel-then-rearm within one batch collapses to the rearm: the
    /// failure receipt of one entry of a same-key delete/add pair is
    /// unattributable (the kernel reports it with flags overwritten to
    /// EV_ERROR), and EV_ADD updates a live knote in place. The in-place
    /// update does not copy the ONESHOT bit off or on by itself, so the
    /// collapse of a one-shot rearm carries EV_FORCEONESHOT, which the
    /// kernel applies even on the update path: repeating-then-one-shot
    /// keeps no repeat. The reverse change cannot collapse, because no
    /// force flag clears ONESHOT; the delete then rides ahead of the add
    /// so the mode takes, at the documented cost of the unattributable
    /// pair no current caller emits.
    pub fn addTimer(self: *ChangeList, ident: usize, interval_ms: u32, one_shot: bool, udata: usize) !void {
        var flags: u16 = std.c.EV.ADD | std.c.EV.ENABLE;
        if (one_shot) flags |= std.c.EV.ONESHOT;
        var ev = makeKevent(ident, std.c.EVFILT.TIMER, flags, udata);
        ev.data = @intCast(interval_ms);
        var delete_at: ?usize = null;
        for (self.buf[0..self.len], 0..) |staged, idx| {
            const same_key = staged.filter == std.c.EVFILT.TIMER and staged.ident == ident;
            if (same_key and staged.flags & std.c.EV.DELETE != 0) {
                delete_at = idx;
                break;
            }
        }
        if (delete_at) |idx| {
            if (one_shot) {
                // The in-place update alone would keep the live knote's
                // original mode: FORCEONESHOT applies even there, so a
                // repeating-then-one-shot rearm keeps no repeat.
                ev.flags |= EV_FORCEONESHOT;
                self.buf[idx] = ev;
                return;
            }
            // No force flag clears ONESHOT on the update path, so a
            // repeating rearm of a one-shot knote cannot collapse: the
            // delete rides ahead of this add into the kernel and the mode
            // takes, at the pair-attribution cost the type documents.
            try self.append(ev);
            return;
        }
        try self.append(ev);
    }

    /// Remove a timer. Every staged entry for the ident leaves the batch
    /// and exactly one delete is appended, so neither a same-batch arm nor
    /// a refresh of a live kernel timer survives the cancellation.
    pub fn removeTimer(self: *ChangeList, ident: usize) !void {
        // Every staged entry for the ident leaves the batch, not just the
        // last one: duplicate adds would otherwise keep the earliest. Then
        // exactly one delete goes down. The delete is unconditional because
        // the batch cannot know whether the timer already lives kernel-side
        // means a cancelled refresh of a live knote must not leave the old
        // callout firing into an owner that already cleared the ident, and
        // for a never-armed timer the delete is harmless ENOENT churn the
        // receipt filter drops. Stripping first guarantees the slot.
        // A lone delete already staged for the ident makes a repeated
        // cancellation a no-op: re-staging it at the tail would move it
        // behind arms another cancellation freed no callout for.
        var entries: usize = 0;
        var delete_seen = false;
        for (self.buf[0..self.len]) |staged| {
            if (staged.filter != std.c.EVFILT.TIMER or staged.ident != ident) continue;
            entries += 1;
            if (staged.flags & std.c.EV.DELETE != 0) delete_seen = true;
        }
        if (entries == 1 and delete_seen) return;
        var i: usize = 0;
        while (i < self.len) {
            const ev = self.buf[i];
            if (ev.filter == std.c.EVFILT.TIMER and ev.ident == ident) {
                var dst = i;
                for (i + 1..self.len) |s| {
                    self.buf[dst] = self.buf[s];
                    dst += 1;
                }
                self.len -= 1;
                continue;
            }
            i += 1;
        }
        try self.append(makeKevent(ident, std.c.EVFILT.TIMER, std.c.EV.DELETE, 0));
    }

    fn append(self: *ChangeList, ev: posix.Kevent) !void {
        // Slots held back for the reconciler are off limits until it spends
        // them, so an arm lost to a full batch cannot drop the auth link.
        const limit = if (self.spending_reserved)
            self.buf.len
        else
            self.buf.len - @min(self.reserved, self.buf.len);
        if (self.len >= limit) {
            // M1/App. C: a dropped change silently wedges a connection.
            if (metrics.get()) |c| metrics.bump(&c.drop_changelist_full, 1);
            return error.ChangeListFull;
        }
        self.buf[self.len] = ev;
        self.len += 1;
    }

    /// Remove EVERY staged entry for `fd`, and remember the fd as purged.
    ///
    /// Call this when a connection closes mid-iteration instead of staging
    /// EV_DELETEs: close(2) drops the fd's knotes in the kernel, so a staged
    /// DELETE only risks hitting a DIFFERENT connection — the fd number is
    /// recycled by a same-iteration accept and the delete would silently
    /// disarm the new session (T238; the 7145-EBADF churn class at w4/N=5000
    /// was the visible tip).
    pub fn purgeFd(self: *ChangeList, fd: posix.fd_t) void {
        // A connection closed EARLIER has fd = -1: nothing of it can be
        // staged (its number went back to the pool at close time) and
        // casting -1 to usize would panic in safe builds.
        if (self.skipClosedFd(fd, "purgeFd")) return;
        const target: usize = @intCast(fd);
        // Order-preserving compaction: a swap-remove would move another
        // fd's newest entry ahead of its older ones, inverting a staged
        // EV_DELETE/EV_ADD pair (S20).
        var dst: usize = 0;
        for (0..self.len) |src| {
            const ev = self.buf[src];
            // Timers and signals share the ident space with fds, so an entry
            // belongs to this fd only when its filter is a descriptor filter.
            // Matching on the ident alone would drop a staged timer whose
            // ident happens to equal the closed fd number.
            if (ev.ident == target and (ev.filter == std.c.EVFILT.READ or ev.filter == std.c.EVFILT.WRITE)) continue;
            self.buf[dst] = ev;
            dst += 1;
        }
        self.len = dst;
        if (self.purged_len < self.purged.len) {
            self.purged[self.purged_len] = fd;
            self.purged_len += 1;
        }
    }

    /// Clear `fd` from the purged list — an add* on a purged number means a
    /// same-iteration accept reused it for a new connection, legal by design.
    fn untrackPurged(self: *ChangeList, fd: posix.fd_t) void {
        var i: usize = 0;
        while (i < self.purged_len) {
            if (self.purged[i] == fd) {
                self.purged_len -= 1;
                self.purged[i] = self.purged[self.purged_len];
            } else {
                i += 1;
            }
        }
    }

    /// Safe builds only: prove no staged entry references a purged fd.
    /// Consumers call this right before submitAndPoll(). (Reuse after an
    /// add* is untracked, so surviving hits are genuinely stale.)
    pub fn assertNoPurgedEntries(self: *const ChangeList) void {
        if (!std.debug.runtime_safety) return;
        for (self.buf[0..self.len]) |ev| {
            for (self.purged[0..self.purged_len]) |fd| {
                if (ev.ident == @as(usize, @intCast(fd))) {
                    std.debug.panic(
                        "staged kevent entry for closed fd {d} (filter={d} flags=0x{x}) — fd-reuse corruption risk",
                        .{ fd, ev.filter, ev.flags },
                    );
                }
            }
        }
    }
};

// ============================================================================
// EventLoop
// ============================================================================

/// A kqueue-based event loop for multiplexing I/O, timers, signals, and
/// process monitoring in a single thread.
///
/// Create one `EventLoop` per thread. All methods are NOT thread-safe —
/// an `EventLoop` must only be used from the thread that created it.
/// FreeBSD EV_FORCEONESHOT (sys/event.h 0x0100): applied even on the
/// in-place update path of EV_ADD, so a collapsed cancel-then-rearm can
/// force a formerly repeating knote one-shot. Zig's std.c.EV does not
/// expose it.
const EV_FORCEONESHOT: u16 = 0x0100;

pub const EventLoop = struct {
    /// The kqueue file descriptor.
    kq: posix.fd_t,
    /// Pre-allocated buffer for receiving events from `kevent()`.
    event_buf: []posix.Kevent,
    /// Converted events returned to the caller (avoids allocation per poll).
    result_buf: []Event,
    /// Timer-arm failure receipts that did not fit the batch they were
    /// generated in. Genuine knote events redeliver when unreported, but a
    /// receipt is one-shot: dropping it would leave the owner believing in
    /// a deadline that never armed. They lead the next poll's event buffer,
    /// so the owner always learns at most one pass late.
    deferred: []posix.Kevent,
    deferred_len: usize = 0,
    /// Allocator used for buffer allocation (needed for deinit).
    allocator: std.mem.Allocator,

    /// Initialize a new event loop.
    ///
    /// `max_events` controls how many events can be returned per `poll()` call.
    /// A typical value is 64–256 for servers. Higher values reduce syscall
    /// frequency at the cost of more memory (each slot is ~64 bytes).
    ///
    /// ## Errors
    /// - `error.SystemResources` — kernel failed to allocate kqueue
    /// - `error.OutOfMemory` — allocator failed to allocate event buffers
    pub fn init(allocator: std.mem.Allocator, max_events: u16) !EventLoop {
        return initWithArmBacklog(allocator, max_events, max_events);
    }

    /// init with an explicit arm-failure deferral capacity. The deferral
    /// must cover one batch's worst overflow: every change in the batch is
    /// a rejected mandatory timer arm and the event buffer is full, so the
    /// production loops pass their changelist capacity. Anything less can
    /// strand an owner on a deadline that never armed.
    pub fn initWithArmBacklog(
        allocator: std.mem.Allocator,
        max_events: u16,
        arm_backlog: u16,
    ) !EventLoop {
        const kq = try posix.kqueue();
        errdefer posix.close(kq);

        const event_buf = try allocator.alloc(posix.Kevent, max_events);
        errdefer allocator.free(event_buf);

        const result_buf = try allocator.alloc(Event, max_events);
        errdefer allocator.free(result_buf);

        const deferred = try allocator.alloc(posix.Kevent, arm_backlog);
        errdefer allocator.free(deferred);

        // The self-wake knote lives for the loop's lifetime; EV_CLEAR so a
        // delivered trigger resets state and a fresh trigger refires. Its
        // udata carries a token like every other core registration (ADR-4).
        const add_user = posix.Kevent{
            .ident = SELF_WAKE_IDENT,
            .filter = std.c.EVFILT.USER,
            .flags = std.c.EV.ADD | std.c.EV.CLEAR,
            .fflags = 0,
            .data = 0,
            .udata = (Token{ .index = 0, .gen = 0, .kind = token_kinds.self_wake }).toUdata(),
        };
        // The errdefers above own every acquisition made so far: this arm
        // only translates the error, it must not free anything itself.
        keventctl(kq, &.{add_user}) catch |err| {
            switch (err) {
                else => return error.SystemResources,
            }
        };

        return EventLoop{
            .kq = kq,
            .event_buf = event_buf,
            .result_buf = result_buf,
            .deferred = deferred,
            .allocator = allocator,
        };
    }

    /// Destroy the event loop, closing the kqueue fd and freeing buffers.
    ///
    /// Any file descriptors, timers, or signals that were registered are
    /// implicitly unregistered when the kqueue fd is closed.
    pub fn deinit(self: *EventLoop) void {
        posix.close(self.kq);
        self.allocator.free(self.event_buf);
        self.allocator.free(self.result_buf);
        self.allocator.free(self.deferred);
        self.* = undefined;
    }

    /// Register a file descriptor for monitoring.
    ///
    /// - `fd` — the file descriptor to watch (socket, pipe, etc.)
    /// - `filter` — `.read` for readability, `.write` for writability
    /// - `udata` — opaque user data returned with events for this fd.
    ///   Typically `@intFromPtr(connection_ptr)` so you can cast back
    ///   in the event handler.
    ///
    /// The fd is monitored using `EV_ADD | EV_ENABLE`. If the fd is already
    /// registered for the same filter, this updates the udata.
    ///
    /// ## Errors
    /// - `error.FileDescriptorInvalid` — fd is not open
    /// - `error.SystemResources` — kernel resource exhaustion
    pub fn addFd(self: *EventLoop, fd: posix.fd_t, filter: Filter, udata: usize) !void {
        return self.addFdEx(fd, filter, udata, false);
    }

    /// Register a file descriptor for one-shot monitoring.
    ///
    /// Same as `addFd()` but the registration auto-removes after the first event
    /// fires. Ideal for write monitoring: register when data is queued, fires once
    /// when the kernel send buffer has space, then stops automatically.
    ///
    /// ## Errors
    /// - `error.FileDescriptorInvalid` — fd is not open
    /// - `error.SystemResources` — kernel resource exhaustion
    pub fn addFdOneshot(self: *EventLoop, fd: posix.fd_t, filter: Filter, udata: usize) !void {
        return self.addFdEx(fd, filter, udata, true);
    }

    fn addFdEx(self: *EventLoop, fd: posix.fd_t, filter: Filter, udata: usize, one_shot: bool) !void {
        const kfilter: i16 = switch (filter) {
            .read => std.c.EVFILT.READ,
            .write => std.c.EVFILT.WRITE,
        };

        var flags: u16 = std.c.EV.ADD | std.c.EV.ENABLE;
        if (one_shot) flags |= std.c.EV.ONESHOT;

        const changelist = [_]posix.Kevent{makeKevent(
            @intCast(fd),
            kfilter,
            flags,
            udata,
        )};

        try keventctl(self.kq, &changelist);
    }

    /// Trigger the loop's self-wake knote: leftover work queued during the
    /// current iteration re-drives on the very next wait with no external
    /// event, in single-worker as well as multi-worker topology.
    ///
    /// ## Errors
    /// - `error.SystemResources`: kernel rejected the trigger
    /// - `error.EventNotFound`: the knote is gone (loop half-closed)
    pub fn selfWake(self: *EventLoop) !void {
        const trigger = posix.Kevent{
            .ident = SELF_WAKE_IDENT,
            .filter = std.c.EVFILT.USER,
            .flags = 0,
            .fflags = std.c.NOTE.TRIGGER,
            .data = 0,
            // A change to an existing knote rewrites its udata, so the
            // trigger repeats the token the knote was registered with.
            .udata = (Token{ .index = 0, .gen = 0, .kind = token_kinds.self_wake }).toUdata(),
        };
        try keventctl(self.kq, &.{trigger});
    }

    /// Remove a file descriptor from monitoring.
    ///
    /// - `fd` — the file descriptor to stop watching
    /// - `filter` — which filter to remove (`.read` or `.write`)
    ///
    /// It is safe to call this on an fd that is not registered (no-op).
    /// Note: closing an fd automatically removes all its kqueue registrations.
    ///
    /// ## Errors
    /// - `error.FileDescriptorInvalid` — fd is not open
    pub fn removeFd(self: *EventLoop, fd: posix.fd_t, filter: Filter) !void {
        const kfilter: i16 = switch (filter) {
            .read => std.c.EVFILT.READ,
            .write => std.c.EVFILT.WRITE,
        };

        const changelist = [_]posix.Kevent{makeKevent(
            @intCast(fd),
            kfilter,
            std.c.EV.DELETE,
            0,
        )};

        keventctl(self.kq, &changelist) catch |err| {
            // ENOENT means it wasn't registered — that's fine
            if (err == error.EventNotFound) return;
            return err;
        };
    }

    /// Enable or disable an existing fd registration without removing it.
    ///
    /// This is more efficient than `removeFd()` + `addFd()` when you need
    /// to temporarily pause monitoring (e.g., pause write monitoring after
    /// the write buffer drains, re-enable when new data arrives).
    ///
    /// - `fd` — the file descriptor
    /// - `filter` — which filter to modify
    /// - `enable` — `true` to enable, `false` to disable
    /// - `udata`: the registration's tag; a change to an existing knote
    ///   rewrites its udata, so it must be repeated here
    ///
    /// ## Errors
    /// - `error.FileDescriptorInvalid` — fd is not open
    /// - `error.EventNotFound` — fd was never registered for this filter
    pub fn modifyFd(self: *EventLoop, fd: posix.fd_t, filter: Filter, enable: bool, udata: usize) !void {
        const kfilter: i16 = switch (filter) {
            .read => std.c.EVFILT.READ,
            .write => std.c.EVFILT.WRITE,
        };

        const flags: u16 = if (enable) std.c.EV.ENABLE else std.c.EV.DISABLE;

        const changelist = [_]posix.Kevent{makeKevent(
            @intCast(fd),
            kfilter,
            flags,
            udata,
        )};

        try keventctl(self.kq, &changelist);
    }

    /// Register multiple file descriptors in a single `kevent()` syscall.
    ///
    /// This is the bulk variant of `addFd()`. Use it when registering several
    /// fds at once (e.g., after accepting a batch of connections) to avoid
    /// per-fd syscall overhead.
    ///
    /// - `registrations` — slice of `FdRegistration` structs
    ///
    /// Requires a caller-provided scratch buffer to build the changelist.
    /// The buffer must be at least `registrations.len` elements.
    ///
    /// ## Errors
    /// - `error.SystemResources` — kernel resource exhaustion
    pub fn addFds(self: *EventLoop, registrations: []const FdRegistration, buf: []posix.Kevent) !void {
        std.debug.assert(buf.len >= registrations.len);
        for (registrations, 0..) |reg, i| {
            buf[i] = makeKevent(
                @intCast(reg.fd),
                switch (reg.filter) {
                    .read => std.c.EVFILT.READ,
                    .write => std.c.EVFILT.WRITE,
                },
                std.c.EV.ADD | std.c.EV.ENABLE,
                reg.udata,
            );
        }
        try keventctl(self.kq, buf[0..registrations.len]);
    }

    /// Remove multiple file descriptors in a single `kevent()` syscall.
    ///
    /// Bulk variant of `removeFd()`. Silently ignores fds that are not
    /// currently registered (same as `removeFd()`).
    ///
    /// - `registrations` — slice of `FdRegistration` structs (udata is ignored)
    /// - `buf` — scratch buffer, must be at least `registrations.len` elements
    ///
    /// ## Errors
    /// - `error.SystemResources` — kernel resource exhaustion
    pub fn removeFds(self: *EventLoop, registrations: []const FdRegistration, buf: []posix.Kevent) !void {
        std.debug.assert(buf.len >= registrations.len);
        for (registrations, 0..) |reg, i| {
            buf[i] = makeKevent(
                @intCast(reg.fd),
                switch (reg.filter) {
                    .read => std.c.EVFILT.READ,
                    .write => std.c.EVFILT.WRITE,
                },
                std.c.EV.DELETE,
                0,
            );
        }
        // Use raw kevent to tolerate ENOENT on individual entries.
        // When batching deletes, kqueue processes all entries even if some fail.
        var empty: [0]posix.Kevent = undefined;
        _ = posix.kevent(self.kq, buf[0..registrations.len], &empty, null) catch {};
    }

    /// Register a timer.
    ///
    /// - `ident` — unique identifier for this timer (caller-chosen, e.g., connection ID)
    /// - `interval_ms` — timer interval in milliseconds
    /// - `one_shot` — if `true`, the timer fires once and is automatically removed.
    ///   If `false`, the timer repeats at the given interval until explicitly removed.
    /// - `udata` - opaque user data returned with each firing event
    ///
    /// If a timer with the same `ident` already exists, it is replaced.
    ///
    /// ## Errors
    /// - `error.SystemResources` — too many timers
    pub fn addTimer(self: *EventLoop, ident: usize, interval_ms: u32, one_shot: bool, udata: usize) !void {
        var flags: u16 = std.c.EV.ADD | std.c.EV.ENABLE;
        if (one_shot) flags |= std.c.EV.ONESHOT;

        var ev = makeKevent(ident, std.c.EVFILT.TIMER, flags, udata);
        // NOTE_MSECONDS not defined in std.c; the default unit for EVFILT_TIMER
        // on FreeBSD is milliseconds, so we just set data directly.
        ev.data = @intCast(interval_ms);

        const changelist = [_]posix.Kevent{ev};
        try keventctl(self.kq, &changelist);
    }

    /// Remove a previously registered timer.
    ///
    /// - `ident` — the timer identifier passed to `addTimer()`
    ///
    /// It is safe to call this on a timer that has already fired (one-shot)
    /// or was never registered.
    pub fn removeTimer(self: *EventLoop, ident: usize) !void {
        const changelist = [_]posix.Kevent{makeKevent(
            ident,
            std.c.EVFILT.TIMER,
            std.c.EV.DELETE,
            0,
        )};

        keventctl(self.kq, &changelist) catch |err| {
            if (err == error.EventNotFound) return;
            return err;
        };
    }

    /// Register a signal for delivery via the event loop.
    ///
    /// The signal is automatically blocked from default delivery using
    /// `sigprocmask(SIG_BLOCK)`. This ensures the signal is only received
    /// as a kqueue event, preventing race conditions with default handlers.
    ///
    /// - `signo` — signal number (e.g., `posix.SIG.TERM`, `posix.SIG.HUP`)
    ///
    /// ## Common signals for daemons:
    /// - `SIGTERM` — graceful shutdown
    /// - `SIGHUP` — configuration reload
    /// - `SIGINT` — interactive interrupt (dev mode)
    /// - `SIGUSR1` / `SIGUSR2` — application-defined
    ///
    /// ## Errors
    /// - `error.SystemResources` — kernel resource exhaustion
    pub fn addSignal(self: *EventLoop, signo: u8) !void {
        // Block the signal from default delivery
        var mask = posix.sigemptyset();
        posix.sigaddset(&mask, signo);
        posix.sigprocmask(posix.SIG.BLOCK, &mask, null);

        const changelist = [_]posix.Kevent{makeKevent(
            @intCast(signo),
            std.c.EVFILT.SIGNAL,
            std.c.EV.ADD | std.c.EV.ENABLE,
            0,
        )};

        try keventctl(self.kq, &changelist);
    }

    /// Monitor a child process for exit.
    ///
    /// When the process exits, a `process_exit` event is returned by `poll()`
    /// containing the PID and exit status. The registration is automatically
    /// removed after the event fires (one-shot).
    ///
    /// - `pid` — the process ID to monitor (must be a child of this process)
    ///
    /// ## Errors
    /// - `error.ProcessNotFound` — the PID does not exist or is not a child
    /// - `error.SystemResources` — kernel resource exhaustion
    pub fn addProcess(self: *EventLoop, pid: posix.pid_t) !void {
        var ev = makeKevent(
            @intCast(pid),
            std.c.EVFILT.PROC,
            std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.ONESHOT,
            0,
        );
        ev.fflags = std.c.NOTE.EXIT;
        const changelist = [_]posix.Kevent{ev};
        try keventctl(self.kq, &changelist);
    }

    /// Wait for events and return them.
    ///
    /// Blocks until at least one event is ready, or until `timeout_ms`
    /// milliseconds have elapsed. Pass `null` for `timeout_ms` to block
    /// indefinitely.
    ///
    /// Returns a slice of events valid until the next call to `poll()`.
    /// The slice references an internal buffer — do not store it across calls.
    ///
    /// This is the simple API for the common case. If you need to register
    /// new fds and wait in a single syscall (e.g., after accepting a burst
    /// of connections), use `submitAndPoll()` instead.
    ///
    /// ## Errors
    /// - `error.SystemResources` — kernel error
    pub fn poll(self: *EventLoop, timeout_ms: ?u32) ![]const Event {
        var empty_changelist: [0]posix.Kevent = undefined;
        return self.submitAndPoll(&empty_changelist, timeout_ms);
    }

    /// Submit pending changes AND wait for events in a single `kevent()` syscall.
    ///
    /// The raw `kevent(2)` syscall accepts both a changelist (registrations to
    /// add/remove/modify) and an eventlist (buffer for ready events) atomically.
    /// This method exposes that capability for callers that need to batch
    /// modifications with the wait — avoiding extra syscalls.
    ///
    /// **When to use this instead of `poll()`:**
    /// - After accepting a burst of new connections (batch all `EV_ADD`s)
    /// - When toggling write interest on multiple connections at once
    /// - Any time you'd otherwise call `addFd()`/`removeFd()` in a loop
    ///   followed by `poll()`
    ///
    /// The `changelist` contains raw `posix.Kevent` structs. Use the top-level
    /// `makeChangeEvent()` function to construct them with the correct field layout.
    ///
    /// Returns a slice of events valid until the next call to `poll()` or
    /// `submitAndPoll()`.
    ///
    /// ## Errors
    /// - `error.SystemResources` — kernel error or changelist contained invalid entries
    pub fn submitAndPoll(
        self: *EventLoop,
        changelist: []const posix.Kevent,
        timeout_ms: ?u32,
    ) ![]const Event {
        const timeout: ?posix.timespec = if (timeout_ms) |ms| posix.timespec{
            .sec = @intCast(ms / 1000),
            .nsec = @intCast((@as(u64, ms % 1000)) * 1_000_000),
        } else null;

        const timeout_ptr: ?*const posix.timespec = if (timeout) |*t| t else null;

        // Deferred arm-failure receipts lead the batch: they already exist
        // in userspace, so they occupy event capacity ahead of anything the
        // kernel delivers this pass.
        var base: usize = 0;
        if (self.deferred_len > 0) {
            // The backlog drains ahead of new kernel events and is never
            // dropped: what does not fit this batch stays deferred for the
            // next one. A full backlog consumes the whole buffer, so the
            // drain can never starve behind fresh traffic, and the batch
            // below polls zero-time because these receipts already exist.
            const n = @min(self.deferred_len, self.event_buf.len);
            @memcpy(self.event_buf[0..n], self.deferred[0..n]);
            const rest = self.deferred_len - n;
            if (rest > 0) {
                std.mem.copyForwards(
                    posix.Kevent,
                    self.deferred[0..rest],
                    self.deferred[n..self.deferred_len],
                );
            }
            base = n;
            self.deferred_len = rest;
        }

        const count = base + (self.keventHardened(changelist, timeout_ptr, base) catch |err| {
            return switch (err) {
                error.SystemResources => error.SystemResources,
            };
        });

        // Convert raw kevents to typed Event union
        for (self.event_buf[0..count], 0..) |kev, i| {
            self.result_buf[i] = translateKevent(kev);
        }

        return self.result_buf[0..count];
    }

    // ========================================================================
    // Private helpers
    // ========================================================================

    /// kevent() with mass-churn hardening (T32 rates, root-caused in T238).
    ///
    /// The kernel reports per-changentry failures as EV_ERROR *receipt*
    /// events whenever the eventlist has room; only a no-room situation
    /// fails the whole call. Receipts are dropped here when they match a
    /// changelist entry (the failure belongs to a change we submitted, not
    /// to a live knote) — callers only see real events. When the batch does
    /// fail, it is re-issued once without a timeout; if it still fails, the
    /// remaining stale entries are isolated one by one (deep fallback;
    /// ChangeList.purgeFd should make it unreachable).
    ///
    /// A changelist larger than the event buffer never goes down in one
    /// call: the kernel needs one eventlist slot per failed change, so a
    /// batch that big can always fail wholesale and take every timer-arm
    /// receipt with it. The submission chunks at event-buffer capacity
    /// instead, so even the all-changes-fail case leaves room for every
    /// receipt. Only the last chunk carries the caller's timeout; every
    /// earlier chunk is a zero-time poll, because a null timeout is an
    /// indefinite wait in the kernel, not a nonblocking scan; an idle
    /// registration chunk would otherwise park the loop with the tail
    /// unsubmitted and any already-harvested events stuck in userspace.
    fn keventHardened(
        self: *EventLoop,
        changes: []const posix.Kevent,
        timeout_ptr: ?*const posix.timespec,
        base: usize,
    ) !usize {
        const spare = self.event_buf.len - base;
        if (changes.len <= spare) {
            // Deferred receipts leading the buffer are already events, so
            // the one syscall this batch needs is a zero-time scan, never
            // a wait that would hold them undispatched.
            if (base > 0) {
                const zero_single = posix.timespec{ .sec = 0, .nsec = 0 };
                return self.submitChunk(changes, &zero_single, base);
            }
            return self.submitChunk(changes, timeout_ptr, base);
        }
        var zero = posix.timespec{ .sec = 0, .nsec = 0 };
        var out: usize = 0;
        var offset: usize = 0;
        while (offset < changes.len) {
            // Receipt space is what remains after the events the earlier
            // chunks delivered: a chunk sized by the raw buffer length
            // could again fail wholesale once survivors accumulate. The
            // stride never falls below half the buffer even past that
            // point: a smaller one buys nothing, because a chunk at zero
            // spare capacity already relies on the reissue and isolate
            // recovery for its receipts either way, and one syscall per
            // entry is what healthy registrations would otherwise pay for
            // a buffer full of genuine events.
            const floor = @max(1, self.event_buf.len / 2);
            const stride = @min(@max(spare - out, floor), changes.len - offset);
            const end = offset + stride;
            // The caller's timeout bounds the wait for the first event
            // only: once any earlier scan (or the deferred drain) has
            // events sitting in userspace, even the tail chunk is a
            // zero-time poll, because sleeping here would hold them
            // undispatched for the whole timeout.
            const harvested = base + out > 0;
            const is_tail = end == changes.len and !harvested;
            const tmo: ?*const posix.timespec = if (is_tail) timeout_ptr else &zero;
            out += try self.submitChunk(changes[offset..end], tmo, base + out);
            offset = end;
        }
        return out;
    }

    /// One kevent() submission of at most event-buffer-capacity changes,
    /// with the surviving events compacted into event_buf[base..]. Returns
    /// the count appended at base.
    fn submitChunk(
        self: *EventLoop,
        changes: []const posix.Kevent,
        timeout_ptr: ?*const posix.timespec,
        base: usize,
    ) !usize {
        const changelist = changes;
        var tmo = timeout_ptr;
        var reissued = false;
        var zero_reissue = posix.timespec{ .sec = 0, .nsec = 0 };
        while (true) {
            const rc = std.c.kevent(
                self.kq,
                changelist.ptr,
                @intCast(changelist.len),
                self.event_buf[base..].ptr,
                @intCast(self.event_buf.len - base),
                tmo,
            );
            switch (posix.errno(rc)) {
                .SUCCESS => return self.compactReceipts(changelist, base, @intCast(rc)),
                .INTR => continue,
                .BADF, .NOENT, .INVAL, .NOMEM => {
                    // NOMEM joins the batch-failure class: it is how the
                    // kernel reports that the eventlist could not hold every
                    // failure receipt, and erring the call here would stop
                    // the daemon with every owner blind to the arms it lost.
                    if (!reissued) {
                        // No room for receipts: re-issue once with a
                        // zero-time poll (null would be an indefinite wait
                        // whenever the failures are not there to report),
                        // so every failed change comes back as an EV_ERROR
                        // receipt instead of erring the call.
                        logChangeFailure("batch", null, rc);
                        reissued = true;
                        zero_reissue = posix.timespec{ .sec = 0, .nsec = 0 };
                        tmo = &zero_reissue;
                        continue;
                    }
                    return self.isolateBatch(changelist, base);
                },
                else => return error.SystemResources,
            }
        }
    }

    /// Drop changelist-failure receipts from the n events a submission
    /// returned, compacting the survivors down at base. A still-ready
    /// level-triggered knote is reported by every intermediate chunk scan
    /// until its handler consumes it, so a genuine event already harvested
    /// earlier in this batch is dropped here; EV_ERROR receipts never
    /// dedupe, since each one is information the owner has no other way
    /// to learn. Returns the surviving count.
    fn compactReceipts(
        self: *EventLoop,
        changelist: []const posix.Kevent,
        base: usize,
        n: usize,
    ) usize {
        var out: usize = 0;
        var receipts: usize = 0;
        for (self.event_buf[base..][0..n]) |ev| {
            if (isDroppedReceipt(changelist, ev)) {
                receipts += 1;
                continue;
            }
            if (ev.flags & std.c.EV.ERROR == 0 and self.alreadyHarvested(ev, base)) {
                continue;
            }
            self.event_buf[base + out] = ev;
            out += 1;
        }
        if (receipts > 0) {
            std.log.scoped(.xmppd).warn(
                "kevent changelist: dropped {d}/{d} churn-failure receipts (stale fd entries)",
                .{ receipts, changelist.len },
            );
        }
        return out;
    }

    /// Deep fallback after a re-issued batch still fails: isolate the bad
    /// entries one syscall each so they cannot poison the rest. A failed
    /// timer arm cannot be dropped even here: the owner believes in a
    /// deadline that does not exist, so the failure is synthesized into
    /// the event stream as the timer's own EV_ERROR receipt, capacity
    /// permitting. Returns the count of events appended at base.
    fn isolateBatch(self: *EventLoop, changelist: []const posix.Kevent, base: usize) usize {
        var isolated: usize = 0;
        var out: usize = 0;
        var none_ptr: [0]posix.Kevent = undefined;
        var zero = posix.timespec{ .sec = 0, .nsec = 0 };
        for (changelist) |ch| {
            const one = [_]posix.Kevent{ch};
            const r1 = std.c.kevent(self.kq, &one, 1, &none_ptr, 0, &zero);
            if (posix.errno(r1) == .SUCCESS) continue;
            isolated += 1;
            logChangeFailure("isolated", ch, r1);
            const failed_arm = ch.filter == std.c.EVFILT.TIMER and ch.flags & std.c.EV.ADD != 0;
            if (failed_arm) {
                if (base + out < self.event_buf.len) {
                    self.event_buf[base + out] = armFailureReceipt(ch);
                    out += 1;
                } else {
                    self.deferArmFailure(ch);
                }
            }
        }
        if (isolated > 0) {
            std.log.scoped(.xmppd).warn(
                "kevent changelist: dropped {d}/{d} stale entries (fd already closed)",
                .{ isolated, changelist.len },
            );
        }
        // Re-poll with an empty changelist for the actual events; capacity
        // after the synthesized receipts goes to them. Zero-time like every
        // recovery scan: a null timeout here is an indefinite wait that
        // would park any receipts synthesized above in userspace.
        if (base + out >= self.event_buf.len) return out;
        var no_changes: [0]posix.Kevent = undefined;
        const rp = std.c.kevent(
            self.kq,
            &no_changes,
            0,
            self.event_buf[base + out ..].ptr,
            @intCast(self.event_buf.len - base - out),
            &zero,
        );
        if (posix.errno(rp) != .SUCCESS) return out;
        const rn: usize = @intCast(rp);
        return out + self.compactReceipts(changelist, base + out, rn);
    }

    /// The one-shot EV_ERROR receipt the owner of a rejected timer arm must
    /// see, synthesized for an isolated entry the kernel rejected.
    fn armFailureReceipt(ch: posix.Kevent) posix.Kevent {
        return posix.Kevent{
            .ident = ch.ident,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ERROR,
            .fflags = 0,
            .data = 0,
            .udata = ch.udata,
        };
    }

    /// A rejected arm whose receipt fits nowhere in this batch defers into
    /// the next one: genuine events redeliver when unreported, but this
    /// receipt exists only in userspace, so dropping it would strand the
    /// owner on a deadline that never armed. The backlog grows rather than
    /// drops: an overlapping backlog can exceed any one-changelist sizing
    /// when fresh failures arrive before the drain completes, and the
    /// growth stays bounded in practice because one ident can owe only one
    /// outstanding receipt at a time (its owner re-arms only after the
    /// first one drains). A growth failure is the only drop left, and it
    /// is logged loud.
    fn deferArmFailure(self: *EventLoop, ch: posix.Kevent) void {
        // One receipt per ident is all the backlog ever needs: the owner's
        // answer to the first is the paced re-arm a second would only
        // repeat, and a refresh re-arm rejected again before the first
        // drains carries no new information. Coalescing here is what makes
        // the growth below bounded by distinct timer idents rather than by
        // how long the rejection storm lasts.
        for (self.deferred[0..self.deferred_len]) |prior| {
            if (prior.ident == ch.ident and prior.filter == ch.filter) return;
        }
        if (self.deferred_len >= self.deferred.len) {
            const grown = self.allocator.realloc(self.deferred, self.deferred.len * 2) catch {
                std.log.scoped(.xmppd).warn(
                    "kevent: dropped arm-failure receipt for timer {d} (deferral growth failed)",
                    .{ch.ident},
                );
                return;
            };
            self.deferred = grown;
        }
        self.deferred[self.deferred_len] = armFailureReceipt(ch);
        self.deferred_len += 1;
    }

    /// Whether an identical genuine event was already harvested in an
    /// earlier scan of this batch submission. Only a level-triggered knote
    /// the handler has not consumed yet can legitimately redeliver within
    /// one batch: a one-shot knote is removed on delivery, an edge one's
    /// state is cleared, and a dispatch one is disabled, so a second
    /// delivery of any of them belongs to a newer registration and must
    /// survive. The search covers only earlier scans: one syscall never
    /// reports the same knote twice, so scanning the results being
    /// compacted would only buy comparisons.
    fn alreadyHarvested(self: *EventLoop, ev: posix.Kevent, end: usize) bool {
        if (ev.flags & (std.c.EV.ONESHOT | std.c.EV.CLEAR | std.c.EV.DISPATCH) != 0) return false;
        for (self.event_buf[0..end]) |prior| {
            if (prior.flags & std.c.EV.ERROR != 0) continue;
            if (prior.ident == ev.ident and prior.filter == ev.filter) return true;
        }
        return false;
    }

    /// A submission receipt (EV_ERROR for a changelist entry) matches one of
    /// this call's changes by (ident, filter). Genuine asynchronous knote
    /// errors for an ident not being changed this call pass as .fd_error.
    fn matchChangeEntry(changelist: []const posix.Kevent, ev: posix.Kevent) bool {
        for (changelist) |ch| {
            if (ch.ident == ev.ident and ch.filter == ev.filter) return true;
        }
        return false;
    }

    /// Whether the receipt's matching changelist entry is an arm: only an
    /// EV_ADD failure means the owner believes in a timer that does not
    /// exist. A delete failure leaves nothing the owner depends on.
    fn matchArmEntry(changelist: []const posix.Kevent, ev: posix.Kevent) bool {
        for (changelist) |ch| {
            const same_key = ch.ident == ev.ident and ch.filter == ev.filter;
            if (same_key and ch.flags & std.c.EV.ADD != 0) return true;
        }
        return false;
    }

    /// Whether a returned event is a changelist-failure receipt the loop
    /// drops: churn noise on stale fd entries, the expected residue of the
    /// close-and-rearm pattern. A failed timer arm is never dropped: the
    /// owner believes in a deadline that does not exist, so the receipt
    /// passes through as the timer's own event and the handler treats it
    /// as expiry (fail-closed).
    fn isDroppedReceipt(changelist: []const posix.Kevent, ev: posix.Kevent) bool {
        if (ev.flags & std.c.EV.ERROR == 0) return false;
        if (!matchChangeEntry(changelist, ev)) return false;
        return !(ev.filter == std.c.EVFILT.TIMER and matchArmEntry(changelist, ev));
    }

    fn logChangeFailure(kind: []const u8, ch: ?posix.Kevent, rc: isize) void {
        if (ch) |c| {
            std.log.scoped(.xmppd).warn(
                "kevent change failed ({s}): ident={d} filter={d} flags=0x{x} errno={d}",
                .{ kind, c.ident, c.filter, c.flags, rerrno(rc) },
            );
        } else {
            std.log.scoped(.xmppd).warn("kevent changelist failed ({s}): errno={d}", .{ kind, rerrno(rc) });
        }
    }

    fn rerrno(rc: isize) i32 {
        const e = posix.errno(rc);
        return @intFromEnum(e);
    }

    fn translateKevent(kev: posix.Kevent) Event {
        // Timer events translate first: a timer arm failure surfaces as the
        // timer's own event, never as a meaningless fd error on the timer
        // ident. The EV_ERROR flag separates the rejection receipt from a
        // genuine firing: only a changelist receipt carries it, and only an
        // arm failure is ever passed through as a timer event.
        if (kev.filter == std.c.EVFILT.TIMER) {
            return .{ .timer = .{
                .ident = kev.ident,
                .udata = kev.udata,
                .overrun = kev.data,
                .arm_failed = kev.flags & std.c.EV.ERROR != 0,
            } };
        }

        // Check for errors first
        if (kev.flags & std.c.EV.ERROR != 0) {
            return .{ .fd_error = .{
                .fd = @intCast(kev.ident),
                .udata = kev.udata,
                .data = kev.data,
            } };
        }

        return switch (kev.filter) {
            std.c.EVFILT.READ => .{ .fd_readable = .{
                .fd = @intCast(kev.ident),
                .udata = kev.udata,
                .data = kev.data,
            } },
            std.c.EVFILT.WRITE => .{ .fd_writable = .{
                .fd = @intCast(kev.ident),
                .udata = kev.udata,
                .data = kev.data,
            } },
            std.c.EVFILT.TIMER => unreachable,
            std.c.EVFILT.SIGNAL => .{ .signal = .{
                .signo = @intCast(kev.ident),
            } },
            std.c.EVFILT.PROC => .{ .process_exit = .{
                .pid = @intCast(kev.ident),
                .status = @intCast(kev.data),
            } },
            std.c.EVFILT.USER => .{ .user = .{
                .ident = kev.ident,
                .data = kev.data,
            } },
            else => .{ .fd_error = .{
                .fd = @intCast(kev.ident),
                .udata = kev.udata,
                .data = kev.data,
            } },
        };
    }
};

// ============================================================================
// Internal helpers
// ============================================================================

/// Construct a raw `posix.Kevent` struct for use with `submitAndPoll()`.
///
/// This is a convenience helper that fills in the common fields and zeros
/// the rest. For most use cases, prefer the typed methods (`addFd`, `addTimer`,
/// etc.). Use this only when building a changelist for `submitAndPoll()`.
///
/// ## Example: batch-register two fds for reading
/// ```zig
/// const changes = [_]posix.Kevent{
///     makeChangeEvent(@intCast(fd1), .read, std.c.EV.ADD | std.c.EV.ENABLE, conn1_id),
///     makeChangeEvent(@intCast(fd2), .read, std.c.EV.ADD | std.c.EV.ENABLE, conn2_id),
/// };
/// const events = try loop.submitAndPoll(&changes, null);
/// ```
pub fn makeChangeEvent(ident: usize, filter: Filter, flags: u16, udata: usize) posix.Kevent {
    return makeKevent(ident, switch (filter) {
        .read => std.c.EVFILT.READ,
        .write => std.c.EVFILT.WRITE,
    }, flags, udata);
}

/// Construct a kevent struct with common fields. Internal helper.
fn makeKevent(ident: usize, filter: i16, flags: u16, udata: usize) posix.Kevent {
    return .{
        .ident = ident,
        .filter = filter,
        .flags = flags,
        .fflags = 0,
        .data = 0,
        .udata = udata,
    };
}

/// Submit a changelist to kqueue. Thin wrapper over posix.kevent().
fn keventctl(kq: posix.fd_t, changelist: []const posix.Kevent) !void {
    var empty: [0]posix.Kevent = undefined;
    _ = posix.kevent(kq, changelist, &empty, null) catch |err| {
        return switch (err) {
            error.EventNotFound => error.EventNotFound,
            error.AccessDenied => error.SystemResources,
            error.ProcessNotFound => error.ProcessNotFound,
            error.SystemResources => error.SystemResources,
            error.Overflow => error.SystemResources,
        };
    };
}

// ============================================================================
// Tests
// ============================================================================

test "EventLoop: init and deinit" {
    var loop = try EventLoop.init(std.testing.allocator, 64);
    defer loop.deinit();

    // kqueue fd should be valid
    try std.testing.expect(loop.kq >= 0);
}

test "EventLoop: submitAndPoll isolates stale-fd changelist entries (T32 churn)" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    // Poison the batch: one valid registration + one EV_DELETE on an fd that
    // is not (and never was) registered. FreeBSD reports the stale entry in
    // the EVENTLIST as EV_ERROR; if the whole call errors, keventHardened
    // replays entries individually and drops only the culprit. Either way
    // the valid registration must survive and the call must not fail.
    var changes: [2]posix.Kevent = .{
        .{ .ident = @intCast(pipe_fds[0]), .filter = std.c.EVFILT.READ, .flags = std.c.EV.ADD | std.c.EV.ENABLE, .fflags = 0, .data = 0, .udata = 0xBEEF },
        .{ .ident = 999999, .filter = std.c.EVFILT.READ, .flags = std.c.EV.DELETE, .fflags = 0, .data = 0, .udata = 0 },
    };
    _ = try loop.submitAndPoll(&changes, null);

    _ = try posix.write(pipe_fds[1], "x");
    const events = try loop.poll(500);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_readable);
    try std.testing.expectEqual(pipe_fds[0], events[0].fd_readable.fd);
    try std.testing.expectEqual(@as(usize, 0xBEEF), events[0].fd_readable.udata);
}

test "EventLoop: fd_readable fires on pipe write" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Create a pipe
    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    // Register read end for readability
    try loop.addFd(pipe_fds[0], .read, 0xDEAD);

    // Write some data to the pipe
    _ = try posix.write(pipe_fds[1], "hello");

    // Poll should return a readable event
    const events = try loop.poll(100);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_readable);
    try std.testing.expectEqual(pipe_fds[0], events[0].fd_readable.fd);
    try std.testing.expectEqual(@as(usize, 0xDEAD), events[0].fd_readable.udata);
    try std.testing.expect(events[0].fd_readable.data >= 5); // at least 5 bytes available
}

test "EventLoop: fd_writable fires on socket" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Create a pipe — write end is always writable initially
    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    // Register write end for writability
    try loop.addFd(pipe_fds[1], .write, 0xBEEF);

    // Poll should return a writable event immediately
    const events = try loop.poll(100);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_writable);
    try std.testing.expectEqual(pipe_fds[1], events[0].fd_writable.fd);
    try std.testing.expectEqual(@as(usize, 0xBEEF), events[0].fd_writable.udata);
}

test "EventLoop: removeFd stops events" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    try loop.addFd(pipe_fds[0], .read, 0);
    try loop.removeFd(pipe_fds[0], .read);

    // Write data — should NOT trigger an event
    _ = try posix.write(pipe_fds[1], "data");

    // Poll with short timeout — should return empty
    const events = try loop.poll(50);
    try std.testing.expectEqual(@as(usize, 0), events.len);
}

test "EventLoop: timer one-shot" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Add a 50ms one-shot timer
    try loop.addTimer(42, 50, true, 0x1234);

    // Poll with 200ms timeout — timer should fire
    const events = try loop.poll(200);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .timer);
    try std.testing.expectEqual(@as(usize, 42), events[0].timer.ident);
    try std.testing.expectEqual(@as(usize, 0x1234), events[0].timer.udata);

    // Poll again — timer was one-shot, should NOT fire again
    const events2 = try loop.poll(100);
    try std.testing.expectEqual(@as(usize, 0), events2.len);
}

test "EventLoop: timer repeating" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Add a 30ms repeating timer
    try loop.addTimer(99, 30, false, 0);

    // Wait enough for at least 2 fires
    std.Thread.sleep(80 * std.time.ns_per_ms);

    const events = try loop.poll(0);
    try std.testing.expect(events.len >= 1);
    try std.testing.expect(events[0] == .timer);
    try std.testing.expectEqual(@as(usize, 99), events[0].timer.ident);

    // Clean up
    try loop.removeTimer(99);
}

test "EventLoop: signal delivery" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Register SIGUSR1
    try loop.addSignal(posix.SIG.USR1);

    // Send signal to self
    try posix.raise(posix.SIG.USR1);

    // Poll should return signal event
    const events = try loop.poll(100);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .signal);
    try std.testing.expectEqual(@as(u32, posix.SIG.USR1), events[0].signal.signo);
}

test "EventLoop: process exit monitoring" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Fork a child that exits immediately
    const pid = try posix.fork();
    if (pid == 0) {
        // Child exits with code 42. _exit, not exit: a forked child must
        // not run atexit handlers or C++ static destructors (librocksdb's
        // PosixEnv::~JoinThreadsOnExit throws std::system_error joining
        // threads that do not exist after fork).
        std.c._exit(42);
    }

    // Parent — monitor the child
    try loop.addProcess(pid);

    // Poll should return process exit event
    const events = try loop.poll(1000);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .process_exit);
    try std.testing.expectEqual(pid, events[0].process_exit.pid);
    // A clean exit reports status 42; an abort would surface as a signal.
    const status = events[0].process_exit.status;
    try std.testing.expect(posix.W.IFEXITED(status));
    try std.testing.expectEqual(@as(u8, 42), posix.W.EXITSTATUS(status));

    // Reap the child to avoid zombies
    _ = posix.waitpid(pid, 0);
}

test "EventLoop: poll timeout returns empty" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Poll with 10ms timeout, nothing registered — should return empty
    const events = try loop.poll(10);
    try std.testing.expectEqual(@as(usize, 0), events.len);
}

test "ChangeList: purgeFd drops staged entries; re-add untracks (T238)" {
    var buf: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&buf);
    try cl.addRead(7, 0xA);
    try cl.addWrite(7, 0xA);
    try cl.addRead(9, 0xB);
    cl.purgeFd(7);
    try std.testing.expectEqual(@as(usize, 1), cl.count());
    try std.testing.expectEqual(@as(usize, 9), cl.slice()[0].ident);

    // Same-iteration reuse: fd 7 re-registered by a new connection; the
    // safety assert accepts it (untracked) and reset clears the marks.
    try cl.addRead(7, 0xC);
    try std.testing.expectEqual(@as(usize, 2), cl.count());
    cl.assertNoPurgedEntries();
    cl.reset();
    try std.testing.expectEqual(@as(usize, 0), cl.purged_len);
}

test "EventLoop: purge + fd-number reuse within one flush (T238)" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const a = try posix.pipe(); // the OLD connection
    const b = try posix.pipe(); // the NEW connection
    defer posix.close(a[1]);
    defer posix.close(b[1]);
    defer posix.close(b[0]);

    const conn_fd = a[0];
    try loop.addFd(conn_fd, .read, 0xAAAA_AAAA);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.addWrite(conn_fd, 0xBBBB_BBBB); // stale write-arm for the OLD conn
    cl.purgeFd(conn_fd); // OLD conn dies mid-iteration
    posix.close(conn_fd);
    try posix.dup2(b[0], conn_fd); // NEW conn takes over the same number
    try cl.addRead(conn_fd, 0xCCCC_CCCC);
    cl.assertNoPurgedEntries();

    _ = try loop.submitAndPoll(cl.slice(), 100);
    _ = try posix.write(b[1], "x");
    const events = try loop.poll(100);
    // Without the purge, the staged addWrite would have armed WRITE on the
    // NEW pipe and the poll would surface the stale 0xBBBB… udata.
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_readable);
    try std.testing.expectEqual(@as(usize, 0xCCCC_CCCC), events[0].fd_readable.udata);
    posix.close(conn_fd);
}

test "EventLoop: addFds bulk registration" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Create 3 pipes
    const p1 = try posix.pipe();
    defer posix.close(p1[0]);
    defer posix.close(p1[1]);
    const p2 = try posix.pipe();
    defer posix.close(p2[0]);
    defer posix.close(p2[1]);
    const p3 = try posix.pipe();
    defer posix.close(p3[0]);
    defer posix.close(p3[1]);

    // Bulk-register all 3 read ends in a single syscall
    const regs = [_]FdRegistration{
        .{ .fd = p1[0], .filter = .read, .udata = 1 },
        .{ .fd = p2[0], .filter = .read, .udata = 2 },
        .{ .fd = p3[0], .filter = .read, .udata = 3 },
    };
    var buf: [3]posix.Kevent = undefined;
    try loop.addFds(&regs, &buf);

    // Write to pipe 2 only
    _ = try posix.write(p2[1], "hello");

    // Should get exactly 1 event with udata=2
    const events = try loop.poll(100);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_readable);
    try std.testing.expectEqual(@as(usize, 2), events[0].fd_readable.udata);
}

test "EventLoop: removeFds bulk removal" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const p1 = try posix.pipe();
    defer posix.close(p1[0]);
    defer posix.close(p1[1]);
    const p2 = try posix.pipe();
    defer posix.close(p2[0]);
    defer posix.close(p2[1]);

    // Register both
    try loop.addFd(p1[0], .read, 10);
    try loop.addFd(p2[0], .read, 20);

    // Bulk-remove both in a single syscall
    const regs = [_]FdRegistration{
        .{ .fd = p1[0], .filter = .read, .udata = 0 },
        .{ .fd = p2[0], .filter = .read, .udata = 0 },
    };
    var buf: [2]posix.Kevent = undefined;
    try loop.removeFds(&regs, &buf);

    // Write to both — should NOT trigger
    _ = try posix.write(p1[1], "data");
    _ = try posix.write(p2[1], "data");
    const events = try loop.poll(50);
    try std.testing.expectEqual(@as(usize, 0), events.len);
}

test "EventLoop: submitAndPoll batches add + wait" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const p1 = try posix.pipe();
    defer posix.close(p1[0]);
    defer posix.close(p1[1]);

    // Write data BEFORE registering
    _ = try posix.write(p1[1], "pre-written");

    // Register AND wait in a single syscall
    const changes = [_]posix.Kevent{
        makeChangeEvent(@intCast(p1[0]), .read, std.c.EV.ADD | std.c.EV.ENABLE, 0xCAFE),
    };
    const events = try loop.submitAndPoll(&changes, 100);

    // Should see the pre-written data immediately
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_readable);
    try std.testing.expectEqual(@as(usize, 0xCAFE), events[0].fd_readable.udata);
}

test "ChangeList: mixed add + remove in single syscall" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    // Create 2 pipes
    const p1 = try posix.pipe();
    defer posix.close(p1[0]);
    defer posix.close(p1[1]);
    const p2 = try posix.pipe();
    defer posix.close(p2[0]);
    defer posix.close(p2[1]);

    // Register p1 for reading (using single-fd API)
    try loop.addFd(p1[0], .read, 1);

    // Write to both pipes
    _ = try posix.write(p1[1], "pipe1");
    _ = try posix.write(p2[1], "pipe2");

    // Now build a batch that REMOVES p1 and ADDS p2 — single syscall
    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    try batch.removeRead(p1[0]);
    try batch.addRead(p2[0], 2);
    try std.testing.expectEqual(@as(usize, 2), batch.count());

    // Flush changes and wait — one kevent() call
    const events = try loop.submitAndPoll(batch.slice(), 100);

    // Only p2 should fire (p1 was removed)
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_readable);
    try std.testing.expectEqual(@as(usize, 2), events[0].fd_readable.udata);
}

test "ChangeList: reset and reuse" {
    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    try batch.addRead(5, 100);
    try batch.addWrite(6, 200);
    try std.testing.expectEqual(@as(usize, 2), batch.count());

    batch.reset();
    try std.testing.expectEqual(@as(usize, 0), batch.count());
    try std.testing.expectEqual(@as(usize, 0), batch.slice().len);

    // Can reuse after reset
    try batch.removeRead(5);
    try std.testing.expectEqual(@as(usize, 1), batch.count());
}

test "ChangeList: overflow returns error" {
    var scratch: [2]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    try batch.addRead(1, 0);
    try batch.addRead(2, 0);
    try std.testing.expectError(error.ChangeListFull, batch.addRead(3, 0));
}

test "EventLoop: addFdOneshot fires once then stops" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    // Register write end as one-shot writable
    try loop.addFdOneshot(pipe_fds[1], .write, 0xFACE);

    // Poll — should fire immediately (pipe is writable)
    const events = try loop.poll(100);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_writable);
    try std.testing.expectEqual(@as(usize, 0xFACE), events[0].fd_writable.udata);

    // Poll again — one-shot should have auto-removed, no more events
    const events2 = try loop.poll(50);
    try std.testing.expectEqual(@as(usize, 0), events2.len);
}

test "ChangeList: addWriteOnce fires once then stops" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    // Use ChangeList to add one-shot write monitor
    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    try batch.addWriteOnce(pipe_fds[1], 0xD00D);

    const events = try loop.submitAndPoll(batch.slice(), 100);
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0] == .fd_writable);
    try std.testing.expectEqual(@as(usize, 0xD00D), events[0].fd_writable.udata);

    // Second poll — auto-removed
    const events2 = try loop.poll(50);
    try std.testing.expectEqual(@as(usize, 0), events2.len);
}

test "ChangeList: a lifted read hold delivers its dispatch tag" {
    const kq = try posix.kqueue();
    defer posix.close(kq);

    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    defer posix.close(fds[0]);
    defer posix.close(fds[1]);

    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    var events: [4]posix.Kevent = undefined;
    const nowait: posix.timespec = .{ .sec = 0, .nsec = 0 };

    // The session's registration: read interest with its dispatch tag.
    try batch.addRead(fds[0], 42);
    try std.testing.expectEqual(@as(usize, 0), try posix.kevent(kq, batch.slice(), &events, &nowait));

    // The hold, with peer data arriving behind it.
    batch.reset();
    try batch.disableRead(fds[0], 42);
    try std.testing.expectEqual(@as(usize, 0), try posix.kevent(kq, batch.slice(), &events, &nowait));
    _ = try posix.write(fds[1], "x");
    try std.testing.expectEqual(@as(usize, 0), try posix.kevent(kq, &.{}, &events, &nowait));

    // The lift. The loop routes the pending readable event by its tag alone:
    // an enable that rewrites the knote's udata strands the session.
    batch.reset();
    try batch.enableRead(fds[0], 42);
    const n = try posix.kevent(kq, batch.slice(), &events, &nowait);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqual(std.c.EVFILT.READ, events[0].filter);
    try std.testing.expectEqual(@as(usize, 42), events[0].udata);
}

test "ChangeList: a re-armed DISPATCH write delivers its dispatch tag" {
    const kq = try posix.kqueue();
    defer posix.close(kq);

    var fds: [2]posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds) != 0) return error.SocketPairFailed;
    defer posix.close(fds[0]);
    defer posix.close(fds[1]);

    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    var events: [4]posix.Kevent = undefined;
    const nowait: posix.timespec = .{ .sec = 0, .nsec = 0 };

    // The accept-time registration: a write knote that auto-disables on
    // delivery, so every later flush re-arms it with a bare enable.
    try batch.addWriteDisabled(fds[0], 77);
    try std.testing.expectEqual(@as(usize, 0), try posix.kevent(kq, batch.slice(), &events, &nowait));

    batch.reset();
    try batch.enableWrite(fds[0], 77);
    const n = try posix.kevent(kq, batch.slice(), &events, &nowait);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqual(std.c.EVFILT.WRITE, events[0].filter);
    try std.testing.expectEqual(@as(usize, 77), events[0].udata);
}

test "EventLoop: modifyFd disable and enable" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    // Add and immediately disable
    try loop.addFd(pipe_fds[0], .read, 0x5E55);
    try loop.modifyFd(pipe_fds[0], .read, false, 0x5E55);

    // Write data — should NOT trigger (disabled)
    _ = try posix.write(pipe_fds[1], "test");
    const events1 = try loop.poll(50);
    try std.testing.expectEqual(@as(usize, 0), events1.len);

    // Re-enable: it fires again, still tagged for its registration
    try loop.modifyFd(pipe_fds[0], .read, true, 0x5E55);
    const events2 = try loop.poll(50);
    try std.testing.expectEqual(@as(usize, 1), events2.len);
    try std.testing.expect(events2[0] == .fd_readable);
    try std.testing.expectEqual(@as(usize, 0x5E55), events2[0].fd_readable.udata);
}

test "S10: removeWrite after the backlog drains lets kevent block again" {
    var loop = try EventLoop.init(std.testing.allocator, 16);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);

    // Arm a persistent write filter, the way IPC send sites do.
    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    try batch.addWrite(pipe_fds[1], 0x510);
    const armed = try loop.submitAndPoll(batch.slice(), 100);
    try std.testing.expectEqual(@as(usize, 1), armed.len);
    try std.testing.expect(armed[0] == .fd_writable);

    // Without a remove the idle fd stays writable: the pre-fix spin.
    const spinning = try loop.poll(0);
    try std.testing.expectEqual(@as(usize, 1), spinning.len);
    try std.testing.expect(spinning[0] == .fd_writable);

    // Drained backlog: flushIpc/flushS2sIpc stage removeWrite. The next
    // wait must block instead of re-firing forever.
    batch.reset();
    try batch.removeWrite(pipe_fds[1]);
    const drained = try loop.submitAndPoll(batch.slice(), 50);
    try std.testing.expectEqual(@as(usize, 0), drained.len);
    const still_idle = try loop.poll(50);
    try std.testing.expectEqual(@as(usize, 0), still_idle.len);
}

test "S20: purgeFd keeps the staged order of other fds' entries" {
    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    // Interleave: one entry for fd 30, one for fd 10, then a staged
    // EV_ADD/EV_DELETE pair for fd 20. Swap-remove would pull fd 20's
    // newest entry ahead of its older one and invert the pair.
    try batch.addRead(30, 0xC);
    try batch.addRead(10, 0xA);
    try batch.addWrite(20, 0xB1);
    try batch.removeWrite(20);
    batch.purgeFd(10);

    const out = batch.slice();
    try std.testing.expectEqual(@as(usize, 3), out.len);
    try std.testing.expectEqual(@as(usize, 30), out[0].ident);
    try std.testing.expectEqual(@as(usize, 20), out[1].ident);
    try std.testing.expectEqual(std.c.EV.ADD | std.c.EV.ENABLE, out[1].flags);
    try std.testing.expectEqual(@as(usize, 20), out[2].ident);
    try std.testing.expectEqual(std.c.EV.DELETE, out[2].flags);

    // Purging an fd with no staged entries is a no-op.
    batch.purgeFd(99);
    try std.testing.expectEqual(@as(usize, 3), batch.slice().len);
}

test "S28: staging a closed fd (-1) is a no-op, never a panic" {
    // An SM-detached session keeps its slot with fd = -1 and possibly
    // unsent bytes; a stale batch event or a late flush then reaches
    // staging with the dead fd. @intCast(-1) panicked the whole core
    // under the M5 SM reconnect storm.
    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    try batch.addRead(-1, 0xA);
    try batch.addWrite(-1, 0xA);
    try batch.addReadOnce(-1, 0xA);
    try batch.addWriteOnce(-1, 0xA);
    try batch.removeRead(-1);
    try batch.removeWrite(-1);
    try batch.enableRead(-1, 0xA);
    try batch.disableRead(-1, 0xA);
    try batch.enableWrite(-1, 0xA);
    try batch.disableWrite(-1, 0xA);
    batch.purgeFd(-1);

    try std.testing.expectEqual(@as(usize, 0), batch.slice().len);
    // Every skip is counted, not swallowed: 11 closed-fd stages above.
    try std.testing.expectEqual(@as(u64, 11), batch.closed_fd_skips);
}

test "ChangeList: purgeFd leaves a staged timer that shares the fd's ident" {
    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    // A lifecycle timer ident and a socket fd live in the same ident space:
    // purging the fd must not disarm the timer.
    try batch.addTimer(7, 5_000, true, 0xD);
    try batch.addRead(7, 0xA);
    try batch.addWrite(7, 0xA);
    batch.purgeFd(7);

    const out = batch.slice();
    try std.testing.expectEqual(@as(usize, 1), out.len);
    try std.testing.expectEqual(@as(usize, 7), out[0].ident);
    try std.testing.expectEqual(std.c.EVFILT.TIMER, out[0].filter);
}

test "ChangeList: removeTimer cancels a staged add and stages exactly one delete, even when full" {
    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    try batch.addTimer(42, 5_000, true, 0xD);
    // Fill the rest of the changelist: stripping the add first is what
    // guarantees the delete a slot even here.
    try batch.addTimer(43, 5_000, true, 0);
    try batch.addTimer(44, 5_000, true, 0);
    try batch.addTimer(45, 5_000, true, 0);
    try std.testing.expectError(error.ChangeListFull, batch.addTimer(46, 5_000, true, 0));

    try batch.removeTimer(42);
    var adds: usize = 0;
    var deletes: usize = 0;
    for (batch.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER or ev.ident != 42) continue;
        if (ev.flags & std.c.EV.ADD != 0) adds += 1;
        if (ev.flags & std.c.EV.DELETE != 0) deletes += 1;
    }
    try std.testing.expectEqual(@as(usize, 0), adds);
    try std.testing.expectEqual(@as(usize, 1), deletes);
    try std.testing.expectEqual(@as(usize, 4), batch.count());
}

test "ChangeList: removeTimer strips every staged entry for the ident" {
    var scratch: [8]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    // A delete followed by a re-arm leaves two adds in the batch when the
    // coalescing is bypassed; cancellation must not stop at the last match
    // and leave the earliest behind.
    try batch.addTimer(42, 5_000, true, 0);
    batch.buf[batch.len] = makeKevent(42, std.c.EVFILT.TIMER, std.c.EV.ADD | std.c.EV.ONESHOT, 0);
    batch.len += 1;

    try batch.removeTimer(42);
    var entries: usize = 0;
    for (batch.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == 42) entries += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), entries);
    try std.testing.expect(batch.slice()[0].flags & std.c.EV.DELETE != 0);
}

test "ChangeList: removeTimer stages a delete only for a kernel-side timer" {
    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);

    // Nothing staged for the ident: the timer lives kernel-side, so the
    // delete must reach it there.
    try batch.removeTimer(42);
    try std.testing.expectEqual(@as(usize, 1), batch.count());
    try std.testing.expect(batch.slice()[0].flags & std.c.EV.DELETE != 0);

    // A second cancel of the same timer coalesces: the delete is already
    // staged, no duplicate accumulates.
    try batch.removeTimer(42);
    try std.testing.expectEqual(@as(usize, 1), batch.count());
}

test "EventLoop: a changelist beyond the event buffer still arms its timers" {
    // Six bad-fd read arms produce more failure receipts than the 4-slot
    // event buffer could ever hold in one syscall. Submitted whole, the
    // kernel cannot report them and the batch fails; chunked at buffer
    // capacity every chunk leaves room for its receipts, so the two valid
    // timer arms in the same batch survive and fire.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    var changes: [8]posix.Kevent = undefined;
    for (0..6) |i| {
        changes[i] = posix.Kevent{
            .ident = 9000 + i,
            .filter = std.c.EVFILT.READ,
            .flags = std.c.EV.ADD,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        };
    }
    for (0..2) |i| {
        changes[6 + i] = posix.Kevent{
            .ident = 500 + i,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
            .fflags = 0,
            .data = 30,
            .udata = 0,
        };
    }

    _ = try loop.submitAndPoll(&changes, 0);

    var fired: usize = 0;
    var attempts: usize = 0;
    while (attempts < 10 and fired < 2) : (attempts += 1) {
        for (try loop.poll(60)) |ev| {
            if (ev == .timer and !ev.timer.arm_failed) fired += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 2), fired);
}

test "EventLoop: cancelling a staged refresh also disarms the live kernel timer" {
    // Arm the timer in a first submission so it lives kernel-side, then
    // stage a refresh and cancel it before the second submission. The
    // cancellation must reach the kernel knote: without the delete the old
    // callout survives and fires into an owner that already forgot it.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    var scratch: [4]posix.Kevent = undefined;
    var batch1 = ChangeList.init(&scratch);
    try batch1.addTimer(42, 50, true, 0);
    _ = try loop.submitAndPoll(batch1.slice(), 0);

    var scratch2: [4]posix.Kevent = undefined;
    var batch2 = ChangeList.init(&scratch2);
    try batch2.addTimer(42, 5_000, true, 0);
    try batch2.removeTimer(42);
    _ = try loop.submitAndPoll(batch2.slice(), 0);

    var fired = false;
    var attempts: usize = 0;
    while (attempts < 4 and !fired) : (attempts += 1) {
        for (try loop.poll(60)) |ev| {
            if (ev == .timer and ev.timer.ident == 42) fired = true;
        }
    }
    try std.testing.expect(!fired);
}

test "EventLoop: an all-valid oversize batch submits its tail without parking" {
    // Nothing in this batch fails, so no receipts exist to interrupt the
    // scan: if an intermediate chunk were submitted with a null timeout it
    // would wait indefinitely on never-ready timer arms, the pipe
    // registration in the tail would never reach the kernel, and this test
    // would hang rather than fail. Zero-time intermediate polls are what
    // let the batch complete.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);
    _ = try posix.write(pipe_fds[1], "x");

    var changes: [7]posix.Kevent = undefined;
    for (0..6) |i| {
        changes[i] = posix.Kevent{
            .ident = 600 + i,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
            .fflags = 0,
            .data = 60000,
            .udata = 0,
        };
    }
    changes[6] = posix.Kevent{
        .ident = @intCast(pipe_fds[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD,
        .fflags = 0,
        .data = 0,
        .udata = 0,
    };

    const events = try loop.submitAndPoll(&changes, 0);
    var pipe_seen = false;
    for (events) |ev| {
        if (ev == .fd_readable and ev.fd_readable.fd == pipe_fds[0]) pipe_seen = true;
    }
    try std.testing.expect(pipe_seen);
}

test "EventLoop: a harvested event makes the tail chunk nonblocking" {
    // The pipe readiness lands in the first chunk's scan; the tail is a
    // valid timer arm nothing reports on. A null caller timeout must not
    // let the tail sleep: the batch already holds an event, so correct
    // behavior returns promptly. Ten seconds is orders of magnitude past
    // the worst loaded-machine time for the scan itself, so the bound
    // cannot flake; a blocking tail never returns at all and the suite
    // timeout catches it.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);
    _ = try posix.write(pipe_fds[1], "x");

    var changes: [6]posix.Kevent = undefined;
    changes[0] = posix.Kevent{
        .ident = @intCast(pipe_fds[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD,
        .fflags = 0,
        .data = 0,
        .udata = 0,
    };
    for (1..6) |i| {
        changes[i] = posix.Kevent{
            .ident = 800 + i,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
            .fflags = 0,
            .data = 60000,
            .udata = 0,
        };
    }

    var timer = try std.time.Timer.start();
    const events = try loop.submitAndPoll(&changes, null);
    const elapsed_ms = timer.read() / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms < 10_000);
    var pipe_seen = false;
    for (events) |ev| {
        if (ev == .fd_readable and ev.fd_readable.fd == pipe_fds[0]) pipe_seen = true;
    }
    try std.testing.expect(pipe_seen);
}

test "EventLoop: a level-triggered fd harvested early is not duplicated across chunks" {
    // The pipe is ready before registration, so the first chunk's scan
    // harvests it; the later chunk's scan sees the same untouched readiness
    // and would report it a second time. Level-triggered readiness is a
    // state, not an event stream: one report per batch is the correct
    // dispatch.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    const pipe_fds = try posix.pipe();
    defer posix.close(pipe_fds[0]);
    defer posix.close(pipe_fds[1]);
    _ = try posix.write(pipe_fds[1], "x");

    var changes: [7]posix.Kevent = undefined;
    changes[0] = posix.Kevent{
        .ident = @intCast(pipe_fds[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD,
        .fflags = 0,
        .data = 0,
        .udata = 0,
    };
    for (1..7) |i| {
        changes[i] = posix.Kevent{
            .ident = 700 + i,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
            .fflags = 0,
            .data = 60000,
            .udata = 0,
        };
    }

    const events = try loop.submitAndPoll(&changes, 0);
    var pipe_count: usize = 0;
    for (events) |ev| {
        if (ev == .fd_readable and ev.fd_readable.fd == pipe_fds[0]) pipe_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), pipe_count);
}

test "EventLoop: a rejected timer arm reaches its owner even with a full event buffer" {
    // Four ready pipes fill all four event slots in the first chunk, so the
    // invalid timer arm (negative data is EINVAL in the kernel) is submitted
    // with zero receipt capacity: the batch fails, the reissue fails, and
    // the isolate probe fails, yet the owner must still learn its deadline
    // never armed. The synthesized receipt defers into the next batch
    // because a genuine-event redelivery cannot carry it.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    var pipes: [4][2]posix.fd_t = undefined;
    for (0..4) |i| {
        pipes[i] = try posix.pipe();
        _ = try posix.write(pipes[i][1], "x");
    }
    defer for (0..4) |i| {
        posix.close(pipes[i][0]);
        posix.close(pipes[i][1]);
    };

    var changes: [5]posix.Kevent = undefined;
    for (0..4) |i| {
        changes[i] = posix.Kevent{
            .ident = @intCast(pipes[i][0]),
            .filter = std.c.EVFILT.READ,
            .flags = std.c.EV.ADD,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        };
    }
    changes[4] = posix.Kevent{
        .ident = 4242,
        .filter = std.c.EVFILT.TIMER,
        .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
        .fflags = 0,
        .data = -1,
        .udata = 0,
    };

    const first = try loop.submitAndPoll(&changes, 0);
    try std.testing.expectEqual(@as(usize, 4), first.len);
    for (first) |ev| {
        if (ev == .timer) return error.TestUnexpectedResult;
    }

    var found = false;
    var attempts: usize = 0;
    while (attempts < 4 and !found) : (attempts += 1) {
        for (try loop.poll(0)) |ev| {
            if (ev == .timer and ev.timer.ident == 4242 and ev.timer.arm_failed) found = true;
        }
    }
    try std.testing.expect(found);
}

test "EventLoop: deferral overflow drains across batches without losing a receipt" {
    // Six rejected arms at zero receipt capacity defer into a backlog the
    // four-slot event buffer cannot drain in one batch. The old drain
    // copied one buffer worth and discarded the rest; now the remainder
    // stays deferred and every owner still learns its arm never existed.
    var loop = try EventLoop.initWithArmBacklog(std.testing.allocator, 4, 8);
    defer loop.deinit();

    var pipes: [4][2]posix.fd_t = undefined;
    for (0..4) |i| {
        pipes[i] = try posix.pipe();
        _ = try posix.write(pipes[i][1], "x");
    }
    defer for (0..4) |i| {
        posix.close(pipes[i][0]);
        posix.close(pipes[i][1]);
    };

    var changes: [10]posix.Kevent = undefined;
    for (0..4) |i| {
        changes[i] = posix.Kevent{
            .ident = @intCast(pipes[i][0]),
            .filter = std.c.EVFILT.READ,
            .flags = std.c.EV.ADD,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        };
    }
    for (0..6) |t| {
        changes[4 + t] = posix.Kevent{
            .ident = 5100 + t,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
            .fflags = 0,
            .data = -1,
            .udata = 0,
        };
    }

    _ = try loop.submitAndPoll(&changes, 0);

    var seen = [_]bool{false} ** 6;
    var attempts: usize = 0;
    while (attempts < 8) : (attempts += 1) {
        var all = true;
        for (seen) |s| {
            if (!s) all = false;
        }
        if (all) break;
        for (try loop.poll(0)) |ev| {
            if (ev != .timer or !ev.timer.arm_failed) continue;
            for (0..6) |t| {
                if (ev.timer.ident == 5100 + t) seen[t] = true;
            }
        }
    }
    for (seen) |s| try std.testing.expect(s);
}

test "EventLoop: overlapping rejection storms grow the deferral without a loss" {
    // Fresh failures arrive before the earlier ones finish draining: the
    // backlog demand exceeds its one-changelist sizing, and the growth is
    // what keeps every owner informed. Eight rejected arms in two waves
    // against a four-slot backlog and a two-slot event buffer.
    var loop = try EventLoop.initWithArmBacklog(std.testing.allocator, 2, 4);
    defer loop.deinit();

    var pipes: [2][2]posix.fd_t = undefined;
    for (0..2) |i| {
        pipes[i] = try posix.pipe();
        _ = try posix.write(pipes[i][1], "x");
    }
    defer for (0..2) |i| {
        posix.close(pipes[i][0]);
        posix.close(pipes[i][1]);
    };

    var wave1: [6]posix.Kevent = undefined;
    for (0..2) |i| {
        wave1[i] = posix.Kevent{
            .ident = @intCast(pipes[i][0]),
            .filter = std.c.EVFILT.READ,
            .flags = std.c.EV.ADD,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        };
    }
    for (0..4) |t| {
        wave1[2 + t] = posix.Kevent{
            .ident = 5200 + t,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
            .fflags = 0,
            .data = -1,
            .udata = 0,
        };
    }
    _ = try loop.submitAndPoll(&wave1, 0);

    // The second wave lands while the first deferrals are still pending:
    // four minus what drained plus four more overflows the sizing.
    var wave2: [4]posix.Kevent = undefined;
    for (0..4) |t| {
        wave2[t] = posix.Kevent{
            .ident = 5300 + t,
            .filter = std.c.EVFILT.TIMER,
            .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
            .fflags = 0,
            .data = -1,
            .udata = 0,
        };
    }
    // The submission itself returns what the drain already fit in the
    // buffer: those receipts count exactly like the ones the polls collect.
    var seen = [_]bool{false} ** 8;
    for (try loop.submitAndPoll(&wave2, 0)) |ev| {
        if (ev != .timer or !ev.timer.arm_failed) continue;
        for (0..4) |t| {
            if (ev.timer.ident == 5200 + t) seen[t] = true;
            if (ev.timer.ident == 5300 + t) seen[4 + t] = true;
        }
    }

    var attempts: usize = 0;
    while (attempts < 16) : (attempts += 1) {
        var all = true;
        for (seen) |s| {
            if (!s) all = false;
        }
        if (all) break;
        for (try loop.poll(0)) |ev| {
            if (ev != .timer or !ev.timer.arm_failed) continue;
            for (0..4) |t| {
                if (ev.timer.ident == 5200 + t) seen[t] = true;
                if (ev.timer.ident == 5300 + t) seen[4 + t] = true;
            }
        }
    }
    for (seen) |s| try std.testing.expect(s);
}

test "EventLoop: a consumed one-shot redelivery is not deduplicated" {
    // A one-shot knote is removed on delivery, so when a later chunk in
    // the same batch re-arms the same ident and the scan returns it, that
    // event belongs to the newer registration: collapsing it as a
    // duplicate consumes a readiness the owner never sees. The batch is
    // arranged so chunk one delivers the first registration and chunk
    // two still has scan capacity for the second: the filler registers
    // without being readable, so it produces no event of its own.
    var loop = try EventLoop.init(std.testing.allocator, 2);
    defer loop.deinit();

    const p = try posix.pipe();
    defer posix.close(p[0]);
    defer posix.close(p[1]);
    _ = try posix.write(p[1], "x");

    const filler_pipe = try posix.pipe();
    defer posix.close(filler_pipe[0]);
    defer posix.close(filler_pipe[1]);

    const filler = posix.Kevent{
        .ident = @intCast(filler_pipe[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD,
        .fflags = 0,
        .data = 0,
        .udata = 222,
    };
    const oneshot_ev = posix.Kevent{
        .ident = @intCast(p[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
        .fflags = 0,
        .data = 0,
        .udata = 111,
    };
    const rearm = posix.Kevent{
        .ident = @intCast(p[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
        .fflags = 0,
        .data = 0,
        .udata = 333,
    };
    const batch = [_]posix.Kevent{ filler, oneshot_ev, rearm };
    const events = try loop.submitAndPoll(&batch, 0);

    var first_seen = false;
    var rearm_seen = false;
    for (events) |ev| {
        if (ev != .fd_readable) continue;
        if (ev.fd_readable.udata == 111) first_seen = true;
        if (ev.fd_readable.udata == 333) rearm_seen = true;
    }
    try std.testing.expect(first_seen);
    try std.testing.expect(rearm_seen);
}

test "EventLoop: a consumed dispatch redelivery is not deduplicated" {
    // EV_DISPATCH disables on delivery exactly like a one-shot consumes:
    // a re-enable in a later chunk of the same batch makes the second
    // delivery a distinct event, and collapsing it as a duplicate leaves
    // the knote disabled with the owner never knowing. Same batch shape
    // as the one-shot case: filler first, registration, re-enable.
    var loop = try EventLoop.init(std.testing.allocator, 2);
    defer loop.deinit();

    const p = try posix.pipe();
    defer posix.close(p[0]);
    defer posix.close(p[1]);
    _ = try posix.write(p[1], "x");

    const filler_pipe = try posix.pipe();
    defer posix.close(filler_pipe[0]);
    defer posix.close(filler_pipe[1]);

    const filler = posix.Kevent{
        .ident = @intCast(filler_pipe[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD,
        .fflags = 0,
        .data = 0,
        .udata = 222,
    };
    const dispatch_ev = posix.Kevent{
        .ident = @intCast(p[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD | std.c.EV.DISPATCH,
        .fflags = 0,
        .data = 0,
        .udata = 111,
    };
    // EV_ENABLE is what re-arms a dispatch-disabled knote: the kernel's
    // update path clears KN_DISABLED only for it, so a bare EV_ADD would
    // leave the registration dark and prove nothing about dedupe.
    const reenable = posix.Kevent{
        .ident = @intCast(p[0]),
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.DISPATCH,
        .fflags = 0,
        .data = 0,
        .udata = 333,
    };
    const batch = [_]posix.Kevent{ filler, dispatch_ev, reenable };
    const events = try loop.submitAndPoll(&batch, 0);

    var first = false;
    var second = false;
    for (events) |ev| {
        if (ev != .fd_readable) continue;
        if (ev.fd_readable.udata == 111) first = true;
        if (ev.fd_readable.udata == 333) second = true;
    }
    try std.testing.expect(first);
    try std.testing.expect(second);
}

test "EventLoop: cancel-then-rearm in one batch produces no false arm failure" {
    // Stage an add for a never-armed ident, cancel it, then re-add: the
    // batch must collapse to the final add alone, because the delete's
    // ENOENT receipt is unattributable and would surface as a rejection
    // of an arm the kernel actually accepted.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.addTimer(6200, 50, true, 0);
    try cl.removeTimer(6200);
    try cl.addTimer(6200, 50, true, 0);

    var adds: usize = 0;
    var deletes: usize = 0;
    for (cl.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER or ev.ident != 6200) continue;
        if (ev.flags & std.c.EV.DELETE != 0) deletes += 1;
        if (ev.flags & std.c.EV.ADD != 0) adds += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), adds);
    try std.testing.expectEqual(@as(usize, 0), deletes);

    // Submitted for real: the arm succeeds and the owner never sees a
    // spurious rejection for it.
    const events = try loop.submitAndPoll(cl.slice(), 0);
    for (events) |ev| {
        if (ev == .timer and ev.timer.ident == 6200 and ev.timer.arm_failed) {
            return error.TestUnexpectedResult;
        }
    }
    // The live timer really exists: it fires inside its interval.
    var fired = false;
    var attempts: usize = 0;
    while (attempts < 10 and !fired) : (attempts += 1) {
        for (try loop.poll(100)) |ev| {
            if (ev == .timer and ev.timer.ident == 6200 and !ev.timer.arm_failed) fired = true;
        }
    }
    try std.testing.expect(fired);
}

test "EventLoop: cancel-then-rearm of a live timer applies the mode change" {
    // The collapse of a delete plus add against a live timer re-arms in
    // place: a repeating timer re-armed one-shot must fire exactly once,
    // because a plain in-place update keeps the kernel mode the owner
    // believes it replaced.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    // Arm a live repeating timer outside the batch, then cancel and
    // re-arm it one-shot inside one batch.
    var arm0: [1]posix.Kevent = undefined;
    arm0[0] = posix.Kevent{
        .ident = 6300,
        .filter = std.c.EVFILT.TIMER,
        .flags = std.c.EV.ADD,
        .fflags = 0,
        .data = 5000,
        .udata = 0,
    };
    _ = try loop.submitAndPoll(arm0[0..], 0);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.removeTimer(6300);
    try cl.addTimer(6300, 30, true, 0);

    const events = try loop.submitAndPoll(cl.slice(), 0);
    for (events) |ev| {
        if (ev == .timer and ev.timer.ident == 6300 and ev.timer.arm_failed) {
            return error.TestUnexpectedResult;
        }
    }

    // One-shot semantics: the timer fires once and never again. Poll
    // across several intervals and count firings.
    var fires: usize = 0;
    var attempts: usize = 0;
    while (attempts < 8) : (attempts += 1) {
        for (try loop.poll(60)) |ev| {
            if (ev == .timer and ev.timer.ident == 6300 and !ev.timer.arm_failed) fires += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 1), fires);
}

test "EventLoop: cancel-then-rearm one-shot as repeating keeps firing" {
    // The reverse mode change: a live one-shot re-armed repeating must
    // not inherit the one-shot disable, or the owner loses every tick
    // after the first.
    var loop = try EventLoop.init(std.testing.allocator, 4);
    defer loop.deinit();

    var arm0: [1]posix.Kevent = undefined;
    arm0[0] = posix.Kevent{
        .ident = 6301,
        .filter = std.c.EVFILT.TIMER,
        .flags = std.c.EV.ADD | std.c.EV.ONESHOT,
        .fflags = 0,
        .data = 5000,
        .udata = 0,
    };
    _ = try loop.submitAndPoll(arm0[0..], 0);

    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.removeTimer(6301);
    try cl.addTimer(6301, 30, false, 0);

    const events = try loop.submitAndPoll(cl.slice(), 0);
    for (events) |ev| {
        if (ev == .timer and ev.timer.ident == 6301 and ev.timer.arm_failed) {
            return error.TestUnexpectedResult;
        }
    }

    // Repeating semantics: more than one firing across the polls.
    var fires: usize = 0;
    var attempts: usize = 0;
    while (attempts < 8) : (attempts += 1) {
        for (try loop.poll(60)) |ev| {
            if (ev == .timer and ev.timer.ident == 6301 and !ev.timer.arm_failed) fires += 1;
        }
    }
    try std.testing.expect(fires > 1);
}

test "EventLoop: a timer receipt with EV_ERROR translates as the timer, fail-closed" {
    // An EV_ERROR receipt on a timer ident is the arm failure surfacing.
    // It must reach the owner as the timer's own event so the deadline is
    // treated as expired, never as an fd error on a meaningless fd number.
    const kev = posix.Kevent{
        .ident = 42,
        .filter = std.c.EVFILT.TIMER,
        .flags = std.c.EV.ERROR,
        .fflags = 0,
        .data = 12,
        .udata = 0,
    };
    switch (EventLoop.translateKevent(kev)) {
        .timer => |t| {
            try std.testing.expectEqual(@as(usize, 42), t.ident);
            try std.testing.expect(t.arm_failed);
        },
        else => return error.TestUnexpectedResult,
    }

    // A genuine firing carries no EV_ERROR: the owner must see it as
    // elapsed time, never as a rejected arm.
    const fired = posix.Kevent{
        .ident = 42,
        .filter = std.c.EVFILT.TIMER,
        .flags = 0,
        .fflags = 0,
        .data = 1,
        .udata = 0,
    };
    switch (EventLoop.translateKevent(fired)) {
        .timer => |t| try std.testing.expect(!t.arm_failed),
        else => return error.TestUnexpectedResult,
    }

    // A genuine read knote error still translates as the fd error it is.
    const read_err = posix.Kevent{
        .ident = 9,
        .filter = std.c.EVFILT.READ,
        .flags = std.c.EV.ERROR,
        .fflags = 0,
        .data = 0,
        .udata = 0,
    };
    switch (EventLoop.translateKevent(read_err)) {
        .fd_error => |e| try std.testing.expectEqual(@as(posix.fd_t, 9), e.fd),
        else => return error.TestUnexpectedResult,
    }
}

test "EventLoop: arm matching is filter-exact so a timer receipt is not stolen" {
    var scratch: [4]posix.Kevent = undefined;
    var batch = ChangeList.init(&scratch);
    // A timer arm and a read arm share the ident number in the lifecycle
    // space: only the timer entry may match the timer receipt.
    try batch.addRead(42, 0xA);
    try batch.addTimer(42, 5_000, true, 0);
    const receipt = posix.Kevent{
        .ident = 42,
        .filter = std.c.EVFILT.TIMER,
        .flags = std.c.EV.ERROR | std.c.EV.ADD,
        .fflags = 0,
        .data = 12,
        .udata = 0,
    };
    try std.testing.expect(EventLoop.matchArmEntry(batch.slice(), receipt));
    const delete = posix.Kevent{
        .ident = 42,
        .filter = std.c.EVFILT.TIMER,
        .flags = std.c.EV.ERROR,
        .fflags = 0,
        .data = 12,
        .udata = 0,
    };
    // The delete of the same timer is not an arm: its failure leaves
    // nothing the owner depends on.
    var empty: [1]posix.Kevent = undefined;
    var del_batch = ChangeList.init(&empty);
    try del_batch.removeTimer(42);
    try std.testing.expect(!EventLoop.matchArmEntry(del_batch.slice(), delete));
}
