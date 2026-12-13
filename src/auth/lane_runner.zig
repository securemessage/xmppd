//! # Multi-lane auth daemon runner
//!
//! Lane 0 runs on the main thread and owns the IPC listener, signals and
//! the crypto-pool completion drain. Accepted peer-checked fds are assigned
//! round robin to lane loops; every lane owns its accepted clients, kqueue,
//! backpressure state and flush coalescing. Lane 0 routes each crypto
//! completion back to the lane recorded when the job was submitted.

const std = @import("std");
const posix = std.posix;
const IpcServer = @import("ipc_server").IpcServer;
const MAX_IPC_CLIENTS = @import("ipc_server").MAX_IPC_CLIENTS;
const protocol = @import("ipc_protocol");
const event_loop_mod = @import("event_loop");
const EventLoop = event_loop_mod.EventLoop;
const ChangeList = event_loop_mod.ChangeList;
const handler_mod = @import("handler");
const crypto_pool_mod = @import("crypto_pool");
const metrics = @import("auth_metrics");

pub const LISTENER_UDATA: usize = std.math.maxInt(usize);
pub const POOL_UDATA: usize = std.math.maxInt(usize) - 1;
pub const LANE_PIPE_UDATA: usize = std.math.maxInt(usize) - 2;
pub const CLIENT_UDATA_BASE: usize = 0x10000;

pub const RX_PAUSE_AT: usize = 768 << 10;
pub const RX_RESUME_AT: usize = 256 << 10;

pub const MAX_LANES: usize = 64;
const COMMAND_CAPACITY: usize = 1024;

/// Worst-case non-stop commands ever waiting in one lane ring. Every
/// accepted client owns one assign command until adopted and the process cap
/// is MAX_IPC_CLIENTS even when a lane stalls; every accepted crypto/account
/// job owns one completion and the pool caps those at MAX_JOBS. Clients and
/// jobs already consumed still count against these conservative bounds, so
/// the real occupancy is never higher. The final ring slot remains reserved
/// for stop.
const MAX_NONSTOP_COMMANDS_PER_LANE: usize = MAX_IPC_CLIENTS + crypto_pool_mod.MAX_JOBS;

comptime {
    std.debug.assert(MAX_NONSTOP_COMMANDS_PER_LANE <= COMMAND_CAPACITY - 1);
}

const LaneCommand = union(enum) {
    assign: posix.fd_t,
    completion: crypto_pool_mod.Completion,
    stop,
};

/// Single-producer/single-consumer bounded ring. Lane 0 is the only
/// producer for every ring; the owning lane is the only consumer. One slot
/// is reserved for the shutdown command so termination cannot be trapped
/// behind a full ring of work.
const CommandRing = struct {
    slots: [COMMAND_CAPACITY]LaneCommand = undefined,
    head: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    tail: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    fn push(self: *CommandRing, cmd: LaneCommand, reserved_stop: bool) bool {
        const tail = self.tail.load(.monotonic);
        const head = self.head.load(.acquire);
        const limit: u32 = if (reserved_stop) COMMAND_CAPACITY else COMMAND_CAPACITY - 1;
        if (tail -% head >= limit) return false;
        self.slots[tail % COMMAND_CAPACITY] = cmd;
        self.tail.store(tail +% 1, .release);
        return true;
    }

    fn pop(self: *CommandRing) ?LaneCommand {
        const head = self.head.load(.monotonic);
        const tail = self.tail.load(.acquire);
        if (head == tail) return null;
        const cmd = self.slots[head % COMMAND_CAPACITY];
        self.head.store(head +% 1, .release);
        return cmd;
    }
};

pub fn LaneRunner(comptime Store: type, comptime Hooks: type) type {
    return struct {
        allocator: std.mem.Allocator,
        hooks: *Hooks,
        handler: *handler_mod.AuthHandler(Store),
        mechs: []const protocol.MechanismId,
        crypto_pool: ?*crypto_pool_mod.CryptoPool,
        lane_count: usize,
        active_lane_count: usize = 1,
        lanes: []Lane = &.{},
        thread_handles: []std.Thread = &.{},
        thread_count: usize = 0,
        next_lane: usize = 0,
        active_clients: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
        stop_requested: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        /// True while lane 0 may have completions held behind a full lane
        /// ring. Consumers write one pool-pipe byte after creating ring
        /// space; the byte is only a retry hint because the completion
        /// itself remains queued in the pool.
        completion_route_blocked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

        const Self = @This();

        const Lane = struct {
            runner: *Self,
            id: usize,
            ipc: *IpcServer,
            loop: EventLoop,
            pipe_rd: posix.fd_t = -1,
            pipe_wr: posix.fd_t = -1,
            ring: CommandRing = .{},
            scratch: [2 * MAX_IPC_CLIENTS + 8]posix.Kevent = undefined,
            batch: ChangeList = undefined,
            ipc_gens: [MAX_IPC_CLIENTS]u32 = [_]u32{0} ** MAX_IPC_CLIENTS,
            read_paused: [MAX_IPC_CLIENTS]bool = [_]bool{false} ** MAX_IPC_CLIENTS,
            rx_pause_at: usize = RX_PAUSE_AT,
            rx_resume_at: usize = RX_RESUME_AT,
            flush_pending: [MAX_IPC_CLIENTS]bool = [_]bool{false} ** MAX_IPC_CLIENTS,
            running: bool = true,
            /// Set when the kqueue loop itself fails. A worker lane failure
            /// stops the daemon rather than leaving round-robin assignments
            /// pointed at a dead consumer.
            failed: bool = false,

            fn init(self: *Lane, runner: *Self, id: usize, socket_path: []const u8) !void {
                self.runner = runner;
                self.id = id;
                self.ipc_gens = [_]u32{0} ** MAX_IPC_CLIENTS;
                self.read_paused = [_]bool{false} ** MAX_IPC_CLIENTS;
                self.flush_pending = [_]bool{false} ** MAX_IPC_CLIENTS;
                self.rx_pause_at = RX_PAUSE_AT;
                self.rx_resume_at = RX_RESUME_AT;
                self.running = true;
                self.batch = ChangeList.init(&self.scratch);

                const ipc = try runner.allocator.create(IpcServer);
                errdefer runner.allocator.destroy(ipc);
                ipc.* = IpcServer.init(runner.allocator);
                if (id == 0) try ipc.listen(socket_path);
                errdefer ipc.deinit();
                self.ipc = ipc;

                self.loop = try EventLoop.init(runner.allocator, 32);
                errdefer self.loop.deinit();

                const fds = try posix.pipe();
                errdefer posix.close(fds[0]);
                errdefer posix.close(fds[1]);
                const nonblock: usize = @intCast(@as(c_int, @bitCast(std.c.O{ .NONBLOCK = true })));
                _ = try posix.fcntl(fds[0], std.c.F.SETFL, nonblock);
                _ = try posix.fcntl(fds[1], std.c.F.SETFL, nonblock);
                self.pipe_rd = fds[0];
                self.pipe_wr = fds[1];

                try self.loop.addFd(self.pipe_rd, .read, LANE_PIPE_UDATA);
                if (id == 0) {
                    try self.loop.addFd(ipc.listen_fd, .read, LISTENER_UDATA);
                    if (runner.crypto_pool) |pool| try self.loop.addFd(pool.pipe_rd, .read, POOL_UDATA);
                    try self.loop.addSignal(posix.SIG.TERM);
                    try self.loop.addSignal(posix.SIG.INT);
                    try self.loop.addSignal(posix.SIG.HUP);
                    try self.loop.addSignal(posix.SIG.USR1);
                }
            }

            fn deinit(self: *Lane) void {
                self.ipc.deinit();
                self.runner.allocator.destroy(self.ipc);
                self.loop.deinit();
                if (self.pipe_rd >= 0) posix.close(self.pipe_rd);
                if (self.pipe_wr >= 0) posix.close(self.pipe_wr);
                self.pipe_rd = -1;
                self.pipe_wr = -1;
            }

            fn pushCommand(self: *Lane, cmd: LaneCommand, reserved_stop: bool) bool {
                if (!self.ring.push(cmd, reserved_stop)) return false;
                _ = posix.write(self.pipe_wr, "\x00") catch |err| switch (err) {
                    error.WouldBlock => {},
                    else => {
                        Hooks.log.err("auth lane {d} command wake write failed: {s}", .{ self.id, @errorName(err) });
                    },
                };
                return true;
            }

            pub fn step(self: *Lane, timeout_ms: ?u32) !void {
                const events = self.loop.submitAndPoll(self.batch.slice(), timeout_ms) catch |err| {
                    Hooks.log.err("auth lane {d} event loop poll failed: {}", .{ self.id, err });
                    return err;
                };
                self.batch.reset();

                for (events) |ev| {
                    switch (ev) {
                        .signal => |s| {
                            if (self.id != 0) continue;
                            if (s.signo == posix.SIG.TERM or s.signo == posix.SIG.INT) {
                                Hooks.log.info("received signal {d}, shutting down", .{s.signo});
                                self.running = false;
                            } else if (s.signo == posix.SIG.HUP) {
                                self.runner.hooks.onSighup();
                            } else if (s.signo == posix.SIG.USR1) {
                                self.runner.hooks.onSigusr1();
                            }
                        },
                        .fd_readable => |e| {
                            if (e.udata == LANE_PIPE_UDATA) {
                                self.handleCommands();
                            } else if (self.id == 0 and e.udata == LISTENER_UDATA) {
                                self.runner.acceptClient();
                            } else if (self.id == 0 and e.udata == POOL_UDATA) {
                                self.runner.routeCryptoCompletions();
                            } else if (e.udata >= CLIENT_UDATA_BASE) {
                                const slot = e.udata - CLIENT_UDATA_BASE;
                                if (!self.read_paused[slot]) self.handleIpcClient(slot);
                            }
                        },
                        .fd_writable => |e| {
                            if (e.udata >= CLIENT_UDATA_BASE) {
                                const slot = e.udata - CLIENT_UDATA_BASE;
                                self.flushIpcClient(slot);
                            }
                        },
                        else => {},
                    }
                }

                for (&self.flush_pending, 0..) |*dirty, slot| {
                    if (!dirty.*) continue;
                    dirty.* = false;
                    const conn = self.ipc.getClient(slot) orelse continue;
                    _ = conn.flush() catch {
                        Hooks.log.err("IPC client {d} flush error on auth lane {d}: closing", .{ slot, self.id });
                        self.closeLane(slot);
                        continue;
                    };
                    if (conn.hasPendingSend()) {
                        self.batch.addWriteOnce(conn.fd, CLIENT_UDATA_BASE + slot) catch {
                            Hooks.log.err("change list full arming write for IPC slot {d} on auth lane {d}: closing the lane", .{ slot, self.id });
                            self.closeLane(slot);
                            continue;
                        };
                    }
                }
            }

            pub fn run(self: *Lane) void {
                while (self.running) {
                    if (self.id == 0 and self.runner.stop_requested.load(.acquire)) break;
                    self.step(null) catch {
                        self.failed = true;
                        break;
                    };
                }
            }

            fn drainCommandPipe(self: *Lane) void {
                var buf: [128]u8 = undefined;
                while (true) {
                    const n = posix.read(self.pipe_rd, &buf) catch break;
                    if (n <= 0) break;
                    if (n < buf.len) break;
                }
            }

            fn handleCommands(self: *Lane) void {
                self.drainCommandPipe();
                while (self.ring.pop()) |cmd| {
                    if (self.runner.completion_route_blocked.load(.acquire)) {
                        self.runner.notifyCompletionRoute();
                    }
                    switch (cmd) {
                        .assign => |fd| self.adoptAssigned(fd),
                        .completion => |completion| self.handleCryptoCompletion(completion),
                        .stop => self.running = false,
                    }
                }
            }

            fn adoptAssigned(self: *Lane, fd: posix.fd_t) void {
                const slot = (self.ipc.adopt(fd) catch {
                    self.runner.releaseClientReservation();
                    return;
                }) orelse {
                    self.runner.releaseClientReservation();
                    return;
                };
                self.ipc_gens[slot] +%= 1;
                self.read_paused[slot] = false;
                const conn = self.ipc.getClient(slot) orelse return;
                self.batch.addRead(conn.fd, CLIENT_UDATA_BASE + slot) catch {
                    Hooks.log.err("change list full accepting IPC slot {d} on auth lane {d}: closing the lane", .{ slot, self.id });
                    self.closeLane(slot);
                    return;
                };

                const ml_msg = protocol.Message{ .mechanism_list = protocol.MechanismList.init(self.runner.mechs) };
                conn.queueSend(ml_msg) catch {
                    self.closeLane(slot);
                    return;
                };
                if (conn.hasPendingSend()) self.flush_pending[slot] = true;
            }

            fn handleCryptoCompletion(self: *Lane, completion: crypto_pool_mod.Completion) void {
                if (self.runner.crypto_pool) |pool| {
                    defer pool.releaseCompletion();
                    self.finishCryptoCompletion(completion);
                } else {
                    self.finishCryptoCompletion(completion);
                }
            }

            fn finishCryptoCompletion(self: *Lane, completion: crypto_pool_mod.Completion) void {
                var reply = self.runner.handler.takeCryptoReply(completion) orelse return;
                defer reply.deinit(self.runner.handler.allocator);
                const slot: usize = reply.slot;
                if (slot >= self.ipc_gens.len or self.ipc_gens[slot] != reply.slot_gen) return;
                self.replyToLane(slot, reply.msg);
            }

            pub fn closeLane(self: *Lane, slot: usize) void {
                const was_active = self.ipc.getClient(slot) != null;
                if (self.ipc.getClient(slot)) |conn| self.batch.purgeFd(conn.fd);
                self.runner.hooks.onLaneClose(slot);
                self.ipc.closeClient(slot);
                self.read_paused[slot] = false;
                self.flush_pending[slot] = false;
                if (was_active) self.runner.releaseClientReservation();
            }

            pub fn replyToLane(self: *Lane, slot: usize, msg: protocol.Message) void {
                const conn = self.ipc.getClient(slot) orelse return;
                conn.queueSend(msg) catch {
                    self.closeLane(slot);
                    return;
                };
                if (conn.hasPendingSend()) self.flush_pending[slot] = true;
                self.updateReadBackpressure(slot);
            }

            fn updateReadBackpressure(self: *Lane, slot: usize) void {
                const conn = self.ipc.getClient(slot) orelse return;
                if (conn.fd < 0) return;
                const pend = conn.pendingSendBytes();
                if (!self.read_paused[slot] and pend > self.rx_pause_at) {
                    self.read_paused[slot] = true;
                    self.batch.disableRead(conn.fd, CLIENT_UDATA_BASE + slot) catch {
                        Hooks.log.err("change list full pausing IPC slot {d} on auth lane {d}: closing the lane", .{ slot, self.id });
                        self.closeLane(slot);
                        return;
                    };
                    metrics.ipcPaused();
                    Hooks.log.warn("IPC client {d} on auth lane {d}: {d}B outbound backlog > {d}B -- pausing intake until drained", .{ slot, self.id, pend, self.rx_pause_at });
                } else if (self.read_paused[slot] and pend < self.rx_resume_at) {
                    self.read_paused[slot] = false;
                    self.batch.enableRead(conn.fd, CLIENT_UDATA_BASE + slot) catch {
                        Hooks.log.err("change list full resuming IPC slot {d} on auth lane {d}: closing the lane", .{ slot, self.id });
                        self.closeLane(slot);
                        return;
                    };
                    Hooks.log.info("IPC client {d} on auth lane {d}: backlog drained to {d}B -- resuming intake", .{ slot, self.id, pend });
                }
            }

            fn handleIpcClient(self: *Lane, slot: usize) void {
                defer self.updateReadBackpressure(slot);
                const conn = self.ipc.getClient(slot) orelse return;

                const rr = conn.recv() catch |err| {
                    Hooks.log.err("IPC client {d} recv error on auth lane {d}: {} -- closing", .{ slot, self.id, err });
                    self.closeLane(slot);
                    return;
                };

                if (rr == .eof) {
                    Hooks.log.info("IPC client {d} EOF on auth lane {d}: closing", .{ slot, self.id });
                    self.closeLane(slot);
                    return;
                }

                while (true) {
                    const msg = conn.nextMessage() catch |err| {
                        Hooks.log.err("IPC client {d} frame error on auth lane {d}: {s} -- closing", .{ slot, self.id, @errorName(err) });
                        self.closeLane(slot);
                        return;
                    };
                    if (msg == null) break;

                    if (self.runner.hooks.intercept(self.runner, msg.?, @intCast(slot))) {
                        if (self.ipc.getClient(slot) == null) return;
                        continue;
                    }

                    switch (self.runner.handler.handleMessage(msg.?, @intCast(slot), self.ipc_gens[slot])) {
                        .reply => |response| {
                            conn.queueSend(response) catch {
                                self.closeLane(slot);
                                return;
                            };
                            if (conn.hasPendingSend()) self.flush_pending[slot] = true;
                        },
                        .deferred, .none => {},
                    }
                }
            }

            fn flushIpcClient(self: *Lane, slot: usize) void {
                const conn = self.ipc.getClient(slot) orelse return;
                _ = conn.flush() catch {
                    self.closeLane(slot);
                    return;
                };
                if (conn.hasPendingSend()) {
                    self.batch.addWriteOnce(conn.fd, CLIENT_UDATA_BASE + slot) catch {
                        Hooks.log.err("change list full arming write in flushIpcClient for slot {d} on auth lane {d}: closing the lane", .{ slot, self.id });
                        self.closeLane(slot);
                        return;
                    };
                }
                self.updateReadBackpressure(slot);
            }
        };

        /// Everything init can fail with. LaneRunner uses inferred error sets
        /// internally because the composition crosses sockets, kqueue, pipes,
        /// allocation and allocator-dependent IPC adoption.
        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            hooks: *Hooks,
            handler: *handler_mod.AuthHandler(Store),
            socket_path: []const u8,
            mechs: []const protocol.MechanismId,
            crypto_pool: ?*crypto_pool_mod.CryptoPool,
            lane_count: usize,
        ) !void {
            comptime {
                if (!@hasDecl(Hooks, "log"))
                    @compileError("auth lane runner hooks must declare 'pub const log' (std.log.scoped)");
                for (.{
                    "intercept", "onLaneClose", "onSighup", "onSigusr1",
                }) |name| {
                    if (!std.meta.hasFn(Hooks, name))
                        @compileError("auth lane runner hooks must provide fn " ++ name);
                }
            }
            if (lane_count == 0 or lane_count > MAX_LANES) return error.InvalidLaneCount;

            self.allocator = allocator;
            self.hooks = hooks;
            self.handler = handler;
            self.mechs = mechs;
            self.crypto_pool = crypto_pool;
            self.lane_count = lane_count;
            self.active_lane_count = 1;
            self.next_lane = 0;
            self.thread_count = 0;
            self.active_clients = std.atomic.Value(u32).init(0);
            self.stop_requested = std.atomic.Value(bool).init(false);

            self.lanes = try allocator.alloc(Lane, lane_count);
            errdefer allocator.free(self.lanes);
            self.thread_handles = try allocator.alloc(std.Thread, lane_count - 1);
            errdefer allocator.free(self.thread_handles);

            var initialized: usize = 0;
            errdefer self.deinitLanes(initialized);
            for (self.lanes, 0..) |*lane, id| {
                try lane.init(self, id, socket_path);
                initialized += 1;
            }
        }

        fn deinitLanes(self: *Self, count: usize) void {
            var i = count;
            while (i > 0) {
                i -= 1;
                self.lanes[i].deinit();
            }
        }

        pub fn deinit(self: *Self) void {
            self.deinitLanes(self.lanes.len);
            if (self.thread_handles.len > 0) self.allocator.free(self.thread_handles);
            if (self.lanes.len > 0) self.allocator.free(self.lanes);
            self.thread_handles = &.{};
            self.lanes = &.{};
        }

        fn laneThreadMain(lane: *Lane) void {
            handler_mod.current_lane_id = @intCast(lane.id);
            lane.run();
            if (lane.failed) {
                Hooks.log.err("auth lane {d} loop failed; stopping the daemon", .{lane.id});
                lane.runner.requestStop();
            }
        }

        /// Spawn worker lanes 1..N-1, run lane 0 on this thread, then stop
        /// and join the workers. A spawn failure degrades to the lanes that
        /// did start; lane 0 always exists, so the daemon remains serviceable.
        pub fn run(self: *Self) void {
            handler_mod.current_lane_id = 0;
            self.active_lane_count = 1;
            var lane_id: usize = 1;
            while (lane_id < self.lane_count) : (lane_id += 1) {
                const thread = std.Thread.spawn(.{}, laneThreadMain, .{&self.lanes[lane_id]}) catch |err| {
                    Hooks.log.err("auth lane {d} spawn failed: {s}; continuing with {d} lane(s)", .{ lane_id, @errorName(err), self.active_lane_count });
                    break;
                };
                self.thread_handles[self.thread_count] = thread;
                self.thread_count += 1;
                self.active_lane_count += 1;
            }
            Hooks.log.info("auth lanes: {d} active of {d} configured", .{ self.active_lane_count, self.lane_count });

            self.lanes[0].run();

            self.stopLanes();
            for (self.thread_handles[0..self.thread_count]) |thread| thread.join();
            self.thread_count = 0;
        }

        /// Ask lane 0 to leave its kqueue wait. Production shutdown normally
        /// arrives as SIGTERM/SIGINT; tests and embedders use this explicit
        /// wake instead of signalling the whole process.
        pub fn requestStop(self: *Self) void {
            self.stop_requested.store(true, .release);
            _ = posix.write(self.lanes[0].pipe_wr, "\x00") catch |err| switch (err) {
                error.WouldBlock => {},
                else => Hooks.log.err("auth lane 0 stop wake write failed: {s}", .{@errorName(err)}),
            };
        }

        fn stopLanes(self: *Self) void {
            var lane_id: usize = 1;
            while (lane_id < self.active_lane_count) : (lane_id += 1) {
                if (!self.lanes[lane_id].pushCommand(.stop, true)) {
                    Hooks.log.err("auth lane {d} stop command ring full despite the reserved slot", .{lane_id});
                }
            }
        }

        fn reserveClient(self: *Self) bool {
            while (true) {
                const current = self.active_clients.load(.acquire);
                if (current >= MAX_IPC_CLIENTS) return false;
                if (self.active_clients.cmpxchgWeak(current, current + 1, .acq_rel, .acquire)) |_| continue;
                return true;
            }
        }

        fn releaseClientReservation(self: *Self) void {
            const old = self.active_clients.fetchSub(1, .acq_rel);
            std.debug.assert(old > 0);
        }

        fn acceptClient(self: *Self) void {
            const fd = (self.lanes[0].ipc.acceptRaw() catch |err| {
                Hooks.log.err("IPC accept failed: {s}", .{@errorName(err)});
                return;
            }) orelse return;

            if (!self.reserveClient()) {
                posix.close(fd);
                Hooks.log.warn("IPC connection rejected: all {d} process client slots full", .{MAX_IPC_CLIENTS});
                return;
            }

            const lane_id = self.next_lane;
            self.next_lane = (self.next_lane + 1) % self.active_lane_count;
            if (!self.lanes[lane_id].pushCommand(.{ .assign = fd }, false)) {
                posix.close(fd);
                self.releaseClientReservation();
                Hooks.log.err("auth lane {d} assignment ring full; closing new IPC client", .{lane_id});
            }
        }

        fn notifyCompletionRoute(self: *Self) void {
            const pool = self.crypto_pool orelse return;
            _ = posix.write(pool.pipe_wr, "\x00") catch |err| switch (err) {
                error.WouldBlock => {},
                else => Hooks.log.err("completion route retry wake write failed: {s}", .{@errorName(err)}),
            };
        }

        /// Route published completions without releasing their job
        /// reservations. A full destination ring leaves the completion at
        /// the pool head, so admissions backpressure at MAX_JOBS instead of
        /// building unbounded routed-but-unconsumed work. Lane consumers
        /// notify this pipe after creating ring space while the blocked flag
        /// is set.
        fn routeCryptoCompletions(self: *Self) void {
            const pool = self.crypto_pool orelse return;
            pool.drainPipe();
            self.completion_route_blocked.store(true, .release);
            var blocked = false;
            while (pool.peekCompletion()) |completion| {
                const lane_id = @as(usize, completion.lane);
                if (lane_id >= self.active_lane_count) {
                    // Producers stamp the lane they are running on and the
                    // active set never shrinks during a run, so this cannot
                    // be a live completion path.
                    std.debug.panic("crypto completion {d} names inactive auth lane {d}", .{ completion.id, completion.lane });
                }
                if (!self.lanes[lane_id].pushCommand(.{ .completion = completion }, false)) {
                    blocked = true;
                    break;
                }
                const popped = pool.popCompletionKeepReservation().?;
                std.debug.assert(popped.id == completion.id);
            }
            if (!blocked) self.completion_route_blocked.store(false, .release);
        }
    };
}

// ============================================================================
// Tests
// ============================================================================

const sasl = @import("sasl");

const LaneTestStore = struct {
    creds: sasl.StoredCredentials,

    pub const capabilities = .{ .lookup = true };

    pub fn lookup(self: *LaneTestStore, allocator: std.mem.Allocator, username: []const u8) !?sasl.StoredCredentials {
        _ = allocator;
        if (!std.mem.eql(u8, username, "alice")) return null;
        return self.creds;
    }
};

const LaneTestHooks = struct {
    pub const log = std.log.scoped(.auth_lane_runner_test);

    pub fn intercept(self: *LaneTestHooks, runner: anytype, msg: protocol.Message, slot: u16) bool {
        _ = self;
        _ = runner;
        _ = msg;
        _ = slot;
        return false;
    }

    pub fn onLaneClose(self: *LaneTestHooks, slot: usize) void {
        _ = self;
        _ = slot;
    }

    pub fn onSighup(self: *LaneTestHooks) void {
        _ = self;
    }

    pub fn onSigusr1(self: *LaneTestHooks) void {
        _ = self;
    }
};

const LaneTestHandler = handler_mod.AuthHandler(LaneTestStore);
const LaneTestRunner = LaneRunner(LaneTestStore, LaneTestHooks);

const BlockingLaneStore = struct {
    creds: sasl.StoredCredentials,
    entered_blocked: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    release_blocked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub const capabilities = .{ .lookup = true };

    pub fn lookup(self: *BlockingLaneStore, allocator: std.mem.Allocator, username: []const u8) !?sasl.StoredCredentials {
        _ = allocator;
        if (std.mem.eql(u8, username, "blocked")) {
            _ = self.entered_blocked.fetchAdd(1, .acq_rel);
            while (!self.release_blocked.load(.acquire)) {
                std.Thread.sleep(1 * std.time.ns_per_ms);
            }
        }
        return self.creds;
    }
};

const BlockingLaneHandler = handler_mod.AuthHandler(BlockingLaneStore);
const BlockingLaneRunner = LaneRunner(BlockingLaneStore, LaneTestHooks);

fn connectUnix(path: []const u8) !posix.fd_t {
    const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    errdefer posix.close(fd);
    var addr: std.c.sockaddr.un = std.mem.zeroes(std.c.sockaddr.un);
    addr.family = posix.AF.UNIX;
    if (path.len >= addr.path.len) return error.PathTooLong;
    @memcpy(addr.path[0..path.len], path);
    posix.connect(fd, @ptrCast(&addr), @sizeOf(std.c.sockaddr.un)) catch |err| switch (err) {
        error.WouldBlock => {},
        else => return err,
    };
    return fd;
}

fn writeAllTimeout(fd: posix.fd_t, bytes: []const u8) !void {
    const deadline = std.time.milliTimestamp() + 3000;
    var off: usize = 0;
    while (off < bytes.len) {
        const n = posix.write(fd, bytes[off..]) catch |err| switch (err) {
            error.WouldBlock => {
                if (std.time.milliTimestamp() >= deadline) return error.Timeout;
                std.Thread.sleep(1 * std.time.ns_per_ms);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}

fn readExactTimeout(fd: posix.fd_t, out: []u8) !void {
    const deadline = std.time.milliTimestamp() + 3000;
    var off: usize = 0;
    while (off < out.len) {
        const n = posix.read(fd, out[off..]) catch |err| switch (err) {
            error.WouldBlock => {
                if (std.time.milliTimestamp() >= deadline) return error.Timeout;
                std.Thread.sleep(1 * std.time.ns_per_ms);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}

fn readFrameTimeout(fd: posix.fd_t, buf: []u8) ![]const u8 {
    var header: [protocol.HEADER_SIZE]u8 = undefined;
    try readExactTimeout(fd, &header);
    const payload_len = std.mem.readInt(u32, &header, .little);
    if (payload_len > buf.len) return error.FrameTooLarge;
    try readExactTimeout(fd, buf[0..payload_len]);
    return buf[0..payload_len];
}

fn exercisePlainLanes(allocator: std.mem.Allocator, lane_count: usize, socket_name: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    const socket_path = try std.fs.path.join(allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, socket_name });
    defer allocator.free(socket_path);

    const creds = try sasl.StoredCredentials.derive("secret123", @splat(11), 4096);
    var store = LaneTestStore{ .creds = creds };
    var handler = try LaneTestHandler.init(allocator, &store, .{});
    defer handler.deinit();

    var pool = crypto_pool_mod.CryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    var hooks = LaneTestHooks{};
    var runner: LaneTestRunner = undefined;
    try runner.init(allocator, &hooks, &handler, socket_path, &.{ .scram_sha_256, .plain }, &pool, lane_count);
    defer runner.deinit();

    const runner_thread = try std.Thread.spawn(.{}, LaneTestRunner.run, .{&runner});
    var joined = false;
    defer if (!joined) {
        runner.requestStop();
        runner_thread.join();
    };

    var conn_id: u32 = 1;
    while (conn_id <= 4) : (conn_id += 1) {
        const fd = try connectUnix(socket_path);
        defer posix.close(fd);

        var frame_buf: [1024]u8 = undefined;
        const ml = try readFrameTimeout(fd, &frame_buf);
        try std.testing.expectEqual(@intFromEnum(protocol.Tag.mechanism_list), ml[0]);

        var plain_buf: [64]u8 = undefined;
        plain_buf[0] = 0;
        @memcpy(plain_buf[1..6], "alice");
        plain_buf[6] = 0;
        @memcpy(plain_buf[7..16], "secret123");
        const plain = plain_buf[0..16];

        const written = try protocol.encode(.{ .auth_request = .{
            .conn_id = conn_id,
            .mechanism = .plain,
            .client_ip = "127.0.0.1",
            .cb_type = 0,
            .cb_data = "",
            .username = "",
            .payload = plain,
        } }, &frame_buf);
        try writeAllTimeout(fd, frame_buf[0..written]);

        const reply_payload = try readFrameTimeout(fd, &frame_buf);
        const reply = try protocol.decode(reply_payload);
        try std.testing.expect(reply == .auth_success);
        try std.testing.expectEqual(conn_id, reply.auth_success.conn_id);
        try std.testing.expectEqualStrings("alice", reply.auth_success.username);
    }

    runner.requestStop();
    runner_thread.join();
    joined = true;
    try std.testing.expectEqual(@as(u32, 0), runner.active_clients.load(.acquire));
}

test "LaneRunner: one lane serves deferred PLAIN auth" {
    try exercisePlainLanes(std.testing.allocator, 1, "one-lane.sock");
}

test "LaneRunner: two lanes route deferred PLAIN completions to their owners" {
    try exercisePlainLanes(std.testing.allocator, 2, "two-lane.sock");
}

test "LaneRunner: an unrelated lane progresses while a store lookup is held" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    const socket_path = try std.fs.path.join(allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "blocking-store.sock" });
    defer allocator.free(socket_path);

    const creds = try sasl.StoredCredentials.derive("secret123", @splat(11), 4096);
    var store = BlockingLaneStore{ .creds = creds };
    defer store.release_blocked.store(true, .release);
    var handler = try BlockingLaneHandler.init(allocator, &store, .{});
    defer handler.deinit();

    var hooks = LaneTestHooks{};
    var runner: BlockingLaneRunner = undefined;
    try runner.init(allocator, &hooks, &handler, socket_path, &.{.scram_sha_256}, null, 2);
    defer runner.deinit();

    const runner_thread = try std.Thread.spawn(.{}, BlockingLaneRunner.run, .{&runner});
    var joined = false;
    defer if (!joined) {
        store.release_blocked.store(true, .release);
        runner.requestStop();
        runner_thread.join();
    };

    const first_fd = try connectUnix(socket_path);
    defer posix.close(first_fd);
    var frame_buf: [1024]u8 = undefined;
    _ = try readFrameTimeout(first_fd, &frame_buf);

    // Lane 0 is both the acceptor and a worker. Connect and adopt the second
    // client before blocking lane 0; otherwise the accept itself is the
    // serialized operation rather than the store work being tested.
    const second_fd = try connectUnix(socket_path);
    defer posix.close(second_fd);
    _ = try readFrameTimeout(second_fd, &frame_buf);

    var written = try protocol.encode(.{ .scram_params_request = .{
        .conn_id = 1,
        .username = "blocked",
        .client_ip = "127.0.0.1",
    } }, &frame_buf);
    try writeAllTimeout(first_fd, frame_buf[0..written]);

    const entered_deadline = std.time.milliTimestamp() + 3000;
    while (store.entered_blocked.load(.acquire) == 0 and std.time.milliTimestamp() < entered_deadline) {
        std.Thread.sleep(1 * std.time.ns_per_ms);
    }
    try std.testing.expect(store.entered_blocked.load(.acquire) > 0);

    written = try protocol.encode(.{ .scram_params_request = .{
        .conn_id = 2,
        .username = "alice",
        .client_ip = "127.0.0.1",
    } }, &frame_buf);
    try writeAllTimeout(second_fd, frame_buf[0..written]);

    // The first lookup is still parked inside the store. On the defective
    // cache-lock shape this read times out behind that lane; with the lock
    // narrowed to in-memory cache work, lane 1 answers immediately.
    const second_payload = try readFrameTimeout(second_fd, &frame_buf);
    const second_reply = try protocol.decode(second_payload);
    try std.testing.expect(second_reply == .scram_params);
    try std.testing.expectEqual(@as(u32, 2), second_reply.scram_params.conn_id);

    store.release_blocked.store(true, .release);
    const first_payload = try readFrameTimeout(first_fd, &frame_buf);
    const first_reply = try protocol.decode(first_payload);
    try std.testing.expect(first_reply == .scram_params);
    try std.testing.expectEqual(@as(u32, 1), first_reply.scram_params.conn_id);

    runner.requestStop();
    runner_thread.join();
    joined = true;
}

test "LaneRunner command ring: worst-case occupancy cannot strand a completion" {
    var ring: CommandRing = .{};

    for (0..MAX_IPC_CLIENTS) |_| {
        try std.testing.expect(ring.push(.{ .assign = 0 }, false));
    }

    var completion = crypto_pool_mod.Completion{
        .id = 1,
        .kind = .password_verify,
        .lane = 0,
        .ok = true,
        .account_result = .success,
        .latency_us = 0,
    };
    for (0..crypto_pool_mod.MAX_JOBS - 1) |i| {
        completion.id = @intCast(i + 1);
        try std.testing.expect(ring.push(.{ .completion = completion }, false));
    }

    // The final outstanding completion and the reserved shutdown command
    // still fit after every admissible assignment and earlier completion is
    // already waiting in the ring.
    completion.id = crypto_pool_mod.MAX_JOBS;
    try std.testing.expect(ring.push(.{ .completion = completion }, false));
    try std.testing.expect(ring.push(.stop, true));

    var assigns: usize = 0;
    var completions: usize = 0;
    var stops: usize = 0;
    while (ring.pop()) |cmd| {
        switch (cmd) {
            .assign => assigns += 1,
            .completion => completions += 1,
            .stop => stops += 1,
        }
    }
    try std.testing.expectEqual(MAX_IPC_CLIENTS, assigns);
    try std.testing.expectEqual(crypto_pool_mod.MAX_JOBS, completions);
    try std.testing.expectEqual(@as(usize, 1), stops);
}
