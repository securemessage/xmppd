//! # RoomRegistry — In-memory MUC room and occupant state
//!
//! Tracks all active rooms and their occupants. Persistent rooms are loaded
//! from RoomStore on startup; transient rooms exist only here and are
//! destroyed when the last occupant leaves.
//!
//! This is the MUC equivalent of SessionRegistry — the core routing table
//! for groupchat message fan-out and presence delivery.

const std = @import("std");
const room_store = @import("room_store");
const room_mailbox_mod = @import("room_mailbox");
pub const Token = @import("net_token").Token;
const token_kinds = @import("token_kinds");
const RoomConfig = room_store.RoomConfig;
const Role = room_store.Role;
const Affiliation = room_store.Affiliation;
pub const RoomMailbox = room_mailbox_mod.RoomMailbox;

const log = std.log.scoped(.muc);

/// Maximum concurrent rooms.
pub const MAX_ROOMS = 256;

/// Maximum workers the master will spawn (src/master/main.zig MAX_WORKERS).
/// comptime-pinned in core main: MAX_LISTEN_FDS must not exceed this, so
/// every spawned worker id fits a WorkerMask bit (gate R5).
pub const MAX_WORKERS = 64;

/// Bitmask of workers that have >=1 occupant of a room.
pub const WorkerMask = std.bit_set.IntegerBitSet(MAX_WORKERS);

comptime {
    if (MAX_WORKERS > 64) @compileError("WorkerMask must grow past IntegerBitSet(64) with MAX_WORKERS");
}

/// Determine which worker owns a room by hashing its JID.
/// Pure computation — no shared state, no locks.
/// Returns 0 in single-thread mode (worker_count <= 1).
pub fn roomOwner(room_jid: []const u8, worker_count: u16) u16 {
    if (worker_count <= 1) return 0;
    // FNV-1a hash for deterministic distribution
    var hash: u32 = 2166136261;
    for (room_jid) |byte| {
        hash ^= byte;
        hash *%= 16777619;
    }
    return @intCast(hash % worker_count);
}

/// Load persistent rooms owned by `worker_id` from the store into the
/// registry at startup (T105). Each config is decoded from the iterator's
/// value: opening a second read transaction inside the iteration fails on
/// LMDB without MDB_NOTLS (MDB_BAD_RSLOT). Every skipped room is logged
/// with its error. Returns the number of rooms loaded.
pub fn loadPersistentRooms(reg: *RoomRegistry, store: anytype, worker_count: u16, worker_id: u16) usize {
    const LoadCtx = struct {
        reg: *RoomRegistry,
        worker_count: u16,
        worker_id: u16,
        loaded: usize = 0,
    };
    const loadOne = struct {
        fn f(ctx: *LoadCtx, jid: []const u8, value: []const u8) !void {
            if (roomOwner(jid, ctx.worker_count) != ctx.worker_id) return;
            const config = RoomConfig.deserialize(value) orelse {
                log.warn("worker {d}: skipping room {s}: config decode failed", .{ ctx.worker_id, jid });
                return;
            };
            _ = ctx.reg.createRoom(jid, config) catch |err| {
                log.warn("worker {d}: skipping room {s}: {}", .{ ctx.worker_id, jid, err });
                return;
            };
            ctx.loaded += 1;
        }
    }.f;
    var ctx: LoadCtx = .{
        .reg = reg,
        .worker_count = worker_count,
        .worker_id = worker_id,
    };
    store.forEachRoom(&ctx, loadOne) catch |err| {
        log.warn("worker {d}: persistent room load aborted: {}", .{ worker_id, err });
    };
    return ctx.loaded;
}

/// Maximum occupants per room.
pub const MAX_OCCUPANTS = 128;

/// Longest real JID an occupant record holds. Fan-out sizing has to assume
/// the worst case, because one recipient over the limit fails the delivery.
/// Matches the daemon's full-JID bound (router FULL_JID_MAX, not importable
/// from this module).
pub const MAX_REAL_JID = 1024;
/// Longest bare JID an occupant, room or directory record holds: every JID
/// that can be a store key (router BARE_JID_MAX, same caveat).
pub const MAX_BARE_JID = 512;

/// A single occupant in a room.
pub const Occupant = struct {
    /// Room-local nickname.
    nick_buf: [64]u8 = [_]u8{0} ** 64,
    nick_len: u8 = 0,
    /// Full JID of the real user (user@domain/resource).
    real_jid_buf: [MAX_REAL_JID]u8 = [_]u8{0} ** MAX_REAL_JID,
    real_jid_len: u16 = 0,
    /// Bare JID of the real user (user@domain).
    bare_jid_buf: [MAX_BARE_JID]u8 = [_]u8{0} ** MAX_BARE_JID,
    bare_jid_len: u16 = 0,
    /// Delivery address of the occupant's session on `worker_id` (ADR-4):
    /// a session token, or kind `token_kinds.remote` for a federated
    /// occupant with no local slot.
    token: Token = .none,
    /// Worker thread that owns this session (for cross-thread fan-out routing).
    worker_id: u16 = 0,
    /// Current role (runtime, not persisted).
    role: Role = .participant,
    /// Current affiliation (may differ from stored if changed at runtime).
    affiliation: Affiliation = .none,

    /// A remote (S2S) occupant has no session slot on any worker.
    pub fn isRemote(self: *const Occupant) bool {
        return self.token.kind == token_kinds.remote;
    }

    pub fn getNick(self: *const Occupant) []const u8 {
        return self.nick_buf[0..self.nick_len];
    }

    pub fn getRealJid(self: *const Occupant) []const u8 {
        return self.real_jid_buf[0..self.real_jid_len];
    }

    pub fn getBareJid(self: *const Occupant) []const u8 {
        return self.bare_jid_buf[0..self.bare_jid_len];
    }

    pub fn setNick(self: *Occupant, nick: []const u8) void {
        const len: u8 = @intCast(@min(nick.len, self.nick_buf.len));
        @memcpy(self.nick_buf[0..len], nick[0..len]);
        self.nick_len = len;
    }

    pub fn setRealJid(self: *Occupant, jid: []const u8) void {
        const len: u16 = @intCast(@min(jid.len, self.real_jid_buf.len));
        @memcpy(self.real_jid_buf[0..len], jid[0..len]);
        self.real_jid_len = len;
    }

    pub fn setBareJid(self: *Occupant, jid: []const u8) void {
        const len: u16 = @intCast(@min(jid.len, self.bare_jid_buf.len));
        @memcpy(self.bare_jid_buf[0..len], jid[0..len]);
        self.bare_jid_len = len;
    }
};

/// An active MUC room with its occupants.
pub const Room = struct {
    /// Room bare JID (room@conference.example.com).
    jid_buf: [MAX_BARE_JID]u8 = [_]u8{0} ** MAX_BARE_JID,
    jid_len: u16 = 0,
    /// Room configuration.
    config: RoomConfig = .{},
    /// Occupant slots (indexed storage for iteration + PendingFanout continuation).
    occupants: [MAX_OCCUPANTS]?Occupant = [_]?Occupant{null} ** MAX_OCCUPANTS,
    occupant_count: usize = 0,
    /// Whether this room is active (slot in use).
    active: bool = false,
    /// Bitmask of workers that have >=1 occupant. Bit N set = worker N has occupants.
    /// Used for O(workers) multicast instead of O(occupants) cross-thread delivery.
    worker_mask: WorkerMask = WorkerMask.initEmpty(),
    /// Per-room actor message mailbox. Cross-thread messages from MPSC are pushed
    /// here; owning worker round-robins across rooms for fair scheduling.
    mailbox: RoomMailbox = .{},
    /// Intrusive link on the registry's pending-mail FIFO; set only while
    /// mailbox_pending is true.
    pending_next: ?*Room = null,
    mailbox_pending: bool = false,
    /// Allocator for hash map internals.
    allocator: std.mem.Allocator = undefined,
    /// O(1) nick → slot index lookup.
    nick_map: std.StringHashMapUnmanaged(u8) = .empty,
    /// O(1) real_jid → slot index lookup.
    jid_map: std.StringHashMapUnmanaged(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator) Room {
        return .{ .allocator = allocator };
    }

    /// Initialize an already-allocated room; used where a by-value init
    /// result would enlarge the caller's stack frame.
    pub fn initInPlace(self: *Room, allocator: std.mem.Allocator) void {
        self.* = .{ .allocator = allocator };
    }

    pub fn deinit(self: *Room) void {
        self.nick_map.deinit(self.allocator);
        self.jid_map.deinit(self.allocator);
    }

    pub fn getJid(self: *const Room) []const u8 {
        return self.jid_buf[0..self.jid_len];
    }

    pub fn setJid(self: *Room, jid: []const u8) void {
        const len: u16 = @intCast(@min(jid.len, self.jid_buf.len));
        @memcpy(self.jid_buf[0..len], jid[0..len]);
        self.jid_len = len;
    }

    /// Check if any occupant belongs to the given worker.
    pub fn hasOccupantOnWorker(self: *const Room, wid: u16) bool {
        for (&self.occupants) |*slot| {
            if (slot.*) |*occ| {
                if (occ.worker_id == wid) return true;
            }
        }
        return false;
    }

    /// Find an occupant by nickname. O(1) via hash map.
    pub fn findByNick(self: *const Room, nick: []const u8) ?usize {
        return @as(?usize, self.nick_map.get(nick) orelse return null);
    }

    /// Find an occupant by full JID (user@domain/resource). O(1) via hash map.
    pub fn findByRealJid(self: *const Room, real_jid: []const u8) ?usize {
        return @as(?usize, self.jid_map.get(real_jid) orelse return null);
    }

    /// Find an occupant by bare JID (user@domain).
    pub fn findByBareJid(self: *const Room, bare_jid: []const u8) ?usize {
        for (&self.occupants, 0..) |*slot, i| {
            if (slot.*) |*occ| {
                if (std.mem.eql(u8, occ.getBareJid(), bare_jid)) return i;
            }
        }
        return null;
    }

    /// Add an occupant to the room. Returns slot index or error.
    pub fn addOccupant(self: *Room, nick: []const u8, real_jid: []const u8, bare_jid: []const u8, token: Token, worker_id: u16, role: Role, affiliation: Affiliation) !usize {
        // Idempotent: if already present by JID, return existing slot
        if (self.findByRealJid(real_jid)) |existing_idx| return existing_idx;

        // Check capacity
        if (self.config.max_occupants > 0 and self.occupant_count >= self.config.max_occupants) {
            return error.RoomFull;
        }

        // Reserve index space first so an occupant is never stored without
        // its nick_map and jid_map entries.
        try self.nick_map.ensureUnusedCapacity(self.allocator, 1);
        try self.jid_map.ensureUnusedCapacity(self.allocator, 1);

        // Find free slot
        for (&self.occupants, 0..) |*slot, i| {
            if (slot.* == null) {
                var occ = Occupant{};
                occ.setNick(nick);
                occ.setRealJid(real_jid);
                occ.setBareJid(bare_jid);
                occ.token = token;
                occ.worker_id = worker_id;
                occ.role = role;
                occ.affiliation = affiliation;
                slot.* = occ;
                self.occupant_count += 1;
                std.debug.assert(worker_id < MAX_WORKERS);
                self.worker_mask.set(worker_id);
                // Update hash map indices (keys point into occupant inline buffers)
                const slot_idx: u8 = @intCast(i);
                self.nick_map.putAssumeCapacity(self.occupants[i].?.getNick(), slot_idx);
                self.jid_map.putAssumeCapacity(self.occupants[i].?.getRealJid(), slot_idx);
                return i;
            }
        }

        return error.RoomFull;
    }

    /// Remove an occupant by slot index.
    pub fn removeOccupant(self: *Room, index: usize) ?Occupant {
        if (index >= MAX_OCCUPANTS) return null;
        const occ = self.occupants[index] orelse return null;
        // Remove from hash map indices before nulling the slot
        _ = self.nick_map.fetchRemove(occ.getNick());
        _ = self.jid_map.fetchRemove(occ.getRealJid());
        self.occupants[index] = null;
        self.occupant_count -= 1;
        if (!self.hasOccupantOnWorker(occ.worker_id)) {
            self.worker_mask.unset(occ.worker_id);
        }
        return occ;
    }

    /// Moves an occupant record to a different full JID and delivery triple:
    /// the same-bare-JID, same-nick, new-resource takeover. Nick, role,
    /// affiliation and bare JID are unchanged; the jid_map entry moves from
    /// the old real JID to the new one. jid_map keys alias
    /// occupant.real_jid_buf, so the old key is removed before the buffer is
    /// overwritten. Capacity is reserved first: on error.OutOfMemory nothing
    /// has changed.
    pub fn retargetOccupant(self: *Room, index: usize, new_real_jid: []const u8, new_token: Token, new_worker: u16) error{OutOfMemory}!void {
        if (index >= MAX_OCCUPANTS) return;
        try self.jid_map.ensureUnusedCapacity(self.allocator, 1);
        const occ = &self.occupants[index].?;
        const old_worker = occ.worker_id;
        _ = self.jid_map.fetchRemove(occ.getRealJid());
        occ.setRealJid(new_real_jid);
        occ.token = new_token;
        occ.worker_id = new_worker;
        self.jid_map.putAssumeCapacity(occ.getRealJid(), @intCast(index));
        std.debug.assert(new_worker < MAX_WORKERS);
        self.worker_mask.set(new_worker);
        if (!self.hasOccupantOnWorker(old_worker)) {
            self.worker_mask.unset(old_worker);
        }
    }

    /// Remove an occupant by full JID. Returns the removed occupant.
    pub fn removeByRealJid(self: *Room, real_jid: []const u8) ?Occupant {
        const idx = self.findByRealJid(real_jid) orelse return null;
        return self.removeOccupant(idx);
    }

    /// Move an occupant to another (worker, token) address: the SM-resume
    /// migration (T177). The occupant's identity (nick, role, affiliation,
    /// JIDs) is unchanged; only the delivery address moves.
    /// Returns the worker the record pointed at before the move, or null if
    /// the occupant is not present. Idempotent at the identity level: the
    /// recorded old worker is authoritative, the caller's hint ignored.
    pub fn updateOccupantMove(self: *Room, real_jid: []const u8, new_worker: u16, new_token: Token) ?u16 {
        const idx = self.findByRealJid(real_jid) orelse return null;
        const occ = &self.occupants[idx].?;
        const old_worker = occ.worker_id;
        occ.worker_id = new_worker;
        occ.token = new_token;
        std.debug.assert(new_worker < MAX_WORKERS);
        self.worker_mask.set(new_worker);
        if (!self.hasOccupantOnWorker(old_worker)) {
            self.worker_mask.unset(old_worker);
        }
        return old_worker;
    }
};

/// Maximum entries in the room directory (for disco#items across all workers).
pub const MAX_DIRECTORY_ENTRIES = 256;

/// An entry in the room directory (local projection of all public rooms across all workers).
pub const DirectoryEntry = struct {
    jid_buf: [MAX_BARE_JID]u8 = [_]u8{0} ** MAX_BARE_JID,
    jid_len: u16 = 0,
    name_buf: [128]u8 = [_]u8{0} ** 128,
    name_len: u8 = 0,
    active: bool = false,

    pub fn getJid(self: *const DirectoryEntry) []const u8 {
        return self.jid_buf[0..self.jid_len];
    }

    pub fn getName(self: *const DirectoryEntry) []const u8 {
        return self.name_buf[0..self.name_len];
    }
};

/// Registry of all active MUC rooms.
/// Rooms are heap-allocated (each Room is ~10KB due to occupant slots).
///
/// In the actor model (v0.6.0+), each worker thread owns its own RoomRegistry
/// instance. Room ownership is determined by `roomOwner(room_jid, worker_count)`.
/// No locks needed — single-threaded access by the owning worker only.
pub const RoomRegistry = struct {
    rooms: [MAX_ROOMS]?*Room = [_]?*Room{null} ** MAX_ROOMS,
    count: usize = 0,
    allocator: std.mem.Allocator,
    /// Bounded pool for room-mailbox deque items; one item per pending
    /// actor message, so a burst cannot grow allocation unboundedly.
    item_pool: std.heap.MemoryPool(RoomMailbox.Item),
    /// Intrusive FIFO of rooms holding pending mail. enqueue links a
    /// room on the empty-to-nonempty edge; the drain walks this list
    /// instead of scanning every room each tick (ADR-3).
    pending_head: ?*Room = null,
    pending_tail: ?*Room = null,
    /// Room directory — local projection of all public rooms across ALL workers.
    /// Updated via room_directory_update broadcasts. Used by disco#items to return
    /// a complete room list without scatter-gather.
    directory: [MAX_DIRECTORY_ENTRIES]DirectoryEntry = [_]DirectoryEntry{.{}} ** MAX_DIRECTORY_ENTRIES,
    directory_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator) RoomRegistry {
        var self: RoomRegistry = undefined;
        self.initInPlace(allocator);
        return self;
    }

    /// Initialize an already-allocated registry; used where a by-value
    /// init result would enlarge the caller's stack frame.
    pub fn initInPlace(self: *RoomRegistry, allocator: std.mem.Allocator) void {
        self.* = .{
            .allocator = allocator,
            .item_pool = std.heap.MemoryPool(RoomMailbox.Item).init(allocator),
        };
    }

    /// Link a room onto the pending-mail FIFO. Idempotent: a room already
    /// parked stays in place. Producer side (mailbox enqueue) only.
    pub fn markPending(self: *RoomRegistry, room: *Room) void {
        if (room.mailbox_pending) return;
        room.mailbox_pending = true;
        room.pending_next = null;
        if (self.pending_tail) |t| {
            t.pending_next = room;
        } else {
            self.pending_head = room;
        }
        self.pending_tail = room;
    }

    /// Pop the oldest room with pending mail; clears its link so the
    /// caller may re-mark it when it still holds items (round-robin).
    pub fn popPending(self: *RoomRegistry) ?*Room {
        const room = self.pending_head orelse return null;
        self.pending_head = room.pending_next;
        if (self.pending_head == null) self.pending_tail = null;
        room.pending_next = null;
        room.mailbox_pending = false;
        return room;
    }

    /// Remove a room parked on the pending FIFO (room destruction).
    fn unlinkPending(self: *RoomRegistry, room: *Room) void {
        if (!room.mailbox_pending) return;
        if (self.pending_head == room) {
            self.pending_head = room.pending_next;
            if (self.pending_tail == room) self.pending_tail = null;
        } else {
            var cur = self.pending_head;
            while (cur) |c| {
                if (c.pending_next == room) {
                    c.pending_next = room.pending_next;
                    if (self.pending_tail == room) self.pending_tail = c;
                    break;
                }
                cur = c.pending_next;
            }
        }
        room.pending_next = null;
        room.mailbox_pending = false;
    }

    /// Find a room by its bare JID.
    pub fn findByJid(self: *RoomRegistry, jid: []const u8) ?*Room {
        for (&self.rooms) |*slot| {
            if (slot.*) |room| {
                if (room.active and std.mem.eql(u8, room.getJid(), jid)) {
                    return room;
                }
            }
        }
        return null;
    }

    /// Create a new room. Returns the room or error if full.
    pub fn createRoom(self: *RoomRegistry, jid: []const u8, config: RoomConfig) !*Room {
        // Check for duplicate
        if (self.findByJid(jid) != null) return error.RoomExists;

        // Find free slot
        for (&self.rooms) |*slot| {
            if (slot.* == null) {
                const room = try self.allocator.create(Room);
                room.initInPlace(self.allocator);
                room.setJid(jid);
                room.config = config;
                room.active = true;
                slot.* = room;
                self.count += 1;
                log.info("room created: {s}", .{jid});
                return room;
            }
        }

        return error.TooManyRooms;
    }

    /// Destroy a room by JID. Returns true if found and destroyed.
    pub fn destroyRoom(self: *RoomRegistry, jid: []const u8) bool {
        for (&self.rooms) |*slot| {
            if (slot.*) |room| {
                if (room.active and std.mem.eql(u8, room.getJid(), jid)) {
                    self.unlinkPending(room);
                    room.mailbox.deinit(&self.item_pool);
                    room.deinit();
                    self.allocator.destroy(room);
                    slot.* = null;
                    self.count -= 1;
                    log.info("room destroyed: {s}", .{jid});
                    return true;
                }
            }
        }
        return false;
    }

    /// Remove all occupants with the given full JID from ALL rooms.
    /// Returns the number of rooms the session was removed from.
    /// NOTE: Does NOT destroy empty rooms — cleanup is deferred to
    /// drainRoomMailboxes in the event loop to avoid ordering conflicts.
    pub fn removeOccupantByRealJid(self: *RoomRegistry, real_jid: []const u8) usize {
        var removed: usize = 0;
        for (&self.rooms) |*slot| {
            const room = slot.* orelse continue;
            if (!room.active) continue;
            if (room.removeByRealJid(real_jid)) |_| {
                removed += 1;
            }
        }
        return removed;
    }

    /// List all public rooms. Writes room pointers into buf, returns count.
    pub fn listPublicRooms(self: *RoomRegistry, buf: []*const Room) usize {
        var count: usize = 0;
        for (&self.rooms) |*slot| {
            if (count >= buf.len) break;
            if (slot.*) |room| {
                if (room.active and room.config.public_room) {
                    buf[count] = room;
                    count += 1;
                }
            }
        }
        return count;
    }

    /// Update the room directory (local projection of all public rooms).
    /// Called when a room_directory_update broadcast arrives from another worker.
    pub fn updateDirectory(self: *RoomRegistry, jid: []const u8, name: []const u8, active: bool) void {
        // Look for existing entry with this JID
        for (&self.directory) |*entry| {
            if (entry.active and std.mem.eql(u8, entry.getJid(), jid)) {
                if (active) {
                    // Update name
                    const nlen: u8 = @intCast(@min(name.len, entry.name_buf.len));
                    @memcpy(entry.name_buf[0..nlen], name[0..nlen]);
                    entry.name_len = nlen;
                } else {
                    // Remove
                    entry.active = false;
                    self.directory_count -= 1;
                }
                return;
            }
        }

        if (!active) return; // Nothing to remove

        // Add new entry in first empty slot
        for (&self.directory) |*entry| {
            if (!entry.active) {
                const jlen: u16 = @intCast(@min(jid.len, entry.jid_buf.len));
                @memcpy(entry.jid_buf[0..jlen], jid[0..jlen]);
                entry.jid_len = jlen;
                const nlen: u8 = @intCast(@min(name.len, entry.name_buf.len));
                @memcpy(entry.name_buf[0..nlen], name[0..nlen]);
                entry.name_len = nlen;
                entry.active = true;
                self.directory_count += 1;
                return;
            }
        }
    }

    /// List all active directory entries (for disco#items across all workers).
    pub fn listDirectory(self: *RoomRegistry, buf: []DirectoryEntry) usize {
        var count: usize = 0;
        for (&self.directory) |*entry| {
            if (count >= buf.len) break;
            if (entry.active) {
                buf[count] = entry.*;
                count += 1;
            }
        }
        return count;
    }

    /// Deinitialize — free all allocated rooms.
    pub fn deinit(self: *RoomRegistry) void {
        for (&self.rooms) |*slot| {
            if (slot.*) |room| {
                room.mailbox.deinit(&self.item_pool);
                room.deinit();
                self.allocator.destroy(room);
                slot.* = null;
            }
        }
        self.pending_head = null;
        self.pending_tail = null;
        self.item_pool.deinit();
        self.count = 0;
    }
};

// ============================================================================
// Tests
// ============================================================================

/// Session-kind token for occupant records in tests.
fn st(index: u32, gen: u24) Token {
    return .{ .index = index, .gen = gen, .kind = token_kinds.session };
}

test "RoomRegistry: create and find room" {
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var config = RoomConfig{};
    config.setName("Test Room");
    config.public_room = true;

    const room = try reg.createRoom("test@conference.localhost", config);
    try std.testing.expectEqual(@as(usize, 1), reg.count);
    try std.testing.expectEqualStrings("test@conference.localhost", room.getJid());
    try std.testing.expect(room.active);

    const found = reg.findByJid("test@conference.localhost").?;
    try std.testing.expectEqualStrings("Test Room", found.config.getName());
}

test "RoomRegistry: destroy room" {
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();
    _ = try reg.createRoom("test@conference.localhost", .{});
    try std.testing.expectEqual(@as(usize, 1), reg.count);

    try std.testing.expect(reg.destroyRoom("test@conference.localhost"));
    try std.testing.expectEqual(@as(usize, 0), reg.count);
    try std.testing.expect(reg.findByJid("test@conference.localhost") == null);
}

test "RoomRegistry: duplicate room creation fails" {
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();
    _ = try reg.createRoom("test@conference.localhost", .{});
    try std.testing.expectError(error.RoomExists, reg.createRoom("test@conference.localhost", .{}));
}

test "Room: add and find occupant" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    const idx = try room.addOccupant("alice", "alice@localhost/mobile", "alice@localhost", st(5, 0), 0, .participant, .none);
    try std.testing.expectEqual(@as(usize, 0), idx);
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);

    // Find by nick
    try std.testing.expectEqual(@as(?usize, 0), room.findByNick("alice"));
    try std.testing.expect(room.findByNick("bob") == null);

    // Find by real JID
    try std.testing.expectEqual(@as(?usize, 0), room.findByRealJid("alice@localhost/mobile"));
    try std.testing.expect(room.findByRealJid("nobody@localhost/x") == null);
}

test "Room: remove occupant" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("alice", "alice@localhost/mobile", "alice@localhost", st(5, 0), 0, .participant, .none);
    _ = try room.addOccupant("bob", "bob@localhost/desktop", "bob@localhost", st(7, 0), 0, .participant, .none);
    try std.testing.expectEqual(@as(usize, 2), room.occupant_count);

    const removed = room.removeByRealJid("alice@localhost/mobile").?;
    try std.testing.expectEqualStrings("alice", removed.getNick());
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);
    try std.testing.expect(room.findByNick("alice") == null);
    try std.testing.expect(room.findByNick("bob") != null);
}

test "Room: updateOccupantMove swaps delivery triple and fixes worker_mask" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(5, 7), 0, .participant, .none);
    _ = try room.addOccupant("bob", "bob@localhost/d", "bob@localhost", st(7, 9), 0, .participant, .none);
    try std.testing.expectEqual(@as(u64, 0b1), room.worker_mask.mask);

    // Move alice from (worker 0, slot 5, gen 7) to (worker 2, slot 41, gen 3)
    const old = room.updateOccupantMove("alice@localhost/m", 2, st(41, 3)).?;
    try std.testing.expectEqual(@as(u16, 0), old);

    const idx = room.findByRealJid("alice@localhost/m").?;
    const occ = room.occupants[idx].?;
    try std.testing.expectEqual(@as(u16, 2), occ.worker_id);
    try std.testing.expectEqual(@as(u32, 41), occ.token.index);
    try std.testing.expectEqual(@as(u24, 3), occ.token.gen);
    // Identity fields untouched
    try std.testing.expectEqualStrings("alice", occ.getNick());
    try std.testing.expectEqualStrings("alice@localhost", occ.getBareJid());
    try std.testing.expectEqual(Role.participant, occ.role);
    try std.testing.expectEqual(Affiliation.none, occ.affiliation);

    // worker_mask: bit 0 stays (bob still there), bit 2 set
    try std.testing.expectEqual(@as(u64, 0b101), room.worker_mask.mask);
}

test "Room: updateOccupantMove clears old worker bit when last local occupant leaves" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(5, 7), 1, .participant, .none);
    try std.testing.expectEqual(@as(u64, 0b10), room.worker_mask.mask);

    const old = room.updateOccupantMove("alice@localhost/m", 3, st(9, 11)).?;
    try std.testing.expectEqual(@as(u16, 1), old);
    try std.testing.expectEqual(@as(u64, 0b1000), room.worker_mask.mask);

    // Same-worker move (slot/gen churn on local SM resume) keeps the bit
    _ = room.updateOccupantMove("alice@localhost/m", 3, st(12, 13));
    try std.testing.expectEqual(@as(u64, 0b1000), room.worker_mask.mask);

    // Unknown occupant: null, mask untouched
    try std.testing.expect(room.updateOccupantMove("ghost@localhost/x", 0, st(1, 1)) == null);
    try std.testing.expectEqual(@as(u64, 0b1000), room.worker_mask.mask);
}

test "Room: T256 retargetOccupant re-keys jid_map and fixes worker_mask" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    const idx = try room.addOccupant("alice", "alice@localhost/mobile", "alice@localhost", st(5, 7), 0, .participant, .none);
    try std.testing.expectEqual(@as(u64, 0b1), room.worker_mask.mask);

    // The nick collapses onto a new resource on another worker.
    try room.retargetOccupant(idx, "alice@localhost/desktop", st(41, 3), 2);

    // jid_map follows the new real JID; the old key is gone.
    try std.testing.expectEqual(idx, room.findByRealJid("alice@localhost/desktop").?);
    try std.testing.expect(room.findByRealJid("alice@localhost/mobile") == null);
    try std.testing.expectEqualStrings("alice@localhost/desktop", room.occupants[idx].?.getRealJid());
    const occ = room.occupants[idx].?;
    try std.testing.expectEqual(@as(u16, 2), occ.worker_id);
    try std.testing.expectEqual(@as(u32, 41), occ.token.index);
    try std.testing.expectEqual(@as(u24, 3), occ.token.gen);
    // Old worker's bit cleared (no other occupant there), new one set.
    try std.testing.expectEqual(@as(u64, 0b100), room.worker_mask.mask);

    // Parting via the NEW real JID actually removes the occupant.
    try std.testing.expect(room.removeByRealJid("alice@localhost/desktop") != null);
    try std.testing.expectEqual(@as(usize, 0), room.occupant_count);
    try std.testing.expectEqual(@as(u64, 0), room.worker_mask.mask);
    try std.testing.expect(room.findByNick("alice") == null);
}

// Worker ids past 16 must move the mask, which a u16 shift would not.
test "Room: retargetOccupant sets worker_mask bits past 16" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;

    const idx = try room.addOccupant("bob", "bob@localhost/a", "bob@localhost", st(1, 1), 0, .participant, .none);
    try room.retargetOccupant(idx, "bob@localhost/b", st(2, 2), 63);

    try std.testing.expectEqual(@as(u16, 63), room.occupants[idx].?.worker_id);
    try std.testing.expectEqual(@as(u64, 1) << 63, room.worker_mask.mask);
    try std.testing.expect(room.hasOccupantOnWorker(63));
    try std.testing.expect(!room.hasOccupantOnWorker(0));
}

test "Room: retargetOccupant moves jid_map index to the new real JID" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("firstroom@conference.localhost");

    const idx = try room.addOccupant("daniel", "daniel@localhost/phone", "daniel@localhost", st(2, 2), 0, .moderator, .owner);

    // Same-bare-JID takeover: phone to desktop
    try room.retargetOccupant(idx, "daniel@localhost/desktop", st(3, 8), 0);

    // New JID resolves; old JID is gone from the index
    const new_idx = room.findByRealJid("daniel@localhost/desktop").?;
    try std.testing.expectEqual(idx, new_idx);
    try std.testing.expect(room.findByRealJid("daniel@localhost/desktop") != null);
    try std.testing.expect(room.findByRealJid("daniel@localhost/phone") == null);
    try std.testing.expect(room.findByNick("daniel") != null);

    const occ = room.occupants[idx].?;
    try std.testing.expectEqualStrings("daniel@localhost/desktop", occ.getRealJid());
    try std.testing.expectEqual(@as(u32, 3), occ.token.index);
    try std.testing.expectEqual(@as(u24, 8), occ.token.gen);
    try std.testing.expectEqual(Role.moderator, occ.role);
    try std.testing.expectEqual(Affiliation.owner, occ.affiliation);
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);

    // Removal by the new JID works, so no ghost occupant remains
    const removed = room.removeByRealJid("daniel@localhost/desktop").?;
    try std.testing.expectEqualStrings("daniel", removed.getNick());
    try std.testing.expectEqual(@as(usize, 0), room.occupant_count);
    try std.testing.expect(room.removeByRealJid("daniel@localhost/desktop") == null);
}

test "Room: retargetOccupant twice in a row stays coherent" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;

    const idx = try room.addOccupant("daniel", "daniel@localhost/a", "daniel@localhost", st(1, 1), 0, .participant, .none);
    try room.retargetOccupant(idx, "daniel@localhost/b", st(2, 2), 0);
    try room.retargetOccupant(idx, "daniel@localhost/c", st(3, 3), 0);

    try std.testing.expect(room.findByRealJid("daniel@localhost/a") == null);
    try std.testing.expect(room.findByRealJid("daniel@localhost/b") == null);
    try std.testing.expectEqual(idx, room.findByRealJid("daniel@localhost/c").?);
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);
}

/// Adds occupants until jid_map has no free slot, so the next index insert
/// must allocate. Returns the index of the first occupant.
fn fillToMapCapacity(room: *Room) !usize {
    var name_buf: [32]u8 = undefined;
    var jid_buf: [64]u8 = undefined;
    var first: ?usize = null;
    var n: usize = 0;
    // An empty map has no storage yet, so add at least one occupant.
    while (first == null or room.jid_map.available > 0 or room.nick_map.available > 0) : (n += 1) {
        const nick = try std.fmt.bufPrint(&name_buf, "u{d}", .{n});
        const jid = try std.fmt.bufPrint(&jid_buf, "u{d}@localhost/r", .{n});
        const idx = try room.addOccupant(nick, jid, jid[0 .. jid.len - 2], st(@intCast(n), 1), 0, .participant, .none);
        if (first == null) first = idx;
    }
    return first.?;
}

test "Room: retargetOccupant leaves the occupant indexed when the index cannot grow" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var room = Room.init(failing.allocator());
    defer room.deinit();
    room.active = true;

    const idx = try fillToMapCapacity(&room);
    const old_jid = room.occupants[idx].?.getRealJid();
    var old_copy: [64]u8 = undefined;
    @memcpy(old_copy[0..old_jid.len], old_jid);
    const old = old_copy[0..old_jid.len];

    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, room.retargetOccupant(idx, "u0@localhost/new", st(99, 9), 0));

    // Nothing changed: still reachable and removable by the old JID.
    try std.testing.expectEqual(idx, room.findByRealJid(old).?);
    try std.testing.expect(room.findByRealJid("u0@localhost/new") == null);
    try std.testing.expect(room.removeByRealJid(old) != null);
}

test "Room: addOccupant stores nothing when the index cannot grow" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var room = Room.init(failing.allocator());
    defer room.deinit();
    room.active = true;

    _ = try fillToMapCapacity(&room);
    const count = room.occupant_count;

    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, room.addOccupant("late", "late@localhost/r", "late@localhost", st(500, 1), 0, .participant, .none));
    try std.testing.expectEqual(count, room.occupant_count);
    try std.testing.expect(room.findByNick("late") == null);
}

test "RoomRegistry: removeOccupantBySessionId cleans transient rooms" {
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var config = RoomConfig{};
    config.persistent = false; // transient

    const room = try reg.createRoom("temp@conference.localhost", config);
    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(3, 0), 0, .participant, .owner);
    try std.testing.expectEqual(@as(usize, 1), reg.count);

    const removed_count = reg.removeOccupantByRealJid("alice@localhost/m");
    try std.testing.expectEqual(@as(usize, 1), removed_count);
    // Room still exists (empty) — destruction is deferred to event loop cleanup
    try std.testing.expectEqual(@as(usize, 1), reg.count);
    const room2 = reg.findByJid("temp@conference.localhost").?;
    try std.testing.expectEqual(@as(usize, 0), room2.occupant_count);
}

test "RoomRegistry: persistent room survives empty" {
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var config = RoomConfig{};
    config.persistent = true;

    const room = try reg.createRoom("persist@conference.localhost", config);
    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(3, 0), 0, .participant, .owner);

    _ = reg.removeOccupantByRealJid("alice@localhost/m");
    // Persistent room stays
    try std.testing.expectEqual(@as(usize, 1), reg.count);
    try std.testing.expect(reg.findByJid("persist@conference.localhost") != null);
}

test "Room: nickname conflict" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(5, 0), 0, .participant, .none);
    // Same nick from different user — caller should check findByNick first
    try std.testing.expect(room.findByNick("alice") != null);
}

test "Room: max occupants enforcement" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");
    room.config.max_occupants = 2;

    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(1, 0), 0, .participant, .none);
    _ = try room.addOccupant("bob", "bob@localhost/m", "bob@localhost", st(2, 0), 0, .participant, .none);
    // Third occupant should be rejected
    try std.testing.expectError(error.RoomFull, room.addOccupant("carol", "carol@localhost/m", "carol@localhost", st(3, 0), 0, .participant, .none));
    try std.testing.expectEqual(@as(usize, 2), room.occupant_count);
}

test "Room: findByBareJid" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("alice", "alice@localhost/mobile", "alice@localhost", st(5, 0), 0, .participant, .none);
    _ = try room.addOccupant("bob", "bob@localhost/desktop", "bob@localhost", st(7, 0), 0, .moderator, .admin);

    try std.testing.expectEqual(@as(?usize, 0), room.findByBareJid("alice@localhost"));
    try std.testing.expectEqual(@as(?usize, 1), room.findByBareJid("bob@localhost"));
    try std.testing.expect(room.findByBareJid("unknown@localhost") == null);
}

test "Room: occupant role and affiliation" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("owner", "alice@localhost/m", "alice@localhost", st(1, 0), 0, .moderator, .owner);
    _ = try room.addOccupant("guest", "bob@localhost/m", "bob@localhost", st(2, 0), 0, .visitor, .none);

    const owner = room.occupants[0].?;
    try std.testing.expectEqual(Role.moderator, owner.role);
    try std.testing.expectEqual(Affiliation.owner, owner.affiliation);
    try std.testing.expectEqualStrings("owner", owner.getNick());

    const guest = room.occupants[1].?;
    try std.testing.expectEqual(Role.visitor, guest.role);
    try std.testing.expectEqual(Affiliation.none, guest.affiliation);
}

test "Room: remove and re-add occupant reuses slot" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    const idx0 = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(1, 0), 0, .participant, .none);
    _ = try room.addOccupant("bob", "bob@localhost/m", "bob@localhost", st(2, 0), 0, .participant, .none);
    try std.testing.expectEqual(@as(usize, 0), idx0);
    try std.testing.expectEqual(@as(usize, 2), room.occupant_count);

    // Remove alice (slot 0)
    _ = room.removeOccupant(0);
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);

    // New occupant should reuse slot 0
    const idx_carol = try room.addOccupant("carol", "carol@localhost/m", "carol@localhost", st(3, 0), 0, .participant, .none);
    try std.testing.expectEqual(@as(usize, 0), idx_carol);
    try std.testing.expectEqual(@as(usize, 2), room.occupant_count);
}

test "RoomRegistry: listPublicRooms filters non-public" {
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();

    var pub_config = RoomConfig{};
    pub_config.public_room = true;
    pub_config.setName("Public Room");
    _ = try reg.createRoom("public@conference.localhost", pub_config);

    var priv_config = RoomConfig{};
    priv_config.public_room = false;
    priv_config.setName("Private Room");
    _ = try reg.createRoom("private@conference.localhost", priv_config);

    try std.testing.expectEqual(@as(usize, 2), reg.count);

    var buf: [8]*const Room = undefined;
    const public_count = reg.listPublicRooms(&buf);
    try std.testing.expectEqual(@as(usize, 1), public_count);
    try std.testing.expectEqualStrings("Public Room", buf[0].config.getName());
}

test "RoomRegistry: removeOccupantByRealJid from multiple rooms" {
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();

    const room1 = try reg.createRoom("room1@conference.localhost", .{ .persistent = false });
    const room2 = try reg.createRoom("room2@conference.localhost", .{ .persistent = false });

    // Same user in both rooms
    _ = try room1.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(3, 0), 0, .participant, .none);
    _ = try room1.addOccupant("bob", "bob@localhost/m", "bob@localhost", st(4, 0), 0, .participant, .none);
    _ = try room2.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(3, 0), 0, .participant, .none);

    // Disconnect alice — removed from both rooms
    const removed_count = reg.removeOccupantByRealJid("alice@localhost/m");
    try std.testing.expectEqual(@as(usize, 2), removed_count);

    // Both rooms still exist — destruction deferred to event loop cleanup
    // room1 still has bob, room2 is empty
    try std.testing.expectEqual(@as(usize, 2), reg.count);
    const remaining = reg.findByJid("room1@conference.localhost").?;
    try std.testing.expectEqual(@as(usize, 1), remaining.occupant_count);
    const empty = reg.findByJid("room2@conference.localhost").?;
    try std.testing.expectEqual(@as(usize, 0), empty.occupant_count);
}

test "Room: worker_mask set on add" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");
    try std.testing.expectEqual(@as(u64, 0), room.worker_mask.mask);

    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(1, 0), 0, .participant, .none);
    try std.testing.expectEqual(@as(u64, 0b0001), room.worker_mask.mask);

    _ = try room.addOccupant("bob", "bob@localhost/m", "bob@localhost", st(2, 0), 1, .participant, .none);
    try std.testing.expectEqual(@as(u64, 0b0011), room.worker_mask.mask);

    // Same worker — bit already set
    _ = try room.addOccupant("carol", "carol@localhost/m", "carol@localhost", st(3, 0), 0, .participant, .none);
    try std.testing.expectEqual(@as(u64, 0b0011), room.worker_mask.mask);
}

test "Room: worker_mask cleared on remove when no occupants remain on worker" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(1, 0), 0, .participant, .none);
    _ = try room.addOccupant("bob", "bob@localhost/m", "bob@localhost", st(2, 0), 1, .participant, .none);
    _ = try room.addOccupant("carol", "carol@localhost/m", "carol@localhost", st(3, 0), 0, .participant, .none);
    try std.testing.expectEqual(@as(u64, 0b0011), room.worker_mask.mask);

    // Remove alice (worker 0) — carol still on worker 0
    _ = room.removeByRealJid("alice@localhost/m");
    try std.testing.expectEqual(@as(u64, 0b0011), room.worker_mask.mask);

    // Remove carol (worker 0) — no one left on worker 0
    _ = room.removeByRealJid("carol@localhost/m");
    try std.testing.expectEqual(@as(u64, 0b0010), room.worker_mask.mask);

    // Remove bob (worker 1) — empty
    _ = room.removeByRealJid("bob@localhost/m");
    try std.testing.expectEqual(@as(u64, 0b0000), room.worker_mask.mask);
}

test "Room: worker_mask handles worker_id 63 (S5)" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(1, 0), MAX_WORKERS - 1, .participant, .none);
    _ = try room.addOccupant("bob", "bob@localhost/m", "bob@localhost", st(2, 0), 0, .participant, .none);
    try std.testing.expect(room.worker_mask.isSet(63));
    try std.testing.expect(room.worker_mask.isSet(0));
    try std.testing.expectEqual(@as(usize, 2), room.worker_mask.count());

    // Removing the last occupant on worker 63 clears only that bit.
    _ = room.removeByRealJid("alice@localhost/m");
    try std.testing.expect(!room.worker_mask.isSet(63));
    try std.testing.expect(room.worker_mask.isSet(0));

    // A move onto worker 63 sets the high bit without touching worker 0.
    const old = room.updateOccupantMove("bob@localhost/m", 63, st(9, 1)).?;
    try std.testing.expectEqual(@as(u16, 0), old);
    try std.testing.expect(room.worker_mask.isSet(63));
    try std.testing.expect(!room.worker_mask.isSet(0));
}

test "Room: hasOccupantOnWorker" {
    var room = Room.init(std.testing.allocator);
    defer room.deinit();
    room.active = true;
    room.setJid("test@conference.localhost");

    try std.testing.expect(!room.hasOccupantOnWorker(0));
    _ = try room.addOccupant("alice", "alice@localhost/m", "alice@localhost", st(1, 0), 2, .participant, .none);
    try std.testing.expect(!room.hasOccupantOnWorker(0));
    try std.testing.expect(room.hasOccupantOnWorker(2));
}

test "roomOwner: single worker always returns 0" {
    try std.testing.expectEqual(@as(u16, 0), roomOwner("room@conference.localhost", 0));
    try std.testing.expectEqual(@as(u16, 0), roomOwner("room@conference.localhost", 1));
}

test "roomOwner: deterministic distribution" {
    const owner1 = roomOwner("dev@conference.example.com", 4);
    const owner2 = roomOwner("dev@conference.example.com", 4);
    try std.testing.expectEqual(owner1, owner2); // same input → same output

    // Different rooms may land on different workers
    const a = roomOwner("room-a@conference.example.com", 4);
    const b = roomOwner("room-b@conference.example.com", 4);
    _ = a;
    _ = b;
    // Both must be < worker_count
    try std.testing.expect(roomOwner("room-a@conference.example.com", 4) < 4);
    try std.testing.expect(roomOwner("room-b@conference.example.com", 4) < 4);
}
