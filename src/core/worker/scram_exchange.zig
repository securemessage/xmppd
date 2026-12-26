//! Bounded per-worker pool of parked SCRAM exchange state (ADR-6).
//!
//! Protocol v2 parks the pieces of one SCRAM exchange on the core between
//! client-first and client-final: the raw n= name (params-cache key), the
//! client-first bare, the client nonce, the issued server-first and the
//! channel binding. Keeping that state inline in Session cost ~2 KiB of
//! Session for a mechanism only a fraction of connections use; a session
//! now carries a u32 token into this pool instead.
//!
//! Slots are leased by token: high 16 bits are a generation bumped at every
//! release, low 16 bits the slot index, so a token replayed after its slot
//! was reissued resolves to null rather than to someone else's exchange.
//! At the hard cap or on allocation failure, the caller counts the refusal
//! and answers temporary-auth-failure. Slots are never stolen from a live
//! exchange.

const std = @import("std");
const log = std.log.scoped(.scram_exchange);

pub const START_SLOTS = 256;
const GROWTH_SLOTS = 64;
pub const MAX_SLOTS = @as(usize, std.math.maxInt(u16)) + 1;
const ChunkMask = std.StaticBitSet(chunkCount(MAX_SLOTS));

/// Sentinel for "this session parks no exchange".
pub const TOKEN_NONE: u32 = 0xFFFF_FFFF;

pub const ScramExchange = struct {
    in_use: bool = false,
    /// gs2 channel binding flag from client-first ('n', 'y' or 'p').
    gs2_flag: u8 = 0,
    /// The escaped n= name: params-request username and params-cache key.
    user_buf: [256]u8 = undefined,
    user_len: usize = 0,
    /// client-first-message-bare verbatim.
    bare_buf: [1024]u8 = undefined,
    bare_len: usize = 0,
    /// The r= client nonce, prefix of the combined nonce in server-first.
    cnonce_buf: [256]u8 = undefined,
    cnonce_len: usize = 0,
    /// The server-first-message this core issued (sent to the daemon for
    /// verification verbatim; it is part of the AuthMessage).
    sfirst_buf: [512]u8 = undefined,
    sfirst_len: usize = 0,
    /// Channel binding captured at exchange start.
    cb_type: u8 = 0,
    cb_buf: [32]u8 = undefined,
    cb_len: usize = 0,
};

pub const ScramExchangePool = struct {
    // Keep the chunk bitmap and pool bookkeeping off the worker's stack.
    state: ?*State = null,

    const State = struct {
        allocator: std.mem.Allocator,
        chunks: []?*Chunk,
        /// Generations outlive the backing chunks, indexed by logical slot.
        generations: []u16,
        capacity: usize = 0,
        active: usize = 0,
        reserve: ?usize = null,
        first_free_hint: ?usize = null,
        chunks_with_free: ChunkMask = ChunkMask.initEmpty(),
        first_unallocated: usize = 0,
        warned_growth_failure: bool = false,
    };

    /// Allocate metadata for the cap and back only the start chunk.
    pub fn init(self: *ScramExchangePool, allocator: std.mem.Allocator, hard_cap: usize) !void {
        if (hard_cap > MAX_SLOTS) return error.CapacityTooLarge;
        if (hard_cap == 0) return;
        const state = try allocator.create(State);
        errdefer allocator.destroy(state);

        const chunks = try allocator.alloc(?*Chunk, chunkCount(hard_cap));
        errdefer allocator.free(chunks);
        @memset(chunks, null);

        const generations = try allocator.alloc(u16, hard_cap);
        errdefer allocator.free(generations);
        @memset(generations, 0);

        state.* = .{
            .allocator = allocator,
            .chunks = chunks,
            .generations = generations,
        };
        _ = try addChunk(state);
        self.state = state;
    }

    pub fn deinit(self: *ScramExchangePool) void {
        const state = self.state orelse return;
        const allocator = state.allocator;
        for (state.chunks) |entry| {
            if (entry) |chunk| chunk.destroy(allocator);
        }
        allocator.free(state.chunks);
        allocator.free(state.generations);
        allocator.destroy(state);
        self.state = null;
    }

    pub fn freeCount(self: *const ScramExchangePool) usize {
        const state = self.state orelse return 0;
        return state.capacity - state.active;
    }

    pub fn hardCap(self: *const ScramExchangePool) usize {
        const state = self.state orelse return 0;
        return state.generations.len;
    }

    /// Lease the lowest chunk's free slot, growing only if none is backed.
    pub fn acquire(self: *ScramExchangePool) ?u32 {
        const state = self.state orelse return null;
        const chunk_no = state.first_free_hint orelse blk: {
            if (state.capacity == state.generations.len) return null;
            break :blk addChunk(state) catch {
                if (!state.warned_growth_failure) {
                    state.warned_growth_failure = true;
                    log.warn("cannot grow SCRAM exchange pool at {d} slots: out of memory", .{
                        state.capacity,
                    });
                }
                return null;
            };
        };
        const chunk = state.chunks[chunk_no].?;
        if (state.reserve == chunk_no) state.reserve = null;
        chunk.free_count -= 1;
        const offset = chunk.freeOffsets()[chunk.free_count];
        chunk.slots()[offset] = .{ .in_use = true };
        state.active += 1;
        if (chunk.free_count == 0) {
            state.chunks_with_free.unset(chunk_no);
            state.first_free_hint = state.chunks_with_free.findFirstSet();
        }
        const idx = chunkStart(chunk_no) + offset;
        return (@as(u32, state.generations[idx]) << 16) | @as(u32, @intCast(idx));
    }

    fn addChunk(state: *State) std.mem.Allocator.Error!usize {
        const chunk_no = state.first_unallocated;
        const start = chunkStart(chunk_no);
        const limit: usize = if (chunk_no == 0) START_SLOTS else GROWTH_SLOTS;
        const chunk = try Chunk.create(state.allocator, @min(limit, state.generations.len - start));

        state.chunks[chunk_no] = chunk;
        state.capacity += chunk.len;
        state.chunks_with_free.set(chunk_no);
        state.first_free_hint = chunk_no;
        state.first_unallocated += 1;
        while (state.first_unallocated < state.chunks.len and
            state.chunks[state.first_unallocated] != null) : (state.first_unallocated += 1)
        {}
        return chunk_no;
    }

    /// Resolve a token to its slot; null for a stale generation, a free
    /// slot or an out-of-range index.
    pub fn get(self: *ScramExchangePool, token: u32) ?*ScramExchange {
        if (token == TOKEN_NONE) return null;
        const state = self.state orelse return null;
        const idx: usize = @intCast(token & 0xFFFF);
        if (idx >= state.generations.len) return null;
        if (state.generations[idx] != @as(u16, @truncate(token >> 16))) return null;
        const chunk_no = chunkOf(idx);
        const chunk = state.chunks[chunk_no] orelse return null;
        const slot = &chunk.slots()[idx - chunkStart(chunk_no)];
        return if (slot.in_use) slot else null;
    }

    /// Return a live slot; repeated or stale releases do nothing.
    pub fn release(self: *ScramExchangePool, token: u32) void {
        const slot = self.get(token) orelse return;
        const state = self.state.?;
        const idx: usize = @intCast(token & 0xFFFF);
        const chunk_no = chunkOf(idx);
        const chunk = state.chunks[chunk_no].?;
        slot.in_use = false;
        state.generations[idx] = nextGeneration(idx, state.generations[idx]);
        state.active -= 1;
        chunk.freeOffsets()[chunk.free_count] = @intCast(idx - chunkStart(chunk_no));
        chunk.free_count += 1;
        if (chunk_no != 0 and chunk.free_count == chunk.len) {
            if (state.reserve != null) {
                removeChunk(state, chunk_no, chunk);
                return;
            }
            state.reserve = chunk_no;
        }
        state.chunks_with_free.set(chunk_no);
        state.first_free_hint = @min(state.first_free_hint orelse chunk_no, chunk_no);
    }

    fn removeChunk(state: *State, chunk_no: usize, chunk: *Chunk) void {
        state.capacity -= chunk.len;
        state.chunks[chunk_no] = null;
        state.first_unallocated = @min(state.first_unallocated, chunk_no);
        state.chunks_with_free.unset(chunk_no);
        if (state.first_free_hint == chunk_no) {
            state.first_free_hint = state.chunks_with_free.findFirstSet();
        }
        chunk.destroy(state.allocator);
    }
};

fn chunkCount(cap: usize) usize {
    if (cap == 0) return 0;
    const extra = cap -| START_SLOTS;
    return 1 + (extra + GROWTH_SLOTS - 1) / GROWTH_SLOTS;
}

fn chunkOf(idx: usize) usize {
    return if (idx < START_SLOTS) 0 else 1 + (idx - START_SLOTS) / GROWTH_SLOTS;
}

fn chunkStart(chunk_no: usize) usize {
    return if (chunk_no == 0) 0 else START_SLOTS + (chunk_no - 1) * GROWTH_SLOTS;
}

fn nextGeneration(idx: usize, gen: u16) u16 {
    const next = gen +% 1;
    // The final index cannot issue the all-ones no-exchange token.
    return if (idx == MAX_SLOTS - 1 and next == std.math.maxInt(u16)) 0 else next;
}

/// One allocation: header, slots, then the stack of free slot offsets.
const Chunk = struct {
    len: usize align(@alignOf(ScramExchange)),
    free_count: usize,

    fn create(allocator: std.mem.Allocator, len: usize) !*Chunk {
        const bytes = try allocator.alignedAlloc(
            u8,
            .fromByteUnits(@alignOf(Chunk)),
            byteCount(len),
        );
        const chunk: *Chunk = @ptrCast(bytes.ptr);
        chunk.* = .{ .len = len, .free_count = len };
        const offsets = chunk.freeOffsets();
        for (chunk.slots(), 0..) |*slot, i| {
            slot.* = .{};
            offsets[len - 1 - i] = @intCast(i);
        }
        return chunk;
    }

    fn destroy(self: *Chunk, allocator: std.mem.Allocator) void {
        const bytes: [*]align(@alignOf(Chunk)) u8 = @ptrCast(self);
        allocator.free(bytes[0..byteCount(self.len)]);
    }

    fn byteCount(len: usize) usize {
        return @sizeOf(Chunk) + len * (@sizeOf(ScramExchange) + @sizeOf(u16));
    }

    fn slots(self: *Chunk) []ScramExchange {
        const header: [*]Chunk = @ptrCast(self);
        const ptr: [*]ScramExchange = @ptrCast(header + 1);
        return ptr[0..self.len];
    }

    fn freeOffsets(self: *Chunk) []u16 {
        const ptr: [*]u16 = @ptrCast(self.slots().ptr + self.len);
        return ptr[0..self.len];
    }
};

test "pool: acquire, generation-checked get, release and reuse" {
    const allocator = std.testing.allocator;
    var pool: ScramExchangePool = .{};
    try pool.init(allocator, 2);
    defer pool.deinit();

    const t0 = pool.acquire().?;
    const t1 = pool.acquire().?;
    try std.testing.expect(pool.acquire() == null);

    const e0 = pool.get(t0).?;
    e0.user_len = 4;
    try std.testing.expect(pool.get(t1) != null);

    pool.release(t0);
    pool.release(t0);
    try std.testing.expect(pool.get(t0) == null);

    const t2 = pool.acquire().?;
    pool.release(t0);
    try std.testing.expectEqual(t0 & 0xFFFF, t2 & 0xFFFF);
    try std.testing.expect(t2 != t0);
    const e2 = pool.get(t2).?;
    // Reused slot is rewound: no state from the previous exchange leaks.
    try std.testing.expectEqual(@as(usize, 0), e2.user_len);

    pool.release(t1);
    pool.release(t2);
    try std.testing.expectEqual(@as(usize, 2), pool.freeCount());
}

test "pool: small and partial chunks enforce the exact cap" {
    const allocator = std.testing.allocator;
    for ([_]usize{ 0, 1, 100, 256, 321 }) |cap| {
        var pool: ScramExchangePool = .{};
        try pool.init(allocator, cap);
        defer pool.deinit();
        try std.testing.expectEqual(@min(cap, START_SLOTS), pool.freeCount());
        try std.testing.expectEqual(cap, pool.hardCap());
        for (0..cap) |idx| {
            const token = pool.acquire() orelse return error.UnexpectedPoolRefusal;
            try std.testing.expectEqual(@as(u32, @intCast(idx)), token);
        }
        const capacity = if (pool.state) |state| state.capacity else 0;
        try std.testing.expectEqual(cap, capacity);
        try std.testing.expectEqual(@as(usize, 0), pool.freeCount());
        try std.testing.expect(pool.acquire() == null);
    }
}

test "pool: growth is lazy and the free hint picks the lowest backed chunk" {
    const allocator = std.testing.allocator;
    var pool: ScramExchangePool = .{};
    try pool.init(allocator, 512);
    defer pool.deinit();
    const state = pool.state.?;

    for (0..256) |_| try std.testing.expect(pool.acquire() != null);
    try std.testing.expectEqual(@as(usize, 256), state.capacity);
    try std.testing.expectEqual(@as(?usize, null), state.first_free_hint);

    const upper = pool.acquire().?;
    try std.testing.expectEqual(@as(u32, 256), upper);
    try std.testing.expectEqual(@as(usize, 320), state.capacity);
    try std.testing.expectEqual(@as(?usize, 1), state.first_free_hint);

    pool.release(0);
    try std.testing.expectEqual(@as(?usize, 0), state.first_free_hint);
    try std.testing.expectEqual(@as(u32, 0x10000), pool.acquire().?);
    try std.testing.expectEqual(@as(?usize, 1), state.first_free_hint);
    try std.testing.expectEqual(@as(u32, 257), pool.acquire().?);
    try std.testing.expectEqual(@as(usize, 320), state.capacity);
}

test "pool: empty growth chunks shrink and regrow at the same generations" {
    const allocator = std.testing.allocator;
    var pool: ScramExchangePool = .{};
    try pool.init(allocator, 385);
    defer pool.deinit();
    const state = pool.state.?;
    for (0..385) |_| try std.testing.expect(pool.acquire() != null);
    try std.testing.expectEqual(@as(usize, 385), state.capacity);

    // Leave the upper, one-slot chunk live while freeing the middle chunk.
    for (320..384) |idx| pool.release(@intCast(idx));
    try std.testing.expectEqual(@as(?usize, 2), state.reserve);
    for (256..320) |idx| pool.release(@intCast(idx));
    try std.testing.expect(state.chunks[1] == null);
    try std.testing.expect(pool.get(256) == null);
    try std.testing.expect(pool.get(384) != null);
    try std.testing.expectEqual(@as(usize, 321), state.capacity);

    for (320..384) |_| try std.testing.expect(pool.acquire() != null);
    const reissued = pool.acquire().?;
    try std.testing.expectEqual(@as(u32, 0x10100), reissued);
    try std.testing.expect(pool.get(256) == null);
    try std.testing.expect(pool.get(reissued) != null);

    for (0..256) |idx| pool.release(@intCast(idx));
    pool.release(reissued);
    for (320..384) |idx| pool.release(@as(u32, @intCast(idx)) | 0x10000);
    pool.release(384);
    try std.testing.expectEqual(@as(usize, 0), state.active);
    try std.testing.expectEqual(@as(usize, 320), state.capacity);
    try std.testing.expectEqual(@as(usize, 320), pool.freeCount());
    try std.testing.expectEqual(@as(?usize, 1), state.reserve);
}

test "pool: a failed allocation leaves the free hints and backing intact" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var pool: ScramExchangePool = .{};
    try pool.init(allocator, 320);
    defer pool.deinit();
    const state = pool.state.?;
    for (0..256) |_| try std.testing.expect(pool.acquire() != null);

    failing.fail_index = failing.alloc_index;
    try std.testing.expect(pool.acquire() == null);
    try std.testing.expect(state.chunks[1] == null);
    try std.testing.expectEqual(@as(usize, 256), state.capacity);
    try std.testing.expectEqual(@as(?usize, null), state.first_free_hint);
    try std.testing.expect(pool.get(255) != null);
    pool.release(255);
    try std.testing.expectEqual(@as(u32, 0x100FF), pool.acquire().?);

    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expectEqual(@as(u32, 256), pool.acquire().?);
    try std.testing.expectEqual(@as(usize, 320), state.capacity);
}

test "pool: startup allocation failures leave the pool absent" {
    // State, chunk table, generations, and start chunk each allocate once.
    for (0..4) |fail_index| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
            .fail_index = fail_index,
        });
        const allocator = failing.allocator();
        var pool: ScramExchangePool = .{};
        defer pool.deinit();
        try std.testing.expectError(error.OutOfMemory, pool.init(allocator, 320));
        try std.testing.expect(pool.state == null);
        try std.testing.expect(pool.acquire() == null);
    }
}

test "pool: each generation wraps independently and never issues TOKEN_NONE" {
    const allocator = std.testing.allocator;
    var pool: ScramExchangePool = .{};
    try pool.init(allocator, 2);
    defer pool.deinit();

    pool.state.?.generations[0] = 0xFFFE;
    const near_wrap = pool.acquire().?;
    const other = pool.acquire().?;
    pool.release(near_wrap);
    const last = pool.acquire().?;
    try std.testing.expectEqual(@as(u32, 0xFFFF0000), last);
    pool.release(last);
    try std.testing.expectEqual(@as(u32, 0), pool.acquire().?);
    try std.testing.expect(pool.get(last) == null);
    try std.testing.expect(pool.get(other) != null);
    try std.testing.expectEqual(@as(u16, 0), nextGeneration(MAX_SLOTS - 1, 0xFFFE));
}

test "pool: cap-sized metadata covers all u16 slots without backing them" {
    const allocator = std.testing.allocator;
    var pool: ScramExchangePool = .{};
    try pool.init(allocator, MAX_SLOTS);
    defer pool.deinit();
    const state = pool.state.?;
    try std.testing.expectEqual(@sizeOf(usize), @sizeOf(ScramExchangePool));
    try std.testing.expectEqual(@as(usize, 1021), state.chunks.len);
    const generation_bytes = std.mem.sliceAsBytes(state.generations);
    try std.testing.expectEqual(@as(usize, 128 * 1024), generation_bytes.len);
    try std.testing.expectEqual(@as(usize, START_SLOTS), state.capacity);
    const last_chunk = state.chunks.len - 1;
    try std.testing.expectEqual(last_chunk, chunkOf(MAX_SLOTS - 1));
    try std.testing.expectEqual(MAX_SLOTS - GROWTH_SLOTS, chunkStart(last_chunk));
}
