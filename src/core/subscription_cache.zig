//! # SubscriptionCache: in-memory cache for roster presence lookups (T129)
//!
//! Caches the results of `getPresenceSubscribersFixed` and
//! `getPresenceSubscriptionsFixed` so a presence broadcast, unavailable or
//! probe within the TTL costs one hash, one key compare and a memcpy instead
//! of a store prefix scan.
//!
//! ## Design
//!
//! - Two direct-mapped tables (subscribers, subscriptions), 64 entries each.
//! - An FNV-1a hash of the bare JID selects the slot. The entry stores the
//!   bare JID itself and a hit requires it to match: the hash is not
//!   collision resistant, and serving one account's list to another would
//!   send presence to the wrong audience.
//! - Packed JID format per entry: [u16be len | jid bytes] x count.
//! - 30-second TTL; a stale entry is evicted on its next access.
//! - Invalidated on roster mutation (caller responsibility).
//!
//! ## Sizing
//!
//! Each entry holds up to 2048 bytes of packed JID data (about 50 contacts
//! at 40 bytes each) and a key of up to 320 bytes. A larger roster or a
//! longer owner JID is not cached and falls through to the store on every
//! call. Total memory: 64 x ~2400 x 2, about 307 KiB per worker.

const std = @import("std");

const CACHE_SIZE: usize = 64; // power of 2 for fast modulo
const TTL_SECONDS: i64 = 30;
const JID_BUF_SIZE: usize = 2048;
/// Longest owner bare JID an entry can be keyed by.
const KEY_LEN_MAX: usize = 320;

const Entry = struct {
    bare_jid_hash: u64 = 0,
    timestamp: i64 = 0,
    occupied: bool = false,
    count: u16 = 0,
    data_len: u16 = 0,
    key_len: u16 = 0,
    key: [KEY_LEN_MAX]u8 = undefined,
    data: [JID_BUF_SIZE]u8 = undefined,

    /// True when the entry holds the list of exactly this owner.
    fn holds(self: *const Entry, hash: u64, bare_jid: []const u8) bool {
        if (!self.occupied) return false;
        if (self.bare_jid_hash != hash) return false;
        return std.mem.eql(u8, self.key[0..self.key_len], bare_jid);
    }
};

pub const SubscriptionCache = struct {
    subscribers: [CACHE_SIZE]Entry = [_]Entry{.{}} ** CACHE_SIZE,
    subscriptions: [CACHE_SIZE]Entry = [_]Entry{.{}} ** CACHE_SIZE,

    /// Look up the cached presence subscribers (from/both) of `bare_jid`.
    /// On a hit, unpacks the JIDs into the caller's buffers and returns the
    /// count. Null on a miss or an expired entry.
    pub fn lookupSubscribers(self: *SubscriptionCache, bare_jid: []const u8, now: i64, jid_buf: []u8, out: [][]const u8) ?usize {
        return lookup(&self.subscribers, hashBareJid(bare_jid), bare_jid, now, jid_buf, out);
    }

    /// Look up the cached presence subscriptions (to/both) of `bare_jid`.
    pub fn lookupSubscriptions(self: *SubscriptionCache, bare_jid: []const u8, now: i64, jid_buf: []u8, out: [][]const u8) ?usize {
        return lookup(&self.subscriptions, hashBareJid(bare_jid), bare_jid, now, jid_buf, out);
    }

    /// Cache the subscriber list of `bare_jid` after a store scan.
    pub fn storeSubscribers(self: *SubscriptionCache, bare_jid: []const u8, now: i64, jids: []const []const u8) void {
        store(&self.subscribers, hashBareJid(bare_jid), bare_jid, now, jids);
    }

    /// Cache the subscription list of `bare_jid` after a store scan.
    pub fn storeSubscriptions(self: *SubscriptionCache, bare_jid: []const u8, now: i64, jids: []const []const u8) void {
        store(&self.subscriptions, hashBareJid(bare_jid), bare_jid, now, jids);
    }

    /// Drop both cached lists of `bare_jid`. Call on any roster mutation
    /// (setItem, removeItem).
    pub fn invalidate(self: *SubscriptionCache, bare_jid: []const u8) void {
        const hash = hashBareJid(bare_jid);
        const index = slotOf(hash);
        if (self.subscribers[index].holds(hash, bare_jid)) self.subscribers[index].occupied = false;
        if (self.subscriptions[index].holds(hash, bare_jid)) self.subscriptions[index].occupied = false;
    }
};

fn slotOf(hash: u64) usize {
    return @intCast(hash & (CACHE_SIZE - 1));
}

fn lookup(table: *[CACHE_SIZE]Entry, hash: u64, bare_jid: []const u8, now: i64, jid_buf: []u8, out: [][]const u8) ?usize {
    const entry = &table[slotOf(hash)];
    if (!entry.holds(hash, bare_jid)) return null;
    if (now - entry.timestamp > TTL_SECONDS) {
        entry.occupied = false;
        return null;
    }
    return unpack(entry.data[0..entry.data_len], entry.count, jid_buf, out);
}

fn store(table: *[CACHE_SIZE]Entry, hash: u64, bare_jid: []const u8, now: i64, jids: []const []const u8) void {
    if (bare_jid.len > KEY_LEN_MAX) return; // owner JID too long to key
    var buf: [JID_BUF_SIZE]u8 = undefined;
    var offset: usize = 0;

    for (jids) |jid| {
        const needed = 2 + jid.len;
        if (offset + needed > JID_BUF_SIZE) return; // roster too large to cache
        std.mem.writeInt(u16, buf[offset..][0..2], @intCast(jid.len), .big);
        @memcpy(buf[offset + 2 ..][0..jid.len], jid);
        offset += needed;
    }

    const entry = &table[slotOf(hash)];
    entry.bare_jid_hash = hash;
    entry.timestamp = now;
    entry.occupied = true;
    entry.count = @intCast(jids.len);
    entry.data_len = @intCast(offset);
    entry.key_len = @intCast(bare_jid.len);
    @memcpy(entry.key[0..bare_jid.len], bare_jid);
    @memcpy(entry.data[0..offset], buf[0..offset]);
}

/// Unpack a packed JID buffer into caller-provided slice buffers.
/// Packed format: [u16be len | jid bytes] x count.
fn unpack(data: []const u8, count: u16, jid_buf: []u8, out: [][]const u8) usize {
    var offset: usize = 0;
    var buf_offset: usize = 0;
    var i: usize = 0;

    while (i < count) : (i += 1) {
        if (offset + 2 > data.len) break;
        const jid_len = std.mem.readInt(u16, data[offset..][0..2], .big);
        offset += 2;
        if (offset + jid_len > data.len) break;
        if (buf_offset + jid_len > jid_buf.len or i >= out.len) break;

        @memcpy(jid_buf[buf_offset..][0..jid_len], data[offset..][0..jid_len]);
        out[i] = jid_buf[buf_offset..][0..jid_len];
        buf_offset += jid_len;
        offset += jid_len;
    }

    return i;
}

/// FNV-1a hash of a bare JID for slot selection. Not collision resistant;
/// entries compare the full JID as well.
fn hashBareJid(jid: []const u8) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (jid) |byte| {
        h ^= byte;
        h *%= 0x00000100000001B3;
    }
    return h;
}

// ============================================================================
// Tests
// ============================================================================

test "SubscriptionCache: store and lookup hit" {
    var cache: SubscriptionCache = .{};
    const now: i64 = 1000;

    const jids: [3][]const u8 = .{ "bob@localhost", "carol@localhost", "dave@localhost" };
    cache.storeSubscribers("alice@localhost", now, &jids);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;
    const count = cache.lookupSubscribers("alice@localhost", now, &jid_buf, &out).?;

    try std.testing.expectEqual(@as(usize, 3), count);
    try std.testing.expectEqualStrings("bob@localhost", out[0]);
    try std.testing.expectEqualStrings("carol@localhost", out[1]);
    try std.testing.expectEqualStrings("dave@localhost", out[2]);
}

test "SubscriptionCache: cache miss returns null" {
    var cache: SubscriptionCache = .{};

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;
    try std.testing.expect(cache.lookupSubscribers("alice@localhost", 1000, &jid_buf, &out) == null);
}

test "SubscriptionCache: TTL expiry" {
    var cache: SubscriptionCache = .{};
    const jids: [1][]const u8 = .{"bob@localhost"};

    cache.storeSubscribers("alice@localhost", 1000, &jids);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;

    // Within TTL
    try std.testing.expect(cache.lookupSubscribers("alice@localhost", 1029, &jid_buf, &out) != null);
    // Expired
    try std.testing.expect(cache.lookupSubscribers("alice@localhost", 1031, &jid_buf, &out) == null);
}

test "SubscriptionCache: invalidate clears both tables" {
    var cache: SubscriptionCache = .{};
    const jids: [1][]const u8 = .{"bob@localhost"};

    cache.storeSubscribers("alice@localhost", 1000, &jids);
    cache.storeSubscriptions("alice@localhost", 1000, &jids);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;
    try std.testing.expect(cache.lookupSubscribers("alice@localhost", 1000, &jid_buf, &out) != null);
    try std.testing.expect(cache.lookupSubscriptions("alice@localhost", 1000, &jid_buf, &out) != null);

    cache.invalidate("alice@localhost");
    try std.testing.expect(cache.lookupSubscribers("alice@localhost", 1000, &jid_buf, &out) == null);
    try std.testing.expect(cache.lookupSubscriptions("alice@localhost", 1000, &jid_buf, &out) == null);
}

test "SubscriptionCache: subscribers and subscriptions are independent" {
    var cache: SubscriptionCache = .{};

    const subs: [2][]const u8 = .{ "bob@localhost", "carol@localhost" };
    const to: [1][]const u8 = .{"eve@localhost"};

    cache.storeSubscribers("alice@localhost", 1000, &subs);
    cache.storeSubscriptions("alice@localhost", 1000, &to);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;

    const sub_count = cache.lookupSubscribers("alice@localhost", 1000, &jid_buf, &out).?;
    try std.testing.expectEqual(@as(usize, 2), sub_count);
    try std.testing.expectEqualStrings("bob@localhost", out[0]);

    const to_count = cache.lookupSubscriptions("alice@localhost", 1000, &jid_buf, &out).?;
    try std.testing.expectEqual(@as(usize, 1), to_count);
    try std.testing.expectEqualStrings("eve@localhost", out[0]);
}

test "SubscriptionCache: empty JID list round-trips" {
    var cache: SubscriptionCache = .{};
    const jids: [0][]const u8 = .{};

    cache.storeSubscribers("alice@localhost", 1000, &jids);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;
    const count = cache.lookupSubscribers("alice@localhost", 1000, &jid_buf, &out).?;
    try std.testing.expectEqual(@as(usize, 0), count);
}

test "SubscriptionCache: a slot collision evicts the old entry" {
    // Two owners whose hashes differ but share a slot.
    var table = [_]Entry{.{}} ** CACHE_SIZE;
    const hash1: u64 = 100;
    const hash2: u64 = 100 + CACHE_SIZE;

    const jids1: [1][]const u8 = .{"bob@localhost"};
    const jids2: [1][]const u8 = .{"carol@localhost"};

    store(&table, hash1, "alice@localhost", 1000, &jids1);
    store(&table, hash2, "mallory@localhost", 1000, &jids2);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;

    try std.testing.expect(lookup(&table, hash1, "alice@localhost", 1000, &jid_buf, &out) == null);
    const count = lookup(&table, hash2, "mallory@localhost", 1000, &jid_buf, &out).?;
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expectEqualStrings("carol@localhost", out[0]);
}

test "SubscriptionCache: an equal hash from another owner is a miss" {
    // Goal: a full hash collision never serves one owner's list to another.
    // Method: store alice's list, then look up and invalidate under the
    // same hash value with mallory's JID.
    var cache: SubscriptionCache = .{};
    const hash = hashBareJid("alice@localhost");
    const jids: [1][]const u8 = .{"bob@localhost"};
    store(&cache.subscribers, hash, "alice@localhost", 1000, &jids);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;
    try std.testing.expect(lookup(&cache.subscribers, hash, "mallory@localhost", 1000, &jid_buf, &out) == null);
    try std.testing.expect(lookup(&cache.subscribers, hash, "alice@localhost", 1000, &jid_buf, &out) != null);

    // Another owner's invalidation in the same slot leaves the entry alone.
    const index = slotOf(hash);
    cache.subscribers[index].bare_jid_hash = hashBareJid("mallory@localhost");
    cache.invalidate("mallory@localhost");
    try std.testing.expect(cache.subscribers[index].occupied);
}

test "SubscriptionCache: an owner JID longer than the key is not cached" {
    var cache: SubscriptionCache = .{};
    const long_owner = "o" ** (KEY_LEN_MAX + 1);
    const jids: [1][]const u8 = .{"bob@localhost"};
    cache.storeSubscribers(long_owner, 1000, &jids);

    var jid_buf: [1024]u8 = undefined;
    var out: [16][]const u8 = undefined;
    try std.testing.expect(cache.lookupSubscribers(long_owner, 1000, &jid_buf, &out) == null);
}
