//! # RosterStore — generic roster storage
//!
//! Stores per-user roster items (contacts + subscription state) in a
//! StorageBackend. Uses prefix scanning for presence fan-out queries.
//!
//! ## Key format
//!
//! Namespace `rosters`: key = `owner\x00contact`
//!
//! ## Binary value format
//!
//! ```
//! | subscription (1) | ask (1) | name_len_be (2) | name (variable) |
//! | group_count (1) | [group_len_be (2) | group (variable)] * group_count |
//! ```
//!
//! Subscription: 0=none, 1=to, 2=from, 3=both, 4=remove
//! Ask: 0=none, 1=subscribe (pending outbound request)

const std = @import("std");
const backend_mod = @import("backend");
const store_keys = @import("store_keys");

const log = std.log.scoped(.roster_store);

// Iterator prefixes share the key budget: the backend cap and the key
// builder cap must never drift apart.
comptime {
    std.debug.assert(backend_mod.MAX_PREFIX_LEN == store_keys.MAX_KEY_LEN);
}

pub const NAMESPACE = backend_mod.registered("rosters");

/// Longest item name accepted at ingress. RFC 6121 2.3.3 leaves the limit
/// to the server; a longer name is answered <not-acceptable/>.
pub const name_len_max: usize = 1023;
/// Capacity of the serialized groups one roster item carries.
pub const groups_len_max: usize = 2048;
/// Stack buffer for one serialized entry.
const value_len_max: usize = 4096;

comptime {
    // An entry built from in-bounds parts always fits the value buffer.
    std.debug.assert(4 + name_len_max + 1 + groups_len_max <= value_len_max);
}

pub const Subscription = enum(u8) {
    none = 0,
    to = 1,
    from = 2,
    both = 3,
    remove = 4,

    pub fn fromString(s: []const u8) Subscription {
        if (std.mem.eql(u8, s, "to")) return .to;
        if (std.mem.eql(u8, s, "from")) return .from;
        if (std.mem.eql(u8, s, "both")) return .both;
        if (std.mem.eql(u8, s, "remove")) return .remove;
        return .none;
    }

    pub fn toString(self: Subscription) []const u8 {
        return switch (self) {
            .none => "none",
            .to => "to",
            .from => "from",
            .both => "both",
            .remove => "remove",
        };
    }
};

pub const RosterEntry = struct {
    subscription: Subscription = .none,
    ask: bool = false,
    name: []const u8 = "",
    /// Serialized groups: [len_be(2) | text] * N.
    groups: []const u8 = "",
    group_count: u8 = 0,

    /// Free the name and groups of an entry returned by getItem,
    /// getAllItems or deserializeEntry.
    pub fn deinit(self: RosterEntry, allocator: std.mem.Allocator) void {
        if (self.name.len > 0) allocator.free(self.name);
        if (self.groups.len > 0) allocator.free(self.groups);
    }
};

pub fn RosterStore(comptime Backend: type) type {
    comptime backend_mod.assertBackend(Backend);

    return struct {
        backend: *Backend,

        const Self = @This();

        pub fn init(b: *Backend) Self {
            return .{ .backend = b };
        }

        pub fn deinit(self: *Self) void {
            _ = self;
        }

        /// Get a roster item by owner + contact JID. The caller releases
        /// the entry with `RosterEntry.deinit`.
        pub fn getItem(self: *Self, allocator: std.mem.Allocator, owner: []const u8, contact: []const u8) !?RosterEntry {
            var key_buf: [512]u8 = undefined;
            const key = try store_keys.join2(&key_buf, owner, contact);

            const raw = try self.backend.get(allocator, NAMESPACE, key) orelse return null;
            defer allocator.free(raw);
            return try deserializeEntry(allocator, raw);
        }

        /// Create or replace a roster item without groups. Rewriting an
        /// existing item goes through setItemWithGroups so its groups survive.
        pub fn setItem(self: *Self, owner: []const u8, contact: []const u8, name: []const u8, subscription: Subscription, ask: bool) !void {
            return self.setItemWithGroups(owner, contact, name, subscription, ask, "", 0);
        }

        /// Create or replace a roster item with groups.
        /// groups_data is pre-serialized: [len_be(2) | text] * group_count.
        /// error.ValueTooLong when name plus groups exceed the stored
        /// value size.
        pub fn setItemWithGroups(self: *Self, owner: []const u8, contact: []const u8, name: []const u8, subscription: Subscription, ask: bool, groups_data: []const u8, group_count: u8) !void {
            var key_buf: [512]u8 = undefined;
            const key = try store_keys.join2(&key_buf, owner, contact);

            var val_buf: [value_len_max]u8 = undefined;
            const val = try serializeEntry(&val_buf, name, subscription, ask, groups_data, group_count);
            try self.backend.put(NAMESPACE, key, val);
        }

        /// Remove a roster item.
        pub fn removeItem(self: *Self, owner: []const u8, contact: []const u8) !void {
            var key_buf: [512]u8 = undefined;
            const key = try store_keys.join2(&key_buf, owner, contact);
            try self.backend.delete(NAMESPACE, key);
        }

        /// Check if subscriber has a subscription allowing them to see owner's presence.
        pub fn isSubscribedToPresence(self: *Self, allocator: std.mem.Allocator, owner: []const u8, subscriber: []const u8) !bool {
            const entry = try self.getItem(allocator, owner, subscriber) orelse return false;
            defer entry.deinit(allocator);
            return entry.subscription == .from or entry.subscription == .both;
        }

        /// Get JIDs subscribed to owner's presence (subscription = from or both).
        /// Caller owns the returned slice and its elements.
        pub fn getPresenceSubscribers(self: *Self, allocator: std.mem.Allocator, owner: []const u8) ![][]const u8 {
            return self.scanBySubscription(allocator, owner, .{ .from = true, .both = true });
        }

        /// Get JIDs the owner is subscribed to (subscription = to or both).
        /// Caller owns the returned slice and its elements.
        pub fn getPresenceSubscriptions(self: *Self, allocator: std.mem.Allocator, owner: []const u8) ![][]const u8 {
            return self.scanBySubscription(allocator, owner, .{ .to = true, .both = true });
        }

        /// Result of a fixed-buffer presence subscriber scan (T125).
        pub const FixedScanResult = struct {
            jids: [][]const u8,
            count: usize,
        };

        /// Get presence subscribers into caller-provided fixed buffers — zero heap allocation (T125).
        /// `jid_buf` stores JID byte data; `out` stores slices into `jid_buf`.
        /// Returns the number of JIDs written. Stops when either buffer is full.
        pub fn getPresenceSubscribersFixed(self: *Self, owner: []const u8, jid_buf: []u8, out: [][]const u8) !usize {
            return self.scanBySubscriptionFixed(owner, .{ .from = true, .both = true }, jid_buf, out);
        }

        /// Get presence subscriptions into caller-provided fixed buffers — zero heap allocation (T125).
        pub fn getPresenceSubscriptionsFixed(self: *Self, owner: []const u8, jid_buf: []u8, out: [][]const u8) !usize {
            return self.scanBySubscriptionFixed(owner, .{ .to = true, .both = true }, jid_buf, out);
        }

        /// A roster item with its contact JID for enumeration.
        pub const RosterItem = struct {
            contact_jid: []const u8,
            entry: RosterEntry,
        };

        /// Get all roster items for an owner.
        /// The caller releases the result with `freeAllItems`.
        pub fn getAllItems(self: *Self, allocator: std.mem.Allocator, owner: []const u8) ![]RosterItem {
            var prefix_buf: [512]u8 = undefined;
            const prefix = try store_keys.prefix(&prefix_buf, owner);

            var iter = try self.backend.iterator(NAMESPACE, prefix);
            defer iter.deinit();

            var list: std.ArrayList(RosterItem) = .empty;
            errdefer {
                for (list.items) |item| {
                    allocator.free(item.contact_jid);
                    item.entry.deinit(allocator);
                }
                list.deinit(allocator);
            }

            while (iter.next()) |kv| {
                const contact = kv.key[owner.len + 1 ..];
                const entry = deserializeEntry(allocator, kv.value) catch continue;

                list.append(allocator, .{
                    .contact_jid = allocator.dupe(u8, contact) catch {
                        entry.deinit(allocator);
                        continue;
                    },
                    .entry = entry,
                }) catch {
                    entry.deinit(allocator);
                    continue;
                };
            }

            return list.toOwnedSlice(allocator);
        }

        /// Free a slice returned by getAllItems.
        pub fn freeAllItems(allocator: std.mem.Allocator, items: []const RosterItem) void {
            for (items) |item| {
                allocator.free(item.contact_jid);
                item.entry.deinit(allocator);
            }
            allocator.free(items);
        }

        /// Count roster items for an owner.
        pub fn countForOwner(self: *Self, owner: []const u8) !usize {
            var prefix_buf: [512]u8 = undefined;
            const prefix = try store_keys.prefix(&prefix_buf, owner);

            var iter = try self.backend.iterator(NAMESPACE, prefix);
            defer iter.deinit();

            var count: usize = 0;
            while (iter.next()) |_| count += 1;
            return count;
        }

        // -- Internal --

        const SubFilter = struct {
            from: bool = false,
            to: bool = false,
            both: bool = false,
        };

        fn scanBySubscriptionFixed(self: *Self, owner: []const u8, filter: SubFilter, jid_buf: []u8, out: [][]const u8) !usize {
            var prefix_buf: [512]u8 = undefined;
            const prefix = try store_keys.prefix(&prefix_buf, owner);

            var iter = try self.backend.iterator(NAMESPACE, prefix);
            defer iter.deinit();

            var count: usize = 0;
            var buf_offset: usize = 0;

            while (iter.next()) |entry| {
                if (count >= out.len) break;
                const sub_byte = if (entry.value.len > 0) entry.value[0] else 0;
                // A row with an unknown subscription byte matches no filter.
                const sub = std.enums.fromInt(Subscription, sub_byte) orelse continue;

                const match = (filter.from and sub == .from) or
                    (filter.to and sub == .to) or
                    (filter.both and sub == .both);

                if (match) {
                    const contact = entry.key[owner.len + 1 ..];
                    if (buf_offset + contact.len > jid_buf.len) break;
                    @memcpy(jid_buf[buf_offset..][0..contact.len], contact);
                    out[count] = jid_buf[buf_offset..][0..contact.len];
                    buf_offset += contact.len;
                    count += 1;
                }
            }

            return count;
        }

        fn scanBySubscription(self: *Self, allocator: std.mem.Allocator, owner: []const u8, filter: SubFilter) ![][]const u8 {
            var prefix_buf: [512]u8 = undefined;
            const prefix = try store_keys.prefix(&prefix_buf, owner);

            var iter = try self.backend.iterator(NAMESPACE, prefix);
            defer iter.deinit();

            var list: std.ArrayList([]const u8) = .empty;
            errdefer {
                for (list.items) |item| allocator.free(item);
                list.deinit(allocator);
            }

            while (iter.next()) |entry| {
                const data = deserializeEntry(allocator, entry.value) catch continue;
                defer data.deinit(allocator);

                const match = (filter.from and data.subscription == .from) or
                    (filter.to and data.subscription == .to) or
                    (filter.both and data.subscription == .both);

                if (match) {
                    // Extract contact JID from composite key (after owner\x00)
                    const contact = entry.key[owner.len + 1 ..];
                    const owned = try allocator.dupe(u8, contact);
                    errdefer allocator.free(owned);
                    try list.append(allocator, owned);
                }
            }

            return try list.toOwnedSlice(allocator);
        }
    };
}

// ============================================================================
// Key/Value helpers
// ============================================================================

/// Encode one entry into `buf`. error.ValueTooLong when the name does not
/// fit its u16 length field or the entry does not fit `buf`.
fn serializeEntry(buf: []u8, name: []const u8, subscription: Subscription, ask: bool, groups_data: []const u8, group_count: u8) error{ValueTooLong}![]const u8 {
    const name_len = std.math.cast(u16, name.len) orelse return error.ValueTooLong;
    const len = 4 + name.len + 1 + groups_data.len;
    if (len > buf.len) return error.ValueTooLong;

    buf[0] = @intFromEnum(subscription);
    buf[1] = if (ask) 1 else 0;
    std.mem.writeInt(u16, buf[2..4], name_len, .big);
    @memcpy(buf[4 .. 4 + name.len], name);
    const pos = 4 + name.len;
    buf[pos] = group_count;
    @memcpy(buf[pos + 1 .. len], groups_data);
    return buf[0..len];
}

/// Decode one stored entry. The caller releases it with
/// `RosterEntry.deinit`.
pub fn deserializeEntry(allocator: std.mem.Allocator, data: []const u8) !RosterEntry {
    if (data.len < 4) return error.InvalidFormat;
    const sub_byte = data[0];
    const ask_byte = data[1];
    const name_len = std.mem.readInt(u16, data[2..4], .big);
    if (data.len < 4 + name_len) return error.InvalidFormat;

    const name_slice = data[4 .. 4 + name_len];
    const pos = 4 + name_len;

    // A value that ends after the name carries no groups.
    var group_count: u8 = 0;
    var groups_slice: []const u8 = "";
    if (data.len > pos) {
        group_count = data[pos];
        if (group_count > 0 and data.len > pos + 1) {
            groups_slice = data[pos + 1 ..];
        }
    }

    const name = if (name_len > 0) try allocator.dupe(u8, name_slice) else "";
    errdefer if (name.len > 0) allocator.free(name);
    const groups = if (groups_slice.len > 0) try allocator.dupe(u8, groups_slice) else "";

    return .{
        // An unknown subscription byte reads as no subscription.
        .subscription = std.enums.fromInt(Subscription, sub_byte) orelse .none,
        .ask = ask_byte != 0,
        .name = name,
        .groups = groups,
        .group_count = group_count,
    };
}

// ============================================================================
// Tests
// ============================================================================

const MemoryBackend = backend_mod.MemoryBackend;
const TestStore = RosterStore(MemoryBackend);

test "RosterStore: setItem and getItem" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "Bob", .both, false);

    const entry = try store.getItem(std.testing.allocator, "alice@localhost", "bob@localhost");
    try std.testing.expect(entry != null);
    const e = entry.?;
    defer if (e.name.len > 0) std.testing.allocator.free(e.name);
    try std.testing.expectEqual(Subscription.both, e.subscription);
    try std.testing.expectEqualStrings("Bob", e.name);
    try std.testing.expect(!e.ask);
}

test "RosterStore: getItem missing" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    const entry = try store.getItem(std.testing.allocator, "alice@localhost", "nobody@localhost");
    try std.testing.expect(entry == null);
}

test "RosterStore: update existing item" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "Bob", .none, true);
    try store.setItem("alice@localhost", "bob@localhost", "Bob", .to, false);

    const entry = (try store.getItem(std.testing.allocator, "alice@localhost", "bob@localhost")).?;
    defer if (entry.name.len > 0) std.testing.allocator.free(entry.name);
    try std.testing.expectEqual(Subscription.to, entry.subscription);
    try std.testing.expect(!entry.ask);
}

test "RosterStore: removeItem" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "Bob", .both, false);
    try store.removeItem("alice@localhost", "bob@localhost");

    const entry = try store.getItem(std.testing.allocator, "alice@localhost", "bob@localhost");
    try std.testing.expect(entry == null);
}

test "RosterStore: countForOwner" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "", .both, false);
    try store.setItem("alice@localhost", "carol@localhost", "", .to, false);
    try store.setItem("bob@localhost", "alice@localhost", "", .both, false);

    try std.testing.expectEqual(@as(usize, 2), try store.countForOwner("alice@localhost"));
    try std.testing.expectEqual(@as(usize, 1), try store.countForOwner("bob@localhost"));
    try std.testing.expectEqual(@as(usize, 0), try store.countForOwner("nobody@localhost"));
}

test "RosterStore: isSubscribedToPresence" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "", .both, false);
    try store.setItem("alice@localhost", "carol@localhost", "", .to, false);
    try store.setItem("alice@localhost", "dave@localhost", "", .from, false);

    try std.testing.expect(try store.isSubscribedToPresence(std.testing.allocator, "alice@localhost", "bob@localhost"));
    try std.testing.expect(!try store.isSubscribedToPresence(std.testing.allocator, "alice@localhost", "carol@localhost"));
    try std.testing.expect(try store.isSubscribedToPresence(std.testing.allocator, "alice@localhost", "dave@localhost"));
}

test "RosterStore: getPresenceSubscribers" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "", .both, false);
    try store.setItem("alice@localhost", "carol@localhost", "", .to, false);
    try store.setItem("alice@localhost", "dave@localhost", "", .from, false);

    const subs = try store.getPresenceSubscribers(std.testing.allocator, "alice@localhost");
    defer {
        for (subs) |s| std.testing.allocator.free(s);
        std.testing.allocator.free(subs);
    }
    // bob (both) + dave (from) = 2
    try std.testing.expectEqual(@as(usize, 2), subs.len);
}

test "RosterStore: getPresenceSubscriptions" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "", .both, false);
    try store.setItem("alice@localhost", "carol@localhost", "", .to, false);
    try store.setItem("alice@localhost", "dave@localhost", "", .from, false);

    const subs = try store.getPresenceSubscriptions(std.testing.allocator, "alice@localhost");
    defer {
        for (subs) |s| std.testing.allocator.free(s);
        std.testing.allocator.free(subs);
    }
    // bob (both) + carol (to) = 2
    try std.testing.expectEqual(@as(usize, 2), subs.len);
}

test "RosterStore: ask flag roundtrip" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.setItem("alice@localhost", "bob@localhost", "", .none, true);

    const entry = (try store.getItem(std.testing.allocator, "alice@localhost", "bob@localhost")).?;
    defer if (entry.name.len > 0) std.testing.allocator.free(entry.name);
    try std.testing.expect(entry.ask);
    try std.testing.expectEqual(Subscription.none, entry.subscription);
}

test "Subscription: fromString/toString roundtrip" {
    try std.testing.expectEqual(Subscription.none, Subscription.fromString("none"));
    try std.testing.expectEqual(Subscription.to, Subscription.fromString("to"));
    try std.testing.expectEqual(Subscription.from, Subscription.fromString("from"));
    try std.testing.expectEqual(Subscription.both, Subscription.fromString("both"));
    try std.testing.expectEqual(Subscription.remove, Subscription.fromString("remove"));
    try std.testing.expectEqualStrings("both", Subscription.both.toString());
}

test "S4: oversized keys fail with KeyTooLong instead of overflowing the buffer" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    const long_owner = "o" ** 300;
    const long_contact = "c" ** 300;

    // owner + separator + contact = 601 > 511: every key-building entry
    // point must reject, never abort.
    try std.testing.expectError(error.KeyTooLong, store.setItem(long_owner, long_contact, "X", .both, false));
    try std.testing.expectError(error.KeyTooLong, store.removeItem(long_owner, long_contact));
    try std.testing.expectError(error.KeyTooLong, store.getItem(std.testing.allocator, long_owner, long_contact));
    try std.testing.expectError(error.KeyTooLong, store.countForOwner("o" ** 600));

    // A key of exactly 511 bytes still fits.
    const ok_owner = "o" ** 255;
    const ok_contact = "c" ** 255;
    try store.setItem(ok_owner, ok_contact, "Fits", .both, false);
    try std.testing.expectEqual(@as(usize, 1), try store.countForOwner(ok_owner));
}

test "an entry too large for the stored value is ValueTooLong, never an overrun" {
    // Goal: an oversized name or groups blob is refused before any byte is
    // copied. Method: one byte past the value buffer, then the exact fit.
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    const over = "n" ** (value_len_max - 4);
    try std.testing.expectError(error.ValueTooLong, store.setItem("alice@localhost", "bob@localhost", over, .both, false));
    try std.testing.expectError(error.ValueTooLong, store.setItemWithGroups("alice@localhost", "bob@localhost", "Bob", .both, false, "g" ** value_len_max, 1));
    try std.testing.expect((try store.getItem(std.testing.allocator, "alice@localhost", "bob@localhost")) == null);

    const fits = "n" ** (value_len_max - 5);
    try store.setItem("alice@localhost", "bob@localhost", fits, .both, false);
    const entry = (try store.getItem(std.testing.allocator, "alice@localhost", "bob@localhost")).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings(fits, entry.name);
}

test "scans release an entry's groups and skip an unknown subscription byte" {
    // Goal: the allocating scan and the presence check free groups (the
    // testing allocator fails the test on a leak), and a stored byte outside
    // the Subscription range is not cast.
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    const groups = "\x00\x07Friends";
    try store.setItemWithGroups("alice@localhost", "bob@localhost", "Bob", .both, false, groups, 1);
    try db.put(NAMESPACE, "alice@localhost\x00corrupt@localhost", "\x09\x00\x00\x00");

    const subs = try store.getPresenceSubscribers(std.testing.allocator, "alice@localhost");
    defer {
        for (subs) |s| std.testing.allocator.free(s);
        std.testing.allocator.free(subs);
    }
    try std.testing.expectEqual(@as(usize, 1), subs.len);
    try std.testing.expect(try store.isSubscribedToPresence(std.testing.allocator, "alice@localhost", "bob@localhost"));

    var jid_buf: [128]u8 = undefined;
    var out: [4][]const u8 = undefined;
    const n = try store.getPresenceSubscribersFixed("alice@localhost", &jid_buf, &out);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqualStrings("bob@localhost", out[0]);

    const corrupt = (try store.getItem(std.testing.allocator, "alice@localhost", "corrupt@localhost")).?;
    defer corrupt.deinit(std.testing.allocator);
    try std.testing.expectEqual(Subscription.none, corrupt.subscription);
}
