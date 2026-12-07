//! # PepStore — Personal Eventing Protocol storage (XEP-0163)
//!
//! Stores per-user PEP node items in a StorageBackend. PEP is simplified
//! PubSub scoped to a user's bare JID, used for avatars, OMEMO, bookmarks, etc.
//!
//! ## Key format
//!
//! Namespace `pep`: key = `user_bare_jid\x00node_name\x00item_id`
//!
//! ## Value format
//!
//! Raw XML payload of the published item.
//!
//! ## Design notes
//!
//! PEP nodes are implicit — created on first publish. Each item within a node
//! is identified by an item_id. Most PEP nodes use a single item (max_items=1)
//! which is replaced on each publish. For V1, we don't enforce max_items — the
//! latest publish overwrites the item with the same ID.

const std = @import("std");
const backend_mod = @import("backend");
const store_keys = @import("store_keys");

const log = std.log.scoped(.pep_store);

pub const NAMESPACE = backend_mod.registered("pep");

pub fn PepStore(comptime Backend: type) type {
    comptime backend_mod.assertBackend(Backend);

    return struct {
        backend: *Backend,

        const Self = @This();

        pub fn init(b: *Backend) Self {
            return .{ .backend = b };
        }

        /// Publish (create or replace) an item in a PEP node.
        pub fn publish(self: *Self, user: []const u8, node: []const u8, item_id: []const u8, payload: []const u8) !void {
            var key_buf: [512]u8 = undefined;
            const key = try store_keys.join3(&key_buf, user, node, item_id);
            try self.backend.put(NAMESPACE, key, payload);
        }

        /// Get a single item from a PEP node by item ID.
        /// Caller owns the returned slice.
        pub fn getItem(self: *Self, allocator: std.mem.Allocator, user: []const u8, node: []const u8, item_id: []const u8) !?[]u8 {
            var key_buf: [512]u8 = undefined;
            const key = try store_keys.join3(&key_buf, user, node, item_id);
            return self.backend.get(allocator, NAMESPACE, key);
        }

        /// Get all items from a PEP node. Returns item IDs and their payloads.
        /// Caller owns the returned slice and must free with freeItems.
        pub fn getItems(self: *Self, allocator: std.mem.Allocator, user: []const u8, node: []const u8) ![]PepItem {
            var prefix_buf: [512]u8 = undefined;
            const prefix = try store_keys.prefix2(&prefix_buf, user, node);

            var iter = try self.backend.iterator(NAMESPACE, prefix);
            defer iter.deinit();

            var list: std.ArrayList(PepItem) = .empty;
            errdefer {
                for (list.items) |item| {
                    allocator.free(item.id);
                    allocator.free(item.payload);
                }
                list.deinit(allocator);
            }

            while (iter.next()) |kv| {
                // Extract item_id: after user\x00node\x00
                const after_prefix = kv.key[prefix.len..];
                try list.append(allocator, .{
                    .id = try allocator.dupe(u8, after_prefix),
                    .payload = try allocator.dupe(u8, kv.value),
                });
            }

            return list.toOwnedSlice(allocator);
        }

        /// A PEP item with its ID and payload.
        pub const PepItem = struct {
            id: []const u8,
            payload: []const u8,
        };

        /// Free items returned by getItems.
        pub fn freeItems(allocator: std.mem.Allocator, items: []const PepItem) void {
            for (items) |item| {
                allocator.free(item.id);
                allocator.free(item.payload);
            }
            allocator.free(items);
        }

        /// Delete a specific item from a PEP node.
        pub fn deleteItem(self: *Self, user: []const u8, node: []const u8, item_id: []const u8) !void {
            var key_buf: [512]u8 = undefined;
            const key = try store_keys.join3(&key_buf, user, node, item_id);
            try self.backend.delete(NAMESPACE, key);
        }

        /// Delete all items in a PEP node. Every item is attempted; the
        /// first failure is returned afterwards.
        pub fn deleteNode(self: *Self, allocator: std.mem.Allocator, user: []const u8, node: []const u8) !void {
            const items = try self.getItems(allocator, user, node);
            defer freeItems(allocator, items);

            var first_err: ?anyerror = null;
            for (items) |item| {
                var key_buf: [512]u8 = undefined;
                const key = try store_keys.join3(&key_buf, user, node, item.id);
                self.backend.delete(NAMESPACE, key) catch |err| {
                    if (first_err == null) first_err = err;
                };
            }
            if (first_err) |err| return err;
        }

        /// Remove all PEP data for a user (account deletion cascade). Every
        /// key is attempted; the first failure is returned afterwards.
        pub fn removeAll(self: *Self, allocator: std.mem.Allocator, user: []const u8) !void {
            var prefix_buf: [512]u8 = undefined;
            const prefix = try store_keys.prefix(&prefix_buf, user);

            var iter = try self.backend.iterator(NAMESPACE, prefix);
            defer iter.deinit();

            // Collect keys first (can't modify during iteration)
            var keys: std.ArrayList([]const u8) = .empty;
            defer {
                for (keys.items) |k| allocator.free(k);
                keys.deinit(allocator);
            }

            while (iter.next()) |kv| {
                const key = try allocator.dupe(u8, kv.key);
                errdefer allocator.free(key);
                try keys.append(allocator, key);
            }

            var first_err: ?anyerror = null;
            for (keys.items) |key| {
                self.backend.delete(NAMESPACE, key) catch |err| {
                    if (first_err == null) first_err = err;
                };
            }
            if (first_err) |err| return err;
        }
    };
}

// ============================================================================
// Tests
// ============================================================================

const MemoryBackend = backend_mod.MemoryBackend;
const TestStore = PepStore(MemoryBackend);

test "PepStore: publish and getItem" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.publish("alice@localhost", "urn:xmpp:avatar:metadata", "current", "<metadata/>");

    const item = try store.getItem(allocator, "alice@localhost", "urn:xmpp:avatar:metadata", "current");
    defer if (item) |v| allocator.free(v);
    try std.testing.expect(item != null);
    try std.testing.expectEqualStrings("<metadata/>", item.?);
}

test "PepStore: getItem missing" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    const item = try store.getItem(allocator, "alice@localhost", "nonexistent", "item1");
    try std.testing.expect(item == null);
}

test "PepStore: publish replaces existing" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.publish("alice@localhost", "urn:xmpp:avatar:data", "current", "<data>old</data>");
    try store.publish("alice@localhost", "urn:xmpp:avatar:data", "current", "<data>new</data>");

    const item = try store.getItem(allocator, "alice@localhost", "urn:xmpp:avatar:data", "current");
    defer if (item) |v| allocator.free(v);
    try std.testing.expectEqualStrings("<data>new</data>", item.?);
}

test "PepStore: getItems" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.publish("alice@localhost", "storage:bookmarks", "bm1", "<conference/>");
    try store.publish("alice@localhost", "storage:bookmarks", "bm2", "<conference2/>");
    // Different node — should not appear
    try store.publish("alice@localhost", "urn:xmpp:avatar:data", "current", "<data/>");

    const items = try store.getItems(allocator, "alice@localhost", "storage:bookmarks");
    defer TestStore.freeItems(allocator, items);

    try std.testing.expectEqual(@as(usize, 2), items.len);
}

test "PepStore: deleteItem" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.publish("alice@localhost", "urn:xmpp:avatar:data", "current", "<data/>");
    try store.deleteItem("alice@localhost", "urn:xmpp:avatar:data", "current");

    const item = try store.getItem(allocator, "alice@localhost", "urn:xmpp:avatar:data", "current");
    try std.testing.expect(item == null);
}

test "PepStore: deleteNode" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.publish("alice@localhost", "storage:bookmarks", "bm1", "<conf1/>");
    try store.publish("alice@localhost", "storage:bookmarks", "bm2", "<conf2/>");

    try store.deleteNode(allocator, "alice@localhost", "storage:bookmarks");

    const items = try store.getItems(allocator, "alice@localhost", "storage:bookmarks");
    defer TestStore.freeItems(allocator, items);
    try std.testing.expectEqual(@as(usize, 0), items.len);
}

test "PepStore: multiple users independent" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.publish("alice@localhost", "urn:xmpp:avatar:data", "current", "<alice-avatar/>");
    try store.publish("bob@localhost", "urn:xmpp:avatar:data", "current", "<bob-avatar/>");

    const alice_item = try store.getItem(allocator, "alice@localhost", "urn:xmpp:avatar:data", "current");
    defer if (alice_item) |v| allocator.free(v);
    try std.testing.expectEqualStrings("<alice-avatar/>", alice_item.?);

    const bob_item = try store.getItem(allocator, "bob@localhost", "urn:xmpp:avatar:data", "current");
    defer if (bob_item) |v| allocator.free(v);
    try std.testing.expectEqualStrings("<bob-avatar/>", bob_item.?);
}

test "PepStore: removeAll" {
    const allocator = std.testing.allocator;
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    try store.publish("alice@localhost", "urn:xmpp:avatar:data", "current", "<data/>");
    try store.publish("alice@localhost", "storage:bookmarks", "bm1", "<conf/>");

    try store.removeAll(allocator, "alice@localhost");

    const item1 = try store.getItem(allocator, "alice@localhost", "urn:xmpp:avatar:data", "current");
    try std.testing.expect(item1 == null);
    const item2 = try store.getItem(allocator, "alice@localhost", "storage:bookmarks", "bm1");
    try std.testing.expect(item2 == null);
}

test "S4: oversized PEP keys fail with KeyTooLong" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestStore.init(&db);

    const long_user = "u" ** 300;
    const long_node = "n" ** 300;
    try std.testing.expectError(error.KeyTooLong, store.publish(long_user, long_node, "id", "payload"));
    try std.testing.expectError(error.KeyTooLong, store.deleteItem(long_user, long_node, "id"));
    try std.testing.expectError(error.KeyTooLong, store.getItems(std.testing.allocator, long_user, long_node));
    try std.testing.expectError(error.KeyTooLong, store.removeAll(std.testing.allocator, "u" ** 600));

    try store.publish("u" ** 255, "n" ** 100, "i" ** 152, "payload");
    const items = try store.getItems(std.testing.allocator, "u" ** 255, "n" ** 100);
    defer TestStore.freeItems(std.testing.allocator, items);
    try std.testing.expectEqual(@as(usize, 1), items.len);
}
