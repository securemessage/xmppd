//! # Archive Store (XEP-0313 MAM)
//!
//! Stores and retrieves message archives for XEP-0313 (MAM).
//! Provides paginated read with RSM (Result Set Management) cursors and
//! filtering by conversation partner. No retention job exists yet.
//!
//! ## Key Schema (per design doc §7)
//!
//! - `messages` namespace: `bare_jid\x00timestamp_be(8)\x00stanza_id` → stanza XML
//! - `by_contact` v2: `bare_jid\x00with_jid\x00timestamp_be(8)\x00stanza_id` → stanza_id
//!
//! Timestamps are big-endian u64 for lexicographic = chronological ordering.
//! The v2 by_contact key appends the stanza id so two messages from one
//! contact in the same second get distinct index rows (S32). Within
//! a second the index orders by stanza id, the same order the `messages`
//! namespace uses. v1 rows (`bare_jid\x00with_jid\x00timestamp_be(8)`) still
//! answer `with` queries: the timestamp sits at the same offset and the
//! stanza id lives in the value, so daemons read both formats; the
//! `xmppctl migrate-archive` command rekeys survivors and rebuilds the
//! index rows the v1 overwrite destroyed.

const std = @import("std");
const backend = @import("backend");
/// LMDB key size limit (MDB_MAXKEYSIZE); mirrors store/keys.zig. Key
/// strings here carry an 8-byte timestamp, so they cannot reuse join2.
const MAX_KEY_LEN = 511;

pub const NS_MESSAGES = backend.registered("messages");
pub const NS_BY_CONTACT = backend.registered("by_contact");

/// A stored archive message with metadata.
pub const ArchivedMessage = struct {
    stanza_id: []const u8,
    timestamp: u64,
    stanza_xml: []const u8,
};

/// Query parameters for MAM retrieval (XEP-0313 + RSM).
pub const QueryOptions = struct {
    /// Filter by conversation partner (with attribute).
    with: ?[]const u8 = null,

    /// Start timestamp (inclusive). Messages on or after this time.
    start: ?u64 = null,

    /// End timestamp (inclusive). Messages on or before this time.
    end: ?u64 = null,

    /// RSM: retrieve items after this stanza_id.
    after_id: ?[]const u8 = null,

    /// RSM: retrieve items before this stanza_id.
    before_id: ?[]const u8 = null,

    /// Maximum number of results to return.
    max: u32 = 50,

    /// Direction: false = forward (oldest first), true = backward (newest first).
    /// When before_id is set without after_id, defaults to backward.
    backward: bool = false,
};

/// Result of a paginated MAM query.
pub const QueryResult = struct {
    messages: []ArchivedMessage,
    /// True if there are more results beyond this page.
    complete: bool,
};

/// Generic archive store parameterized on a StorageBackend.
pub fn ArchiveStore(comptime Backend: type) type {
    comptime {
        backend.assertBackend(Backend);
    }

    return struct {
        const Self = @This();
        db: *Backend,
        allocator: std.mem.Allocator,

        pub fn init(db: *Backend, allocator: std.mem.Allocator) Self {
            return .{ .db = db, .allocator = allocator };
        }

        /// Store a message in the archive.
        pub fn store(
            self: *Self,
            owner: []const u8,
            with: []const u8,
            stanza_id: []const u8,
            timestamp: u64,
            stanza_xml: []const u8,
        ) !void {
            // Build primary key: owner\x00timestamp_be(8)\x00stanza_id
            const primary_key = try self.buildPrimaryKey(owner, timestamp, stanza_id);
            defer self.allocator.free(primary_key);

            // Build contact index key: owner\x00with\x00timestamp_be(8)\x00stanza_id
            const contact_key = try self.buildContactKey(owner, with, timestamp, stanza_id);
            defer self.allocator.free(contact_key);

            // Atomic write: message + contact index. A failed put (MAP_FULL)
            // must end the write txn: leaking it pins the writer lock (S9).
            // The errdefer covers the puts only; a failed commit has already
            // ended the batch.
            var batch = try self.db.writeBatch();
            {
                errdefer batch.abort();
                try batch.put(NS_MESSAGES, primary_key, stanza_xml);
                try batch.put(NS_BY_CONTACT, contact_key, stanza_id);
            }
            try batch.commit();
        }

        /// Store several messages in one backend write batch: one commit
        /// per call, aborted as a whole on error. Items must carry
        /// owner/with/stanza_id/timestamp/stanza_xml fields.
        pub fn storeAll(self: *Self, items: anytype) !void {
            if (items.len == 0) return;
            var batch = try self.db.writeBatch();
            {
                // The abort covers the put loop only: commit destroys the
                // batch on success and on failure (rocksdb_writebatch_destroy
                // runs before the error return; mdb_txn_commit frees the
                // txn), so aborting after a failed commit double-frees.
                errdefer batch.abort();
                for (items) |it| {
                    const primary_key = try self.buildPrimaryKey(it.owner, it.timestamp, it.stanza_id);
                    defer self.allocator.free(primary_key);
                    const contact_key = try self.buildContactKey(it.owner, it.with, it.timestamp, it.stanza_id);
                    defer self.allocator.free(contact_key);
                    try batch.put(NS_MESSAGES, primary_key, it.stanza_xml);
                    try batch.put(NS_BY_CONTACT, contact_key, it.stanza_id);
                }
            }
            try batch.commit();
        }

        /// Query the archive with RSM pagination.
        pub fn query(
            self: *Self,
            owner: []const u8,
            opts: QueryOptions,
        ) !QueryResult {
            // If filtering by contact, use the by_contact index
            if (opts.with) |with| {
                return self.queryByContact(owner, with, opts);
            }

            // Full archive scan for this owner
            return self.queryAll(owner, opts);
        }

        /// Retrieve a single message by stanza_id (for offline delivery).
        pub fn getMessage(
            self: *Self,
            owner: []const u8,
            timestamp: u64,
            stanza_id: []const u8,
        ) !?[]u8 {
            const key = try self.buildPrimaryKey(owner, timestamp, stanza_id);
            defer self.allocator.free(key);
            return self.db.get(self.allocator, NS_MESSAGES, key);
        }

        /// Delete an owner's messages older than the given timestamp. Removes
        /// `messages` rows only: the matching `by_contact` index rows stay.
        /// No daemon calls this; retention and account purge are not wired.
        pub fn deleteOlderThan(
            self: *Self,
            owner: []const u8,
            before_timestamp: u64,
        ) !u32 {
            // Scan messages for this owner, delete those before the cutoff
            const prefix = try self.buildOwnerPrefix(owner);
            defer self.allocator.free(prefix);

            var iter = try self.db.iterator(NS_MESSAGES, prefix);
            defer iter.deinit();

            var keys_to_delete: std.ArrayList([]u8) = .empty;
            defer {
                for (keys_to_delete.items) |k| self.allocator.free(k);
                keys_to_delete.deinit(self.allocator);
            }

            while (iter.next()) |entry| {
                const ts = self.extractTimestamp(entry.key, owner.len + 1) orelse continue;
                if (ts < before_timestamp) {
                    const k = try self.allocator.dupe(u8, entry.key);
                    try keys_to_delete.append(self.allocator, k);
                }
            }

            if (keys_to_delete.items.len == 0) return 0;

            var batch = try self.db.writeBatch();
            {
                // A failed delete must not leak the writer lock (S9); the
                // errdefer covers the deletes only, never the commit.
                errdefer batch.abort();
                for (keys_to_delete.items) |k| {
                    try batch.delete(NS_MESSAGES, k);
                }
            }
            try batch.commit();

            return @intCast(keys_to_delete.items.len);
        }

        // -- Internal query helpers --

        fn queryAll(self: *Self, owner: []const u8, opts: QueryOptions) !QueryResult {
            const prefix = try self.buildOwnerPrefix(owner);
            defer self.allocator.free(prefix);

            var iter = try self.db.iterator(NS_MESSAGES, prefix);
            defer iter.deinit();

            return self.collectResults(&iter, owner, opts);
        }

        fn queryByContact(self: *Self, owner: []const u8, with: []const u8, opts: QueryOptions) !QueryResult {
            // Scan the by_contact index: owner\x00with\x00
            const prefix = try self.buildContactPrefix(owner, with);
            defer self.allocator.free(prefix);

            const Hit = struct { ts: u64, stanza_id: []u8 };
            var hits: std.ArrayList(Hit) = .empty;
            defer {
                for (hits.items) |hit| self.allocator.free(hit.stanza_id);
                hits.deinit(self.allocator);
            }
            var complete = true;

            // Collect stanza ids under the cursor, then fetch rows after
            // the iterator closes: a get inside an open iterator is a
            // nested read txn on the same thread, which LMDB refuses with
            // MDB_BAD_RSLOT.
            {
                var iter = try self.db.iterator(NS_BY_CONTACT, prefix);
                defer iter.deinit();

                var skipping = opts.after_id != null;
                while (iter.next()) |entry| {
                    const ts = self.extractTimestamp(entry.key, owner.len + 1 + with.len + 1) orelse continue;

                    // Time range filter
                    if (opts.start) |start| {
                        if (ts < start) continue;
                    }
                    if (opts.end) |end| {
                        if (ts > end) continue;
                    }

                    const stanza_id = entry.value;

                    // RSM after_id: skip until we pass the target
                    if (skipping) {
                        if (opts.after_id) |after| {
                            if (std.mem.eql(u8, stanza_id, after)) {
                                skipping = false;
                            }
                        }
                        continue;
                    }

                    // RSM before_id: stop when we hit it
                    if (opts.before_id) |before| {
                        if (std.mem.eql(u8, stanza_id, before)) break;
                    }

                    if (hits.items.len >= opts.max) {
                        complete = false;
                        break;
                    }

                    try hits.append(self.allocator, .{
                        .ts = ts,
                        .stanza_id = try self.allocator.dupe(u8, stanza_id),
                    });
                }
            }

            // Fetch the actual stanzas
            var messages: std.ArrayList(ArchivedMessage) = .empty;
            for (hits.items) |hit| {
                const primary_key = try self.buildPrimaryKey(owner, hit.ts, hit.stanza_id);
                defer self.allocator.free(primary_key);
                const xml = try self.db.get(self.allocator, NS_MESSAGES, primary_key);

                try messages.append(self.allocator, .{
                    .stanza_id = try self.allocator.dupe(u8, hit.stanza_id),
                    .timestamp = hit.ts,
                    .stanza_xml = xml orelse "",
                });
            }

            return .{ .messages = try messages.toOwnedSlice(self.allocator), .complete = complete };
        }

        fn collectResults(self: *Self, iter: *Backend.Iterator, owner: []const u8, opts: QueryOptions) !QueryResult {
            var messages: std.ArrayList(ArchivedMessage) = .empty;
            var skipping = opts.after_id != null;
            var count: u32 = 0;
            var complete = true;

            while (iter.next()) |entry| {
                const ts = self.extractTimestamp(entry.key, owner.len + 1) orelse continue;

                // Time range filter
                if (opts.start) |start| {
                    if (ts < start) continue;
                }
                if (opts.end) |end| {
                    if (ts > end) continue;
                }

                // Extract stanza_id from key: after owner\x00timestamp(8)\x00
                const id_offset = owner.len + 1 + 8 + 1;
                if (entry.key.len <= id_offset) continue;
                const stanza_id = entry.key[id_offset..];

                // RSM after_id: skip until we pass the target
                if (skipping) {
                    if (opts.after_id) |after| {
                        if (std.mem.eql(u8, stanza_id, after)) {
                            skipping = false;
                        }
                    }
                    continue;
                }

                // RSM before_id: stop when we hit it
                if (opts.before_id) |before| {
                    if (std.mem.eql(u8, stanza_id, before)) {
                        break;
                    }
                }

                // For forward queries, enforce max during collection
                if (!opts.backward and count >= opts.max) {
                    complete = false;
                    break;
                }

                try messages.append(self.allocator, .{
                    .stanza_id = try self.allocator.dupe(u8, stanza_id),
                    .timestamp = ts,
                    .stanza_xml = try self.allocator.dupe(u8, entry.value),
                });
                count += 1;
            }

            // For backward queries: keep only the last `max` items, reverse to newest-first
            if (opts.backward and messages.items.len > opts.max) {
                const excess = messages.items.len - opts.max;
                for (messages.items[0..excess]) |msg| {
                    self.allocator.free(@constCast(msg.stanza_id));
                    if (msg.stanza_xml.len > 0) self.allocator.free(@constCast(msg.stanza_xml));
                }
                std.mem.copyForwards(ArchivedMessage, messages.items[0..opts.max], messages.items[excess..]);
                messages.items.len = opts.max;
                complete = false;
            }
            if (opts.backward and messages.items.len > 1) {
                std.mem.reverse(ArchivedMessage, messages.items[0..messages.items.len]);
            }

            return .{ .messages = try messages.toOwnedSlice(self.allocator), .complete = complete };
        }

        // -- Key builders --

        fn buildPrimaryKey(self: *Self, owner: []const u8, timestamp: u64, stanza_id: []const u8) ![]u8 {
            // owner\x00timestamp_be(8)\x00stanza_id
            const len = owner.len + 1 + 8 + 1 + stanza_id.len;
            if (len > MAX_KEY_LEN) return error.KeyTooLong;
            const key = try self.allocator.alloc(u8, len);
            var pos: usize = 0;
            @memcpy(key[pos..][0..owner.len], owner);
            pos += owner.len;
            key[pos] = 0;
            pos += 1;
            std.mem.writeInt(u64, key[pos..][0..8], timestamp, .big);
            pos += 8;
            key[pos] = 0;
            pos += 1;
            @memcpy(key[pos..][0..stanza_id.len], stanza_id);
            return key;
        }

        fn buildContactKey(self: *Self, owner: []const u8, with: []const u8, timestamp: u64, stanza_id: []const u8) ![]u8 {
            // owner\x00with\x00timestamp_be(8)\x00stanza_id
            const len = owner.len + 1 + with.len + 1 + 8 + 1 + stanza_id.len;
            if (len > MAX_KEY_LEN) return error.KeyTooLong;
            const key = try self.allocator.alloc(u8, len);
            var pos: usize = 0;
            @memcpy(key[pos..][0..owner.len], owner);
            pos += owner.len;
            key[pos] = 0;
            pos += 1;
            @memcpy(key[pos..][0..with.len], with);
            pos += with.len;
            key[pos] = 0;
            pos += 1;
            std.mem.writeInt(u64, key[pos..][0..8], timestamp, .big);
            pos += 8;
            key[pos] = 0;
            pos += 1;
            @memcpy(key[pos..][0..stanza_id.len], stanza_id);
            return key;
        }

        fn buildOwnerPrefix(self: *Self, owner: []const u8) ![]u8 {
            // owner\x00
            if (owner.len + 1 > MAX_KEY_LEN) return error.KeyTooLong;
            const key = try self.allocator.alloc(u8, owner.len + 1);
            @memcpy(key[0..owner.len], owner);
            key[owner.len] = 0;
            return key;
        }

        fn buildContactPrefix(self: *Self, owner: []const u8, with: []const u8) ![]u8 {
            // owner\x00with\x00
            const len = owner.len + 1 + with.len + 1;
            if (len > MAX_KEY_LEN) return error.KeyTooLong;
            const key = try self.allocator.alloc(u8, len);
            var pos: usize = 0;
            @memcpy(key[pos..][0..owner.len], owner);
            pos += owner.len;
            key[pos] = 0;
            pos += 1;
            @memcpy(key[pos..][0..with.len], with);
            pos += with.len;
            key[pos] = 0;
            return key;
        }

        fn extractTimestamp(_: *Self, key: []const u8, offset: usize) ?u64 {
            if (key.len < offset + 8) return null;
            return std.mem.readInt(u64, key[offset..][0..8], .big);
        }
    };
}

// ============================================================================
// Tests
// ============================================================================

const MemoryBackend = backend.MemoryBackend;
const FailBatchBackend = backend.FailBatchBackend;

test "ArchiveStore: a failed batch put aborts the write txn" {
    const allocator = std.testing.allocator;
    var db = try FailBatchBackend.open("", .{});
    var store = ArchiveStore(FailBatchBackend).init(&db, allocator);

    // The map-full failure must propagate AND the errdefer must end the
    // batch: a leaked write txn pins the backend's writer lock.
    try std.testing.expectError(error.MapFull, store.store("alice@us.example", "bob@them.example", "msg-1", 1000, "<message/>"));
    try std.testing.expectEqual(@as(usize, 1), db.aborted);
    try std.testing.expectEqual(@as(usize, 0), db.committed);
}

test "ArchiveStore: a failed retention batch aborts the write txn" {
    const allocator = std.testing.allocator;

    // One archived entry older than the cutoff: owner\x00ts_be(8)\x00id.
    const owner = "alice@us.example";
    var key_buf: [64]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&key_buf);
    const w = fbs.writer();
    try w.writeAll(owner);
    try w.writeByte(0);
    var ts: [8]u8 = undefined;
    std.mem.writeInt(u64, &ts, 1000, .big);
    try w.writeAll(&ts);
    try w.writeByte(0);
    try w.writeAll("msg-1");
    const entry = backend.Entry{ .key = key_buf[0..fbs.pos], .value = "<message/>" };

    var db = try FailBatchBackend.open("", .{});
    db.iter_entries = &.{entry};
    var store = ArchiveStore(FailBatchBackend).init(&db, allocator);

    try std.testing.expectError(error.MapFull, store.deleteOlderThan(owner, 2000));
    try std.testing.expectEqual(@as(usize, 1), db.aborted);
    try std.testing.expectEqual(@as(usize, 0), db.committed);
}

test "ArchiveStore: a failed batch commit is not aborted again" {
    const allocator = std.testing.allocator;
    var db = try FailBatchBackend.open("", .{});
    db.fail_ops = false;
    db.fail_commit = true;
    var store = ArchiveStore(FailBatchBackend).init(&db, allocator);

    // mdb_txn_commit aborts its txn on failure: the batch is already ended
    // and abort() must not run after it (it would free env->me_txn0).
    try std.testing.expectError(error.MapFull, store.store("alice@us.example", "bob@them.example", "msg-1", 1000, "<message/>"));
    try std.testing.expectEqual(@as(usize, 1), db.commit_attempts);
    try std.testing.expectEqual(@as(usize, 0), db.committed);
    try std.testing.expectEqual(@as(usize, 0), db.aborted);
    try std.testing.expectEqual(@as(usize, 0), db.abort_after_commit);
}

test "ArchiveStore: a failed retention batch commit is not aborted again" {
    const allocator = std.testing.allocator;

    // One archived entry older than the cutoff: owner\x00ts_be(8)\x00id.
    const owner = "alice@us.example";
    var key_buf: [64]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&key_buf);
    const w = fbs.writer();
    try w.writeAll(owner);
    try w.writeByte(0);
    var ts: [8]u8 = undefined;
    std.mem.writeInt(u64, &ts, 1000, .big);
    try w.writeAll(&ts);
    try w.writeByte(0);
    try w.writeAll("msg-1");
    const entry = backend.Entry{ .key = key_buf[0..fbs.pos], .value = "<message/>" };

    var db = try FailBatchBackend.open("", .{});
    db.fail_ops = false;
    db.fail_commit = true;
    db.iter_entries = &.{entry};
    var store = ArchiveStore(FailBatchBackend).init(&db, allocator);

    try std.testing.expectError(error.MapFull, store.deleteOlderThan(owner, 2000));
    try std.testing.expectEqual(@as(usize, 1), db.commit_attempts);
    try std.testing.expectEqual(@as(usize, 0), db.committed);
    try std.testing.expectEqual(@as(usize, 0), db.aborted);
    try std.testing.expectEqual(@as(usize, 0), db.abort_after_commit);
}

fn freeQueryResult(allocator: std.mem.Allocator, result: *QueryResult) void {
    for (result.messages) |msg| {
        allocator.free(msg.stanza_id);
        if (msg.stanza_xml.len > 0) allocator.free(@constCast(msg.stanza_xml));
    }
    allocator.free(result.messages);
}

test "ArchiveStore: store and retrieve" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "msg-001", 1000, "<message>hello</message>");
    try store.store("alice@example.com", "bob@example.com", "msg-002", 2000, "<message>world</message>");

    var result = try store.query("alice@example.com", .{});
    defer freeQueryResult(std.testing.allocator, &result);

    try std.testing.expectEqual(@as(usize, 2), result.messages.len);
    try std.testing.expect(result.complete);
}

test "ArchiveStore: getMessage" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "msg-001", 1000, "<message>hello</message>");

    const xml = try store.getMessage("alice@example.com", 1000, "msg-001");
    defer if (xml) |x| std.testing.allocator.free(x);
    try std.testing.expectEqualStrings("<message>hello</message>", xml.?);

    const missing = try store.getMessage("alice@example.com", 9999, "nonexistent");
    try std.testing.expect(missing == null);
}

test "ArchiveStore: query with max limit" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "msg-001", 1000, "<m>1</m>");
    try store.store("alice@example.com", "bob@example.com", "msg-002", 2000, "<m>2</m>");
    try store.store("alice@example.com", "bob@example.com", "msg-003", 3000, "<m>3</m>");

    var result = try store.query("alice@example.com", .{ .max = 2 });
    defer freeQueryResult(std.testing.allocator, &result);

    try std.testing.expectEqual(@as(usize, 2), result.messages.len);
    try std.testing.expect(!result.complete);
}

test "ArchiveStore: query with time range" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "msg-001", 1000, "<m>1</m>");
    try store.store("alice@example.com", "bob@example.com", "msg-002", 2000, "<m>2</m>");
    try store.store("alice@example.com", "bob@example.com", "msg-003", 3000, "<m>3</m>");

    var result = try store.query("alice@example.com", .{ .start = 1500, .end = 2500 });
    defer freeQueryResult(std.testing.allocator, &result);

    try std.testing.expectEqual(@as(usize, 1), result.messages.len);
    try std.testing.expectEqual(@as(u64, 2000), result.messages[0].timestamp);
}

test "ArchiveStore: query by contact" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "msg-001", 1000, "<m>bob1</m>");
    try store.store("alice@example.com", "carol@example.com", "msg-002", 2000, "<m>carol1</m>");
    try store.store("alice@example.com", "bob@example.com", "msg-003", 3000, "<m>bob2</m>");

    var result = try store.query("alice@example.com", .{ .with = "bob@example.com" });
    defer freeQueryResult(std.testing.allocator, &result);

    try std.testing.expectEqual(@as(usize, 2), result.messages.len);
}

test "ArchiveStore: deleteOlderThan" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "msg-001", 1000, "<m>1</m>");
    try store.store("alice@example.com", "bob@example.com", "msg-002", 2000, "<m>2</m>");
    try store.store("alice@example.com", "bob@example.com", "msg-003", 3000, "<m>3</m>");

    const deleted = try store.deleteOlderThan("alice@example.com", 2500);
    try std.testing.expectEqual(@as(u32, 2), deleted);

    // Only msg-003 should remain
    const msg = try store.getMessage("alice@example.com", 3000, "msg-003");
    defer if (msg) |m| std.testing.allocator.free(m);
    try std.testing.expect(msg != null);

    const gone = try store.getMessage("alice@example.com", 1000, "msg-001");
    try std.testing.expect(gone == null);
}

test "ArchiveStore: separate owners" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "msg-001", 1000, "<m>alice</m>");
    try store.store("bob@example.com", "alice@example.com", "msg-002", 1000, "<m>bob</m>");

    var result_alice = try store.query("alice@example.com", .{});
    defer freeQueryResult(std.testing.allocator, &result_alice);
    try std.testing.expectEqual(@as(usize, 1), result_alice.messages.len);

    var result_bob = try store.query("bob@example.com", .{});
    defer freeQueryResult(std.testing.allocator, &result_bob);
    try std.testing.expectEqual(@as(usize, 1), result_bob.messages.len);
}

test "ArchiveStore: S4 over-long owner is rejected with KeyTooLong" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    var long_owner: [600]u8 = undefined;
    @memset(&long_owner, 'a');
    try std.testing.expectError(error.KeyTooLong, store.store(&long_owner, "bob@localhost", "s1", 1, "<message/>"));
}

test "ArchiveStore: S32 same-second messages from one contact both return, in order" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    // One second granularity on the v1 contact key made the second put
    // overwrite the first; the v2 key carries the stanza id.
    try store.store("alice@example.com", "bob@example.com", "m-001", 1000, "<m>first</m>");
    try store.store("alice@example.com", "bob@example.com", "m-002", 1000, "<m>second</m>");

    var result = try store.query("alice@example.com", .{ .with = "bob@example.com" });
    defer freeQueryResult(std.testing.allocator, &result);

    try std.testing.expectEqual(@as(usize, 2), result.messages.len);
    try std.testing.expectEqualStrings("m-001", result.messages[0].stanza_id);
    try std.testing.expectEqualStrings("m-002", result.messages[1].stanza_id);
}

test "ArchiveStore: S32 a v1 contact row still answers a with query" {
    var db = try MemoryBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(MemoryBackend).init(&db, std.testing.allocator);

    try store.store("alice@example.com", "bob@example.com", "m-002", 1000, "<m>new</m>");

    // Seed a pre-migration row by hand: owner\x00with\x00ts_be(8) -> stanza_id.
    const owner = "alice@example.com";
    const with = "bob@example.com";
    var v1_key: [128]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&v1_key);
    const w = fbs.writer();
    try w.writeAll(owner);
    try w.writeByte(0);
    try w.writeAll(with);
    try w.writeByte(0);
    var ts: [8]u8 = undefined;
    std.mem.writeInt(u64, &ts, 999, .big);
    try w.writeAll(&ts);
    try db.put(NS_BY_CONTACT, fbs.getWritten(), "m-001");
    // Its primary row survives independently of the index entry.
    const primary = try store.buildPrimaryKey(owner, 999, "m-001");
    defer std.testing.allocator.free(primary);
    try db.put(NS_MESSAGES, primary, "<m>old</m>");

    var result = try store.query(owner, .{ .with = with });
    defer freeQueryResult(std.testing.allocator, &result);

    try std.testing.expectEqual(@as(usize, 2), result.messages.len);
    try std.testing.expectEqualStrings("m-001", result.messages[0].stanza_id);
    try std.testing.expectEqualStrings("<m>old</m>", result.messages[0].stanza_xml);
    try std.testing.expectEqualStrings("m-002", result.messages[1].stanza_id);
}

/// Test backend whose write batch always fails inside commit. Counts
/// abort calls so the test can prove a failed commit is never followed
/// by abort: the real backends destroy the batch inside commit, so a
/// second destroy would be a double free.
const FailCommitBackend = struct {
    const Self = @This();

    abort_calls: usize = 0,
    compound_mutex: std.Thread.Mutex = .{},

    pub fn open(_: []const u8, _: backend.OpenOptions) !Self {
        return .{};
    }

    pub fn close(_: *Self) void {}

    pub fn get(_: *Self, _: std.mem.Allocator, _: []const u8, _: []const u8) !?[]u8 {
        return null;
    }

    pub fn put(_: *Self, _: []const u8, _: []const u8, _: []const u8) !void {}

    pub fn delete(_: *Self, _: []const u8, _: []const u8) !void {}

    pub const Iterator = struct {
        pub fn next(_: *Iterator) ?backend.Entry {
            return null;
        }

        /// A fixed empty scan cannot be truncated.
        pub fn check(_: *Iterator) !void {}

        pub fn deinit(_: *Iterator) void {}
    };

    pub fn iterator(_: *Self, _: []const u8, _: []const u8) !Iterator {
        return .{};
    }

    pub const WriteBatch = struct {
        backend: *Self,

        pub fn put(_: *WriteBatch, _: []const u8, _: []const u8, _: []const u8) !void {}

        pub fn putIfAbsent(_: *WriteBatch, _: []const u8, _: []const u8, _: []const u8) !void {}

        pub fn get(_: *WriteBatch, _: std.mem.Allocator, _: []const u8, _: []const u8) !?[]u8 {
            return null;
        }

        pub fn delete(_: *WriteBatch, _: []const u8, _: []const u8) !void {}

        pub fn commit(_: *WriteBatch) !void {
            return error.CommitFailed;
        }

        pub fn abort(self: *WriteBatch) void {
            self.backend.abort_calls += 1;
        }
    };

    pub fn writeBatch(self: *Self) !WriteBatch {
        return .{ .backend = self };
    }
};

test "ArchiveStore: storeAll never aborts after a failed commit" {
    var db = try FailCommitBackend.open("", .{});
    defer db.close();

    var store = ArchiveStore(FailCommitBackend).init(&db, std.testing.allocator);
    const jobs = [_]struct {
        owner: []const u8,
        with: []const u8,
        stanza_id: []const u8,
        timestamp: u64,
        stanza_xml: []const u8,
    }{
        .{ .owner = "a@x.test", .with = "b@x.test", .stanza_id = "m-1", .timestamp = 1, .stanza_xml = "<m/>" },
    };

    try std.testing.expectError(error.CommitFailed, store.storeAll(&jobs));
    try std.testing.expectEqual(@as(usize, 0), db.abort_calls);
}
