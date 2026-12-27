//! # GenericOfflineStore against the real key-value backends
//!
//! The in-store tests run on `MemoryBackend`, whose iterator matches the
//! untruncated prefix. LMDB and RocksDB both clip the iterator scan prefix to
//! 256 bytes, so a recipient longer than that also sees the rows of every
//! recipient sharing its first 256 bytes. This root file drives the same store
//! over both real backends so that behavior is covered, and gives each run its
//! own temp directory so two suites never collide on a fixed path.

const std = @import("std");
const offline_store_mod = @import("generic_offline_store");

const lmdb_backend = @import("lmdb_backend");
const rocksdb_backend = @import("rocksdb_backend");

/// Two recipients with the same first 256 bytes and a different tail. The
/// shared head is longer than the iterator's prefix buffer, so a scan for one
/// of them also visits the other's rows.
const long_a = ("a" ** 290) ++ "first";
const long_b = ("a" ** 290) ++ "other";

comptime {
    std.debug.assert(long_a.len == long_b.len);
    std.debug.assert(std.mem.eql(u8, long_a[0..256], long_b[0..256]));
    std.debug.assert(!std.mem.eql(u8, long_a, long_b));
}

fn runLongRecipientCase(comptime Backend: type) !void {
    const Store = offline_store_mod.GenericOfflineStore(Backend);
    const alloc = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("offline");
    const path = try tmp.dir.realpathAlloc(alloc, "offline");
    defer alloc.free(path);

    var db = try Backend.open(path, .{});
    defer db.close();
    var store = Store.init(&db, alloc);

    try std.testing.expect(try store.storePointer(long_a, "sender@test.dev/r", "a-1", 1000));
    try std.testing.expect(try store.storePointer(long_b, "sender@test.dev/r", "b-1", 1001));
    try std.testing.expect(try store.storePointer(long_b, "sender@test.dev/r", "b-2", 1002));

    // Counts are per recipient, not per shared prefix.
    try std.testing.expectEqual(@as(usize, 1), try store.countMessages(long_a));
    try std.testing.expectEqual(@as(usize, 2), try store.countMessages(long_b));

    // A drain of one recipient only sees its own rows.
    const pointers_a = try store.getPointers(long_a);
    defer store.freePointers(pointers_a);
    try std.testing.expectEqual(@as(usize, 1), pointers_a.len);
    try std.testing.expectEqualStrings(long_a, pointers_a[0].recipient);
    try std.testing.expectEqualStrings("a-1", pointers_a[0].stanza_id);

    const pointers_b = try store.getPointers(long_b);
    defer store.freePointers(pointers_b);
    try std.testing.expectEqual(@as(usize, 2), pointers_b.len);
    for (pointers_b) |ptr| {
        try std.testing.expectEqualStrings(long_b, ptr.recipient);
    }

    // Clearing one recipient leaves the other's rows intact.
    try store.clearAll(long_a);
    try std.testing.expectEqual(@as(usize, 0), try store.countMessages(long_a));
    try std.testing.expectEqual(@as(usize, 2), try store.countMessages(long_b));
}

test "GenericOfflineStore/LMDB: long recipients differing after byte 256 keep separate rows (H1)" {
    try runLongRecipientCase(lmdb_backend.Backend);
}

test "GenericOfflineStore/RocksDB: long recipients differing after byte 256 keep separate rows (H1)" {
    try runLongRecipientCase(rocksdb_backend.Backend);
}

test "GenericOfflineStore: the fixture pairs really do share their first 256 bytes (H1)" {
    // If the two recipients stop sharing the first 256 bytes, the cases above
    // would pass on a store that never compares past the iterator prefix.
    try std.testing.expect(std.mem.eql(u8, long_a[0..256], long_b[0..256]));
    try std.testing.expect(!std.mem.startsWith(u8, long_b, long_a));
}

// A read must not queue behind the compound lock on a snapshot backend: the
// lock is held across a write batch commit and fsync, so a drain read on the
// loop thread would otherwise wait for another worker disk flush.
// MemoryBackend is the control and must keep taking the lock.
test "GenericOfflineStore: LMDB reads skip the compound lock held by a commit" {
    const alloc = std.testing.allocator;

    try std.testing.expect(!offline_store_mod.readsNeedLock(lmdb_backend.Backend));
    try std.testing.expect(!offline_store_mod.readsNeedLock(rocksdb_backend.Backend));
    try std.testing.expect(offline_store_mod.readsNeedLock(offline_store_mod.MemoryBackend));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("readlock");
    const path = try tmp.dir.realpathAlloc(alloc, "readlock");
    defer alloc.free(path);

    var db = try lmdb_backend.Backend.open(path, .{});
    defer db.close();
    var store = offline_store_mod.GenericOfflineStore(lmdb_backend.Backend).init(&db, alloc);
    _ = try store.storePointer("bob@example.com", "alice@example.com", "m1", 1000);

    const Reader = struct {
        store: *@TypeOf(store),
        done: *std.Thread.Semaphore,
        count: *usize,

        fn run(ctx: *@This()) void {
            ctx.count.* = ctx.store.countMessages("bob@example.com") catch 0;
            ctx.done.post();
        }
    };
    var done: std.Thread.Semaphore = .{};
    var count: usize = 0;
    var reader = Reader{ .store = &store, .done = &done, .count = &count };

    // The read runs on its own thread so a read that wrongly takes the lock
    // shows up as a timeout instead of hanging the test.
    db.compound_mutex.lock();
    const thread = try std.Thread.spawn(.{}, Reader.run, .{&reader});
    const timed_out = if (done.timedWait(5 * std.time.ns_per_s)) |_| false else |_| true;
    db.compound_mutex.unlock();
    thread.join();

    try std.testing.expect(!timed_out);
    try std.testing.expectEqual(@as(usize, 1), count);
}

// The drain parks an SM chunk of held stanzas with one `storeHeldBatch` call, so
// the batch write has to survive a restart in the order the tail will be read
// back in. MemoryBackend cannot show a restart, and both real backends clip the
// iterator prefix, so these cases run over each of them.
const batch_recipient = "bob@test.dev";
const other_recipient = "carol@test.dev";

/// Asserts the count a `storeHeldBatch` call took, so a case can check three
/// batches without a local each.
fn expectStored(want: usize, got: anyerror!usize) !void {
    try std.testing.expectEqual(want, try got);
}

/// Four held entries built from literals: a slice of them can be stored, the
/// backend restarted, and the same slices compared to what comes back.
const batch_entries = [_]offline_store_mod.HeldBatchEntry{
    .{
        .from_jid = "alice@test.dev/one",
        .stanza_id = "e1",
        .timestamp = 1001,
        .stanza_xml = "<message id='e1'><body>one</body></message>",
    },
    .{
        .from_jid = "alice@test.dev/two",
        .stanza_id = "e2",
        .timestamp = 1002,
        .stanza_xml = "<message id='e2'><body>two</body></message>",
    },
    .{
        .from_jid = "alice@test.dev/three",
        .stanza_id = "e3",
        .timestamp = 1003,
        .stanza_xml = "<message id='e3'><body>three</body></message>",
    },
    .{
        .from_jid = "alice@test.dev/four",
        .stanza_id = "e4",
        .timestamp = 1004,
        .stanza_xml = "<message id='e4'><body>four</body></message>",
    },
};

fn runBatchRestartCase(comptime Backend: type) !void {
    const Store = offline_store_mod.GenericOfflineStore(Backend);
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("restart");
    const path = try tmp.dir.realpathAlloc(alloc, "restart");
    defer alloc.free(path);

    {
        var db = try Backend.open(path, .{});
        var store = Store.init(&db, alloc);
        try expectStored(4, store.storeHeldBatch(batch_recipient, &batch_entries));
        try std.testing.expectEqual(@as(usize, 4), try store.countMessages(batch_recipient));
        db.close();
    }

    // A restart is the drain's worst case: the chunk was committed, then the
    // process died before any of it was delivered.
    var db = try Backend.open(path, .{});
    defer db.close();
    var store = Store.init(&db, alloc);
    try std.testing.expectEqual(@as(usize, 4), try store.countMessages(batch_recipient));

    const pointers = try store.getPointers(batch_recipient);
    defer store.freePointers(pointers);
    try std.testing.expectEqual(@as(usize, 4), pointers.len);
    for (pointers, 0..) |ptr, i| {
        try std.testing.expectEqualStrings(batch_entries[i].stanza_id, ptr.stanza_id);
        try std.testing.expectEqualStrings(batch_entries[i].from_jid, ptr.from_jid);
        try std.testing.expectEqual(@as(u64, i + 1), ptr.sequence);
        try std.testing.expectEqual(batch_entries[i].timestamp, ptr.timestamp);
        const held = try store.getHeldStanza(ptr);
        try std.testing.expect(held != null);
        if (held) |payload| {
            defer alloc.free(payload);
            try std.testing.expectEqualStrings(batch_entries[i].stanza_xml, payload);
        }
    }
}

fn runBatchSharedBackendCase(comptime Backend: type) !void {
    const Store = offline_store_mod.GenericOfflineStore(Backend);
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("shared");
    const path = try tmp.dir.realpathAlloc(alloc, "shared");
    defer alloc.free(path);

    var db = try Backend.open(path, .{});
    defer db.close();

    // Two stores over one backend stand in for the workers of one process: each
    // chunk keeps its own order and the two interleave by sequence.
    var first = Store.init(&db, alloc);
    var second = Store.init(&db, alloc);
    try expectStored(2, first.storeHeldBatch(batch_recipient, batch_entries[0..2]));
    try expectStored(2, second.storeHeldBatch(batch_recipient, batch_entries[2..4]));
    try expectStored(2, first.storeHeldBatch(other_recipient, batch_entries[0..2]));

    const pointers = try second.getPointers(batch_recipient);
    defer second.freePointers(pointers);
    try std.testing.expectEqual(@as(usize, 4), pointers.len);
    for (pointers, 0..) |ptr, i| {
        try std.testing.expectEqualStrings(batch_entries[i].stanza_id, ptr.stanza_id);
        try std.testing.expectEqual(@as(u64, i + 1), ptr.sequence);
    }

    // The second recipient keeps its own rows and its own counter.
    const other = try first.getPointers(other_recipient);
    defer first.freePointers(other);
    try std.testing.expectEqual(@as(usize, 2), other.len);
    try std.testing.expectEqual(@as(u64, 1), other[0].sequence);
}

test "GenericOfflineStore/LMDB: a held batch survives a restart in drain order" {
    try runBatchRestartCase(lmdb_backend.Backend);
}

test "GenericOfflineStore/RocksDB: a held batch survives a restart in drain order" {
    try runBatchRestartCase(rocksdb_backend.Backend);
}

test "GenericOfflineStore/LMDB: stores sharing a backend keep batch order" {
    try runBatchSharedBackendCase(lmdb_backend.Backend);
}

test "GenericOfflineStore/RocksDB: stores sharing a backend keep batch order" {
    try runBatchSharedBackendCase(rocksdb_backend.Backend);
}

// A map at its size limit is the fault hook: the write fails part way through.
// The batch must surface the error and leave the recipient exactly as it was,
// with no pointer rows, no payload rows and no advanced sequence counter, so the
// caller can bounce every entry without losing one.
test "GenericOfflineStore/LMDB: a held batch that cannot commit leaves no partial rows" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("mapfull");
    const path = try tmp.dir.realpathAlloc(alloc, "mapfull");
    defer alloc.free(path);

    var db = try lmdb_backend.Backend.open(path, .{ .map_size = 128 * 1024 });
    defer db.close();
    var store = offline_store_mod.GenericOfflineStore(lmdb_backend.Backend).init(&db, alloc);

    // The filler rows use the store's legacy namespace so this file keeps its
    // D7 ratchet count at zero literal namespaces; the keys never start with a
    // recipient, so no count or pointer read sees them.
    var big: [3000]u8 = @splat('x');
    var kbuf: [32]u8 = undefined;
    var i: usize = 0;
    while (i < 200) : (i += 1) {
        const key = try std.fmt.bufPrint(&kbuf, "k{d:0>4}", .{i});
        db.put(offline_store_mod.NS_OFFLINE, key, &big) catch break;
    }

    var payload: [4096]u8 = @splat('p');
    const sender = "alice@test.dev";
    const entries = [_]offline_store_mod.HeldBatchEntry{
        .{ .from_jid = sender ++ "/1", .stanza_id = "f1", .timestamp = 1, .stanza_xml = &payload },
        .{ .from_jid = sender ++ "/2", .stanza_id = "f2", .timestamp = 2, .stanza_xml = &payload },
        .{ .from_jid = sender ++ "/3", .stanza_id = "f3", .timestamp = 3, .stanza_xml = &payload },
        .{ .from_jid = sender ++ "/4", .stanza_id = "f4", .timestamp = 4, .stanza_xml = &payload },
    };

    var stored: ?usize = 0;
    if (store.storeHeldBatch(batch_recipient, &entries)) |count| {
        stored = count;
    } else |err| {
        try std.testing.expect(err == error.MDB_MAP_FULL);
        stored = null;
    }
    try std.testing.expect(stored == null);

    try std.testing.expectEqual(@as(usize, 0), try store.countMessages(batch_recipient));
    const seq = try db.get(alloc, offline_store_mod.NS_OFFLINE_SEQ, batch_recipient);
    defer if (seq) |value| alloc.free(value);
    try std.testing.expect(seq == null);
}
