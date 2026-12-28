//! # ArchiveStore by_contact v2 keys against the real key-value backends
//!
//! The in-store tests run on MemoryBackend. This root file drives the
//! same-second overwrite regression (S32) and the migrate-archive rekey
//! and rebuild over LMDB, RocksDB and SQLite so the ordered, persisted
//! keyspace proves the same thing the in-memory model does.
//!
//! It also holds the migrate-archive scan-fault regressions: a plan over a
//! store whose scan cannot finish must fail, so a damaged archive is never
//! reported as fully planned. Those run on a real corrupt RocksDB table and
//! SQLite page, and on an iterator double that faults one namespace.

const std = @import("std");
const backend_mod = @import("backend");
const archive_store_mod = @import("archive_store");
const migrate_archive = @import("migrate_archive");

const lmdb_backend = @import("lmdb_backend");
const rocksdb_backend = @import("rocksdb_backend");
const sqlite_backend = @import("sqlite_backend");

const NS_BY_CONTACT = backend_mod.registered("by_contact");
const NS_MESSAGES = backend_mod.registered("messages");

const alloc = std.testing.allocator;

fn freeQueryResult(result: *archive_store_mod.QueryResult) void {
    for (result.messages) |msg| {
        alloc.free(msg.stanza_id);
        if (msg.stanza_xml.len > 0) alloc.free(@constCast(msg.stanza_xml));
    }
    alloc.free(result.messages);
}

/// S32: two messages from one contact inside one second must both come
/// back from a `with` query, in stanza-id order, and still be there after
/// the backend is closed and reopened.
fn dbPath(tmp: *std.testing.TmpDir, comptime wants_file: bool) ![]u8 {
    const dir = try tmp.dir.realpathAlloc(alloc, "archive");
    if (!wants_file) return dir;
    defer alloc.free(dir);
    return std.fs.path.join(alloc, &.{ dir, "archive.db" });
}

fn sameSecondCase(comptime Backend: type, comptime wants_file: bool) !void {
    const Store = archive_store_mod.ArchiveStore(Backend);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("archive");
    const path = try dbPath(&tmp, wants_file);
    defer alloc.free(path);

    var be = try Backend.open(path, .{});
    var store = Store.init(&be, alloc);
    try store.store("alice@test.dev", "bob@test.dev", "m-001", 1700000000, "<m>first</m>");
    try store.store("alice@test.dev", "bob@test.dev", "m-002", 1700000000, "<m>second</m>");
    be.close();

    var be2 = try Backend.open(path, .{});
    defer be2.close();
    var store2 = Store.init(&be2, alloc);

    var result = try store2.query("alice@test.dev", .{ .with = "bob@test.dev" });
    defer freeQueryResult(&result);
    try std.testing.expectEqual(@as(usize, 2), result.messages.len);
    try std.testing.expectEqualStrings("m-001", result.messages[0].stanza_id);
    try std.testing.expectEqualStrings("m-002", result.messages[1].stanza_id);
}

test "ArchiveStore/LMDB: S32 same-second contact messages both return, in order" {
    try sameSecondCase(lmdb_backend.Backend, false);
}

test "ArchiveStore/RocksDB: S32 same-second contact messages both return, in order" {
    try sameSecondCase(rocksdb_backend.Backend, false);
}

test "ArchiveStore/SQLite: S32 same-second contact messages both return, in order" {
    try sameSecondCase(sqlite_backend.Backend, true);
}

fn putV1Contact(db: anytype, owner: []const u8, with: []const u8, timestamp: u64, stanza_id: []const u8) !void {
    var key: [512]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&key);
    const w = fbs.writer();
    try w.writeAll(owner);
    try w.writeByte(0);
    try w.writeAll(with);
    try w.writeByte(0);
    var tsb: [8]u8 = undefined;
    std.mem.writeInt(u64, &tsb, timestamp, .big);
    try w.writeAll(&tsb);
    try db.put(NS_BY_CONTACT, fbs.getWritten(), stanza_id);
}

fn putMessage(db: anytype, owner: []const u8, timestamp: u64, stanza_id: []const u8, stanza_xml: []const u8) !void {
    var key: [512]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&key);
    const w = fbs.writer();
    try w.writeAll(owner);
    try w.writeByte(0);
    var tsb: [8]u8 = undefined;
    std.mem.writeInt(u64, &tsb, timestamp, .big);
    try w.writeAll(&tsb);
    try w.writeByte(0);
    try w.writeAll(stanza_id);
    try db.put(NS_MESSAGES, fbs.getWritten(), stanza_xml);
}

/// The migration rekeys surviving v1 rows, rebuilds the index row the v1
/// overwrite lost, and leaves a second plan empty.
fn migrateCase(comptime Backend: type, comptime wants_file: bool) !void {
    const Store = archive_store_mod.ArchiveStore(Backend);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("archive");
    const path = try dbPath(&tmp, wants_file);
    defer alloc.free(path);
    try tmp.dir.makePath("journal");
    const journal = try tmp.dir.realpathAlloc(alloc, "journal");
    defer alloc.free(journal);

    const chat = "<message from='alice@test.dev/r1' to='bob@test.dev' type='chat' id='c1'><body>x</body></message>";

    var be = try Backend.open(path, .{});
    var store = Store.init(&be, alloc);

    // bob's recipient copy with a surviving v1 index row.
    try putMessage(&be, "bob@test.dev", 1000, "m-001", chat);
    try putV1Contact(&be, "bob@test.dev", "alice@test.dev", 1000, "m-001");

    // Two of alice's sender copies share the second: m-003 is the v1
    // survivor; m-002's index row is the one a v1 writer overwrote.
    try putMessage(&be, "alice@test.dev", 1000, "m-003", chat);
    try putV1Contact(&be, "alice@test.dev", "bob@test.dev", 1000, "m-003");
    try putMessage(&be, "alice@test.dev", 1000, "m-002", chat);

    const domains = [_][]const u8{"test.dev"};
    var plan = try migrate_archive.planMigration(alloc, &be, &domains);
    defer plan.deinit();
    try std.testing.expectEqual(@as(usize, 0), plan.issues.items.len);
    // rekey bob m-001, rekey alice m-003, rebuild alice m-002.
    try std.testing.expectEqual(@as(usize, 3), plan.ops.items.len);

    try migrate_archive.applyPlan(alloc, &be, &plan, journal, null);

    // store() wrote alice m-003's index row with the new key already; the
    // v1 survivor key is gone and the lost m-002 row is back. The scan
    // must end before the query below: an open iterator and a nested get
    // would be two live read txns on one thread, which LMDB rejects.
    {
        var v1_count: usize = 0;
        var iter = try be.iterator(NS_BY_CONTACT, "alice@test.dev\x00");
        defer iter.deinit();
        while (iter.next()) |entry| {
            if (entry.key.len == "alice@test.dev".len + 1 + "bob@test.dev".len + 1 + 8) v1_count += 1;
        }
        try iter.check();
        try std.testing.expectEqual(@as(usize, 0), v1_count);
    }

    var result = try store.query("alice@test.dev", .{ .with = "bob@test.dev" });
    defer freeQueryResult(&result);
    try std.testing.expectEqual(@as(usize, 2), result.messages.len);

    // A second plan finds nothing left to do.
    var plan2 = try migrate_archive.planMigration(alloc, &be, &domains);
    defer plan2.deinit();
    try std.testing.expectEqual(@as(usize, 0), plan2.ops.items.len);

    be.close();
}

test "migrate-archive/LMDB: rekey survivors and rebuild lost rows" {
    try migrateCase(lmdb_backend.Backend, false);
}

test "migrate-archive/RocksDB: rekey survivors and rebuild lost rows" {
    try migrateCase(rocksdb_backend.Backend, false);
}

test "migrate-archive/SQLite: rekey survivors and rebuild lost rows" {
    try migrateCase(sqlite_backend.Backend, true);
}

const fault_rows = 800;

/// Seed v1 index rows wide enough that the by_contact table spans several data
/// blocks. One broken block then ends a scan partway through the namespace, which
/// is the shape a caller must not read as "the whole namespace".
fn seedIndexRows(path: []const u8) !void {
    var be = try rocksdb_backend.Backend.open(path, .{});
    var i: usize = 0;
    while (i < fault_rows) : (i += 1) {
        var with_buf: [96]u8 = undefined;
        const with = try std.fmt.bufPrint(&with_buf, "c{d}-pad-{d}@archive-fault.example", .{ i, i * 7919 });
        try putV1Contact(&be, "alice@test.dev", with, 1_000 + @as(u64, @intCast(i)), with);
    }
    be.close();
    // Reopen writable so recovery moves the rows out of the WAL and into a table
    // file: a scan that only reads the WAL never touches a data block.
    var again = try rocksdb_backend.Backend.open(path, .{});
    again.close();
}

const table_break = enum { head, middle };

/// Damage a data block in every table file of the archive store: at the head, where
/// a scan faults before it reads a row, or mid-file, where the blocks ahead of the
/// break still read. The footer and index live at the end of the file and stay
/// intact, so the store still opens and only the scan faults.
fn breakTableBlocks(tmp: *std.testing.TmpDir, where: table_break) !usize {
    var dir = try tmp.dir.openDir("archive", .{ .iterate = true });
    defer dir.close();
    var n: usize = 0;
    var it = dir.iterate();
    while (try it.next()) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".sst")) continue;
        var file = try dir.openFile(entry.name, .{ .mode = .read_write });
        defer file.close();
        const at: u64 = if (where == .head) 4 else @intCast((try file.stat()).size / 2);
        try file.pwriteAll("\xff\xff\xff\xff\xff\xff\xff\xff", at);
        n += 1;
    }
    return n;
}

/// Rows a full-namespace scan found plus the fault it stopped on: this shows how
/// much of the namespace a caller would have planned as if it were all of it.
fn scanFault(db: anytype, ns: []const u8) !struct { rows: usize, fault: ?anyerror } {
    var it = try db.iterator(ns, "");
    defer it.deinit();
    var rows: usize = 0;
    while (it.next()) |_| rows += 1;
    var fault: ?anyerror = null;
    it.check() catch |err| {
        fault = err;
    };
    return .{ .rows = rows, .fault = fault };
}

fn openArchive(path: []const u8) !rocksdb_backend.Backend {
    return rocksdb_backend.Backend.open(path, .{ .create = false });
}

/// The plan must fail with `fault` rather than come back: a returned plan is what the
/// tool reports and applies as a complete migration, and a short scan of a damaged
/// store is indistinguishable from a small archive.
fn expectPlanFault(fault: anyerror, db: anytype) !void {
    const domains = [_][]const u8{"test.dev"};
    var plan = migrate_archive.planMigration(alloc, db, &domains) catch |err| {
        try std.testing.expectEqual(fault, err);
        return;
    };
    plan.deinit();
    return error.TestUnexpectedResult;
}

fn planOverBrokenTable(where: table_break, expect_partial: bool) !void {
    // Goal: migrate-archive must not report a plan for an archive it could not
    // read. Method: fill a table file, break a block, then plan. The pre-fix code
    // took a null from next() as the end of the namespace and returned a plan
    // holding only the rows the break let through.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("archive");
    const path = try dbPath(&tmp, false);
    defer alloc.free(path);
    const domains = [_][]const u8{"test.dev"};

    try seedIndexRows(path);
    {
        // Control: the intact store plans every row, so a later failure can only
        // come from the damage.
        var be = try openArchive(path);
        defer be.close();
        var plan = try migrate_archive.planMigration(alloc, &be, &domains);
        defer plan.deinit();
        try std.testing.expectEqual(@as(usize, 0), plan.issues.items.len);
        try std.testing.expectEqual(@as(usize, fault_rows), plan.ops.items.len);
    }

    try std.testing.expect(try breakTableBlocks(&tmp, where) > 0);

    var be = try openArchive(path);
    defer be.close();
    const seen = try scanFault(&be, NS_BY_CONTACT);
    try std.testing.expectEqual(@as(?anyerror, error.RocksDbReadFailed), seen.fault);
    if (expect_partial) {
        try std.testing.expect(seen.rows > 0);
        try std.testing.expect(seen.rows < fault_rows);
    } else {
        try std.testing.expectEqual(@as(usize, 0), seen.rows);
    }
    try expectPlanFault(error.RocksDbReadFailed, &be);
}

test "migrate-archive/RocksDB: a corrupt first index block fails the plan" {
    try planOverBrokenTable(.head, false);
}

test "migrate-archive/RocksDB: a corrupt index block past the first fails the plan" {
    try planOverBrokenTable(.middle, true);
}

const sqlite_rows = 600;

/// The middle row of the seeded range, named by its with-jid. Keys are zero padded
/// so lexical order is numeric order and this row lands well past the header pages.
const sqlite_mid_key = "c000300-pad-2375700@archive-fault.example";

/// Seed v1 index rows into a SQLite archive file. The values stay short so the
/// with-jid bytes appear only in the key, which is what names the page to break.
fn seedSqliteIndexRows(path: []const u8) !void {
    var be = try sqlite_backend.Backend.open(path, .{});
    var i: usize = 0;
    while (i < sqlite_rows) : (i += 1) {
        var with_buf: [96]u8 = undefined;
        const with = try std.fmt.bufPrint(&with_buf, "c{d:0>6}-pad-{d}@archive-fault.example", .{ i, i * 7919 });
        try putV1Contact(&be, "alice@test.dev", with, 1_000 + @as(u64, @intCast(i)), "m");
    }
    be.close();
}

/// Name the page carrying `needle` a page type SQLite does not know, the shape of a
/// torn write or bit-rotted block. The file header stays intact, so the store still
/// opens and only a read that reaches that page faults.
fn breakSqlitePage(path: []const u8, needle: []const u8) !void {
    var file = try std.fs.cwd().openFile(path, .{ .mode = .read_write });
    defer file.close();
    const buf = try alloc.alloc(u8, @intCast((try file.stat()).size));
    defer alloc.free(buf);
    _ = try file.preadAll(buf, 0);

    const page_size: usize = (@as(usize, buf[16]) << 8) | buf[17];
    try std.testing.expect(page_size >= 512);
    const at = std.mem.indexOf(u8, buf, needle) orelse return error.RowPageMissing;
    const start = at / page_size * page_size;
    // Page 1 holds the file header: breaking it fails the open rather than the scan.
    try std.testing.expect(start >= 2 * page_size);
    try file.pwriteAll("\xff", start);
}

test "migrate-archive/SQLite: a corrupt page fails the plan" {
    // The same guarantee on the other shipped archive file backend. Before check()
    // was called, the malformed page ended the scan like the last row did, and the
    // tool reported a plan holding only the owners ahead of the damage.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("archive");
    const path = try dbPath(&tmp, true);
    defer alloc.free(path);
    const domains = [_][]const u8{"test.dev"};

    try seedSqliteIndexRows(path);
    {
        // Control: the intact file plans every row, so the verdict below is about
        // the broken page and not about a database that never opened.
        var be = try sqlite_backend.Backend.open(path, .{});
        defer be.close();
        var plan = try migrate_archive.planMigration(alloc, &be, &domains);
        defer plan.deinit();
        try std.testing.expectEqual(@as(usize, 0), plan.issues.items.len);
        try std.testing.expectEqual(@as(usize, sqlite_rows), plan.ops.items.len);
    }

    try breakSqlitePage(path, sqlite_mid_key);

    var be = try sqlite_backend.Backend.open(path, .{});
    defer be.close();
    const seen = try scanFault(&be, NS_BY_CONTACT);
    try std.testing.expectEqual(@as(?anyerror, error.SqliteStepFailed), seen.fault);
    // Rows ahead of the damage still read, which is what made the short plan
    // look like a complete one.
    try std.testing.expect(seen.rows > 0);
    try std.testing.expect(seen.rows < sqlite_rows);
    try expectPlanFault(error.SqliteStepFailed, &be);
}

/// Test double: one namespace's scan ends the way a corrupt block ends one, by
/// stopping at next() and reporting the fault at check(). Only the named namespace
/// breaks, so a test can point the fault at one plan pass.
const FaultScanBackend = struct {
    inner: *backend_mod.MemoryBackend,
    fault_ns: []const u8,
    serve: usize = 0,

    pub const Iterator = struct {
        inner: backend_mod.MemoryBackend.Iterator,
        left: usize,
        truncated: bool = false,

        pub fn next(self: *Iterator) ?backend_mod.Entry {
            if (self.left == 0) {
                self.truncated = true;
                return null;
            }
            self.left -= 1;
            return self.inner.next();
        }

        pub fn check(self: *Iterator) !void {
            if (self.truncated) return error.ScanFault;
            try self.inner.check();
        }

        pub fn deinit(self: *Iterator) void {
            self.inner.deinit();
        }
    };

    pub fn iterator(self: *FaultScanBackend, ns: []const u8, prefix: []const u8) !Iterator {
        const inner = try self.inner.iterator(ns, prefix);
        if (std.mem.eql(u8, ns, self.fault_ns)) {
            return .{ .inner = inner, .left = self.serve };
        }
        return .{ .inner = inner, .left = std.math.maxInt(usize) };
    }
};

/// Nothing in this namespace is ever scanned by the plan, so a double aimed at it
/// reads every row and ends clean.
const ns_untouched = "no-such-namespace-in-this-test";

const fault_chat = "<message from='alice@test.dev/r1' to='bob@test.dev' type='chat' id='c1'><body>x</body></message>";

fn seedFaultStore(db: *backend_mod.MemoryBackend) !void {
    // Two v1 index rows to rekey and one message whose index row a v1 writer lost.
    try putV1Contact(db, "alice@test.dev", "bob@test.dev", 1000, "m-003");
    try putV1Contact(db, "bob@test.dev", "alice@test.dev", 1001, "m-001");
    try putMessage(db, "alice@test.dev", 1000, "m-002", fault_chat);
    try putMessage(db, "bob@test.dev", 1001, "m-001", fault_chat);
}

fn planWithFault(fault_ns: []const u8, serve: usize) !void {
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    try seedFaultStore(&db);
    const domains = [_][]const u8{"test.dev"};

    var doubled: FaultScanBackend = .{
        .inner = &db,
        .fault_ns = fault_ns,
        .serve = serve,
    };
    var plan = try migrate_archive.planMigration(alloc, &doubled, &domains);
    defer plan.deinit();
    // The clean run plans both rekeys and the lost index row rebuild.
    try std.testing.expectEqual(@as(usize, 0), plan.issues.items.len);
    try std.testing.expectEqual(@as(usize, 3), plan.ops.items.len);
}

test "migrate-archive: a faulted by_contact scan fails the plan" {
    // Pass 1 is the v1 rekey scan. Before check() was called, a cursor that died
    // here yielded a plan missing the rows past the fault, and the dry run or the
    // apply reported it as the complete migration.
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    try seedFaultStore(&db);

    // Fault before the first row, and after one row: both are a truncated scan.
    for ([_]usize{ 0, 1 }) |serve| {
        var doubled: FaultScanBackend = .{
            .inner = &db,
            .fault_ns = NS_BY_CONTACT,
            .serve = serve,
        };
        try expectPlanFault(error.ScanFault, &doubled);
    }
    // The same double aimed at a namespace the plan never reads still plans all
    // three ops, so the failure above is the fault and not the double.
    try planWithFault(ns_untouched, 0);
}

test "migrate-archive: a faulted messages scan fails the plan" {
    // Pass 2 rebuilds the index rows a v1 overwrite lost. Its scan must report a
    // dead cursor too, or a partially read messages namespace hides lost rows.
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    try seedFaultStore(&db);

    for ([_]usize{ 0, 1 }) |serve| {
        var doubled: FaultScanBackend = .{
            .inner = &db,
            .fault_ns = NS_MESSAGES,
            .serve = serve,
        };
        try expectPlanFault(error.ScanFault, &doubled);
    }
    try planWithFault(ns_untouched, 1);
}
