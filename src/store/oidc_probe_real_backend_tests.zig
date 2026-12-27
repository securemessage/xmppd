//! # Claim probe over the real archive backend
//!
//! The Resolver suites in `oidc_identity_store.zig` prove the probe's decisions on
//! LMDB and on doubles. This root file runs the same claim path against a real
//! RocksDB archive (the release default) and a real LMDB auth environment, so the
//! settled open, the missing-store verdict and the damaged-archive verdict are shown
//! on the backend that ships.

const std = @import("std");
const backend_mod = @import("backend");
const oidc_ids = @import("oidc_identity_store");
const lmdb_backend = @import("lmdb_backend");
const rocksdb_backend = @import("rocksdb_backend");

const Lmdb = lmdb_backend.Backend;
const RocksDb = rocksdb_backend.Backend;
const Resolver = oidc_ids.Resolver(Lmdb, RocksDb);

const NS_MESSAGES = backend_mod.registered("messages");
const testing = std.testing;
const map_size = 16 * 1024 * 1024;
const test_iss = "https://idp.example";

/// Absolute path under the test's tmpDir. `make` creates the directory first, so a
/// probe can also be pointed at a path that is deliberately not there.
fn envPath(tmp: *testing.TmpDir, name: []const u8, make: bool) ![]u8 {
    if (make) try tmp.dir.makePath(name);
    const root = try tmp.dir.realpathAlloc(testing.allocator, ".");
    defer testing.allocator.free(root);
    return std.fs.path.join(testing.allocator, &.{ root, name });
}

fn joinPath(dir: []const u8, name: []const u8) ![]u8 {
    return std.fs.path.join(testing.allocator, &.{ dir, name });
}

fn boundSubject(r: *Resolver, sub: []const u8) !bool {
    const got = try r.store.lookupSubject(testing.allocator, test_iss, sub);
    defer if (got) |v| testing.allocator.free(v);
    return got != null;
}

test "Resolver: a row in a real RocksDB archive blocks the auto-claim" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const auth_path = try envPath(&tmp, "auth", true);
    const archive_path = try envPath(&tmp, "archive", true);
    defer testing.allocator.free(auth_path);
    defer testing.allocator.free(archive_path);

    // A writer that has since closed the store archived one message for the
    // suggested localpart. The claim probe reads it through a read-only open that
    // takes no LOCK and provisions nothing.
    var seed = try RocksDb.open(archive_path, .{ .create = true });
    try seed.put(NS_MESSAGES, "alice@morante.dev\x00m-1", "<m/>");
    seed.close();
    const files_before = try countDir(archive_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = map_size });
    defer auth.close();
    var r = Resolver{
        .store = oidc_ids.Store(Lmdb).init(&auth),
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();
    try r.validateStartup();

    var lp: [oidc_ids.max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, test_iss, "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, oidc_ids.Resolution{ .refused = .unclaimed_data });
    try testing.expectEqual(@as(usize, 1), r.archive_probe_opens.load(.monotonic));

    // Refusing is not writing, and the probe leaves the archive it read alone:
    // a read-only open adds no LOCK and no manifest edit.
    try testing.expect(!(try boundSubject(&r, "sub-1")));
    try testing.expectEqual(files_before, try countDir(archive_path));
}

test "Resolver: a missing real archive allows the claim and stays missing" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const auth_path = try envPath(&tmp, "auth", true);
    const archive_path = try envPath(&tmp, "archive", false);
    defer testing.allocator.free(auth_path);
    defer testing.allocator.free(archive_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = map_size });
    defer auth.close();
    var r = Resolver{
        .store = oidc_ids.Store(Lmdb).init(&auth),
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    // A fresh install has no archive directory. Startup must accept that and a
    // claim must not create it: provisioning the archive is the core's job.
    try r.validateStartup();
    var lp: [oidc_ids.max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, test_iss, "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, oidc_ids.Resolution{ .bound = 5 });
    try testing.expectEqual(@as(usize, 0), r.archive_probe_opens.load(.monotonic));
    try testing.expectError(error.FileNotFound, std.fs.cwd().access(archive_path, .{}));
    try testing.expect(try boundSubject(&r, "sub-1"));
}

test "Resolver: a real archive with no CURRENT refuses the claim" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const auth_path = try envPath(&tmp, "auth", true);
    const archive_path = try envPath(&tmp, "archive", true);
    defer testing.allocator.free(auth_path);
    defer testing.allocator.free(archive_path);

    // Manifest and table files with no CURRENT are a half-restored archive.
    // Answering "no data" for one would let a new login take an account whose
    // rows are on disk, so the probe reports a fault and the claim is refused.
    const manifest = try joinPath(archive_path, "MANIFEST-000001");
    defer testing.allocator.free(manifest);
    var f = try std.fs.cwd().createFile(manifest, .{});
    f.close();

    var auth = try Lmdb.open(auth_path, .{ .map_size = map_size });
    defer auth.close();
    var r = Resolver{
        .store = oidc_ids.Store(Lmdb).init(&auth),
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    var lp: [oidc_ids.max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, test_iss, "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, oidc_ids.Resolution.unavailable);
    try testing.expect(!(try boundSubject(&r, "sub-1")));
    const current = try joinPath(archive_path, "CURRENT");
    defer testing.allocator.free(current);
    try testing.expectError(error.FileNotFound, std.fs.cwd().access(current, .{}));
}

test "Resolver: a row the archive commits after startup blocks the next claim" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const auth_path = try envPath(&tmp, "auth", true);
    const archive_path = try envPath(&tmp, "archive", true);
    defer testing.allocator.free(auth_path);
    defer testing.allocator.free(archive_path);

    // Core owns the archive. The resolver saw it once at startup and kept nothing.
    var seed = try RocksDb.open(archive_path, .{ .create = true });
    seed.close();

    var auth = try Lmdb.open(auth_path, .{ .map_size = map_size });
    defer auth.close();
    var r = Resolver{
        .store = oidc_ids.Store(Lmdb).init(&auth),
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();
    try r.validateStartup();

    var lp: [oidc_ids.max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const first = try r.resolve(testing.allocator, test_iss, "sub-1", "bob", &lp, &len);
    try testing.expectEqual(first, oidc_ids.Resolution{ .bound = 3 });

    // A message lands for the localpart the next login is about to suggest. A
    // handle opened at startup still reads the version it pinned and answers "no
    // data" here, which is how a new login took over an archived account.
    var writer = try RocksDb.open(archive_path, .{ .create = true });
    try writer.put(NS_MESSAGES, "alice@morante.dev\x00m-1", "<m/>");
    writer.close();

    const second = try r.resolve(testing.allocator, test_iss, "sub-2", "alice", &lp, &len);
    try testing.expectEqual(second, oidc_ids.Resolution{ .refused = .unclaimed_data });
    // Two resolves, two settled opens: the claim read the archive as of itself.
    try testing.expectEqual(@as(usize, 2), r.archive_probe_opens.load(.monotonic));
    try testing.expect(!(try boundSubject(&r, "sub-2")));
    try testing.expect(try boundSubject(&r, "sub-1"));
}

test "Resolver: a real archive with a corrupt table block refuses the claim" {
    // Goal: the claim probe decides from a scan of the archive, so a scan that dies
    // inside a table must not answer "no data". Method: archive messages for alice,
    // break one data block, then resolve a login that would claim alice's localpart.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const auth_path = try envPath(&tmp, "auth", true);
    const archive_path = try envPath(&tmp, "archive", true);
    defer testing.allocator.free(auth_path);
    defer testing.allocator.free(archive_path);

    try seedArchivedMessages(archive_path);
    try testing.expect(try countSst(archive_path) > 0);

    // Control: the table reads whole before it is broken, so the verdict below is
    // about the fault and not about an archive that never opened.
    try expectAllArchivedRows(archive_path);

    // CURRENT and the manifest stay intact, so the archive still opens: nothing on
    // disk says "damaged" until a read reaches the block that was broken.
    try breakTableBlocks(archive_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = map_size });
    defer auth.close();
    var r = Resolver{
        .store = oidc_ids.Store(Lmdb).init(&auth),
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();
    try r.validateStartup();

    var lp: [oidc_ids.max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const files_before = try countDir(archive_path);
    const out = try r.resolve(testing.allocator, test_iss, "sub-1", "alice", &lp, &len);

    // The messages scan faulted. Answering "no rows" for that bound alice's
    // localpart to a new subject over an archive that could not be read.
    try testing.expectEqual(out, oidc_ids.Resolution.unavailable);
    try testing.expect(!(try boundSubject(&r, "sub-1")));
    try testing.expectEqual(@as(usize, 0), try bindingRows(&r));
    try testing.expectEqual(@as(usize, 1), r.archive_probe_opens.load(.monotonic));
    try testing.expectEqual(files_before, try countDir(archive_path));
}

const probe_row_count = 400;

/// An archive whose messages for one owner live in a table file: write them, close,
/// then reopen so recovery moves them out of the WAL. Many rows make the table several
/// blocks wide, so the break at its head lands in a data block rather than the
/// metadata an open reads: the archive opens, and only a scan that starts reading it
/// faults. The probe then sees no rows before the fault, which is the answer a claim
/// must not take.
fn seedArchivedMessages(path: []const u8) !void {
    var seed = try RocksDb.open(path, .{ .create = true });
    var i: usize = 0;
    while (i < probe_row_count) : (i += 1) {
        var key_buf: [64]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "alice@morante.dev\x00m-{d}", .{i});
        try seed.put(NS_MESSAGES, key, archived_message);
    }
    seed.close();
    var recover = try RocksDb.open(path, .{ .create = true });
    recover.close();
}

/// Every archived row is visible through a settled read-only open.
fn expectAllArchivedRows(path: []const u8) !void {
    var probe = try RocksDb.openStableReadOnly(path, .{});
    defer probe.close();
    var it = try probe.iterator(NS_MESSAGES, "alice@morante.dev");
    defer it.deinit();
    var rows: usize = 0;
    while (it.next() != null) rows += 1;
    try testing.expectEqual(probe_row_count, rows);
}

const archived_message =
    \\<message from='alice@morante.dev/desktop' to='bob@morante.dev' id='m'>
    \\payload payload payload payload payload payload payload payload payload payload
    \\payload payload payload payload payload payload payload payload payload payload
    \\payload payload payload payload payload payload payload payload payload</message>
;

/// Count the entries a probe left behind, to show an open added nothing.
fn countDir(path: []const u8) !usize {
    var dir = try std.fs.cwd().openDir(path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next()) |_| n += 1;
    return n;
}

/// Rows in the bindings index: a claim the probe refused writes none.
fn bindingRows(r: *Resolver) !usize {
    var it = try r.store.iterateBindings();
    defer it.deinit();
    var rows: usize = 0;
    while (try it.next()) |_| rows += 1;
    return rows;
}

fn countSst(path: []const u8) !usize {
    var dir = try std.fs.cwd().openDir(path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next()) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".sst")) n += 1;
    }
    return n;
}

/// Overwrite the head of every table file with bytes that cannot be a block trailer,
/// so reading one fails its checksum. The writer is gone, so no one re-reads the WAL
/// and the tables are the only copy of the row.
fn breakTableBlocks(path: []const u8) !void {
    var dir = try std.fs.cwd().openDir(path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    while (try it.next()) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".sst")) continue;
        var file = try dir.openFile(entry.name, .{ .mode = .read_write });
        defer file.close();
        try file.pwriteAll("\xff\xff\xff\xff\xff\xff\xff\xff", 4);
    }
}
