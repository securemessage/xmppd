//! # SQLite Storage Backend
//!
//! Implements the StorageBackend trait using SQLite3's C API.
//! Namespaces map to tables, created lazily on first access.
//! WAL mode enabled for concurrent read access.
//! Links against system libsqlite3 (in FreeBSD base).

const std = @import("std");
const builtin = @import("builtin");
const backend = @import("backend");
const c = @cImport(@cInclude("sqlite3.h"));

const log = std.log.scoped(.sqlite_store);

const MAX_TABLES = 24;

const TestHook = if (builtin.is_test) ?*const fn () void else void;
var write_batch_attempt_hook: TestHook = if (builtin.is_test) null else {};
var write_batch_open_hook: TestHook = if (builtin.is_test) null else {};

const TableCacheEntry = struct {
    name_buf: [64]u8,
    name_len: u8,
};

pub const Backend = SqliteBackend;

pub const SqliteBackend = struct {
    /// Shared connection for reads. Key writes use write_db so a
    /// self-contained write cannot join a batch transaction by accident.
    db: *c.sqlite3,
    /// Dedicated write connection, owned for the full lifetime of each
    /// batch or self-contained write by write_mutex.
    write_db: *c.sqlite3,
    write_mutex: std.Thread.Mutex = .{},
    /// Canonical catalog, immutable after open(). Test/unknown namespaces
    /// are never published here: SQLite itself is the visibility oracle on
    /// each connection, so an uncommitted batch CREATE cannot leak to reads.
    table_cache: [MAX_TABLES]TableCacheEntry,
    table_count: u32,
    compound_mutex: std.Thread.Mutex = .{},

    /// WriteBatch runs inside BEGIN IMMEDIATE, so a claim's get +
    /// putIfAbsent is serialized against every other process holding the
    /// same database file.
    pub const cross_process_claims = true;

    comptime {
        backend.assertBackend(SqliteBackend);
    }

    fn openConnection(path_z: [*:0]const u8) !*c.sqlite3 {
        var db: ?*c.sqlite3 = null;
        const rc = c.sqlite3_open(path_z, &db);
        if (rc != c.SQLITE_OK or db == null) {
            if (db) |d| _ = c.sqlite3_close(d);
            log.err("sqlite3_open failed: rc={d}", .{rc});
            return error.SqliteOpenFailed;
        }

        // Enable WAL mode for concurrent reads
        _ = execSimple(db.?, "PRAGMA journal_mode=WAL");
        // Busy timeout 5 seconds
        _ = c.sqlite3_busy_timeout(db.?, 5000);
        return db.?;
    }

    pub fn open(path: []const u8, opts: backend.OpenOptions) !SqliteBackend {
        _ = opts;

        var path_z: [4096]u8 = undefined;
        if (path.len >= path_z.len) return error.NameTooLong;
        @memcpy(path_z[0..path.len], path);
        path_z[path.len] = 0;

        const db = try openConnection(@ptrCast(path_z[0..path.len :0]));
        errdefer _ = c.sqlite3_close(db);
        const write_db = try openConnection(@ptrCast(path_z[0..path.len :0]));
        errdefer _ = c.sqlite3_close(write_db);

        var self: SqliteBackend = .{
            .db = db,
            .write_db = write_db,
            .table_cache = undefined,
            .table_count = 0,
        };
        // Canonical tables exist from day one (S9): workers never race a
        // lazy CREATE TABLE on the handle cache.
        try self.ensureCanonicalTables();
        return self;
    }

    /// Settled read-only open for a claim probe (backend.assertProbeBackend).
    ///
    /// `open` ignores OpenOptions and opens read-write with creation, which a probe
    /// cannot ask for: it would provision an archive that is not there. The missing
    /// path is therefore refused here, before any connection is made. SQLite locks
    /// per transaction, so a probe between reads holds nothing and a committed row is
    /// visible to the next read; there is no open window to retry the way RocksDB's
    /// manifest read has one.
    ///
    /// Known gap, unchanged from `open`: the connections are read-write and
    /// ensureCanonicalTables runs, so a probe of an archive another process holds can
    /// take a brief write lock and fail busy. The archive default is RocksDB.
    pub fn openStableReadOnly(path: []const u8, opts: backend.OpenOptions) !SqliteBackend {
        try std.fs.cwd().access(path, .{});
        return open(path, opts);
    }

    fn ensureCanonicalTables(self: *SqliteBackend) !void {
        for (backend.canonical_namespaces) |ns| {
            try createTable(self.write_db, ns);
            if (self.table_count >= MAX_TABLES) return error.TooManyTables;
            var entry = &self.table_cache[self.table_count];
            @memcpy(entry.name_buf[0..ns.len], ns);
            entry.name_len = @intCast(ns.len);
            self.table_count += 1;
        }
    }

    pub fn close(self: *SqliteBackend) void {
        _ = c.sqlite3_close(self.write_db);
        _ = c.sqlite3_close(self.db);
    }

    fn getOn(self: *SqliteBackend, db: *c.sqlite3, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
        if (!try self.tableVisibleOn(db, ns)) return null;

        // SELECT value FROM <ns> WHERE key = ?
        var sql_buf: [256]u8 = undefined;
        const sql = std.fmt.bufPrint(&sql_buf, "SELECT value FROM \"{s}\" WHERE key = ?", .{ns}) catch
            return error.NameTooLong;
        var sql_z: [256]u8 = undefined;
        @memcpy(sql_z[0..sql.len], sql);
        sql_z[sql.len] = 0;

        var stmt: ?*c.sqlite3_stmt = null;
        var rc = c.sqlite3_prepare_v2(db, @ptrCast(sql_z[0..sql.len :0]), @intCast(sql.len), &stmt, null);
        if (rc != c.SQLITE_OK or stmt == null) return error.SqlitePrepareFailed;
        defer _ = c.sqlite3_finalize(stmt);

        rc = c.sqlite3_bind_blob(stmt.?, 1, key.ptr, @intCast(key.len), c.SQLITE_STATIC);
        if (rc != c.SQLITE_OK) return error.SqliteBindFailed;

        rc = c.sqlite3_step(stmt.?);
        if (rc == c.SQLITE_DONE) return null; // not found
        if (rc != c.SQLITE_ROW) return error.SqliteStepFailed;

        const blob_ptr = c.sqlite3_column_blob(stmt.?, 0);
        const blob_len: usize = @intCast(c.sqlite3_column_bytes(stmt.?, 0));
        if (blob_ptr == null or blob_len == 0) return null;

        const result = try allocator.alloc(u8, blob_len);
        @memcpy(result, @as([*]const u8, @ptrCast(blob_ptr))[0..blob_len]);
        return result;
    }

    pub fn get(self: *SqliteBackend, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
        return self.getOn(self.db, allocator, ns, key);
    }

    fn insertOn(self: *SqliteBackend, db: *c.sqlite3, ns: []const u8, key: []const u8, value: []const u8, verb: []const u8) !void {
        try self.ensureWriteTable(db, ns);

        var sql_buf: [256]u8 = undefined;
        const sql = std.fmt.bufPrint(&sql_buf, "{s} INTO \"{s}\" (key, value) VALUES (?, ?)", .{ verb, ns }) catch
            return error.NameTooLong;
        var sql_z: [256]u8 = undefined;
        @memcpy(sql_z[0..sql.len], sql);
        sql_z[sql.len] = 0;

        var stmt: ?*c.sqlite3_stmt = null;
        var rc = c.sqlite3_prepare_v2(db, @ptrCast(sql_z[0..sql.len :0]), @intCast(sql.len), &stmt, null);
        if (rc != c.SQLITE_OK or stmt == null) return error.SqlitePrepareFailed;
        defer _ = c.sqlite3_finalize(stmt);

        rc = c.sqlite3_bind_blob(stmt.?, 1, key.ptr, @intCast(key.len), c.SQLITE_STATIC);
        if (rc != c.SQLITE_OK) return error.SqliteBindFailed;
        rc = c.sqlite3_bind_blob(stmt.?, 2, value.ptr, @intCast(value.len), c.SQLITE_STATIC);
        if (rc != c.SQLITE_OK) return error.SqliteBindFailed;

        rc = c.sqlite3_step(stmt.?);
        if (rc != c.SQLITE_DONE) {
            if (@as(u8, @truncate(@as(u32, @intCast(rc)))) == c.SQLITE_CONSTRAINT) return error.Conflict;
            return error.SqliteStepFailed;
        }
    }

    pub fn put(self: *SqliteBackend, ns: []const u8, key: []const u8, value: []const u8) !void {
        self.write_mutex.lock();
        defer self.write_mutex.unlock();
        try self.insertOn(self.write_db, ns, key, value, "INSERT OR REPLACE");
    }

    /// Conditional insert: plain INSERT, so a duplicate primary key reports
    /// error.Conflict at insert time. The single statement is atomic with
    /// respect to other writers; batch callers use the same INSERT inside
    /// their IMMEDIATE transaction.
    pub fn putIfAbsent(self: *SqliteBackend, ns: []const u8, key: []const u8, value: []const u8) !void {
        self.write_mutex.lock();
        defer self.write_mutex.unlock();
        try self.insertOn(self.write_db, ns, key, value, "INSERT");
    }

    fn deleteOn(self: *SqliteBackend, db: *c.sqlite3, ns: []const u8, key: []const u8) !void {
        try self.ensureWriteTable(db, ns);

        var sql_buf: [256]u8 = undefined;
        const sql = std.fmt.bufPrint(&sql_buf, "DELETE FROM \"{s}\" WHERE key = ?", .{ns}) catch
            return error.NameTooLong;
        var sql_z: [256]u8 = undefined;
        @memcpy(sql_z[0..sql.len], sql);
        sql_z[sql.len] = 0;

        var stmt: ?*c.sqlite3_stmt = null;
        var rc = c.sqlite3_prepare_v2(db, @ptrCast(sql_z[0..sql.len :0]), @intCast(sql.len), &stmt, null);
        if (rc != c.SQLITE_OK or stmt == null) return error.SqlitePrepareFailed;
        defer _ = c.sqlite3_finalize(stmt);

        rc = c.sqlite3_bind_blob(stmt.?, 1, key.ptr, @intCast(key.len), c.SQLITE_STATIC);
        if (rc != c.SQLITE_OK) return error.SqliteBindFailed;

        rc = c.sqlite3_step(stmt.?);
        if (rc != c.SQLITE_DONE) return error.SqliteStepFailed;
    }

    pub fn delete(self: *SqliteBackend, ns: []const u8, key: []const u8) !void {
        self.write_mutex.lock();
        defer self.write_mutex.unlock();
        try self.deleteOn(self.write_db, ns, key);
    }

    pub fn iterator(self: *SqliteBackend, ns: []const u8, prefix: []const u8) !Iterator {
        if (prefix.len > backend.MAX_PREFIX_LEN) return error.PrefixTooLong;
        if (!try self.tableVisibleOn(self.db, ns)) return .{ .stmt = null };

        var sql_buf: [256]u8 = undefined;
        var sql_z: [256]u8 = undefined;
        var stmt: ?*c.sqlite3_stmt = null;
        var rc: c_int = undefined;

        // Compute upper bound: prefix with last byte incremented for range query.
        // If prefix is empty or all 0xFF, use an unbounded query (>= prefix, ORDER BY key).
        var upper: [backend.MAX_PREFIX_LEN]u8 = undefined;
        var upper_len: usize = prefix.len;
        var has_upper = false;

        if (prefix.len > 0) {
            @memcpy(upper[0..prefix.len], prefix);
            var i = upper_len;
            while (i > 0) {
                i -= 1;
                if (upper[i] < 0xFF) {
                    upper[i] += 1;
                    upper_len = i + 1;
                    has_upper = true;
                    break;
                }
            }
        }

        if (has_upper) {
            const sql = std.fmt.bufPrint(&sql_buf, "SELECT key, value FROM \"{s}\" WHERE key >= ? AND key < ? ORDER BY key", .{ns}) catch
                return error.NameTooLong;
            @memcpy(sql_z[0..sql.len], sql);
            sql_z[sql.len] = 0;

            rc = c.sqlite3_prepare_v2(self.db, @ptrCast(sql_z[0..sql.len :0]), @intCast(sql.len), &stmt, null);
            if (rc != c.SQLITE_OK or stmt == null) return error.SqlitePrepareFailed;

            // Use SQLITE_TRANSIENT — prefix and upper are on the caller's stack
            const transient: c.sqlite3_destructor_type = @ptrFromInt(@as(usize, @bitCast(@as(isize, -1))));
            rc = c.sqlite3_bind_blob(stmt.?, 1, prefix.ptr, @intCast(prefix.len), transient);
            if (rc != c.SQLITE_OK) {
                _ = c.sqlite3_finalize(stmt);
                return error.SqliteBindFailed;
            }
            rc = c.sqlite3_bind_blob(stmt.?, 2, &upper, @intCast(upper_len), transient);
            if (rc != c.SQLITE_OK) {
                _ = c.sqlite3_finalize(stmt);
                return error.SqliteBindFailed;
            }
        } else {
            // No upper bound (empty prefix or all-0xFF) — return all from prefix
            const sql = std.fmt.bufPrint(&sql_buf, "SELECT key, value FROM \"{s}\" WHERE key >= ? ORDER BY key", .{ns}) catch
                return error.NameTooLong;
            @memcpy(sql_z[0..sql.len], sql);
            sql_z[sql.len] = 0;

            rc = c.sqlite3_prepare_v2(self.db, @ptrCast(sql_z[0..sql.len :0]), @intCast(sql.len), &stmt, null);
            if (rc != c.SQLITE_OK or stmt == null) return error.SqlitePrepareFailed;

            const transient2: c.sqlite3_destructor_type = @ptrFromInt(@as(usize, @bitCast(@as(isize, -1))));
            rc = c.sqlite3_bind_blob(stmt.?, 1, prefix.ptr, @intCast(prefix.len), transient2);
            if (rc != c.SQLITE_OK) {
                _ = c.sqlite3_finalize(stmt);
                return error.SqliteBindFailed;
            }
        }

        return .{ .stmt = stmt.? };
    }

    pub fn writeBatch(self: *SqliteBackend) !WriteBatch {
        if (builtin.is_test) {
            if (write_batch_attempt_hook) |hook| hook();
        }
        self.write_mutex.lock();
        // The serializer above owns the dedicated write connection for the
        // batch's whole lifetime, so BEGIN can only wait behind a writer
        // outside this process rather than fail behind another lane here.
        if (execSimple(self.write_db, "BEGIN IMMEDIATE") != 0) {
            self.write_mutex.unlock();
            return error.SqliteBeginFailed;
        }
        if (builtin.is_test) {
            if (write_batch_open_hook) |hook| hook();
        }
        return .{ .backend = self, .db = self.write_db };
    }

    // -- Iterator --

    pub const Iterator = struct {
        stmt: ?*c.sqlite3_stmt,
        /// Set when sqlite3_step returned a code that is neither a row nor the end
        /// of the statement (SQLITE_CORRUPT, SQLITE_ABORT, SQLITE_BUSY,
        /// SQLITE_READONLY). check() reports it.
        err: ?anyerror = null,

        pub fn next(self: *Iterator) ?backend.Entry {
            const stmt = self.stmt orelse return null;
            const rc = c.sqlite3_step(stmt);
            // Only SQLITE_ROW is data and only SQLITE_DONE ends the scan; any other
            // code means the scan stopped early, not that the namespace is empty.
            if (rc != c.SQLITE_ROW) {
                if (rc != c.SQLITE_DONE) return self.faulted(rc);
                return null;
            }

            const key_ptr = c.sqlite3_column_blob(stmt, 0);
            const key_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
            const val_ptr = c.sqlite3_column_blob(stmt, 1);
            const val_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 1));

            if (key_ptr == null) return null;

            return .{
                .key = @as([*]const u8, @ptrCast(key_ptr))[0..key_len],
                .value = if (val_ptr) |v| @as([*]const u8, @ptrCast(v))[0..val_len] else "",
            };
        }

        /// Keep the first step fault and end the scan. The result code only exists
        /// here, so it is logged; warn because check() hands the fault to the caller.
        fn faulted(self: *Iterator, rc: c_int) ?backend.Entry {
            if (self.err == null) {
                log.warn("sqlite3_step: rc={d}", .{rc});
                self.err = error.SqliteStepFailed;
            }
            return null;
        }

        pub fn check(self: *Iterator) !void {
            if (self.err) |err| return err;
        }

        pub fn deinit(self: *Iterator) void {
            if (self.stmt) |stmt| _ = c.sqlite3_finalize(stmt);
        }
    };

    // -- WriteBatch --

    pub const WriteBatch = struct {
        backend: *SqliteBackend,
        db: *c.sqlite3,
        /// Ended once commit was attempted (success or failure) or abort
        /// ran: abort() after a commit attempt is a no-op (S9), and a
        /// failed commit never leaves the write connection in a txn a
        /// later abort() would roll back.
        ended: bool = false,

        pub fn put(self: *WriteBatch, ns: []const u8, key: []const u8, value: []const u8) !void {
            try self.backend.insertOn(self.db, ns, key, value, "INSERT OR REPLACE");
        }

        /// SELECT inside the batch's IMMEDIATE transaction: committed
        /// state plus this txn's earlier writes, serialized with other
        /// writers by the database write lock.
        pub fn get(self: *WriteBatch, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
            return self.backend.getOn(self.db, allocator, ns, key);
        }

        pub fn putIfAbsent(self: *WriteBatch, ns: []const u8, key: []const u8, value: []const u8) !void {
            try self.backend.insertOn(self.db, ns, key, value, "INSERT");
        }

        pub fn delete(self: *WriteBatch, ns: []const u8, key: []const u8) !void {
            try self.backend.deleteOn(self.db, ns, key);
        }

        pub fn commit(self: *WriteBatch) !void {
            self.ended = true;
            defer self.backend.write_mutex.unlock();
            if (execSimple(self.db, "COMMIT") != 0) {
                self.rollback();
                return error.SqliteCommitFailed;
            }
        }

        pub fn abort(self: *WriteBatch) void {
            if (self.ended) return;
            self.ended = true;
            defer self.backend.write_mutex.unlock();
            self.rollback();
        }

        fn rollback(self: *WriteBatch) void {
            _ = execSimple(self.db, "ROLLBACK");
        }
    };

    // -- Internal --

    fn canonicalTableCached(self: *SqliteBackend, ns: []const u8) bool {
        for (self.table_cache[0..self.table_count]) |entry| {
            if (std.mem.eql(u8, entry.name_buf[0..entry.name_len], ns)) return true;
        }
        return false;
    }

    /// Whether this connection can see the namespace table. The read
    /// connection never performs DDL: a missing test/unknown namespace is
    /// simply empty. The write connection uses the same sqlite_master probe,
    /// which is transaction-scoped and therefore sees its own uncommitted
    /// CREATE while other connections do not.
    fn tableVisibleOn(self: *SqliteBackend, db: *c.sqlite3, ns: []const u8) !bool {
        if (self.canonicalTableCached(ns)) return true;
        if (ns.len > 64) return error.NameTooLong;
        return sqliteTableExists(db, ns);
    }

    fn ensureWriteTable(self: *SqliteBackend, db: *c.sqlite3, ns: []const u8) !void {
        if (self.canonicalTableCached(ns)) return;
        if (ns.len > 64) return error.NameTooLong;
        if (try sqliteTableExists(db, ns)) return;
        if (try sqliteTableCount(db) >= MAX_TABLES) return error.TooManyTables;
        try createTable(db, ns);
    }

    fn createTable(db: *c.sqlite3, ns: []const u8) !void {
        var sql_buf: [256]u8 = undefined;
        const sql = std.fmt.bufPrint(&sql_buf, "CREATE TABLE IF NOT EXISTS \"{s}\" (key BLOB PRIMARY KEY, value BLOB NOT NULL)", .{ns}) catch
            return error.NameTooLong;
        var sql_z: [256]u8 = undefined;
        @memcpy(sql_z[0..sql.len], sql);
        sql_z[sql.len] = 0;

        const rc = c.sqlite3_exec(db, @ptrCast(sql_z[0..sql.len :0]), null, null, null);
        if (rc != c.SQLITE_OK) {
            log.err("CREATE TABLE failed for namespace '{s}': rc={d}", .{ ns, rc });
            return error.SqliteExecFailed;
        }
    }

    fn sqliteTableExists(db: *c.sqlite3, name: []const u8) !bool {
        const sql = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name COLLATE NOCASE = ?";
        var stmt: ?*c.sqlite3_stmt = null;
        var rc = c.sqlite3_prepare_v2(db, sql, sql.len, &stmt, null);
        if (rc != c.SQLITE_OK or stmt == null) return error.SqlitePrepareFailed;
        defer _ = c.sqlite3_finalize(stmt);

        rc = c.sqlite3_bind_text(stmt.?, 1, name.ptr, @intCast(name.len), c.SQLITE_STATIC);
        if (rc != c.SQLITE_OK) return error.SqliteBindFailed;
        rc = c.sqlite3_step(stmt.?);
        if (rc == c.SQLITE_ROW) return true;
        if (rc == c.SQLITE_DONE) return false;
        return error.SqliteStepFailed;
    }

    fn sqliteTableCount(db: *c.sqlite3) !u32 {
        const sql = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND substr(name, 1, 7) <> 'sqlite_'";
        var stmt: ?*c.sqlite3_stmt = null;
        var rc = c.sqlite3_prepare_v2(db, sql, sql.len, &stmt, null);
        if (rc != c.SQLITE_OK or stmt == null) return error.SqlitePrepareFailed;
        defer _ = c.sqlite3_finalize(stmt);

        rc = c.sqlite3_step(stmt.?);
        if (rc != c.SQLITE_ROW) return error.SqliteStepFailed;
        return @intCast(c.sqlite3_column_int(stmt.?, 0));
    }

    fn execSimple(db: *c.sqlite3, sql: [*:0]const u8) c_int {
        return c.sqlite3_exec(db, sql, null, null, null);
    }
};

// ============================================================================
// Tests
// ============================================================================

/// The per-test database path inside the test's tmpDir: unique per test,
/// and tmp.cleanup removes the directory wholesale (database, WAL and SHM
/// files included), so no fixed names or manual unlinks are needed.
fn testDbPath(tmp: *const std.testing.TmpDir, buf: []u8) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/test.db", .{&tmp.sub_path});
}

test "SqliteBackend: open and close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    db.close();
}

test "SqliteBackend: put and get" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    try db.put("users", "alice", "creds_alice");
    try db.put("users", "bob", "creds_bob");

    const val = try db.get(std.testing.allocator, "users", "alice");
    defer if (val) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("creds_alice", val.?);

    const missing = try db.get(std.testing.allocator, "users", "charlie");
    try std.testing.expect(missing == null);
}

test "SqliteBackend: delete" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    try db.put("users", "alice", "creds");
    try db.delete("users", "alice");

    const val = try db.get(std.testing.allocator, "users", "alice");
    try std.testing.expect(val == null);

    // Deleting non-existent key should not error
    try db.delete("users", "nonexistent");
}

test "SqliteBackend: overwrite value" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    try db.put("users", "alice", "old");
    try db.put("users", "alice", "new");

    const val = try db.get(std.testing.allocator, "users", "alice");
    defer if (val) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("new", val.?);
}

test "SqliteBackend: separate namespaces" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    try db.put("users", "alice", "user_data");
    try db.put("rosters", "alice", "roster_data");

    const u = try db.get(std.testing.allocator, "users", "alice");
    defer if (u) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("user_data", u.?);

    const r = try db.get(std.testing.allocator, "rosters", "alice");
    defer if (r) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("roster_data", r.?);
}

test "SqliteBackend: iterator prefix-bounded" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    try db.put("rosters", "alice\x00bob", "both");
    try db.put("rosters", "alice\x00carol", "to");
    try db.put("rosters", "bob\x00alice", "both");

    var iter = try db.iterator("rosters", "alice\x00");
    defer iter.deinit();

    var count: usize = 0;
    while (iter.next()) |entry| {
        try std.testing.expect(std.mem.startsWith(u8, entry.key, "alice\x00"));
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), count);
}

test "SqliteBackend: iterator honors a prefix past 256 bytes and rejects over-cap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    // Two owners whose scan prefixes share the first 290 bytes: a lost
    // range upper bound or a clipped prefix merges their rows.
    const owner_a = ("a" ** 290) ++ "-first";
    const owner_b = ("a" ** 290) ++ "-other";
    comptime std.debug.assert(std.mem.eql(u8, owner_a[0..290], owner_b[0..290]));

    const ns = comptime backend.registered("rosters");
    const key_a = owner_a ++ "\x00item1";
    const key_b = owner_b ++ "\x00item2";
    try db.put(ns, key_a, "a");
    try db.put(ns, key_b, "b");

    const prefix = owner_a ++ "\x00";

    // Collect-then-delete, the pattern removeAll/destroyRoom callers use.
    var keys: [4][backend.MAX_PREFIX_LEN]u8 = undefined;
    var key_lens: [4]usize = undefined;
    var scanned: usize = 0;
    {
        var iter = try db.iterator(ns, prefix);
        defer iter.deinit();
        while (iter.next()) |entry| {
            if (scanned == keys.len) return error.TooManyEntries;
            @memcpy(keys[scanned][0..entry.key.len], entry.key);
            key_lens[scanned] = entry.key.len;
            scanned += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 1), scanned);
    try std.testing.expectEqualStrings(key_a, keys[0][0..key_lens[0]]);

    for (key_lens[0..scanned], 0..) |len, i| {
        try db.delete(ns, keys[i][0..len]);
    }
    const b_val = try db.get(std.testing.allocator, ns, key_b);
    defer if (b_val) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("b", b_val.?);

    try std.testing.expectError(error.PrefixTooLong, db.iterator(ns, "x" ** (backend.MAX_PREFIX_LEN + 1)));
}

test "SqliteBackend: iterator returns key and value" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    try db.put("data", "key1", "value1");

    var iter = try db.iterator("data", "key");
    defer iter.deinit();

    const entry = iter.next() orelse return error.ExpectedEntry;
    try std.testing.expectEqualStrings("key1", entry.key);
    try std.testing.expectEqualStrings("value1", entry.value);
}

test "SqliteBackend: writeBatch commit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    var batch = try db.writeBatch();
    try batch.put("users", "alice", "a");
    try batch.put("users", "bob", "b");
    try batch.commit();

    const a = try db.get(std.testing.allocator, "users", "alice");
    defer if (a) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("a", a.?);

    const b_val = try db.get(std.testing.allocator, "users", "bob");
    defer if (b_val) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("b", b_val.?);
}

test "SqliteBackend: writeBatch abort" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    var batch = try db.writeBatch();
    try batch.put("users", "alice", "a");
    batch.abort();

    const val = try db.get(std.testing.allocator, "users", "alice");
    try std.testing.expect(val == null);
}

/// Unregistered fixture namespaces stay runtime-shaped so the D7 literal
/// namespace ratchet remains pinned to the pre-existing conformance fixtures.
fn lazyTestNs(comptime name: []const u8, buf: []u8) []const u8 {
    return std.fmt.bufPrint(buf, "{s}", .{name}) catch unreachable;
}

test "SqliteBackend: reads of a missing lazy namespace are empty and create no schema" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();
    var ns_buf: [64]u8 = undefined;
    const ns = lazyTestNs("lazy_read_only", &ns_buf);

    const missing = try db.get(std.testing.allocator, ns, "key");
    try std.testing.expect(missing == null);

    var iter = try db.iterator(ns, "");
    defer iter.deinit();
    try std.testing.expect(iter.next() == null);

    try std.testing.expect(!try SqliteBackend.sqliteTableExists(db.db, ns));
}

test "SqliteBackend: batch lazy schema is invisible to reads until commit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();
    var ns_buf: [64]u8 = undefined;
    const ns = lazyTestNs("lazy_batch_schema", &ns_buf);

    var batch = try db.writeBatch();
    defer batch.abort();
    try batch.put(ns, "key", "value");

    // The write transaction owns its uncommitted CREATE TABLE. It is visible
    // inside that transaction, while the separate read connection must see
    // the namespace as empty rather than borrow the write schema.
    const own = try batch.get(std.testing.allocator, ns, "key");
    defer if (own) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("value", own.?);

    const uncommitted = try db.get(std.testing.allocator, ns, "key");
    try std.testing.expect(uncommitted == null);

    var iter = try db.iterator(ns, "");
    defer iter.deinit();
    try std.testing.expect(iter.next() == null);

    try batch.commit();
    const committed = try db.get(std.testing.allocator, ns, "key");
    defer if (committed) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("value", committed.?);
}

test "SqliteBackend: overlapping lanes consume independent valid invites" {
    const invite_store_mod = @import("invite_store");
    const Store = invite_store_mod.InviteStore(SqliteBackend);
    const Outcome = struct {
        valid: bool = false,
        err: ?anyerror = null,
    };
    const Race = struct {
        var first_open: std.Thread.Semaphore = .{};
        var release_first: std.Thread.Semaphore = .{};
        var second_attempt: std.Thread.Semaphore = .{};
        var attempts: std.atomic.Value(u32) = .init(0);
        var opens: std.atomic.Value(u32) = .init(0);
        var contention_observed: std.atomic.Value(u32) = .init(0);
        var backend_ptr: ?*SqliteBackend = null;

        fn attemptHook() void {
            if (attempts.fetchAdd(1, .acq_rel) != 1) return;
            const sqlite_backend = backend_ptr.?;
            if (sqlite_backend.write_mutex.tryLock()) {
                sqlite_backend.write_mutex.unlock();
            } else {
                _ = contention_observed.fetchAdd(1, .acq_rel);
            }
            second_attempt.post();
        }

        fn openHook() void {
            if (opens.fetchAdd(1, .acq_rel) != 0) return;
            first_open.post();
            release_first.wait();
        }

        fn run(store: *Store, code: []const u8, outcome: *Outcome) void {
            outcome.valid = store.validate(std.heap.c_allocator, code) catch |err| {
                outcome.err = err;
                return;
            };
        }
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();
    var store = Store.init(&db);
    try store.create("INV-sqlite-a", 1, 0);
    try store.create("INV-sqlite-b", 1, 0);

    Race.backend_ptr = &db;
    write_batch_attempt_hook = Race.attemptHook;
    write_batch_open_hook = Race.openHook;

    var first: Outcome = .{};
    var second: Outcome = .{};
    var first_thread: ?std.Thread = null;
    var second_thread: ?std.Thread = null;
    defer {
        // A failed spawn or assertion must not strand the first worker in
        // openHook (or the second behind write_mutex) and hang the suite.
        Race.release_first.post();
        if (first_thread) |thread| {
            thread.join();
            first_thread = null;
        }
        if (second_thread) |thread| {
            thread.join();
            second_thread = null;
        }
        write_batch_attempt_hook = null;
        write_batch_open_hook = null;
        Race.backend_ptr = null;
    }

    first_thread = try std.Thread.spawn(.{}, Race.run, .{ &store, "INV-sqlite-a", &first });
    Race.first_open.wait();
    second_thread = try std.Thread.spawn(.{}, Race.run, .{ &store, "INV-sqlite-b", &second });
    Race.second_attempt.wait();

    // The second validate probed write ownership while the first transaction
    // is still open. A failed try-lock is proof that it reached the serializer
    // in the overlap window; without that observation the scheduler could
    // hide the old shared-connection BEGIN race.
    try std.testing.expectEqual(@as(u32, 1), Race.opens.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), Race.contention_observed.load(.acquire));
    Race.release_first.post();
    if (first_thread) |thread| {
        thread.join();
        first_thread = null;
    }
    if (second_thread) |thread| {
        thread.join();
        second_thread = null;
    }

    try std.testing.expect(first.err == null);
    try std.testing.expect(second.err == null);
    try std.testing.expect(first.valid);
    try std.testing.expect(second.valid);
    try std.testing.expectEqual(@as(u32, 2), Race.opens.load(.acquire));

    const a = (try store.get(std.testing.allocator, "INV-sqlite-a")).?;
    try std.testing.expectEqual(@as(u16, 1), a.current_uses);
    const b = (try store.get(std.testing.allocator, "INV-sqlite-b")).?;
    try std.testing.expectEqual(@as(u16, 1), b.current_uses);
}

test "SqliteBackend: a second connection on a busy database reports SqliteBeginFailed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);

    var a = try SqliteBackend.open(path, .{});
    defer a.close();
    var b = try SqliteBackend.open(path, .{});
    defer b.close();

    // The open default is five seconds; keep the BUSY window short so the
    // test proves the error path rather than the timeout.
    _ = c.sqlite3_busy_timeout(b.write_db, 10);

    // WAL allows one writer. a holds the write lock; b's BEGIN IMMEDIATE
    // retries for 10 ms and must surface the failure, not join the txn.
    var held = try a.writeBatch();
    defer held.abort();

    try std.testing.expectError(error.SqliteBeginFailed, b.writeBatch());
}

/// sqlite3_commit_hook callback that vetoes the commit: SQLite rolls the
/// transaction back and the COMMIT statement fails, the way a busy or full
/// database fails one. The fault hook for the commit-failure tests.
fn vetoCommit(_: ?*anyopaque) callconv(.c) c_int {
    return 1;
}

test "SqliteBackend: a failed COMMIT ends the batch: a later abort is a no-op" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    // Fault hook: every COMMIT fails while installed.
    _ = c.sqlite3_commit_hook(db.write_db, vetoCommit, null);

    var b1 = try db.writeBatch();
    try b1.put("users", "alice", "a");
    try std.testing.expectError(error.SqliteCommitFailed, b1.commit());
    // The commit attempt ended the batch: abort() can never ROLLBACK the
    // shared connection a second time (S9).
    try std.testing.expect(b1.ended);

    _ = c.sqlite3_commit_hook(db.write_db, null, null);

    var b2 = try db.writeBatch();
    try b2.put("users", "bob", "b");
    b1.abort(); // no-op
    try b2.commit();

    const v = try db.get(std.testing.allocator, "users", "bob");
    defer if (v) |x| std.testing.allocator.free(x);
    try std.testing.expectEqualStrings("b", v.?);
}

test "SqliteBackend: a failed COMMIT rolls back lazy schema" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    _ = c.sqlite3_commit_hook(db.write_db, vetoCommit, null);

    var b1 = try db.writeBatch();
    // A namespace outside the canonical set: its CREATE TABLE lives and
    // dies with the failed transaction.
    try b1.put("scratch", "k", "v");
    try std.testing.expectError(error.SqliteCommitFailed, b1.commit());
    try std.testing.expect(!try SqliteBackend.sqliteTableExists(db.write_db, "scratch"));

    _ = c.sqlite3_commit_hook(db.write_db, null, null);

    // The rolled-back CREATE TABLE left no catalog or schema residue, so
    // the namespace is usable again on demand.
    var b2 = try db.writeBatch();
    try b2.put("scratch", "k2", "v2");
    try b2.commit();
    const v = try db.get(std.testing.allocator, "scratch", "k2");
    defer if (v) |x| std.testing.allocator.free(x);
    try std.testing.expectEqualStrings("v2", v.?);
}

test "SqliteBackend: case-variant lazy namespace reads see committed rows" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    var mixed_buf: [64]u8 = undefined;
    var variant_buf: [64]u8 = undefined;
    const mixed = lazyTestNs("LazyCaseNs", &mixed_buf);
    const variant = lazyTestNs("lazycasens", &variant_buf);

    try db.put(mixed, "key1", "value1");
    // SQLite resolves the quoted INSERT target to the existing mixed-case
    // table. The schema visibility probe must use that same comparison so
    // the row is readable rather than hidden behind an exact-case catalog miss.
    try db.put(variant, "key2", "value2");

    const first = try db.get(std.testing.allocator, variant, "key1");
    defer if (first) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("value1", first.?);
    const second = try db.get(std.testing.allocator, variant, "key2");
    defer if (second) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("value2", second.?);

    var iter = try db.iterator(variant, "");
    defer iter.deinit();
    var rows: usize = 0;
    while (iter.next()) |entry| {
        if (std.mem.eql(u8, entry.key, "key1")) {
            try std.testing.expectEqualStrings("value1", entry.value);
            rows += 1;
        } else if (std.mem.eql(u8, entry.key, "key2")) {
            try std.testing.expectEqualStrings("value2", entry.value);
            rows += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 2), rows);
}

test "SqliteBackend: cap does not block a case-variant existing lazy namespace" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    const extra_capacity: usize = MAX_TABLES - backend.canonical_namespaces.len;
    var mixed_buf: [64]u8 = undefined;
    var variant_buf: [64]u8 = undefined;
    const mixed = lazyTestNs("LazyCapCase", &mixed_buf);
    const variant = lazyTestNs("lazycapcase", &variant_buf);
    try db.put(mixed, "key1", "value1");

    var ns_bufs: [MAX_TABLES + 1][64]u8 = undefined;
    for (1..extra_capacity) |i| {
        const ns = std.fmt.bufPrint(&ns_bufs[i], "lazy_casecap_{d}", .{i}) catch unreachable;
        try db.put(ns, "k", "v");
    }

    // The catalog is at MAX_TABLES here, but the case-variant namespace is
    // the same SQLite object. Recognizing it must come before the new-table
    // cap, so the write reaches the existing table instead of failing.
    try db.put(variant, "key2", "value2");
    const second = try db.get(std.testing.allocator, variant, "key2");
    defer if (second) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("value2", second.?);

    const over_cap = std.fmt.bufPrint(&ns_bufs[extra_capacity], "lazy_casecap_{d}", .{extra_capacity}) catch unreachable;
    try std.testing.expectError(error.TooManyTables, db.put(over_cap, "k", "v"));
}

test "SqliteBackend: lazy namespace cap is enforced without a shared cache" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    const extra_capacity: usize = MAX_TABLES - backend.canonical_namespaces.len;
    var ns_bufs: [MAX_TABLES + 1][64]u8 = undefined;
    for (0..extra_capacity) |i| {
        const ns = std.fmt.bufPrint(&ns_bufs[i], "lazy_cap_{d}", .{i}) catch unreachable;
        try db.put(ns, "k", "v");
    }

    const over_cap = std.fmt.bufPrint(&ns_bufs[extra_capacity], "lazy_cap_{d}", .{extra_capacity}) catch unreachable;
    try std.testing.expectError(error.TooManyTables, db.put(over_cap, "k", "v"));
}

test "SqliteBackend: a failed COMMIT that leaves the txn open is rolled back" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    // A deferred foreign key violation fails COMMIT with the transaction
    // still open, so only the batch's own ROLLBACK ends it. A vetoed commit
    // (the fault hook above) proves nothing here: SQLite rolls that one back
    // itself.
    const setup_rc = c.sqlite3_exec(db.write_db,
        \\PRAGMA foreign_keys = ON;
        \\CREATE TABLE parent (id INTEGER PRIMARY KEY);
        \\CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES parent(id));
        \\CREATE TRIGGER users_child AFTER INSERT ON "users"
        \\BEGIN INSERT INTO child (parent_id) VALUES (999); END;
    , null, null, null);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), setup_rc);
    // The pragma switches itself off at every commit, so it is set after the
    // DDL and applies to the batch's transaction.
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_exec(db.write_db, "PRAGMA defer_foreign_keys = ON", null, null, null));

    const users = comptime backend.registered("users");
    var b1 = try db.writeBatch();
    try b1.put(users, "alice", "a");
    try std.testing.expectError(error.SqliteCommitFailed, b1.commit());
    try std.testing.expect(b1.ended);

    // Drop the trigger outside any transaction: the failed one is gone.
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_exec(db.write_db, "DROP TRIGGER users_child", null, null, null));

    // The connection begins again, so the ROLLBACK ran; the insert is gone.
    var b2 = try db.writeBatch();
    try b2.put(users, "bob", "b");
    try b2.commit();

    const alice = try db.get(std.testing.allocator, users, "alice");
    defer if (alice) |v| std.testing.allocator.free(v);
    try std.testing.expect(alice == null);

    const bob = try db.get(std.testing.allocator, users, "bob");
    defer if (bob) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("b", bob.?);
}

test "SqliteBackend: putIfAbsent conflicts on committed and same-batch keys" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);

    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    var b1 = try db.writeBatch();
    try b1.putIfAbsent("users", "alice", "v1");
    // The plain INSERT inside the open txn sees its own earlier insert.
    try std.testing.expectError(error.Conflict, b1.putIfAbsent("users", "alice", "v2"));
    try b1.commit();

    var b2 = try db.writeBatch();
    defer b2.abort();
    try std.testing.expectError(error.Conflict, b2.putIfAbsent("users", "alice", "v3"));
    // A constraint error inside the txn does not lose the row.
    const got = try db.get(std.testing.allocator, "users", "alice");
    defer std.testing.allocator.free(got.?);
    try std.testing.expectEqualStrings("v1", got.?);
}

test "SqliteBackend: reopen preserves data" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    {
        var db = try SqliteBackend.open(path, .{});
        try db.put("users", "alice", "persisted");
        db.close();
    }
    {
        var db = try SqliteBackend.open(path, .{});
        defer db.close();
        const val = try db.get(std.testing.allocator, "users", "alice");
        defer if (val) |v| std.testing.allocator.free(v);
        try std.testing.expectEqualStrings("persisted", val.?);
    }
}

fn expectPrefixScan(db: anytype, ns: []const u8, prefix: []const u8, want: usize) !void {
    var iter = try db.iterator(ns, prefix);
    defer iter.deinit();
    var n: usize = 0;
    while (iter.next()) |e| {
        try std.testing.expect(std.mem.startsWith(u8, e.key, prefix));
        n += 1;
    }
    try iter.check();
    try std.testing.expectEqual(want, n);
}

test "SqliteBackend: iterator scan over 0xFF tails, empty prefix, a shared-head owner and the exact cap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();
    const ns = comptime backend.registered("rosters");

    // Keys that stress the lexicographic edges of a prefix scan: trailing
    // 0xFF bytes, a key sitting on the computed upper bound, and all-0xFF
    // prefixes. The counts pin the sorted order the scan must honor.
    const ks = [_][]const u8{ "ab\xFE\xFF", "ab\xFF", "ab\xFF\x00x", "ab\xFF\xFF", "ac", "\xFF\xFE", "\xFF\xFF", "\xFF\xFF\x01" };
    for (ks) |k| try db.put(ns, k, "v");
    try expectPrefixScan(&db, ns, "ab\xFF", 3);
    try expectPrefixScan(&db, ns, "ab\xFE", 1);
    try expectPrefixScan(&db, ns, "\xFF\xFF", 2);
    try expectPrefixScan(&db, ns, "\xFF", 3);
    try expectPrefixScan(&db, ns, "", 8);

    // Two owners sharing a 296-byte head: a clipped seek or compare merges
    // their rows.
    const owner_a = ("a" ** 290) ++ "-first\x00";
    const owner_b = ("a" ** 290) ++ "-other\x00";
    try db.put(ns, owner_a ++ "i", "a");
    try db.put(ns, owner_b ++ "i", "b");
    try expectPrefixScan(&db, ns, owner_b, 1);
    try expectPrefixScan(&db, ns, owner_a, 1);

    // An exact-cap prefix must be accepted and matched, not rejected.
    const cap = "c" ** backend.MAX_PREFIX_LEN;
    try db.put(ns, cap, "c");
    try expectPrefixScan(&db, ns, cap, 1);
    try expectPrefixScan(&db, ns, cap[0 .. backend.MAX_PREFIX_LEN - 1], 1);
}

const damaged_row_count = 2000;
const damaged_mid_key = "alice\x00m1500";

/// Rows for one owner spread over several pages, so a scan of the range reads
/// real rows before it reaches the page that gets broken.
fn seedDamagedRows(path: []const u8) !void {
    var db = try SqliteBackend.open(path, .{});
    defer db.close();
    const ns = comptime backend.registered("messages");
    var key_buf: [32]u8 = undefined;
    var i: usize = 0;
    while (i < damaged_row_count) : (i += 1) {
        const key = try std.fmt.bufPrint(&key_buf, "alice\x00m{d}", .{i});
        try db.put(ns, key, "x" ** 96);
    }
}

/// Name the page that carries `needle` a page type SQLite does not know, which
/// is what a torn write or bit-rotted block looks like. The file header stays
/// intact, so the open succeeds and only a read that reaches that page faults.
fn breakPageOfType(path: []const u8, needle: []const u8) !void {
    var file = try std.fs.cwd().openFile(path, .{ .mode = .read_write });
    defer file.close();
    const buf = try std.testing.allocator.alloc(u8, @intCast((try file.stat()).size));
    defer std.testing.allocator.free(buf);
    _ = try file.preadAll(buf, 0);

    // The page size is big-endian at offset 16 of the file header.
    const page_size: usize = (@as(usize, buf[16]) << 8) | buf[17];
    try std.testing.expect(page_size >= 512);
    const at = std.mem.indexOf(u8, buf, needle) orelse return error.RowPageMissing;
    const start = at / page_size * page_size;
    // Page 1 holds the file header: breaking it fails the open rather than the
    // scan, which is a different question.
    try std.testing.expect(start >= 2 * page_size);
    try file.pwriteAll("\xff", start);
}

test "SqliteBackend: a scan that reaches a malformed page reports the fault, not the end" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testDbPath(&tmp, &path_buf);
    const ns = comptime backend.registered("messages");

    try seedDamagedRows(path);
    {
        // Control: every row reads while the pages are intact, so the verdict
        // below is about the broken page and not about a database that never opened.
        var whole = try SqliteBackend.open(path, .{});
        defer whole.close();
        try expectPrefixScan(&whole, ns, "alice\x00", damaged_row_count);
    }

    try breakPageOfType(path, damaged_mid_key);
    var db = try SqliteBackend.open(path, .{});
    defer db.close();

    var it = try db.iterator(ns, "alice\x00");
    defer it.deinit();
    var rows: usize = 0;
    while (it.next()) |_| rows += 1;
    // The scan read part of the range and then stopped: fewer rows than the
    // namespace holds, with the fault recorded. Without check() this pair is
    // indistinguishable from an owner whose rows were all deleted.
    try std.testing.expect(rows > 0);
    try std.testing.expect(rows < damaged_row_count);
    try std.testing.expectError(error.SqliteStepFailed, it.check());

    // A namespace this scan never reaches still answers "no rows" without a fault.
    var absent = try db.iterator(ns, "nobody\x00");
    defer absent.deinit();
    try std.testing.expectEqual(null, absent.next());
    try absent.check();
}
