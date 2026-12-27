//! # RocksDB Storage Backend
//!
//! Implements the StorageBackend trait using RocksDB's C API.
//! Namespaces map to column families, cached on first access.
//! Links against system librocksdb (databases/rocksdb in FreeBSD ports).

const std = @import("std");
const backend = @import("backend");
const c = @cImport(@cInclude("rocksdb/c.h"));

const log = std.log.scoped(.rocksdb_store);

const MAX_COLUMN_FAMILIES = 24;

/// Attempts `openStableReadOnly` makes before it gives up on a settling store.
const stable_open_attempts = 8;

/// Test-only seam: runs right after a read-only RocksDB open returns, before the
/// caller can check the store version. A test uses it to land a real writer
/// flush inside the window that open just crossed.
var read_only_open_hook: ?*const fn () void = null;

const CfCacheEntry = struct {
    name_buf: [64]u8,
    name_len: u8,
    handle: *c.rocksdb_column_family_handle_t,
};

pub const Backend = RocksDbBackend;

pub const RocksDbBackend = struct {
    db: *c.rocksdb_t,
    options: *c.rocksdb_options_t,
    read_opts: *c.rocksdb_readoptions_t,
    /// Write options exist only for a writable open. Null means every write
    /// path must refuse, and close() must not destroy a handle never made.
    write_opts: ?*c.rocksdb_writeoptions_t,
    /// Set from OpenOptions.read_only. A read-only open takes no LOCK file,
    /// so it coexists with the daemon that holds the store writable.
    read_only: bool,
    /// Set from OpenOptions.create on a writable open. It gates canonical
    /// column family creation at open() and lazy creation on first use; a
    /// false value means this open never adds a column family.
    can_create_cfs: bool,
    cf_cache: [MAX_COLUMN_FAMILIES]CfCacheEntry,
    cf_count: u32,
    path_buf: [4096]u8,
    path_len: usize,
    compound_mutex: std.Thread.Mutex = .{},
    /// Guards cf_cache lookups/appends (S9): canonical column families are
    /// created at open(); the lock covers only test/unknown names.
    cf_lock: std.Thread.Mutex = .{},
    /// Serializes putIfAbsent claim checks in this process; held by a batch
    /// from its first putIfAbsent until the batch ends.
    claim_mutex: std.Thread.Mutex = .{},
    /// RocksDB reads are MVCC snapshots and cannot observe a half-applied
    /// write, so they do not need the store's compound lock (S9).
    pub const reads_are_snapshot = true;

    /// putIfAbsent claim checks run under claim_mutex, which only orders
    /// batches inside this process. Nothing stops a second daemon on the
    /// same DB from interleaving a claim, so OIDC account binding is not
    /// safe on this backend.
    pub const cross_process_claims = false;

    comptime {
        backend.assertProbeBackend(RocksDbBackend);
    }

    /// Open a store, honoring `opts.read_only` and `opts.create`.
    ///
    /// - read-only: RocksDB takes no LOCK file and replays the live WAL, so
    ///   writes the holding process has not flushed into a table are visible.
    ///   Nothing is created; a store that is not there is `error.FileNotFound`
    ///   and a directory holding data files without CURRENT is
    ///   `error.RocksDbDamaged`.
    /// - writable with `create = false`: read-write, but the create flags stay
    ///   off, so a missing store is `error.FileNotFound` and a namespace that
    ///   was never created stays absent.
    /// - writable with `create = true`: creates the database and the canonical
    ///   column families. Store files with no CURRENT are refused here as they are
    ///   for a no-create open: writing a fresh store over them would replace a
    ///   damaged archive with an empty one and drop the table files a restore can
    ///   still read.
    ///
    /// `max_namespaces` and `map_size` are LMDB knobs and unused here;
    /// MAX_COLUMN_FAMILIES bounds the column families this backend can hold.
    pub fn open(path: []const u8, opts: backend.OpenOptions) !RocksDbBackend {
        if (path.len >= 4096) return error.NameTooLong;

        var path_z: [4096]u8 = undefined;
        @memcpy(path_z[0..path.len], path);
        path_z[path.len] = 0;
        const path_c: [*:0]const u8 = @ptrCast(path_z[0..path.len :0]);

        const read_only = opts.read_only;
        const can_create_cfs = opts.create and !read_only;
        // Classifying the path before the first RocksDB call is what keeps a
        // no-create open from creating the directory, the database, a column
        // family or a LOCK file, and what keeps a create open from writing a fresh
        // store over a half-restored one.
        switch (try storeState(path_z[0..path.len])) {
            .present => {},
            .missing => {
                if (!can_create_cfs) return error.FileNotFound;
            },
            // Files without CURRENT mean a store that was half restored; reading it
            // as empty would answer "no data" for an account whose archive rows are
            // on disk, and creating over it loses those files.
            .damaged => return error.RocksDbDamaged,
        }

        const options = try makeOptions(can_create_cfs, read_only);
        if (can_create_cfs) return openCreate(path, path_c, options);
        return openExisting(path, path_c, options, read_only);
    }

    /// Options for one open. The create flags stay off unless this open may add
    /// column families, and the write tuning only applies to a writer.
    fn makeOptions(can_create_cfs: bool, read_only: bool) !*c.rocksdb_options_t {
        const options = c.rocksdb_options_create() orelse return error.OutOfMemory;
        const create: u8 = @intFromBool(can_create_cfs);
        c.rocksdb_options_set_create_if_missing(options, create);
        c.rocksdb_options_set_create_missing_column_families(options, create);
        c.rocksdb_options_set_compression(options, c.rocksdb_lz4_compression);
        if (read_only) return options;

        // Write performance tuning: reduce compaction stall impact on the event loop.
        // - 4 write buffers (default 2): more runway before L0 flush is forced
        // - 128MB write buffer (default 64MB): less frequent flushes
        // - L0 slowdown at 20 files (default 20): keep default, avoids premature throttle
        // - L0 stop at 36 files (default 36): keep default
        // - Max background jobs 4 (default 1): parallel compaction + flush
        // - Bytes-per-sync 1MB: spread fsync over time, avoid write stalls from OS page cache flush
        c.rocksdb_options_set_max_write_buffer_number(options, 4);
        c.rocksdb_options_set_write_buffer_size(options, 128 * 1024 * 1024);
        c.rocksdb_options_set_max_background_jobs(options, 4);
        c.rocksdb_options_set_bytes_per_sync(options, 1024 * 1024);
        // Bound the WAL so a reader's replay stays inside the auth exchange
        // deadline: a read-only open replays the live WAL, and replay time
        // follows its size (a 1 GiB WAL measured 4.8 to 5.9 s to open on
        // RocksDB 11.1.2). 256 MiB costs more frequent flushes on writes.
        c.rocksdb_options_set_max_total_wal_size(options, 256 * 1024 * 1024);
        return options;
    }

    /// What a probe path holds before any RocksDB call: a store, nothing, or a
    /// directory of store files with no CURRENT (damaged or half restored).
    const StoreState = enum { present, missing, damaged };

    /// Classify a probe path. A missing path or a path that is not a directory
    /// means no store; any other fault propagates, because a fault is not
    /// emptiness. CURRENT missing counts as no store only while the directory
    /// holds no manifest, table or WAL file: those files without CURRENT are a
    /// damaged archive, and reading one as empty would let a new login claim an
    /// account whose data is already on disk.
    fn storeState(dir_path: []const u8) !StoreState {
        var dir = std.fs.cwd().openDir(dir_path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return .missing,
            else => return err,
        };
        defer dir.close();
        dir.access("CURRENT", .{}) catch |err| switch (err) {
            error.FileNotFound => return if (try hasStoreData(&dir)) .damaged else .missing,
            else => return err,
        };
        return .present;
    }

    /// True when a directory holds RocksDB data files: a manifest, a table or a
    /// WAL. LOCK, LOG and OPTIONS-* do not count; a write open that failed early
    /// leaves exactly those behind without ever having stored a row.
    fn hasStoreData(dir: *std.fs.Dir) !bool {
        var it = dir.iterate();
        while (try it.next()) |entry| {
            if (isStateFile(entry.name)) return true;
        }
        return false;
    }

    /// The store version as far as a reader can tell from the directory: the
    /// CURRENT line plus the identity (size, mtime, inode) of the manifest it
    /// names. A flush or a recovery appends a version edit to that manifest and a
    /// restore rewrites CURRENT, so any change that can hide a committed row from a
    /// fresh read-only open moves this marker.
    ///
    /// A plain manifest size is not enough: RocksDB preallocates the MANIFEST, so an
    /// append can leave `st_size` alone and only the mtime shows it. A WAL append is
    /// deliberately not part of the marker. A committed row lives in the WAL until a
    /// flush moves it into a table, and a read-only open replays the live WAL, so an
    /// append cannot hide a row; demanding a marker that moves on every commit would
    /// never settle against an archive with a writer on it and would refuse logins
    /// that have nothing wrong with them.
    const ProbeMarker = struct {
        current: [64]u8 = undefined,
        current_len: u8 = 0,
        manifest_size: u64 = 0,
        manifest_mtime: i128 = 0,
        manifest_ino: std.fs.File.INode = 0,

        fn same(self: ProbeMarker, other: ProbeMarker) bool {
            if (self.current_len != other.current_len) return false;
            if (self.manifest_size != other.manifest_size) return false;
            if (self.manifest_mtime != other.manifest_mtime) return false;
            if (self.manifest_ino != other.manifest_ino) return false;
            const mine = self.current[0..self.current_len];
            const theirs = other.current[0..other.current_len];
            return std.mem.eql(u8, mine, theirs);
        }
    };

    /// True for the names that carry store state: a manifest, a table, a live log
    /// or a retired one. LOCK, LOG, OPTIONS-* and preallocation temps stay out, so a
    /// write open that failed early is not mistaken for data.
    fn isStateFile(name: []const u8) bool {
        if (std.mem.startsWith(u8, name, "MANIFEST-")) return true;
        if (std.mem.endsWith(u8, name, ".sst")) return true;
        return std.mem.endsWith(u8, name, ".log") or std.mem.endsWith(u8, name, ".log.archived");
    }

    /// Read the version marker. Null means the path holds no store, which a
    /// caller reads as no data; `error.RocksDbDamaged` means data files with no
    /// CURRENT; `error.RocksDbUnstable` means the store moved while it was being
    /// read, which is a reason to try again.
    fn captureMarker(path: []const u8) !?ProbeMarker {
        var dir = std.fs.cwd().openDir(path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return null,
            else => return err,
        };
        defer dir.close();

        var name_buf: [64]u8 = undefined;
        var file = dir.openFile("CURRENT", .{}) catch |err| switch (err) {
            error.FileNotFound => return if (try hasStoreData(&dir)) error.RocksDbDamaged else null,
            else => return err,
        };
        defer file.close();
        const read = try file.readAll(&name_buf);
        const name = std.mem.trim(u8, name_buf[0..read], " \t\r\n");
        if (name.len == 0 or name.len == name_buf.len) return error.RocksDbUnstable;

        // The manifest CURRENT names carries this version's edits, so its identity
        // is the version. A missing or unreadable one means the store moved while
        // it was being read.
        const stat = dir.statFile(name) catch |err| {
            log.warn("stable open of {s}: manifest {s} unreadable ({s})", .{
                path, name, @errorName(err),
            });
            return error.RocksDbUnstable;
        };
        var marker = ProbeMarker{};
        @memcpy(marker.current[0..name.len], name);
        marker.current_len = @intCast(name.len);
        marker.manifest_size = stat.size;
        marker.manifest_mtime = stat.mtime;
        marker.manifest_ino = stat.inode;
        return marker;
    }

    /// Read-only open that returns only a handle whose view of the store is
    /// provably complete, for callers that treat "no data" as a decision.
    ///
    /// A fresh read-only open reads the MANIFEST and then lists the live WAL. A
    /// flush that lands between those two reads leaves a committed row in
    /// neither, so the row is invisible and the handle cannot tell. A reader can
    /// tolerate that; a claim probe cannot, because the answer it is missing is
    /// the one that would have refused the claim.
    ///
    /// Each attempt captures the version marker before the open and again after
    /// it. A marker that moved means the open crossed a version change, so the
    /// handle is closed and the attempt repeated, up to `stable_open_attempts`
    /// times. Outcomes:
    ///
    /// - stable handle: the open crossed no version change.
    /// - `error.FileNotFound`: no store, which is no data.
    /// - `error.RocksDbDamaged`: data files with no CURRENT.
    /// - `error.RocksDbUnstable`: the marker never settled.
    ///
    /// `opts` supplies the open knobs only; read-only and no-create are forced.
    pub fn openStableReadOnly(path: []const u8, opts: backend.OpenOptions) !RocksDbBackend {
        var probe_opts = opts;
        probe_opts.read_only = true;
        probe_opts.create = false;

        var attempt: usize = 0;
        while (attempt < stable_open_attempts) : (attempt += 1) {
            const before = (captureMarker(path) catch |err| {
                // A CURRENT caught mid-rewrite is a reason to try again, not a
                // verdict. Damaged and every other fault are verdicts.
                if (err == error.RocksDbUnstable) continue;
                return err;
            }) orelse return error.FileNotFound;
            var db = open(path, probe_opts) catch |err| switch (err) {
                // The store can appear, vanish or be replaced between the marker
                // read and the open, so neither answer stands; re-read it.
                error.FileNotFound, error.RocksDbDamaged, error.RocksDbOpenFailed => continue,
                else => return err,
            };
            const after = captureMarker(path) catch |err| {
                db.close();
                if (err == error.RocksDbUnstable) continue;
                return err;
            };
            if (after) |marker| {
                if (marker.same(before)) return db;
            }
            // CURRENT is gone or moved: the snapshot this handle holds is not
            // the one the marker described.
            db.close();
        }
        log.warn("stable read-only open of {s} did not settle in {d} attempts", .{
            path,
            stable_open_attempts,
        });
        return error.RocksDbUnstable;
    }

    /// Column families RocksDB reported for a store. The name list belongs to
    /// the C layer until destroy() runs.
    const CfList = struct {
        ptr: [*c][*c]u8,
        len: usize,

        fn names(self: CfList) []const [*c]u8 {
            return self.ptr[0..self.len];
        }

        fn destroy(self: CfList) void {
            c.rocksdb_list_column_families_destroy(self.ptr, @intCast(self.len));
        }
    };

    /// Existing column family names, or null when the path cannot be listed.
    /// A no-create open only asks after CURRENT proved the store exists, so a
    /// null result there is a real fault rather than a fresh path.
    fn listCfs(options: *c.rocksdb_options_t, path_c: [*:0]const u8) ?CfList {
        var count: usize = 0;
        var err: [*c]u8 = null;
        const ptr = c.rocksdb_list_column_families(options, path_c, &count, &err) orelse {
            if (err != null) c.rocksdb_free(@ptrCast(err));
            return null;
        };
        if (err != null) {
            c.rocksdb_free(@ptrCast(err));
            c.rocksdb_list_column_families_destroy(ptr, @intCast(count));
            return null;
        }
        return .{ .ptr = ptr, .len = count };
    }

    /// Open a store that already exists, read-only or read-write with creation
    /// refused. RocksDB needs every existing family listed, so all of them are
    /// opened and cached and no canonical family is created.
    fn openExisting(
        path: []const u8,
        path_c: [*:0]const u8,
        options: *c.rocksdb_options_t,
        read_only: bool,
    ) !RocksDbBackend {
        const listed = listCfs(options, path_c) orelse {
            c.rocksdb_options_destroy(options);
            return error.RocksDbOpenFailed;
        };
        defer listed.destroy();
        if (listed.len > MAX_COLUMN_FAMILIES) {
            c.rocksdb_options_destroy(options);
            return error.TooManyColumnFamilies;
        }
        return openAllCfs(path, path_c, options, listed, read_only, false);
    }

    /// Writable create open. An existing store opens with the families it
    /// already has; a path that is not a store yet is created with the default
    /// family. Both then get the canonical families.
    fn openCreate(
        path: []const u8,
        path_c: [*:0]const u8,
        options: *c.rocksdb_options_t,
    ) !RocksDbBackend {
        const listed = listCfs(options, path_c) orelse return openFresh(path, path_c, options);
        defer listed.destroy();
        if (listed.len > MAX_COLUMN_FAMILIES) {
            c.rocksdb_options_destroy(options);
            return error.TooManyColumnFamilies;
        }
        var self = try openAllCfs(path, path_c, options, listed, false, true);
        errdefer self.close();
        try self.ensureCanonicalCfs();
        return self;
    }

    /// First open of a path that is not a store yet: create the database with
    /// only the default family, then add the canonical families.
    fn openFresh(
        path: []const u8,
        path_c: [*:0]const u8,
        options: *c.rocksdb_options_t,
    ) !RocksDbBackend {
        const io = try IoOptions.create(false, options);

        var err: [*c]u8 = null;
        const db = c.rocksdb_open(options, path_c, &err) orelse {
            if (err != null) {
                log.err("rocksdb_open: {s}", .{std.mem.span(err)});
                c.rocksdb_free(@ptrCast(err));
            }
            // The backend does not own the option objects yet, so this call
            // still cleans them up itself.
            io.destroy(options);
            return error.RocksDbOpenFailed;
        };

        var self = RocksDbBackend{
            .db = db,
            .options = options,
            .read_opts = io.read,
            .write_opts = io.write,
            .read_only = false,
            .can_create_cfs = true,
            .cf_cache = undefined,
            .cf_count = 0,
            .path_buf = undefined,
            .path_len = path.len,
        };
        @memcpy(self.path_buf[0..path.len], path);
        errdefer self.close();
        try self.ensureCanonicalCfs();
        return self;
    }

    /// The per-operation option objects a backend holds: reads always, writes
    /// only when the open is writable.
    const IoOptions = struct {
        read: *c.rocksdb_readoptions_t,
        write: ?*c.rocksdb_writeoptions_t,

        /// Create the read options, plus write options for a writable open. The
        /// database options are released here on failure, so a caller that has
        /// not taken ownership yet has nothing left to clean up.
        fn create(read_only: bool, db_options: *c.rocksdb_options_t) !IoOptions {
            const read = c.rocksdb_readoptions_create() orelse {
                c.rocksdb_options_destroy(db_options);
                return error.OutOfMemory;
            };
            if (read_only) return .{ .read = read, .write = null };
            const write = c.rocksdb_writeoptions_create() orelse {
                c.rocksdb_readoptions_destroy(read);
                c.rocksdb_options_destroy(db_options);
                return error.OutOfMemory;
            };
            return .{ .read = read, .write = write };
        }

        /// Release both option sets and the database options the open handed out.
        fn destroy(self: IoOptions, db_options: *c.rocksdb_options_t) void {
            c.rocksdb_readoptions_destroy(self.read);
            if (self.write) |wo| c.rocksdb_writeoptions_destroy(wo);
            c.rocksdb_options_destroy(db_options);
        }
    };

    /// Open every existing column family in one call and cache the non-default
    /// handles. `read_only` selects the entry point that takes no LOCK file and
    /// replays the live WAL; `can_create_cfs` records whether this backend may
    /// add a family later.
    fn openAllCfs(
        path: []const u8,
        path_c: [*:0]const u8,
        options: *c.rocksdb_options_t,
        listed: CfList,
        read_only: bool,
        can_create_cfs: bool,
    ) !RocksDbBackend {
        const io = try IoOptions.create(read_only, options);
        errdefer io.destroy(options);

        var cf_opts: [MAX_COLUMN_FAMILIES]*c.rocksdb_options_t = undefined;
        var cf_ptrs: [MAX_COLUMN_FAMILIES][*c]const u8 = undefined;
        var cf_handles: [MAX_COLUMN_FAMILIES]?*c.rocksdb_column_family_handle_t = undefined;
        for (listed.names(), 0..) |name_ptr, i| {
            cf_opts[i] = options;
            cf_ptrs[i] = @ptrCast(name_ptr);
        }

        var err: [*c]u8 = null;
        const db = if (read_only)
            c.rocksdb_open_for_read_only_column_families(
                options,
                path_c,
                @intCast(listed.len),
                @ptrCast(&cf_ptrs),
                @ptrCast(&cf_opts),
                @ptrCast(&cf_handles),
                0,
                &err,
            )
        else
            c.rocksdb_open_column_families(
                options,
                path_c,
                @intCast(listed.len),
                @ptrCast(&cf_ptrs),
                @ptrCast(&cf_opts),
                @ptrCast(&cf_handles),
                &err,
            );
        const opened = db orelse return openFault(read_only, err);

        // Seam for a test that needs to land a write in the window this open
        // just crossed, before its caller can check the store version.
        if (read_only) if (read_only_open_hook) |hook| hook();

        var self = RocksDbBackend{
            .db = opened,
            .options = options,
            .read_opts = io.read,
            .write_opts = io.write,
            .read_only = read_only,
            .can_create_cfs = can_create_cfs,
            .cf_cache = undefined,
            .cf_count = 0,
            .path_buf = undefined,
            .path_len = path.len,
        };
        @memcpy(self.path_buf[0..path.len], path);
        self.cacheCfs(listed.names(), cf_handles[0..listed.len]);
        return self;
    }

    /// Report a failed column-family open and release the C error string. A
    /// read-only open of a store another process holds can fail because that
    /// process deleted a table file this open was reading; it is retryable, so a
    /// probe logs below the level a daemon's own open failure gets.
    fn openFault(read_only: bool, err: [*c]u8) error{RocksDbOpenFailed} {
        const tag = if (read_only)
            "rocksdb_open_for_read_only_column_families"
        else
            "rocksdb_open_column_families";
        if (err != null) {
            if (read_only) {
                log.warn("{s}: {s}", .{ tag, std.mem.span(err) });
            } else {
                log.err("{s}: {s}", .{ tag, std.mem.span(err) });
            }
            c.rocksdb_free(@ptrCast(err));
        }
        return error.RocksDbOpenFailed;
    }

    /// Cache the non-default family handles the open returned. The default
    /// family holds no namespaced data and its handle belongs to the DB, so it
    /// is left alone; any other handle that cannot be cached is released rather
    /// than leaked.
    fn cacheCfs(
        self: *RocksDbBackend,
        names: []const [*c]u8,
        handles: []?*c.rocksdb_column_family_handle_t,
    ) void {
        for (names, handles) |name_ptr, maybe_handle| {
            const name: [*:0]const u8 = @ptrCast(name_ptr);
            const span = std.mem.span(name);
            if (std.mem.eql(u8, span, "default")) continue;
            if (maybe_handle == null or self.cf_count >= MAX_COLUMN_FAMILIES) {
                if (maybe_handle) |h| c.rocksdb_column_family_handle_destroy(h);
                continue;
            }
            const entry = &self.cf_cache[self.cf_count];
            const copy_len = @min(span.len, entry.name_buf.len);
            @memcpy(entry.name_buf[0..copy_len], span[0..copy_len]);
            entry.name_len = @intCast(copy_len);
            entry.handle = maybe_handle.?;
            self.cf_count += 1;
        }
    }

    /// Canonical namespaces exist as column families from day one (S9), so
    /// workers never race lazy creation on the cf cache. Only a create open
    /// calls this: a no-create open leaves an absent family absent, and reads
    /// of it report no data.
    fn ensureCanonicalCfs(self: *RocksDbBackend) !void {
        for (backend.canonical_namespaces) |ns| _ = try self.cfForWrite(ns);
    }

    pub fn close(self: *RocksDbBackend) void {
        for (self.cf_cache[0..self.cf_count]) |entry| {
            c.rocksdb_column_family_handle_destroy(entry.handle);
        }
        self.cf_count = 0;
        c.rocksdb_readoptions_destroy(self.read_opts);
        if (self.write_opts) |wo| c.rocksdb_writeoptions_destroy(wo);
        c.rocksdb_close(self.db);
        c.rocksdb_options_destroy(self.options);
    }

    /// Write options, or `error.RocksDbReadOnly`. A read-only open allocates no
    /// write options, so this is the single gate every write path passes.
    fn writeOptions(self: *RocksDbBackend) !*c.rocksdb_writeoptions_t {
        return self.write_opts orelse error.RocksDbReadOnly;
    }

    pub fn get(self: *RocksDbBackend, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
        // A namespace this open may not create reads as no data, not as a
        // fault: a fresh install simply has nothing stored yet.
        const cf = try self.cfForRead(ns) orelse return null;
        var val_len: usize = 0;
        var err: [*c]u8 = null;

        const val_ptr = c.rocksdb_get_cf(
            self.db,
            self.read_opts,
            cf,
            key.ptr,
            key.len,
            &val_len,
            &err,
        );

        if (err != null) {
            log.err("rocksdb_get_cf: {s}", .{std.mem.span(err)});
            c.rocksdb_free(@ptrCast(err));
            return error.RocksDbReadFailed;
        }

        if (val_ptr == null) return null;

        const result = try allocator.alloc(u8, val_len);
        @memcpy(result, @as([*]const u8, @ptrCast(val_ptr))[0..val_len]);
        c.rocksdb_free(@ptrCast(val_ptr));
        return result;
    }

    pub fn put(self: *RocksDbBackend, ns: []const u8, key: []const u8, value: []const u8) !void {
        const wo = try self.writeOptions();
        const cf = try self.cfForWrite(ns);
        var err: [*c]u8 = null;

        c.rocksdb_put_cf(
            self.db,
            wo,
            cf,
            key.ptr,
            key.len,
            value.ptr,
            value.len,
            &err,
        );

        if (err != null) {
            log.err("rocksdb_put_cf: {s}", .{std.mem.span(err)});
            c.rocksdb_free(@ptrCast(err));
            return error.RocksDbWriteFailed;
        }
    }

    pub fn delete(self: *RocksDbBackend, ns: []const u8, key: []const u8) !void {
        const wo = try self.writeOptions();
        const cf = try self.cfForWrite(ns);
        var err: [*c]u8 = null;

        c.rocksdb_delete_cf(
            self.db,
            wo,
            cf,
            key.ptr,
            key.len,
            &err,
        );

        if (err != null) {
            log.err("rocksdb_delete_cf: {s}", .{std.mem.span(err)});
            c.rocksdb_free(@ptrCast(err));
            return error.RocksDbWriteFailed;
        }
    }

    pub fn iterator(self: *RocksDbBackend, ns: []const u8, prefix: []const u8) !Iterator {
        if (prefix.len > backend.MAX_PREFIX_LEN) return error.PrefixTooLong;
        // A namespace this open may not create has no rows to scan.
        const cf = try self.cfForRead(ns) orelse return Iterator.empty;

        const iter = c.rocksdb_create_iterator_cf(
            self.db,
            self.read_opts,
            cf,
        ) orelse return error.OutOfMemory;

        var it = Iterator{
            .iter = iter,
            .prefix = undefined,
            .prefix_len = prefix.len,
            .started = false,
        };
        @memcpy(it.prefix[0..it.prefix_len], prefix);
        return it;
    }

    pub fn writeBatch(self: *RocksDbBackend) !WriteBatch {
        // A read-only handle cannot commit, so it hands out no batch at all.
        if (self.write_opts == null) return error.RocksDbReadOnly;
        const batch = c.rocksdb_writebatch_create() orelse return error.OutOfMemory;
        return .{
            .batch = batch,
            .backend = self,
        };
    }

    // -- Iterator --

    pub const Iterator = struct {
        /// Null for a namespace a no-create open could not resolve: the scan
        /// yields nothing and there is no RocksDB iterator to destroy.
        iter: ?*c.rocksdb_iterator_t,
        prefix: [backend.MAX_PREFIX_LEN]u8,
        prefix_len: usize,
        started: bool,
        /// Set when the iterator stopped being valid because RocksDB reported a
        /// read fault (a corrupt block, an unreadable table) rather than reaching
        /// the end of the prefix range. check() reports it.
        err: ?anyerror = null,

        /// A scan that returns no entries, for a namespace this open cannot
        /// create.
        pub const empty = Iterator{
            .iter = null,
            .prefix = undefined,
            .prefix_len = 0,
            .started = true,
        };

        pub fn next(self: *Iterator) ?backend.Entry {
            const iter = self.iter orelse return null;
            if (!self.started) {
                self.started = true;
                if (self.prefix_len == 0) {
                    c.rocksdb_iter_seek_to_first(iter);
                } else {
                    c.rocksdb_iter_seek(
                        iter,
                        &self.prefix,
                        self.prefix_len,
                    );
                }
            } else {
                c.rocksdb_iter_next(iter);
            }

            if (c.rocksdb_iter_valid(iter) == 0) {
                self.captureFault();
                return null;
            }

            var key_len: usize = 0;
            const key_ptr = c.rocksdb_iter_key(iter, &key_len);
            if (key_ptr == null) {
                self.captureFault();
                return null;
            }

            const key: [*]const u8 = @ptrCast(key_ptr);

            // Prefix-bound check
            if (self.prefix_len > 0) {
                if (key_len < self.prefix_len) return null;
                if (!std.mem.startsWith(u8, key[0..key_len], self.prefix[0..self.prefix_len]))
                    return null;
            }

            var val_len: usize = 0;
            const val_ptr = c.rocksdb_iter_value(iter, &val_len);
            const value: [*]const u8 = if (val_ptr) |v| @ptrCast(v) else "";

            return .{
                .key = key[0..key_len],
                .value = value[0..val_len],
            };
        }

        /// Ask RocksDB why the iterator stopped being valid. An invalid iterator
        /// with no message stopped at the end of the range, which is the answer an
        /// empty namespace gives; a message is a read fault. Logged below err
        /// because check() hands the fault to the caller, which decides what a
        /// fault costs; the message text only exists here.
        fn captureFault(self: *Iterator) void {
            if (self.err != null) return;
            const iter = self.iter orelse return;
            var err: [*c]u8 = null;
            c.rocksdb_iter_get_error(iter, &err);
            if (err == null) return;
            log.warn("rocksdb_iter_get_error: {s}", .{std.mem.span(err)});
            c.rocksdb_free(@ptrCast(err));
            self.err = error.RocksDbReadFailed;
        }

        /// The read fault that ended the scan, if any. A caller that reads "no
        /// rows" as evidence (the claim probe reading an archive) must ask, or a
        /// corrupt table answers exactly like an empty one.
        pub fn check(self: *Iterator) !void {
            if (self.err) |err| return err;
        }

        pub fn deinit(self: *Iterator) void {
            if (self.iter) |iter| {
                c.rocksdb_iter_destroy(iter);
                self.iter = null;
            }
        }
    };

    // -- WriteBatch --

    pub const WriteBatch = struct {
        batch: ?*c.rocksdb_writebatch_t,
        backend: *RocksDbBackend,
        /// End attempts so far (commit or abort). abort() after a commit
        /// attempt is a no-op (S9); the count keeps a guard violation
        /// observable instead of a silent double destroy.
        ends: u8 = 0,
        /// Set while this batch holds backend.claim_mutex (putIfAbsent).
        claim_held: bool = false,
        /// Keys this batch claimed through putIfAbsent (c_allocator dupes;
        /// freed by releaseClaims). Bounded by max_claims_per_batch.
        claimed: std.ArrayList(Claimed) = .empty,
        /// Test-only fault hook (S9): the commit fails the way a RocksDB
        /// write error does, without driving the C layer.
        fail_commit: bool = false,

        const Claimed = struct { ns: []u8, key: []u8 };
        const max_claims_per_batch = 256;

        /// In-process read under the same serialization putIfAbsent uses:
        /// claim_mutex is held from the first get or putIfAbsent until the
        /// batch ends, so a get-then-putIfAbsent pair is atomic against
        /// other batches in this process (not across processes). Sees
        /// committed state plus this batch's own putIfAbsent claims; a
        /// pending plain put() is not modeled.
        pub fn get(self: *WriteBatch, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
            if (!self.claim_held) {
                self.backend.claim_mutex.lock();
                self.claim_held = true;
            }
            for (self.claimed.items) |cl| {
                if (std.mem.eql(u8, cl.ns, ns) and std.mem.eql(u8, cl.key, key))
                    return try allocator.dupe(u8, "");
            }
            return self.backend.get(allocator, ns, key);
        }

        /// In-process conditional insert: the committed-state check runs
        /// under claim_mutex, held until the batch ends, so two batches in
        /// this process cannot both claim the same key. RocksDB WriteBatch
        /// cannot express a conditional, so this is not atomic against a
        /// second process or against writers that do not use putIfAbsent.
        pub fn putIfAbsent(self: *WriteBatch, ns: []const u8, key: []const u8, value: []const u8) !void {
            if (!self.claim_held) {
                self.backend.claim_mutex.lock();
                self.claim_held = true;
            }
            for (self.claimed.items) |cl| {
                if (std.mem.eql(u8, cl.ns, ns) and std.mem.eql(u8, cl.key, key)) return error.Conflict;
            }
            const existing = try self.backend.get(std.heap.c_allocator, ns, key);
            if (existing) |v| {
                std.heap.c_allocator.free(v);
                return error.Conflict;
            }
            if (self.claimed.items.len >= max_claims_per_batch) return error.ClaimLimit;
            const ns_copy = try std.heap.c_allocator.dupe(u8, ns);
            errdefer std.heap.c_allocator.free(ns_copy);
            const key_copy = try std.heap.c_allocator.dupe(u8, key);
            errdefer std.heap.c_allocator.free(key_copy);
            try self.claimed.append(std.heap.c_allocator, .{ .ns = ns_copy, .key = key_copy });
            try self.put(ns, key, value);
        }

        pub fn put(self: *WriteBatch, ns: []const u8, key: []const u8, value: []const u8) !void {
            const cf = try self.backend.cfForWrite(ns);
            c.rocksdb_writebatch_put_cf(
                self.batch,
                cf,
                key.ptr,
                key.len,
                value.ptr,
                value.len,
            );
        }

        pub fn delete(self: *WriteBatch, ns: []const u8, key: []const u8) !void {
            const cf = try self.backend.cfForWrite(ns);
            c.rocksdb_writebatch_delete_cf(
                self.batch,
                cf,
                key.ptr,
                key.len,
            );
        }

        pub fn commit(self: *WriteBatch) !void {
            // A write is atomic and the C batch is destroyed once either
            // way: abort() after a commit attempt is a no-op (S9).
            self.ends += 1;
            if (self.fail_commit) {
                self.destroyBatch();
                return error.RocksDbWriteFailed;
            }
            const wo = self.backend.writeOptions() catch |err| {
                self.destroyBatch();
                return err;
            };
            var err: [*c]u8 = null;
            c.rocksdb_write(
                self.backend.db,
                wo,
                self.batch,
                &err,
            );
            self.destroyBatch();

            if (err != null) {
                log.err("rocksdb_write: {s}", .{std.mem.span(err)});
                c.rocksdb_free(@ptrCast(err));
                return error.RocksDbWriteFailed;
            }
        }

        pub fn abort(self: *WriteBatch) void {
            if (self.ends > 0) return;
            self.ends += 1;
            self.destroyBatch();
        }

        fn destroyBatch(self: *WriteBatch) void {
            self.releaseClaims();
            if (self.batch) |b| {
                c.rocksdb_writebatch_destroy(b);
                self.batch = null;
            }
        }

        fn releaseClaims(self: *WriteBatch) void {
            for (self.claimed.items) |cl| {
                std.heap.c_allocator.free(cl.ns);
                std.heap.c_allocator.free(cl.key);
            }
            self.claimed.deinit(std.heap.c_allocator);
            self.claimed = .empty;
            if (self.claim_held) {
                self.backend.claim_mutex.unlock();
                self.claim_held = false;
            }
        }
    };

    // -- Internal --

    /// Namespace handle for a read. A no-create open never adds a column
    /// family, so a namespace that is absent resolves to null and the caller
    /// reads it as no data.
    fn cfForRead(self: *RocksDbBackend, ns: []const u8) !?*c.rocksdb_column_family_handle_t {
        // S9: cache lookup and lazy creation share this lock.
        self.cf_lock.lock();
        defer self.cf_lock.unlock();
        if (self.lookupCfLocked(ns)) |handle| return handle;
        if (!self.can_create_cfs) return null;
        return try self.createCfLocked(ns);
    }

    /// Namespace handle for a write. A create=false open holds no handle for a
    /// namespace that was never created and must not make one, so the write
    /// fails instead of silently provisioning a store.
    fn cfForWrite(self: *RocksDbBackend, ns: []const u8) !*c.rocksdb_column_family_handle_t {
        // S9: cache lookup and lazy creation share this lock.
        self.cf_lock.lock();
        defer self.cf_lock.unlock();
        if (self.lookupCfLocked(ns)) |handle| return handle;
        if (!self.can_create_cfs) return error.MissingColumnFamily;
        return try self.createCfLocked(ns);
    }

    fn lookupCfLocked(self: *RocksDbBackend, ns: []const u8) ?*c.rocksdb_column_family_handle_t {
        for (self.cf_cache[0..self.cf_count]) |entry| {
            if (std.mem.eql(u8, entry.name_buf[0..entry.name_len], ns)) return entry.handle;
        }
        return null;
    }

    /// Create and cache one column family. Callers hold cf_lock and have
    /// established that this open may create (can_create_cfs).
    fn createCfLocked(self: *RocksDbBackend, ns: []const u8) !*c.rocksdb_column_family_handle_t {
        if (self.cf_count >= MAX_COLUMN_FAMILIES) return error.TooManyColumnFamilies;
        if (ns.len > 64) return error.NameTooLong;

        // Create new column family
        var name_z: [65]u8 = undefined;
        @memcpy(name_z[0..ns.len], ns);
        name_z[ns.len] = 0;

        var err: [*c]u8 = null;
        const cf_opts = c.rocksdb_options_create() orelse return error.OutOfMemory;
        defer c.rocksdb_options_destroy(cf_opts);

        const handle = c.rocksdb_create_column_family(
            self.db,
            cf_opts,
            @ptrCast(name_z[0..ns.len :0]),
            &err,
        ) orelse {
            if (err != null) {
                log.err("rocksdb_create_column_family: {s}", .{std.mem.span(err)});
                c.rocksdb_free(@ptrCast(err));
            }
            return error.RocksDbCfCreateFailed;
        };

        const entry = &self.cf_cache[self.cf_count];
        @memcpy(entry.name_buf[0..ns.len], ns);
        entry.name_len = @intCast(ns.len);
        entry.handle = handle;
        self.cf_count += 1;

        return handle;
    }
};

// ============================================================================
// Tests
// ============================================================================

// Namespaces the open-contract tests write through, registered rather than
// literal so a renamed owner shows up here (D7).
const ns_users = backend.registered("users");
const ns_messages = backend.registered("messages");

/// The per-test store directory inside the test's tmpDir: unique per
/// test, removed wholesale by tmp.cleanup, so no fixed names or manual
/// deleteTree calls are needed.
fn testStoreDir(tmp: *const std.testing.TmpDir, buf: []u8) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/db", .{&tmp.sub_path});
}

test "RocksDbBackend: open and close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    db.close();
}

test "RocksDbBackend: putIfAbsent claims once and conflicts on committed keys" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    var b1 = try db.writeBatch();
    try b1.putIfAbsent("users", "alice", "v1");
    try std.testing.expectError(error.Conflict, b1.putIfAbsent("users", "alice", "v2"));
    try b1.commit();

    var b2 = try db.writeBatch();
    try std.testing.expectError(error.Conflict, b2.putIfAbsent("users", "alice", "v3"));
    try b2.commit();

    const got = try db.get(std.testing.allocator, "users", "alice");
    defer if (got) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("v1", got.?);
}

test "RocksDbBackend: put and get" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    try db.put("users", "alice", "creds_alice");
    try db.put("users", "bob", "creds_bob");

    const val = try db.get(std.testing.allocator, "users", "alice");
    defer if (val) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("creds_alice", val.?);

    const missing = try db.get(std.testing.allocator, "users", "charlie");
    try std.testing.expect(missing == null);
}

test "RocksDbBackend: delete" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    try db.put("users", "alice", "creds");
    try db.delete("users", "alice");

    const val = try db.get(std.testing.allocator, "users", "alice");
    try std.testing.expect(val == null);

    // Deleting non-existent key should not error
    try db.delete("users", "nonexistent");
}

test "RocksDbBackend: overwrite value" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    try db.put("users", "alice", "old");
    try db.put("users", "alice", "new");

    const val = try db.get(std.testing.allocator, "users", "alice");
    defer if (val) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("new", val.?);
}

test "RocksDbBackend: separate namespaces" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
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

test "RocksDbBackend: iterator prefix-bounded" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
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

test "RocksDbBackend: iterator honors a prefix past 256 bytes and rejects over-cap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    // Two owners whose scan prefixes share the first 290 bytes: any
    // fixed-size clip shorter than the prefix merges their rows.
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

test "RocksDbBackend: iterator returns key and value" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    try db.put("data", "key1", "value1");

    var iter = try db.iterator("data", "key");
    defer iter.deinit();

    const entry = iter.next() orelse return error.ExpectedEntry;
    try std.testing.expectEqualStrings("key1", entry.key);
    try std.testing.expectEqualStrings("value1", entry.value);
}

test "RocksDbBackend: writeBatch commit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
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

test "RocksDbBackend: writeBatch abort" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    var batch = try db.writeBatch();
    try batch.put("users", "alice", "a");
    batch.abort();

    const val = try db.get(std.testing.allocator, "users", "alice");
    try std.testing.expect(val == null);
}

test "RocksDbBackend: abort after a commit attempt is a no-op" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    var batch = try db.writeBatch();
    try batch.put("users", "alice", "a");
    try batch.commit();
    try std.testing.expectEqual(@as(u8, 1), batch.ends);
    try std.testing.expect(batch.batch == null);

    batch.abort();
    try std.testing.expectEqual(@as(u8, 1), batch.ends);
    batch.abort();
    try std.testing.expectEqual(@as(u8, 1), batch.ends);
}

test "RocksDbBackend: a failed write ends the batch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
    defer db.close();

    var batch = try db.writeBatch();
    try batch.put("users", "alice", "a");
    // Fault hook: the commit fails the way a RocksDB write error does.
    batch.fail_commit = true;
    try std.testing.expectError(error.RocksDbWriteFailed, batch.commit());
    try std.testing.expectEqual(@as(u8, 1), batch.ends);
    try std.testing.expect(batch.batch == null);

    // abort() after the commit attempt is a no-op.
    batch.abort();
    try std.testing.expectEqual(@as(u8, 1), batch.ends);

    // Nothing was written.
    const val = try db.get(std.testing.allocator, "users", "alice");
    defer if (val) |v| std.testing.allocator.free(v);
    try std.testing.expect(val == null);
}

test "RocksDbBackend: reopen preserves data" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    {
        var db = try RocksDbBackend.open(path, .{});
        try db.put("users", "alice", "persisted");
        db.close();
    }
    {
        var db = try RocksDbBackend.open(path, .{});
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

test "RocksDbBackend: iterator scan over 0xFF tails, empty prefix, a shared-head owner and the exact cap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{});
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

// -- open() contract: read_only and create --

const max_raw_cfs = 32;

/// Column family names present in a store, read straight through the C API so a
/// test can see exactly what an open() did to the database.
const RawCfs = struct {
    buf: [max_raw_cfs][64]u8 = undefined,
    names: [max_raw_cfs][]const u8 = undefined,
    len: usize = 0,

    fn contains(self: RawCfs, name: []const u8) bool {
        for (self.names[0..self.len]) |item| {
            if (std.mem.eql(u8, item, name)) return true;
        }
        return false;
    }

    fn expectSet(self: RawCfs, want: []const []const u8) !void {
        try std.testing.expectEqual(want.len, self.len);
        for (want) |name| try std.testing.expect(self.contains(name));
    }
};

/// NUL-terminate a namespace name in caller storage for a C call.
fn cStr(s: []const u8, buf: *[64]u8) ![*c]const u8 {
    if (s.len >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return @ptrCast(buf[0..s.len :0]);
}

/// NUL-terminate a store path in caller storage for a C call.
fn cPath(path: []const u8, buf: *[4096]u8) ![*c]const u8 {
    if (path.len >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return @ptrCast(buf[0..path.len :0]);
}

fn listRawCfs(path: []const u8) !RawCfs {
    var out = RawCfs{};
    var path_buf: [4096]u8 = undefined;
    const path_c = try cPath(path, &path_buf);
    const options = c.rocksdb_options_create() orelse return error.OutOfMemory;
    defer c.rocksdb_options_destroy(options);

    var count: usize = 0;
    var err: [*c]u8 = null;
    const list = c.rocksdb_list_column_families(options, path_c, &count, &err) orelse {
        if (err != null) c.rocksdb_free(@ptrCast(err));
        return error.RocksDbOpenFailed;
    };
    defer c.rocksdb_list_column_families_destroy(list, count);
    if (count > out.names.len) return error.TooManyColumnFamilies;
    for (list[0..count], 0..) |raw, i| {
        const span = std.mem.span(@as([*:0]const u8, @ptrCast(raw)));
        @memcpy(out.buf[i][0..span.len], span);
        out.names[i] = out.buf[i][0..span.len];
    }
    out.len = count;
    return out;
}

/// Build a store through the C API so a fixture holds a column family set the
/// backend would never produce on its own (a lone extra family, or more
/// families than the cache bound).
fn makeRawStore(path: []const u8, cf_names: []const []const u8) !void {
    if (cf_names.len + 1 > max_raw_cfs) return error.TooManyColumnFamilies;
    var path_buf: [4096]u8 = undefined;
    var name_bufs: [max_raw_cfs][64]u8 = undefined;
    var name_ptrs: [max_raw_cfs][*c]const u8 = undefined;
    var cf_opts: [max_raw_cfs]*c.rocksdb_options_t = undefined;
    var handles: [max_raw_cfs]?*c.rocksdb_column_family_handle_t = undefined;

    const options = c.rocksdb_options_create() orelse return error.OutOfMemory;
    defer c.rocksdb_options_destroy(options);
    c.rocksdb_options_set_create_if_missing(options, 1);
    c.rocksdb_options_set_create_missing_column_families(options, 1);

    // default always leads; families after it are created by this open.
    const total = cf_names.len + 1;
    name_ptrs[0] = @ptrCast("default");
    cf_opts[0] = options;
    for (cf_names, 1..) |ns, i| {
        name_ptrs[i] = try cStr(ns, &name_bufs[i]);
        cf_opts[i] = options;
    }

    var err: [*c]u8 = null;
    const db = c.rocksdb_open_column_families(
        options,
        try cPath(path, &path_buf),
        @intCast(total),
        @ptrCast(&name_ptrs),
        @ptrCast(&cf_opts),
        @ptrCast(&handles),
        &err,
    ) orelse {
        if (err != null) c.rocksdb_free(@ptrCast(err));
        return error.RocksDbOpenFailed;
    };
    // The default handle belongs to the DB; only the families this call created
    // are released here.
    for (handles[1..total]) |maybe_handle| {
        if (maybe_handle) |handle| c.rocksdb_column_family_handle_destroy(handle);
    }
    c.rocksdb_close(db);
}

/// True when a path is present. Absence is false; any other access fault
/// propagates, so a test cannot read an I/O error as "not there".
fn pathExists(path: []const u8) !bool {
    std.fs.cwd().access(path, .{}) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

fn dirEntryCount(path: []const u8) !usize {
    var dir = try std.fs.cwd().openDir(path, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next()) |_| n += 1;
    return n;
}

fn hasLockFile(db_path: []const u8, buf: *[4096]u8) !bool {
    return try pathExists(try std.fmt.bufPrint(buf, "{s}/LOCK", .{db_path}));
}

/// Child body for the writer-coexistence test. It holds the store read-write and
/// leaves a committed row in the WAL (flush_wal, no table flush), so the parent's
/// read-only open has to replay the WAL to see it. The handle is never closed:
/// the child must still hold LOCK while the parent probes.
fn holdStoreWritable(path: []const u8, ready_w: std.posix.fd_t) noreturn {
    var db = RocksDbBackend.open(path, .{ .create = true }) catch std.posix.exit(1);
    db.put(ns_users, "writer_key", "writer_row") catch std.posix.exit(2);
    var wal_err: [*c]u8 = null;
    c.rocksdb_flush_wal(db.db, 1, &wal_err);
    if (wal_err != null) {
        c.rocksdb_free(@ptrCast(wal_err));
        std.posix.exit(3);
    }
    _ = std.posix.write(ready_w, "k") catch std.posix.exit(4);
    std.posix.close(ready_w);
    std.Thread.sleep(30 * std.time.ns_per_s);
    std.posix.exit(0);
}

test "RocksDbBackend: read-only create=false open of a missing store reports FileNotFound" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);

    try std.testing.expectError(
        error.FileNotFound,
        RocksDbBackend.open(path, .{ .read_only = true, .create = false }),
    );
    // Nothing was created: no database directory, so no store, LOCK or family.
    try std.testing.expect(!(try pathExists(path)));
    var root_buf: [160]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    try std.testing.expectEqual(@as(usize, 0), try dirEntryCount(root));
}

test "RocksDbBackend: read-write create=false open of a missing store reports FileNotFound" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);

    try std.testing.expectError(
        error.FileNotFound,
        RocksDbBackend.open(path, .{ .create = false }),
    );
    try std.testing.expect(!(try pathExists(path)));
}

test "RocksDbBackend: create=false open of an empty directory reports FileNotFound" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    try tmp.dir.makePath("db");

    // A directory with no CURRENT is not a store. Neither mode may write one in.
    try std.testing.expectError(
        error.FileNotFound,
        RocksDbBackend.open(path, .{ .read_only = true, .create = false }),
    );
    try std.testing.expectError(
        error.FileNotFound,
        RocksDbBackend.open(path, .{ .create = false }),
    );
    try std.testing.expectEqual(@as(usize, 0), try dirEntryCount(path));
}

test "RocksDbBackend: read-only open adds no files and refuses every write path" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var seed = try RocksDbBackend.open(path, .{});
    try seed.put(ns_users, "alice", "v");
    seed.close();

    // A read-only instance opens the store's files read-only and never creates
    // any of its own, so a correct open leaves the directory untouched.
    const before = try dirEntryCount(path);
    var ro = try RocksDbBackend.open(path, .{ .read_only = true, .create = false });
    defer ro.close();
    try std.testing.expectEqual(before, try dirEntryCount(path));

    const got = try ro.get(std.testing.allocator, ns_users, "alice");
    defer if (got) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("v", got.?);

    try std.testing.expectError(error.RocksDbReadOnly, ro.put(ns_users, "bob", "v"));
    try std.testing.expectError(error.RocksDbReadOnly, ro.delete(ns_users, "alice"));
    try std.testing.expectError(error.RocksDbReadOnly, ro.writeBatch());
}

test "RocksDbBackend: read-only open coexists with a writer process holding LOCK" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var seed = try RocksDbBackend.open(path, .{});
    seed.close();

    const pipe_fds = try std.posix.pipe();
    const pid = try std.posix.fork();
    if (pid == 0) {
        std.posix.close(pipe_fds[0]);
        holdStoreWritable(path, pipe_fds[1]);
    }
    std.posix.close(pipe_fds[1]);
    var child_alive = true;
    defer if (child_alive) {
        _ = std.c.kill(pid, std.c.SIG.TERM);
        _ = std.posix.waitpid(pid, 0);
    };

    var ready: [1]u8 = undefined;
    if (try std.posix.read(pipe_fds[0], &ready) != 1 or ready[0] != 'k') {
        return error.TestUnexpectedResult;
    }
    std.posix.close(pipe_fds[0]);

    // The writer holds the lock file; a read-only open must still succeed.
    var lock_buf: [4096]u8 = undefined;
    try std.testing.expect(try hasLockFile(path, &lock_buf));

    var ro = try RocksDbBackend.open(path, .{ .read_only = true, .create = false });
    defer ro.close();

    // The row is committed but never flushed to a table, so only a WAL replay
    // can find it. This is what makes an archive claim probe correct.
    const got = try ro.get(std.testing.allocator, ns_users, "writer_key");
    defer if (got) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("writer_row", got.?);
    try std.testing.expectError(error.RocksDbReadOnly, ro.put(ns_users, "late", "v"));

    _ = std.c.kill(pid, std.c.SIG.TERM);
    _ = std.posix.waitpid(pid, 0);
    child_alive = false;
}

test "RocksDbBackend: a retained read-only handle misses a row committed after its open" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var seed = try RocksDbBackend.open(path, .{});
    seed.close();

    // The shape a probe gets by holding one read-only handle: it reads the store
    // version that was current when it opened, not the one on disk now.
    var ro = try RocksDbBackend.open(path, .{ .read_only = true, .create = false });
    defer ro.close();

    var writer = try RocksDbBackend.open(path, .{});
    try writer.put(ns_messages, "late_key", "late_row");
    try flushTables(&writer);
    writer.close();

    const stale = try ro.get(std.testing.allocator, ns_messages, "late_key");
    defer if (stale) |v| std.testing.allocator.free(v);
    try std.testing.expect(stale == null);

    // A fresh settled open finds it. This is why the claim probe opens settled
    // per resolve instead of keeping a handle: "no data" about a row that exists
    // is the answer that lets a new login take over an account.
    var fresh = try RocksDbBackend.open(path, .{ .read_only = true, .create = false });
    defer fresh.close();
    const seen = try fresh.get(std.testing.allocator, ns_messages, "late_key");
    defer if (seen) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("late_row", seen.?);
}

test "RocksDbBackend: create=false open does not create missing canonical families" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    // One canonical family exists, the rest of them do not: this open may only
    // use the family that is there.
    const present = [_][]const u8{ns_messages};
    try makeRawStore(path, &present);

    var db = try RocksDbBackend.open(path, .{ .create = false });
    var db_open = true;
    defer if (db_open) db.close();

    // A family this open may not create reads as no data and refuses a write.
    const got = try db.get(std.testing.allocator, ns_users, "alice");
    try std.testing.expect(got == null);
    try expectPrefixScan(&db, ns_users, "", 0);
    try std.testing.expectError(error.MissingColumnFamily, db.put(ns_users, "alice", "v"));
    try std.testing.expectError(error.MissingColumnFamily, db.delete(ns_users, "alice"));

    // The family the store already has stays writable and readable.
    try db.put(ns_messages, "k-1", "<m/>");
    const known = try db.get(std.testing.allocator, ns_messages, "k-1");
    defer if (known) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("<m/>", known.?);
    db.close();
    db_open = false;

    var ro = try RocksDbBackend.open(path, .{ .read_only = true, .create = false });
    defer ro.close();
    try std.testing.expectError(error.RocksDbReadOnly, ro.put(ns_users, "alice", "v"));
    const again = try ro.get(std.testing.allocator, ns_messages, "k-1");
    defer if (again) |v| std.testing.allocator.free(v);
    try std.testing.expectEqualStrings("<m/>", again.?);

    const listed = try listRawCfs(path);
    try listed.expectSet(&.{ "default", "messages" });
}

test "RocksDbBackend: create=true writable open still creates the canonical families" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    var db = try RocksDbBackend.open(path, .{ .create = true });
    defer db.close();

    const listed = try listRawCfs(path);
    try std.testing.expectEqual(backend.canonical_namespaces.len + 1, listed.len);
    try std.testing.expect(listed.contains("default"));
    for (backend.canonical_namespaces) |ns| try std.testing.expect(listed.contains(ns));
}

test "RocksDbBackend: open rejects a store over the family bound without truncating" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);

    var name_pool: [25][8]u8 = undefined;
    var names: [25][]const u8 = undefined;
    for (0..25) |i| names[i] = try std.fmt.bufPrint(&name_pool[i], "cf{}", .{i});
    try makeRawStore(path, &names);

    try std.testing.expectError(
        error.TooManyColumnFamilies,
        RocksDbBackend.open(path, .{ .create = false }),
    );
    try std.testing.expectError(
        error.TooManyColumnFamilies,
        RocksDbBackend.open(path, .{ .read_only = true, .create = false }),
    );
    try std.testing.expectError(
        error.TooManyColumnFamilies,
        RocksDbBackend.open(path, .{ .create = true }),
    );

    // The store is untouched: every family is still there, none silently dropped.
    const listed = try listRawCfs(path);
    try std.testing.expectEqual(@as(usize, 26), listed.len);
    try std.testing.expect(listed.contains("cf24"));
}

// -- openStableReadOnly: a settled snapshot for an archive claim probe --

/// Seam state for the forced-flush test. The open seam takes no arguments, so the
/// hook reaches the writer handle and its counters through these; a test sets them
/// up before installing the hook and clears the hook afterwards.
var seam_writer: ?*RocksDbBackend = null;
var seam_error: ?anyerror = null;
var open_window_hits: usize = 0;
var hook_flush_limit: usize = 0;

/// `read_only_open_hook` body: counts read-only opens and, for the first
/// `hook_flush_limit` of them, commits row `late_<n>` through the writer handle and
/// flushes it into a table. That is a real version edit landing after this open
/// returned, so the marker the caller compares has moved and the handle it just got
/// cannot show the row.
fn forceWriterFlushAfterOpen() void {
    open_window_hits += 1;
    if (open_window_hits > hook_flush_limit) return;
    const writer = seam_writer orelse {
        seam_error = error.NotOpenForWriting;
        return;
    };
    var key_buf: [32]u8 = undefined;
    const key = std.fmt.bufPrint(&key_buf, "late_{d}", .{open_window_hits}) catch {
        seam_error = error.NameTooLong;
        return;
    };
    writer.put(ns_messages, key, "row") catch |err| {
        seam_error = err;
        return;
    };
    flushTables(writer) catch |err| {
        seam_error = err;
    };
}

/// Make this handle's committed rows readable by another handle: the write-ahead log
/// goes to the OS, unsynced, because the probe needs cross-handle visibility and not
/// power-loss durability. Syncing here would cap the writer at a few hundred rows per
/// second and the test would say nothing about a busy archive.
fn flushWal(db: *RocksDbBackend) !void {
    var err: [*c]u8 = null;
    c.rocksdb_flush_wal(db.db, 0, &err);
    if (err != null) {
        c.rocksdb_free(@ptrCast(err));
        return error.RocksDbWriteFailed;
    }
}

/// Install this handle's memtable rows as tables. `rocksdb_flush` only reaches the
/// column families the C wrapper flushed for a plain open, which left a row in
/// `messages` unflushed and the manifest untouched, so every cached family is
/// listed here. Each flush is a version edit appended to the manifest, which is the
/// store change a marker read can see and an open that crossed it cannot.
fn flushTables(db: *RocksDbBackend) !void {
    const opts = c.rocksdb_flushoptions_create() orelse return error.OutOfMemory;
    defer c.rocksdb_flushoptions_destroy(opts);
    var handles: [MAX_COLUMN_FAMILIES]?*c.rocksdb_column_family_handle_t = undefined;
    const count: c_int = @intCast(db.cf_count);
    for (handles[0..@intCast(count)], db.cf_cache[0..@intCast(count)]) |*slot, entry| {
        slot.* = entry.handle;
    }
    var err: [*c]u8 = null;
    c.rocksdb_flush_cfs(db.db, opts, &handles, count, &err);
    if (err != null) {
        c.rocksdb_free(@ptrCast(err));
        return error.RocksDbWriteFailed;
    }
}

/// True when this handle sees row `late_<seq>` in the messages family.
fn rowVisible(db: *RocksDbBackend, seq: usize) !bool {
    var key_buf: [32]u8 = undefined;
    const key = try std.fmt.bufPrint(&key_buf, "late_{d}", .{seq});
    const got = try db.get(std.testing.allocator, ns_messages, key);
    defer if (got) |v| std.testing.allocator.free(v);
    return got != null;
}

/// One plain read-only open inside the writer's window. Null when the store could
/// not be probed at all, otherwise whether that handle saw the watermark row: the
/// answer an unsettled open gives a caller that reads "no data" as a decision.
fn plainOpenSawWatermark(path: []const u8, seq: usize) !?bool {
    if (seq == 0) return null;
    const ro_opts = backend.OpenOptions{ .read_only = true, .create = false };
    var db = RocksDbBackend.open(path, ro_opts) catch |err| switch (err) {
        error.FileNotFound, error.RocksDbDamaged, error.RocksDbOpenFailed => return null,
        else => return err,
    };
    defer db.close();
    return try rowVisible(&db, seq);
}

/// Live writer for the probe test: holds the store read-write on its own thread,
/// commits rows into `messages`, WAL-flushes every 20 of them so other handles can
/// replay them, and installs a table flush every 2000 so a version edit lands while
/// the probe is running. `published` is the highest row number another handle can
/// already read, so a probe can demand a row that existed before it started. This is
/// the archive shape a claim probe meets while core is writing.
const LiveWriter = struct {
    db: RocksDbBackend,
    thread: std.Thread,
    stop: std.atomic.Value(bool) = .{ .raw = false },
    published: std.atomic.Value(usize) = .{ .raw = 0 },
    faults: std.atomic.Value(usize) = .{ .raw = 0 },

    fn start(path: []const u8) !*LiveWriter {
        const self = try std.testing.allocator.create(LiveWriter);
        errdefer std.testing.allocator.destroy(self);
        var db = try RocksDbBackend.open(path, .{ .create = true });
        errdefer db.close();
        self.* = .{ .db = db, .thread = undefined };
        self.thread = try std.Thread.spawn(.{}, LiveWriter.run, .{self});
        return self;
    }

    fn finish(self: *LiveWriter) void {
        self.stop.store(true, .release);
        self.thread.join();
        self.db.close();
        std.testing.allocator.destroy(self);
    }

    /// A write that failed on this thread ends the stream, and the test asserts the
    /// count is zero rather than reading the run as a quiet writer.
    fn fault(self: *LiveWriter) void {
        _ = self.faults.fetchAdd(1, .monotonic);
    }

    fn run(self: *LiveWriter) void {
        var seq: usize = 1;
        while (!self.stop.load(.acquire)) : (seq += 1) {
            var key_buf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "late_{d}", .{seq}) catch {
                self.fault();
                return;
            };
            self.db.put(ns_messages, key, "row") catch {
                self.fault();
                return;
            };
            if (seq % 20 != 0) continue;
            // The table flush goes first: after either flush the row is in a file
            // another handle can read, and publishing after both means the probe
            // never demands a row that was not committed before it started.
            if (seq % 2000 == 0) flushTables(&self.db) catch {
                self.fault();
                return;
            };
            flushWal(&self.db) catch {
                self.fault();
                return;
            };
            self.published.store(seq, .release);
            // Archive cadence, not a stress loop: a flush every couple of seconds
            // is what a probe has to settle against, and the pause keeps this
            // thread off the CPU while the probing thread works.
            std.Thread.sleep(5 * std.time.ns_per_ms);
        }
    }
};

test "RocksDbBackend: stable read-only open of a missing store reports FileNotFound" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);

    try std.testing.expectError(error.FileNotFound, RocksDbBackend.openStableReadOnly(path, .{}));
    try std.testing.expect(!(try pathExists(path)));
}

test "RocksDbBackend: data files without CURRENT are a damaged archive, not no data" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    try tmp.dir.makePath("db");
    for ([_][]const u8{ "db/MANIFEST-000001", "db/000005.sst", "db/000007.log" }) |name| {
        var file = try tmp.dir.createFile(name, .{});
        file.close();
    }

    // A store with no CURRENT cannot be opened, and answering "no data" for it
    // would let a first login claim an account whose archive rows are on disk.
    const probe = [_]backend.OpenOptions{
        .{ .read_only = true, .create = false },
        .{ .create = false },
    };
    for (probe) |opts| {
        try std.testing.expectError(error.RocksDbDamaged, RocksDbBackend.open(path, opts));
    }
    try std.testing.expectError(error.RocksDbDamaged, RocksDbBackend.openStableReadOnly(path, .{}));
    try std.testing.expectEqual(@as(usize, 3), try dirEntryCount(path));
}

test "RocksDbBackend: a failed write open leaves no data files to be damaged by" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    try tmp.dir.makePath("db");

    // What an aborted provisioning attempt actually leaves behind. None of these
    // hold a row, so the path is still a missing store rather than a damaged one.
    for ([_][]const u8{ "db/LOCK", "db/LOG", "db/OPTIONS-000005", "db/IDENTITY" }) |name| {
        var file = try tmp.dir.createFile(name, .{});
        file.close();
    }
    try std.testing.expectError(
        error.FileNotFound,
        RocksDbBackend.open(path, .{ .read_only = true, .create = false }),
    );
    try std.testing.expectError(error.FileNotFound, RocksDbBackend.openStableReadOnly(path, .{}));
}

/// A store whose archived messages live in a table file: write the rows, then reopen
/// writable so recovery moves them out of the WAL. A scan of this store reads a
/// table, which is what a broken block makes fail.
///
/// The corruption test breaks a block in the middle of the file, so the table has to
/// be several blocks wide: a one-row table packs its index, metaindex and properties
/// blocks into the same kilobyte as its data, where a break fails the open too. Rows
/// at this count fill enough blocks that a scan returns some of them and then faults.
fn seedStoredMessages(path: []const u8) !void {
    var db = try RocksDbBackend.open(path, .{ .create = true });
    var i: usize = 0;
    while (i < 400) : (i += 1) {
        var key_buf: [64]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "alice@us.example\x00m-{d}", .{i});
        try db.put(ns_messages, key, stored_message_body);
    }
    db.close();
    var again = try RocksDbBackend.open(path, .{ .create = true });
    again.close();
}

const stored_message_body =
    \\<message from='alice@us.example/desktop' to='bob@us.example' id='m'>
    \\payload payload payload payload payload payload payload payload payload payload
    \\payload payload payload payload payload payload payload payload payload payload
    \\payload payload payload payload payload payload payload payload payload</message>
;

fn countSst(dir: *std.fs.Dir) !usize {
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next()) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".sst")) n += 1;
    }
    return n;
}

const table_break = enum { head, middle };

/// Damage a data block in every table file: at the head, where a scan faults before it
/// reads a row, or mid-file, where the blocks ahead of it still read. The footer and
/// index live at the end of the file and stay intact, so the store still opens.
fn breakTableBlocks(tmp: *const std.testing.TmpDir, where: table_break) !usize {
    var dir = try tmp.dir.openDir("db", .{ .iterate = true });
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

/// Rows a prefix scan found plus the fault it stopped on: a caller deciding from an
/// empty result has to read both, or a damaged table answers like an empty namespace.
fn scanPrefix(db: anytype, ns: []const u8, prefix: []const u8) !struct {
    rows: usize,
    fault: ?anyerror,
} {
    var it = try db.iterator(ns, prefix);
    defer it.deinit();
    var rows: usize = 0;
    while (it.next() != null) rows += 1;
    var fault: ?anyerror = null;
    it.check() catch |err| {
        fault = err;
    };
    return .{ .rows = rows, .fault = fault };
}

test "RocksDbBackend: a corrupt first block faults a scan that read no rows" {
    // Goal: a scan that stopped because RocksDB could not read a block must not answer
    // like a namespace with no rows, because the claim probe reads "no rows" as
    // "nothing to block the claim". Method: write messages into a table file, break its
    // first data block, then scan the owner's prefix and ask the iterator why it ended.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    try seedStoredMessages(path);

    {
        // Control: the same scan over an unbroken store finds every row and ends clean.
        var intact = try RocksDbBackend.openStableReadOnly(path, .{});
        defer intact.close();
        try expectPrefixScan(&intact, ns_messages, "alice@us.example", 400);
    }

    const broken = try breakTableBlocks(&tmp, .head);
    try std.testing.expect(broken > 0);

    var db = try RocksDbBackend.openStableReadOnly(path, .{});
    defer db.close();
    const damaged = try scanPrefix(&db, ns_messages, "alice@us.example");
    try std.testing.expectEqual(@as(usize, 0), damaged.rows);
    try std.testing.expectEqual(@as(?anyerror, error.RocksDbReadFailed), damaged.fault);

    // A namespace that is genuinely empty still scans clean: the fault channel stays
    // silent when the range really is exhausted.
    const absent = try scanPrefix(&db, ns_users, "nobody@us.example");
    try std.testing.expectEqual(@as(usize, 0), absent.rows);
    try std.testing.expectEqual(@as(?anyerror, null), absent.fault);
}

test "RocksDbBackend: a scan that read rows still reports a later block fault" {
    // The break sits past the blocks the scan reads first, so this case separates a
    // short read from an exhausted range: the rows before the damage arrive, the fault
    // is what ends the scan.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    try seedStoredMessages(path);
    try std.testing.expect((try breakTableBlocks(&tmp, .middle)) > 0);

    var db = try RocksDbBackend.openStableReadOnly(path, .{});
    defer db.close();
    const partial = try scanPrefix(&db, ns_messages, "alice@us.example");
    try std.testing.expect(partial.rows > 0);
    try std.testing.expect(partial.rows < 400);
    try std.testing.expectEqual(@as(?anyerror, error.RocksDbReadFailed), partial.fault);
}

test "RocksDbBackend: a create open refuses a damaged store and keeps its table files" {
    // Goal: the core opens its archive with create = true, so that open must not
    // turn a half-restored store into an empty database. Left to itself RocksDB
    // writes a fresh CURRENT and drops the table files it no longer references,
    // which is message data a restore could still recover. Method: seed a store
    // whose rows live in a table file, delete CURRENT and the WAL, then open it
    // with create = true.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    try seedStoredMessages(path);

    var dir = try tmp.dir.openDir("db", .{ .iterate = true });
    defer dir.close();
    const tables = try countSst(&dir);
    try std.testing.expect(tables > 0);
    try dir.deleteFile("CURRENT");
    // The WAL goes too: with it present RocksDB recovers the store on its own. The
    // case here is a restore that lost CURRENT and left the table behind.
    var it = dir.iterate();
    while (try it.next()) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".log")) try dir.deleteFile(entry.name);
    }

    try std.testing.expectError(error.RocksDbDamaged, RocksDbBackend.open(path, .{ .create = true }));

    // The refused open wrote nothing: the table files a restore needs are all there
    // and no new CURRENT appeared.
    try std.testing.expectEqual(tables, try countSst(&dir));
    try std.testing.expectError(error.FileNotFound, dir.access("CURRENT", .{}));
}

test "RocksDbBackend: stable open retries a crossed flush and returns the row" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    // The writer is a handle in this process. A read-only open takes no LOCK, so
    // both ends of the race are real RocksDB handles without a fork.
    var writer = try RocksDbBackend.open(path, .{ .create = true });
    defer writer.close();
    seam_writer = &writer;
    defer seam_writer = null;
    read_only_open_hook = &forceWriterFlushAfterOpen;
    defer read_only_open_hook = null;

    // A plain read-only open whose snapshot predates a flush answers "no data" for
    // the row the writer committed after the open returned. That answer is what a
    // claim probe must never act on.
    open_window_hits = 0;
    hook_flush_limit = 1;
    var plain = try RocksDbBackend.open(path, .{ .read_only = true, .create = false });
    defer plain.close();
    try std.testing.expectEqual(@as(usize, 1), open_window_hits);
    try std.testing.expectEqual(@as(?anyerror, null), seam_error);
    try std.testing.expect(!(try rowVisible(&plain, 1)));

    // The stable open notices the marker it crossed, closes that handle and tries
    // again until the version it read is the version the open settled on. Every
    // row committed before it settles is inside the handle it returns. Background
    // compaction can add attempts, so the count is a floor.
    open_window_hits = 0;
    hook_flush_limit = 2;
    var stable = try RocksDbBackend.openStableReadOnly(path, .{});
    defer stable.close();
    try std.testing.expectEqual(@as(?anyerror, null), seam_error);
    try std.testing.expect(open_window_hits >= 3);
    for ([_]usize{ 1, 2 }) |seq| {
        try std.testing.expect(try rowVisible(&stable, seq));
    }
}

test "RocksDbBackend: stable open never loses a committed row to a live writer" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    const writer = try LiveWriter.start(path);
    defer writer.finish();

    // Wait for the writer's first table flush before probing. Whether a host gets
    // 2000 rows into the stream inside a time budget is a load question, and this
    // test is about what a settled open reads, not how fast the machine is.
    const flush_floor = 2000;
    const stream_deadline = std.time.milliTimestamp() + 20_000;
    while (writer.published.load(.acquire) < flush_floor and
        std.time.milliTimestamp() < stream_deadline)
    {
        std.Thread.sleep(5 * std.time.ns_per_ms);
    }

    // Each probe first reads the writer's published watermark, so the row it demands
    // existed before the open started. A stable handle that answers "no data" for
    // it is the bug; the plain-open count next to it is what an unsettled handle
    // would have answered in the same window.
    var probes: usize = 0;
    var settled: usize = 0;
    var unstable: usize = 0;
    var plain_misses: usize = 0;
    var stable_misses: usize = 0;
    // A fixed number of rounds, not a wall-clock budget: what this shows is that no
    // settled open loses a row, and load decides how many opens a deadline buys.
    // The deadline is a hang guard, so a stalled store fails loudly instead of
    // spinning.
    const probe_rounds = 8;
    const deadline = std.time.milliTimestamp() + 20_000;
    while (probes < probe_rounds and std.time.milliTimestamp() < deadline) : (probes += 1) {
        const watermark = writer.published.load(.acquire);
        if (try plainOpenSawWatermark(path, watermark)) |saw| {
            if (!saw) plain_misses += 1;
        }
        var stable = RocksDbBackend.openStableReadOnly(path, .{}) catch |err| {
            if (err == error.RocksDbUnstable) {
                unstable += 1;
                continue;
            }
            return err;
        };
        defer stable.close();
        settled += 1;
        if (watermark == 0) continue;
        if (!(try rowVisible(&stable, watermark))) stable_misses += 1;
    }

    // Recorded so the run shows what a live archive costs a probe, not just that
    // the assertions held. stderr, because the test runner owns stdout.
    std.debug.print("stable open against a live writer: probes={d} settled={d} unstable={d} " ++
        "plain_misses={d} streamed={d}\n", .{
        probes,
        settled,
        unstable,
        plain_misses,
        writer.published.load(.acquire),
    });
    const streamed = writer.published.load(.acquire);
    try std.testing.expectEqual(@as(usize, 0), writer.faults.load(.acquire));
    // Every round ran, so the probes below are not an empty result.
    try std.testing.expectEqual(@as(usize, probe_rounds), probes);
    try std.testing.expect(settled >= 3);
    try std.testing.expectEqual(@as(usize, 0), stable_misses);
    // At least one table flush landed before the first probe, so these probes read
    // a store whose version was moving under them.
    try std.testing.expect(streamed >= flush_floor);
}

test "RocksDbBackend: version marker follows the manifest CURRENT names" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    const path = try testStoreDir(&tmp, &path_buf);
    try tmp.dir.makePath("db");
    // The smallest shape a restored store has: CURRENT naming a manifest.
    try tmp.dir.writeFile(.{ .sub_path = "db/CURRENT", .data = "MANIFEST-000001\n" });
    try tmp.dir.writeFile(.{ .sub_path = "db/MANIFEST-000001", .data = "edit_a" });

    const base = (try RocksDbBackend.captureMarker(path)).?;
    try std.testing.expect(base.same(base));

    // A version edit appended past the written region shows up as a longer file.
    try tmp.dir.writeFile(.{ .sub_path = "db/MANIFEST-000001", .data = "edit_a_and_b" });
    const grew = (try RocksDbBackend.captureMarker(path)).?;
    try std.testing.expect(!grew.same(base));

    // A real manifest is preallocated, so an edit can land with the size unchanged.
    // Rewriting the same byte count in place is that case: only the mtime moves,
    // and a marker that read st_size alone would settle on a stale handle.
    var in_place = try tmp.dir.openFile("db/MANIFEST-000001", .{ .mode = .write_only });
    defer in_place.close();
    try in_place.writeAll("edit_x_and_y");
    const rewritten = (try RocksDbBackend.captureMarker(path)).?;
    try std.testing.expectEqual(grew.manifest_size, rewritten.manifest_size);
    try std.testing.expect(!rewritten.same(grew));

    // Pointing CURRENT at another manifest moves it with nothing written at all.
    try tmp.dir.writeFile(.{ .sub_path = "db/MANIFEST-000100", .data = "edit" });
    try tmp.dir.writeFile(.{ .sub_path = "db/CURRENT", .data = "MANIFEST-000100\n" });
    const switched = (try RocksDbBackend.captureMarker(path)).?;
    try std.testing.expect(!switched.same(rewritten));
    try std.testing.expectEqualStrings("MANIFEST-000100", switched.current[0..switched.current_len]);

    // Files that carry no version edit must not move it, or a probe would retry
    // forever against a store whose writer is only committing to its log.
    const bookkeeping = [_][]const u8{
        "db/LOCK",
        "db/LOG",
        "db/OPTIONS-000005",
        "db/IDENTITY",
        "db/000123.tmp",
        "db/000040.sst",
        "db/000041.log",
        "db/000042.log.archived",
    };
    for (bookkeeping) |name| {
        (try tmp.dir.createFile(name, .{})).close();
        const tidied = (try RocksDbBackend.captureMarker(path)).?;
        try std.testing.expect(tidied.same(switched));
    }
}
