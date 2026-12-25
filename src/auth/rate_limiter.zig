//! # Rate Limiter v2: bounded per-account and per-IP admission
//!
//! Fixed-size open-addressed tables (one per account, one per IP), split
//! into independently locked contiguous partitions. Each entry stores the
//! key bytes (not just a hash), a tumbling window counter and a
//! consecutive-failure lockout. Expired entries become tombstones on the
//! partition-local probe path and are reused; when a partition is full of
//! live entries the oldest unlocked entry is evicted, and a partition where
//! every entry is locked still rejects new keys (fail closed).
//!
//! Attempts are counted at admission, so work already in flight is bounded.
//! The outcome updates only the failure counter and lockout. Windows are
//! tumbling and fixed, so a boundary can pass up to twice the per-window
//! limit. A failure after a lock expires re-locks at once: expiry does not
//! reset the consecutive-failure count.
//!
//! State is intentionally ephemeral: a daemon restart clears every lock.

const std = @import("std");

const log = std.log.scoped(.rate_limiter);

/// Number of entries per table (power of two).
pub const table_size = 1024;

/// Key-partitioned locking stripes per table. The table is split into
/// contiguous independent partitions, not merely locked by key: a probe
/// sequence must never cross into a partition its mutex does not own.
pub const shard_count = 4;

const shard_bits = std.math.log2_int(usize, shard_count);

/// Entries in one independently locked partition.
pub const shard_entries = table_size / shard_count;

comptime {
    std.debug.assert(table_size % shard_count == 0);
    std.debug.assert(std.math.isPowerOfTwo(shard_entries));
}

/// Longest tracked key. Account names and IP strings above this bound are
/// rejected by admission (fail closed) rather than folded into a hash.
pub const max_key_len = 511;

const State = enum(u2) {
    empty,
    occupied,
    tombstone,
};

const RateEntry = struct {
    state: State = .empty,
    /// Key bytes, so a hash collision cannot alias two accounts or IPs.
    key: [max_key_len]u8 = undefined,
    key_len: u16 = 0,
    hash: u64 = 0,
    /// Tumbling window: start second and attempts in it.
    window_start: u32 = 0,
    count: u16 = 0,
    /// Consecutive failures and this entry's lock expiry.
    failures: u16 = 0,
    locked_until: u32 = 0,
    /// Last attempt or outcome, for eviction.
    last_seen: u32 = 0,
};

pub const Decision = enum {
    allowed,
    account_locked,
    ip_locked,
    account_rate_limited,
    ip_rate_limited,
    unavailable,
};

/// Verdict for a single key (account or IP). The caller knows which key it
/// asked about, so the verdict carries no key kind and has no impossible
/// cases.
pub const KeyDecision = enum {
    allowed,
    locked,
    rate_limited,
    unavailable,
};

/// Lock verdicts for a re-check that must not consult the rate windows.
pub const LockDecision = enum {
    allowed,
    account_locked,
    ip_locked,
};

/// Verdict for checking whether the next account attempt fits the window.
pub const WindowDecision = enum {
    allowed,
    full,
    unavailable,
};

/// Rate limiting policy. Defaults are the configured defaults; the CLI help
/// and doc/CONFIGURATION.md carry the same numbers.
pub const RatePolicy = struct {
    max_per_account: u32 = 60,
    max_per_ip: u32 = 200,
    window_seconds: u32 = 120,
    lockout_duration: u32 = 300,
    lockout_threshold: u16 = 10,
    /// Per-IP failures before the IP lock engages. Separate from the account
    /// threshold so one failed account does not block a NAT egress after ten
    /// attempts.
    ip_lockout_threshold: u16 = 20,
};

pub const RateLimiter = struct {
    account_table: []RateEntry,
    ip_table: []RateEntry,
    policy: RatePolicy,
    allocator: std.mem.Allocator,
    /// Last second the full-table warning was logged; keeps a flood of
    /// untrackable keys from flooding the log. Writes are serialized by
    /// unavailable_log_mutex; tests may read it after their operations end.
    last_unavailable_log: u32 = 0,
    account_shards: [shard_count]std.Thread.Mutex = [_]std.Thread.Mutex{.{}} ** shard_count,
    ip_shards: [shard_count]std.Thread.Mutex = [_]std.Thread.Mutex{.{}} ** shard_count,
    unavailable_log_mutex: std.Thread.Mutex = .{},

    pub fn init(allocator: std.mem.Allocator, policy: RatePolicy) !RateLimiter {
        var p = policy;
        // A zero window would reset the counter on every call and disable the
        // limit silently.
        p.window_seconds = @max(1, p.window_seconds);
        p.max_per_account = @min(p.max_per_account, @as(u32, std.math.maxInt(u16)));
        p.max_per_ip = @min(p.max_per_ip, @as(u32, std.math.maxInt(u16)));

        const account = try allocator.alloc(RateEntry, table_size);
        errdefer allocator.free(account);
        const ip = try allocator.alloc(RateEntry, table_size);
        @memset(account, .{});
        @memset(ip, .{});
        return .{ .account_table = account, .ip_table = ip, .policy = p, .allocator = allocator };
    }

    pub fn deinit(self: *RateLimiter) void {
        self.allocator.free(self.account_table);
        self.allocator.free(self.ip_table);
    }

    fn shardIndex(key: []const u8) usize {
        return @intCast(hashKey(key) & (shard_count - 1));
    }

    fn lockShard(shards: *[shard_count]std.Thread.Mutex, key: []const u8) *std.Thread.Mutex {
        const shard = &shards[shardIndex(key)];
        shard.lock();
        return shard;
    }

    /// Count one attempt for both keys and check them.
    pub fn admit(self: *RateLimiter, username: []const u8, client_ip: []const u8) Decision {
        return self.admitAt(username, client_ip, currentEpoch());
    }

    /// Count one attempt for both keys at an explicit time (tests).
    pub fn admitAt(self: *RateLimiter, username: []const u8, client_ip: []const u8, now: u32) Decision {
        if (username.len > 0) {
            const shard = lockShard(&self.account_shards, username);
            defer shard.unlock();
            switch (self.admitKeyLocked(self.account_table, username, self.policy.max_per_account, now, .count)) {
                .allowed => {},
                .locked => return .account_locked,
                .rate_limited => return .account_rate_limited,
                .unavailable => return .unavailable,
            }
        }
        if (client_ip.len > 0) {
            const shard = lockShard(&self.ip_shards, client_ip);
            defer shard.unlock();
            switch (self.admitKeyLocked(self.ip_table, client_ip, self.policy.max_per_ip, now, .count)) {
                .allowed => {},
                .locked => return .ip_locked,
                .rate_limited => return .ip_rate_limited,
                .unavailable => return .unavailable,
            }
        }
        return .allowed;
    }

    /// Count one IP attempt only. Mechanisms admit the IP before the
    /// identity is known, then admit the account once it is.
    pub fn admitIp(self: *RateLimiter, client_ip: []const u8) KeyDecision {
        return self.admitIpAt(client_ip, currentEpoch());
    }

    pub fn admitIpAt(self: *RateLimiter, client_ip: []const u8, now: u32) KeyDecision {
        if (client_ip.len == 0) return .allowed;
        const shard = lockShard(&self.ip_shards, client_ip);
        defer shard.unlock();
        return self.admitKeyLocked(self.ip_table, client_ip, self.policy.max_per_ip, now, .count);
    }

    /// Count one account attempt only.
    pub fn admitAccount(self: *RateLimiter, username: []const u8) KeyDecision {
        return self.admitAccountAt(username, currentEpoch());
    }

    pub fn admitAccountAt(self: *RateLimiter, username: []const u8, now: u32) KeyDecision {
        if (username.len == 0) return .allowed;
        const shard = lockShard(&self.account_shards, username);
        defer shard.unlock();
        return self.admitKeyLocked(self.account_table, username, self.policy.max_per_account, now, .count);
    }

    /// Count one account attempt and, when jobs are already in flight for
    /// it, deny once failures plus pending jobs reach the lockout threshold.
    pub fn admitAccountPending(self: *RateLimiter, username: []const u8, pending: usize) KeyDecision {
        return self.admitAccountPendingAt(username, pending, currentEpoch());
    }

    pub fn admitAccountPendingAt(self: *RateLimiter, username: []const u8, pending: usize, now: u32) KeyDecision {
        if (username.len == 0) return .allowed;
        const shard = lockShard(&self.account_shards, username);
        defer shard.unlock();
        const decision = self.admitKeyLocked(self.account_table, username, self.policy.max_per_account, now, .count);
        if (decision != .allowed) return decision;
        if (pending == 0) return .allowed;

        const entry = self.find(self.account_table, username) orelse return .allowed;
        if (@as(usize, entry.failures) + pending >= @as(usize, self.policy.lockout_threshold)) {
            return .rate_limited;
        }
        return .allowed;
    }

    /// Test-only window re-check without counting. Production uses checkLock
    /// and checkAccountWindow; this remains to compare the window and lock
    /// behaviours.
    pub fn check(self: *RateLimiter, username: []const u8, client_ip: []const u8) Decision {
        return self.checkAt(username, client_ip, currentEpoch());
    }

    /// Test-only explicit-time variant of check.
    pub fn checkAt(self: *RateLimiter, username: []const u8, client_ip: []const u8, now: u32) Decision {
        if (username.len > 0) {
            const shard = lockShard(&self.account_shards, username);
            defer shard.unlock();
            switch (self.admitKeyLocked(self.account_table, username, self.policy.max_per_account, now, .check)) {
                .allowed => {},
                .locked => return .account_locked,
                .rate_limited => return .account_rate_limited,
                .unavailable => return .unavailable,
            }
        }
        if (client_ip.len > 0) {
            const shard = lockShard(&self.ip_shards, client_ip);
            defer shard.unlock();
            switch (self.admitKeyLocked(self.ip_table, client_ip, self.policy.max_per_ip, now, .check)) {
                .allowed => {},
                .locked => return .ip_locked,
                .rate_limited => return .ip_rate_limited,
                .unavailable => return .unavailable,
            }
        }
        return .allowed;
    }

    /// Re-check only the account and IP locks, without consulting the
    /// windows. Used at SCRAM client-final, where an in-flight attempt must
    /// not be denied merely because other attempts filled the window, and
    /// for lock-only pre-checks.
    pub fn checkLock(self: *RateLimiter, username: []const u8, client_ip: []const u8) LockDecision {
        return self.checkLockAt(username, client_ip, currentEpoch());
    }

    pub fn checkLockAt(self: *RateLimiter, username: []const u8, client_ip: []const u8, now: u32) LockDecision {
        if (username.len > 0) {
            const shard = lockShard(&self.account_shards, username);
            defer shard.unlock();
            if (self.find(self.account_table, username)) |entry| {
                if (entry.locked_until > now) return .account_locked;
            }
        }
        if (client_ip.len > 0) {
            const shard = lockShard(&self.ip_shards, client_ip);
            defer shard.unlock();
            if (self.find(self.ip_table, client_ip)) |entry| {
                if (entry.locked_until > now) return .ip_locked;
            }
        }
        return .allowed;
    }

    /// Check whether the next account attempt would exceed the window,
    /// without counting. Locks are left to checkLock.
    pub fn checkAccountWindow(self: *RateLimiter, username: []const u8) WindowDecision {
        return self.checkAccountWindowAt(username, currentEpoch());
    }

    pub fn checkAccountWindowAt(self: *RateLimiter, username: []const u8, now: u32) WindowDecision {
        if (username.len == 0) return .allowed;
        if (username.len > max_key_len) return .unavailable;
        const shard = lockShard(&self.account_shards, username);
        defer shard.unlock();
        const entry = self.find(self.account_table, username) orelse return .allowed;
        self.rollWindow(entry, now);
        if (@as(u32, entry.count) >= self.policy.max_per_account) return .full;
        return .allowed;
    }

    /// Record the outcome of an attempt already counted at admission.
    /// Success clears only the account failure counter; the IP failure
    /// counter is never cleared by a success.
    pub fn recordOutcome(self: *RateLimiter, username: []const u8, client_ip: []const u8, success: bool) void {
        self.recordOutcomeAt(username, client_ip, success, currentEpoch());
    }

    pub fn recordOutcomeAt(self: *RateLimiter, username: []const u8, client_ip: []const u8, success: bool, now: u32) void {
        if (username.len > 0) {
            const shard = lockShard(&self.account_shards, username);
            defer shard.unlock();
            self.recordKeyLocked(
                self.account_table,
                username,
                success,
                self.policy.lockout_threshold,
                now,
                true,
            );
        }
        if (client_ip.len > 0) {
            const shard = lockShard(&self.ip_shards, client_ip);
            defer shard.unlock();
            self.recordKeyLocked(
                self.ip_table,
                client_ip,
                success,
                self.policy.ip_lockout_threshold,
                now,
                false,
            );
        }
    }

    const AdmitMode = enum { count, check };

    /// Caller holds the key's table shard lock.
    fn admitKeyLocked(self: *RateLimiter, table: []RateEntry, key: []const u8, max: u32, now: u32, mode: AdmitMode) KeyDecision {
        if (key.len > max_key_len) return .unavailable;
        if (mode == .check) {
            const entry = self.find(table, key) orelse return .allowed;
            if (entry.locked_until > now) return .locked;
            self.rollWindow(entry, now);
            if (entry.count > max) return .rate_limited;
            return .allowed;
        }

        const entry = self.findOrCreate(table, key, now) orelse {
            self.noteFull(now);
            return .unavailable;
        };
        if (entry.locked_until > now) return .locked;
        self.rollWindow(entry, now);
        entry.count +|= 1;
        entry.last_seen = now;
        if (entry.count > max) return .rate_limited;
        return .allowed;
    }

    /// Caller holds the key's table shard lock.
    fn recordKeyLocked(
        self: *RateLimiter,
        table: []RateEntry,
        key: []const u8,
        success: bool,
        threshold: u16,
        now: u32,
        clear_on_success: bool,
    ) void {
        if (key.len > max_key_len) {
            log.warn("rate key is {d} bytes, above the {d}-byte bound; not tracked", .{ key.len, max_key_len });
            return;
        }
        const entry = self.findOrCreate(table, key, now) orelse {
            self.noteFull(now);
            return;
        };
        self.rollWindow(entry, now);
        entry.last_seen = now;
        if (success) {
            if (clear_on_success) {
                entry.failures = 0;
                entry.locked_until = 0;
            }
        } else {
            entry.failures +|= 1;
            if (entry.failures >= threshold) {
                entry.locked_until = now + self.policy.lockout_duration;
            }
        }
    }

    fn rollWindow(self: *RateLimiter, entry: *RateEntry, now: u32) void {
        if (now < entry.window_start or now - entry.window_start >= self.policy.window_seconds) {
            entry.window_start = now;
            entry.count = 0;
        }
    }

    fn noteFull(self: *RateLimiter, now: u32) void {
        self.unavailable_log_mutex.lock();
        defer self.unavailable_log_mutex.unlock();
        if (self.last_unavailable_log != 0 and now >= self.last_unavailable_log and
            now - self.last_unavailable_log < self.policy.window_seconds) return;
        self.last_unavailable_log = now;
        log.warn("rate table partition full of live entries and every entry is locked; new key cannot be tracked", .{});
    }

    fn evictAfter(self: *RateLimiter) u32 {
        const longest = @max(self.policy.window_seconds, self.policy.lockout_duration);
        return @max(longest, 1) * 2;
    }

    fn isExpired(self: *RateLimiter, entry: *const RateEntry, now: u32) bool {
        if (entry.locked_until > now) return false;
        if (now < entry.last_seen) return true;
        return now - entry.last_seen >= self.evictAfter();
    }

    fn shardHome(key: []const u8) usize {
        const hash = hashKey(key);
        const start = shardIndex(key) * shard_entries;
        // The shard selector spends the low bits; use higher bits for the
        // in-shard probe start so the two are not correlated.
        return start + @as(usize, @intCast((hash >> shard_bits) & (shard_entries - 1)));
    }

    fn shardStart(key: []const u8) usize {
        return shardIndex(key) * shard_entries;
    }

    fn nextInShard(start: usize, idx: usize) usize {
        return start + ((idx - start + 1) & (shard_entries - 1));
    }

    fn find(self: *RateLimiter, table: []RateEntry, key: []const u8) ?*RateEntry {
        _ = self;
        const hash = hashKey(key);
        const start = shardStart(key);
        var idx = shardHome(key);
        var probes: usize = 0;
        while (probes < shard_entries) : (probes += 1) {
            const entry = &table[idx];
            switch (entry.state) {
                .empty => return null,
                .occupied => {
                    if (entry.hash == hash and @as(usize, entry.key_len) == key.len and
                        std.mem.eql(u8, entry.key[0..entry.key_len], key)) return entry;
                },
                .tombstone => {},
            }
            idx = nextInShard(start, idx);
        }
        return null;
    }

    fn findOrCreate(self: *RateLimiter, table: []RateEntry, key: []const u8, now: u32) ?*RateEntry {
        const hash = hashKey(key);
        const start = shardStart(key);
        var idx = shardHome(key);
        var first_tombstone: ?usize = null;
        var probes: usize = 0;

        while (probes < shard_entries) : (probes += 1) {
            const entry = &table[idx];
            switch (entry.state) {
                .empty => return self.insertAt(table, first_tombstone orelse idx, key, hash, now),
                .tombstone => {
                    if (first_tombstone == null) first_tombstone = idx;
                },
                .occupied => {
                    if (entry.hash == hash and @as(usize, entry.key_len) == key.len and
                        std.mem.eql(u8, entry.key[0..entry.key_len], key)) return entry;
                    if (self.isExpired(entry, now)) {
                        entry.state = .tombstone;
                        if (first_tombstone == null) first_tombstone = idx;
                    }
                },
            }
            idx = nextInShard(start, idx);
        }
        if (first_tombstone) |slot| return self.insertAt(table, slot, key, hash, now);

        // The key's partition is full of live entries. Reclaim the oldest
        // entry that is not locked; a lock must survive the flood that
        // created it. If every partition entry is locked the key is
        // untrackable and admission fails closed.
        var victim: ?usize = null;
        var oldest: u32 = std.math.maxInt(u32);
        for (table[start..][0..shard_entries], 0..) |*entry, shard_slot| {
            if (entry.state != .occupied) continue;
            if (entry.locked_until > now) continue;
            if (entry.last_seen <= oldest) {
                oldest = entry.last_seen;
                victim = start + shard_slot;
            }
        }
        if (victim) |slot| {
            table[slot].state = .tombstone;
            return self.insertAt(table, slot, key, hash, now);
        }
        return null;
    }

    fn insertAt(self: *RateLimiter, table: []RateEntry, idx: usize, key: []const u8, hash: u64, now: u32) *RateEntry {
        _ = self;
        const entry = &table[idx];
        entry.* = .{
            .state = .occupied,
            .key_len = @intCast(key.len),
            .hash = hash,
            .window_start = now,
            .last_seen = now,
        };
        @memcpy(entry.key[0..key.len], key);
        return entry;
    }
};

/// Hash a key for the probe start. The key bytes decide identity; the hash
/// only picks the first slot.
fn hashKey(key: []const u8) u64 {
    const h = std.hash.Wyhash.hash(0xdeadbeef_cafebabe, key);
    return if (h == 0) 1 else h;
}

fn currentEpoch() u32 {
    const ts = std.time.timestamp();
    return @intCast(@as(u64, @bitCast(ts)) & 0xFFFFFFFF);
}

pub fn testCurrentEpoch() u32 {
    return currentEpoch();
}

// ============================================================================
// Tests
// ============================================================================

fn testLimiter(policy: RatePolicy) !RateLimiter {
    return RateLimiter.init(std.testing.allocator, policy);
}

const ShardFill = struct {
    first: []const u8,
    second: []const u8,
};

fn copyTestKey(dest: *[32]u8, key: []const u8) []const u8 {
    @memcpy(dest[0..key.len], key);
    return dest[0..key.len];
}

fn keyInShard(shard: usize, ordinal: usize, buf: *[32]u8) ![]const u8 {
    var seen: usize = 0;
    var candidate: usize = 0;
    while (true) {
        const key = try std.fmt.bufPrint(buf, "user-{d}", .{candidate});
        candidate += 1;
        if (RateLimiter.shardIndex(key) != shard) continue;
        if (seen == ordinal) return key;
        seen += 1;
    }
}

/// Fill exactly one rate-table partition and return its first two keys.
/// Partition-local fullness must be deterministic; filling the whole table
/// with arbitrary keys only tests whichever shards happen to overflow.
fn fillOneShard(
    limiter: *RateLimiter,
    shard: usize,
    now: u32,
    first_buf: *[32]u8,
    second_buf: *[32]u8,
) !ShardFill {
    var first: ?[]const u8 = null;
    var second: ?[]const u8 = null;
    var inserted: usize = 0;
    var candidate: usize = 0;
    var buf: [32]u8 = undefined;
    while (inserted < shard_entries) {
        const key = try std.fmt.bufPrint(&buf, "user-{d}", .{candidate});
        candidate += 1;
        if (RateLimiter.shardIndex(key) != shard) continue;
        if (inserted == 0) first = copyTestKey(first_buf, key);
        if (inserted == 1) second = copyTestKey(second_buf, key);
        try std.testing.expectEqual(Decision.allowed, limiter.admitAt(key, "", now));
        inserted += 1;
    }
    return .{ .first = first.?, .second = second.? };
}

test "RateLimiter: allows initial attempts" {
    var limiter = try testLimiter(.{
        .max_per_account = 3,
        .max_per_ip = 10,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 5,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.1", 100));
}

test "RateLimiter: each admit counts the account attempt" {
    var limiter = try testLimiter(.{
        .max_per_account = 3,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.account_rate_limited, limiter.admitAt("alice", "10.0.0.1", 100));
}

test "RateLimiter: each admit counts the IP attempt" {
    var limiter = try testLimiter(.{
        .max_per_account = 100,
        .max_per_ip = 2,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("user1", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("user2", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.ip_rate_limited, limiter.admitAt("user3", "10.0.0.1", 100));
}

test "RateLimiter: temporary lockout after failures" {
    var limiter = try testLimiter(.{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 3,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    limiter.recordOutcomeAt("alice", "10.0.0.1", false, 100);
    limiter.recordOutcomeAt("alice", "10.0.0.2", false, 100);
    limiter.recordOutcomeAt("alice", "10.0.0.3", false, 100);

    try std.testing.expectEqual(Decision.account_locked, limiter.admitAt("alice", "10.0.0.5", 100));
}

test "RateLimiter: per-IP lockout engages" {
    var limiter = try testLimiter(.{
        .max_per_account = 100,
        .max_per_ip = 1000,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 3,
    });
    defer limiter.deinit();

    limiter.recordOutcomeAt("user1", "10.0.0.1", false, 100);
    limiter.recordOutcomeAt("user2", "10.0.0.1", false, 100);
    limiter.recordOutcomeAt("user3", "10.0.0.1", false, 100);

    try std.testing.expectEqual(Decision.ip_locked, limiter.admitAt("user4", "10.0.0.1", 100));
}

test "RateLimiter: a success clears the account failure counter" {
    var limiter = try testLimiter(.{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 3,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    limiter.recordOutcomeAt("alice", "10.0.0.1", false, 100);
    limiter.recordOutcomeAt("alice", "10.0.0.2", false, 100);
    limiter.recordOutcomeAt("alice", "10.0.0.3", true, 100);
    limiter.recordOutcomeAt("alice", "10.0.0.4", false, 100);
    limiter.recordOutcomeAt("alice", "10.0.0.5", false, 100);

    // Two failures since the success stay below the threshold of three.
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.9", 100));
}

test "RateLimiter: a success never clears the IP failure counter" {
    var limiter = try testLimiter(.{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 2,
    });
    defer limiter.deinit();

    limiter.recordOutcomeAt("alice", "10.0.0.1", false, 100);
    // A successful account login from the same IP must not erase the IP's
    // failure history.
    limiter.recordOutcomeAt("alice", "10.0.0.1", true, 100);
    limiter.recordOutcomeAt("bob", "10.0.0.1", false, 100);

    try std.testing.expectEqual(Decision.ip_locked, limiter.admitAt("carol", "10.0.0.1", 100));
}

test "RateLimiter: different accounts are independent" {
    var limiter = try testLimiter(.{
        .max_per_account = 2,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.2", 100));
    try std.testing.expectEqual(Decision.account_rate_limited, limiter.admitAt("alice", "10.0.0.3", 100));
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("bob", "10.0.0.3", 100));
}

test "RateLimiter: default policy engages at its own limits" {
    var limiter = try testLimiter(.{});
    defer limiter.deinit();
    const policy = RatePolicy{};

    var i: u32 = 0;
    while (i < policy.max_per_ip) : (i += 1) {
        try std.testing.expectEqual(Decision.allowed, limiter.admitAt("", "10.1.2.3", 1000));
    }
    try std.testing.expectEqual(Decision.ip_rate_limited, limiter.admitAt("", "10.1.2.3", 1000));

    i = 0;
    while (i < policy.max_per_account) : (i += 1) {
        try std.testing.expectEqual(Decision.allowed, limiter.admitAt("user", "10.9.8.7", 1000));
    }
    try std.testing.expectEqual(Decision.account_rate_limited, limiter.admitAt("user", "10.9.8.7", 1000));
}

test "RateLimiter: empty key is ignored" {
    var limiter = try testLimiter(.{});
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("", "", 100));
    limiter.recordOutcomeAt("", "", false, 100);
    limiter.recordOutcomeAt("", "", true, 100);
}

test "RateLimiter: the window expires" {
    var limiter = try testLimiter(.{
        .max_per_account = 2,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "", 1000));
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "", 1000));
    try std.testing.expectEqual(Decision.account_rate_limited, limiter.admitAt("alice", "", 1000));
    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "", 1061));
}

test "RateLimiter: a re-check does not count a second attempt" {
    var limiter = try testLimiter(.{
        .max_per_account = 1,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "", 100));
    try std.testing.expectEqual(Decision.allowed, limiter.checkAt("alice", "", 100));
    try std.testing.expectEqual(Decision.account_rate_limited, limiter.admitAt("alice", "", 100));
}

test "RateLimiter: a lock-only check ignores the window" {
    var limiter = try testLimiter(.{
        .max_per_account = 1,
        .max_per_ip = 1,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("alice", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.account_rate_limited, limiter.admitAt("alice", "10.0.0.1", 100));
    try std.testing.expectEqual(Decision.account_rate_limited, limiter.checkAt("alice", "10.0.0.1", 100));
    try std.testing.expectEqual(LockDecision.allowed, limiter.checkLockAt("alice", "10.0.0.1", 100));

    const account = limiter.find(limiter.account_table, "alice").?;
    account.locked_until = 200;
    try std.testing.expectEqual(LockDecision.account_locked, limiter.checkLockAt("alice", "10.0.0.1", 100));

    account.locked_until = 0;
    const ip = limiter.find(limiter.ip_table, "10.0.0.1").?;
    ip.locked_until = 200;
    try std.testing.expectEqual(LockDecision.ip_locked, limiter.checkLockAt("alice", "10.0.0.1", 100));
}

test "RateLimiter: account window check reports full without counting" {
    var limiter = try testLimiter(.{
        .max_per_account = 2,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(WindowDecision.allowed, limiter.checkAccountWindowAt("alice", 100));
    try std.testing.expectEqual(KeyDecision.allowed, limiter.admitAccountAt("alice", 100));
    try std.testing.expectEqual(WindowDecision.allowed, limiter.checkAccountWindowAt("alice", 100));
    try std.testing.expectEqual(KeyDecision.allowed, limiter.admitAccountAt("alice", 100));
    try std.testing.expectEqual(WindowDecision.full, limiter.checkAccountWindowAt("alice", 100));
    try std.testing.expectEqual(@as(u16, 2), limiter.find(limiter.account_table, "alice").?.count);
    try std.testing.expectEqual(WindowDecision.allowed, limiter.checkAccountWindowAt("alice", 161));

    var big: [max_key_len + 1]u8 = undefined;
    @memset(&big, 'a');
    const big_decision = limiter.checkAccountWindowAt(&big, 161);
    try std.testing.expectEqual(WindowDecision.unavailable, big_decision);
}

test "RateLimiter: pending jobs count against the account lockout threshold" {
    var limiter = try testLimiter(.{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 2,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    try std.testing.expectEqual(KeyDecision.allowed, limiter.admitAccountPendingAt("alice", 0, 100));
    try std.testing.expectEqual(KeyDecision.allowed, limiter.admitAccountPendingAt("alice", 1, 100));
    try std.testing.expectEqual(KeyDecision.rate_limited, limiter.admitAccountPendingAt("alice", 2, 100));

    limiter.recordOutcomeAt("alice", "", false, 100);
    try std.testing.expectEqual(KeyDecision.rate_limited, limiter.admitAccountPendingAt("alice", 1, 100));
}

test "RateLimiter: a full partition evicts the oldest unlocked entry" {
    var limiter = try testLimiter(.{
        .max_per_account = 1000,
        .max_per_ip = 1000,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    var first_buf: [32]u8 = undefined;
    var second_buf: [32]u8 = undefined;
    const shard = RateLimiter.shardIndex("new");
    const fill = try fillOneShard(&limiter, shard, 1000, &first_buf, &second_buf);

    // Keep every entry inside the eviction horizon, with the first key oldest.
    for (limiter.account_table) |*entry| {
        if (entry.state == .occupied) entry.last_seen = 1100;
    }
    limiter.find(limiter.account_table, fill.first).?.last_seen = 1000;
    limiter.find(limiter.account_table, fill.second).?.last_seen = 1001;

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("new", "", 1100));
    try std.testing.expect(limiter.find(limiter.account_table, fill.first) == null);
    try std.testing.expect(limiter.find(limiter.account_table, "new") != null);
}

test "RateLimiter: a full partition where every entry is locked fails closed" {
    var limiter = try testLimiter(.{
        .max_per_account = 1000,
        .max_per_ip = 1000,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    var first_buf: [32]u8 = undefined;
    var second_buf: [32]u8 = undefined;
    const shard = RateLimiter.shardIndex("new");
    _ = try fillOneShard(&limiter, shard, 1000, &first_buf, &second_buf);
    for (limiter.account_table) |*entry| {
        if (entry.state == .occupied) entry.locked_until = 1200;
    }

    try std.testing.expectEqual(Decision.unavailable, limiter.admitAt("new", "", 1100));
}

test "RateLimiter: a lock outlives plain counters during eviction" {
    var limiter = try testLimiter(.{
        .max_per_account = 1000,
        .max_per_ip = 1000,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    var first_buf: [32]u8 = undefined;
    var second_buf: [32]u8 = undefined;
    const shard = RateLimiter.shardIndex("new");
    const fill = try fillOneShard(&limiter, shard, 1000, &first_buf, &second_buf);
    for (limiter.account_table) |*entry| {
        if (entry.state == .occupied) entry.last_seen = 1100;
    }
    // The first key is the oldest, but it is locked. The second key is the
    // oldest entry that may be reclaimed.
    const locked = limiter.find(limiter.account_table, fill.first).?;
    locked.last_seen = 1000;
    locked.locked_until = 1200;
    limiter.find(limiter.account_table, fill.second).?.last_seen = 1001;

    try std.testing.expectEqual(Decision.allowed, limiter.admitAt("new", "", 1100));
    try std.testing.expect(limiter.find(limiter.account_table, fill.first) != null);
    try std.testing.expect(limiter.find(limiter.account_table, fill.second) == null);
    try std.testing.expect(limiter.find(limiter.account_table, "new") != null);
}

test "RateLimiter: the full-table warning is rate limited" {
    var limiter = try testLimiter(.{
        .max_per_account = 1000,
        .max_per_ip = 1000,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();

    var first_buf: [32]u8 = undefined;
    var second_buf: [32]u8 = undefined;
    const shard = RateLimiter.shardIndex("new");
    _ = try fillOneShard(&limiter, shard, 1000, &first_buf, &second_buf);
    for (limiter.account_table) |*entry| {
        if (entry.state == .occupied) entry.locked_until = 5000;
    }

    var key_buf: [32]u8 = undefined;
    const x = try keyInShard(shard, shard_entries, &key_buf);
    limiter.recordOutcomeAt(x, "", true, 2000);
    try std.testing.expectEqual(@as(u32, 2000), limiter.last_unavailable_log);
    const y = try keyInShard(shard, shard_entries + 1, &key_buf);
    limiter.recordOutcomeAt(y, "", true, 2010);
    try std.testing.expectEqual(@as(u32, 2000), limiter.last_unavailable_log);
    const z = try keyInShard(shard, shard_entries + 2, &key_buf);
    limiter.recordOutcomeAt(z, "", true, 2060);
    try std.testing.expectEqual(@as(u32, 2060), limiter.last_unavailable_log);
}

test "RateLimiter: key bytes distinguish equal hashes" {
    var limiter = try testLimiter(.{});
    defer limiter.deinit();

    // Force a collision-shaped entry: same hash as "bob", different bytes.
    const idx = RateLimiter.shardHome("bob");
    var entry = &limiter.account_table[idx];
    entry.* = .{
        .state = .occupied,
        .hash = hashKey("bob"),
        .key_len = @intCast("alice".len),
        .window_start = 100,
        .last_seen = 100,
    };
    @memcpy(entry.key[0.."alice".len], "alice");

    // "bob" must not be served from alice's entry.
    try std.testing.expect(limiter.find(limiter.account_table, "bob") == null);
    const created = limiter.findOrCreate(limiter.account_table, "bob", 100) orelse return error.NoEntry;
    try std.testing.expectEqualStrings("bob", created.key[0..@as(usize, created.key_len)]);
}

test "RateLimiter: concurrent same-account admissions keep an exact count" {
    var limiter = try testLimiter(.{
        .max_per_account = 1000,
        .max_per_ip = 1000,
    });
    defer limiter.deinit();

    const N = 4;
    const iterations = 100;
    var go: std.atomic.Value(u32) = .init(0);
    var failures: [N]bool = .{false} ** N;
    var threads: [N]std.Thread = undefined;

    const Worker = struct {
        fn run(l: *RateLimiter, flag: *std.atomic.Value(u32), failed: *bool, iteration_count: usize) void {
            var spins: u64 = 0;
            while (flag.load(.acquire) == 0) {
                spins += 1;
                if (spins > 1_000_000_000) {
                    failed.* = true;
                    return;
                }
                std.atomic.spinLoopHint();
            }
            var i: usize = 0;
            while (i < iteration_count) : (i += 1) {
                if (l.admitAccountAt("alice", 1000) != .allowed) {
                    failed.* = true;
                    return;
                }
            }
        }
    };

    for (0..N) |i| {
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{ &limiter, &go, &failures[i], iterations });
    }
    go.store(1, .release);
    for (&threads) |t| t.join();
    for (failures) |failed| try std.testing.expect(!failed);

    const entry = limiter.find(limiter.account_table, "alice") orelse return error.NoEntry;
    try std.testing.expectEqual(@as(u32, N * iterations), entry.count);
}
