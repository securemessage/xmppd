//! # Auth policy: one admission gate for every mechanism
//!
//! `admitIp` counts the IP attempt before any identity is known;
//! `admitAccount` counts the account attempt and runs the permanent lock
//! check once the identity is parsed; `admitAccountPending` also counts
//! in-flight crypto-pool jobs against the lockout threshold.
//! `checkAccountWindow` checks a full account window without counting for
//! the IdP PLAIN pre-check. `check` re-runs only the permanent and
//! temporary locks, without counting or consulting the windows, for the
//! SCRAM client-final and lock pre-checks. `recordOutcome` records only
//! the result of an attempt already counted at admission.
//!
//! Account keys are the case-folded identity localpart, the same key the
//! permanent lock store uses. Store errors and an untrackable key fail
//! closed; a denied admission always carries a SASL failure reason.

const std = @import("std");
const rate_limiter = @import("rate_limiter");
const lock_store_mod = @import("lock_store");
const backend_mod = @import("backend");
const metrics = @import("auth_metrics");

const log = std.log.scoped(.auth_policy);

pub const Outcome = enum { success, failure };

/// SASL auth-failure reason, one tag per wire string. `text` is the value
/// placed on the wire and in logs; the mapping is one-to-one.
pub const FailureReason = enum {
    invalid_encoding,
    not_authorized,
    mechanism_not_supported,
    temporary_auth_failure,
    account_disabled,
    policy_violation,

    pub fn text(self: FailureReason) []const u8 {
        return switch (self) {
            .invalid_encoding => "invalid-encoding",
            .not_authorized => "not-authorized",
            .mechanism_not_supported => "mechanism-not-supported",
            .temporary_auth_failure => "temporary-auth-failure",
            .account_disabled => "account-disabled",
            .policy_violation => "policy-violation",
        };
    }
};

/// Three-state lock verdict (T352/S3): a store error must NOT be mapped to
/// "unlocked": that is fail-open on exactly the path that protects
/// permanently locked accounts.
pub const LockCheckResult = enum {
    unlocked,
    locked,
    store_error,
};

/// The identity's localpart, shared with the lock store so the admission key
/// and the lock row always resolve to the same name (S3).
pub const localpartOf = lock_store_mod.localpartOf;

/// Interface for permanent lock checking. The auth daemon sets this to
/// a closure over the LockStore.
pub const LockChecker = struct {
    ctx: *anyopaque,
    checkFn: *const fn (ctx: *anyopaque, username: []const u8) LockCheckResult,

    pub fn check(self: LockChecker, username: []const u8) LockCheckResult {
        return self.checkFn(self.ctx, username);
    }
};

/// Standard LockChecker adapter over a LockStore (shared by xmppd-auth and
/// xmppd-auth-oidc so both enforce the same permanent locks). The context
/// is stored inline and the checker points at the adapter itself, so it
/// must be initialized in place and kept alive for the checker's lifetime.
pub fn LockStoreChecker(comptime Backend: type) type {
    return struct {
        lock_store: *lock_store_mod.LockStore(Backend),
        allocator: std.mem.Allocator,
        checker: LockChecker = undefined,

        const Self = @This();

        pub fn init(self: *Self, ls: *lock_store_mod.LockStore(Backend), alloc: std.mem.Allocator) void {
            self.* = .{ .lock_store = ls, .allocator = alloc };
            self.checker = .{ .ctx = @ptrCast(self), .checkFn = &checkLock };
        }

        fn checkLock(raw_ctx: *anyopaque, username: []const u8) LockCheckResult {
            const self: *Self = @ptrCast(@alignCast(raw_ctx));
            const result = self.lock_store.isLocked(self.allocator, username) catch |err| switch (err) {
                // An unpreparable name cannot have a lock row; that is not a
                // storage fault and must not become a temporary-auth oracle.
                error.InvalidAccountName => return .unlocked,
                else => return .store_error,
            };
            return if (result != null) .locked else .unlocked;
        }
    };
}

/// Longest supported account key, the limiter's key bound.
pub const account_key_max = rate_limiter.max_key_len;

/// Canonical account key: the identity localpart prepared by the one RFC 7622
/// function shared with the permanent lock store. A name that fails
/// preparation has no account key and can never match an account. An
/// untrackable (overlong) prepared key is returned unfolded so admission
/// fails closed on it.
pub fn accountKey(identity: []const u8, buf: *[account_key_max]u8) []const u8 {
    return lock_store_mod.prepareAccountKey(identity, buf[0..]) catch |err| switch (err) {
        error.InvalidAccountName => "",
        error.KeyTooLong => localpartOf(identity),
    };
}

fn permanentLockReason(checker: LockChecker, username: []const u8) ?FailureReason {
    switch (checker.check(localpartOf(username))) {
        .locked => {
            log.info("auth rejected: account '{s}' is permanently locked", .{username});
            return .account_disabled;
        },
        .store_error => {
            log.warn("lock store error checking '{s}': failing closed", .{username});
            return .temporary_auth_failure;
        },
        .unlocked => return null,
    }
}

pub const Policy = struct {
    limiter: ?*rate_limiter.RateLimiter = null,
    lock_checker: ?LockChecker = null,

    /// Count one IP attempt and check the IP lock and window. Runs before
    /// the identity is known, so in-flight work is bounded. Returns null
    /// when admitted.
    pub fn admitIp(self: Policy, client_ip: []const u8) ?FailureReason {
        const limiter = self.limiter orelse return null;
        return switch (limiter.admitIp(client_ip)) {
            .allowed => blk: {
                metrics.ipAdmitted();
                break :blk null;
            },
            .locked => blk: {
                metrics.ipRefused(true);
                log.info("auth rejected: IP '{s}' is rate limited", .{client_ip});
                break :blk .policy_violation;
            },
            .rate_limited => blk: {
                metrics.ipRefused(false);
                log.info("auth rejected: IP '{s}' is rate limited", .{client_ip});
                break :blk .policy_violation;
            },
            .unavailable => blk: {
                metrics.ipRefused(false);
                log.warn("rate state cannot track the request: failing closed", .{});
                break :blk .temporary_auth_failure;
            },
        };
    }

    /// Count one account attempt, then check the permanent lock and the
    /// account lock and window. Returns null when admitted.
    pub fn admitAccount(self: Policy, username: []const u8) ?FailureReason {
        if (username.len == 0) return null;
        if (self.lock_checker) |checker| {
            if (permanentLockReason(checker, username)) |reason| {
                metrics.accountRefused(reason == .account_disabled);
                return reason;
            }
        }

        const limiter = self.limiter orelse return null;
        var buf: [account_key_max]u8 = undefined;
        const account = accountKey(username, &buf);
        return switch (limiter.admitAccount(account)) {
            .allowed => blk: {
                metrics.accountAdmitted();
                break :blk null;
            },
            .locked => blk: {
                metrics.accountRefused(true);
                log.info("auth rejected: account '{s}' is locked", .{username});
                break :blk .account_disabled;
            },
            .rate_limited => blk: {
                metrics.accountRefused(false);
                log.info("auth rejected: account '{s}' is rate limited", .{username});
                break :blk .policy_violation;
            },
            .unavailable => blk: {
                metrics.accountRefused(false);
                log.warn("rate state cannot track the request: failing closed", .{});
                break :blk .temporary_auth_failure;
            },
        };
    }

    /// Count one account attempt and enforce the lock and window, with
    /// in-flight crypto-pool jobs counted as possible failures. Denies when
    /// failures plus pending already reach the lockout threshold.
    pub fn admitAccountPending(self: Policy, username: []const u8, pending: usize) ?FailureReason {
        if (username.len == 0) return null;
        if (self.lock_checker) |checker| {
            if (permanentLockReason(checker, username)) |reason| {
                metrics.accountRefused(reason == .account_disabled);
                return reason;
            }
        }

        const limiter = self.limiter orelse return null;
        var buf: [account_key_max]u8 = undefined;
        const account = accountKey(username, &buf);
        return switch (limiter.admitAccountPending(account, pending)) {
            .allowed => blk: {
                metrics.accountAdmitted();
                break :blk null;
            },
            .locked => blk: {
                metrics.accountRefused(true);
                log.info("auth rejected: account '{s}' is locked", .{username});
                break :blk .account_disabled;
            },
            .rate_limited => blk: {
                metrics.accountRefused(false);
                log.info("auth rejected: account '{s}' is rate limited", .{username});
                break :blk .policy_violation;
            },
            .unavailable => blk: {
                metrics.accountRefused(false);
                log.warn("rate state cannot track the request: failing closed", .{});
                break :blk .temporary_auth_failure;
            },
        };
    }

    /// Count one attempt for both keys. One-shot callers only; mechanisms
    /// call admitIp and then admitAccount so each key is counted once.
    pub fn admit(self: Policy, username: []const u8, client_ip: []const u8) ?FailureReason {
        if (self.admitIp(client_ip)) |reason| return reason;
        return self.admitAccount(username);
    }

    /// Re-check only the permanent and temporary locks, without counting or
    /// consulting the rate windows. Used at SCRAM client-final before proof
    /// verification, so a locked account gets the same reply whether or not
    /// the password is right and an in-flight attempt is not denied by a
    /// filled window, and for the IdP lock pre-check. Lock denials move
    /// only lockout_refusals: a re-check is not an admission, so no
    /// admit/refuse pair exists for it.
    pub fn check(self: Policy, username: []const u8, client_ip: []const u8) ?FailureReason {
        if (username.len > 0) {
            if (self.lock_checker) |checker| {
                if (permanentLockReason(checker, username)) |reason| {
                    if (reason == .account_disabled) metrics.checkLockout();
                    return reason;
                }
            }
        }

        const limiter = self.limiter orelse return null;
        var buf: [account_key_max]u8 = undefined;
        const account = if (username.len > 0) accountKey(username, &buf) else "";
        return switch (limiter.checkLock(account, client_ip)) {
            .allowed => null,
            .account_locked => blk: {
                metrics.checkLockout();
                log.info("auth rejected: account '{s}' is locked", .{username});
                break :blk .account_disabled;
            },
            .ip_locked => blk: {
                metrics.checkLockout();
                log.info("auth rejected: IP '{s}' is locked", .{client_ip});
                break :blk .policy_violation;
            },
        };
    }

    /// Check whether the account window is full for the typed name without
    /// counting. Used before IdP password validation so right and wrong
    /// passwords get the same policy-violation before the IdP is called.
    pub fn checkAccountWindow(self: Policy, username: []const u8) ?FailureReason {
        if (username.len == 0) return null;
        const limiter = self.limiter orelse return null;
        var buf: [account_key_max]u8 = undefined;
        const account = accountKey(username, &buf);
        if (account.len == 0) return null;
        return switch (limiter.checkAccountWindow(account)) {
            .allowed => null,
            .full => blk: {
                metrics.accountRefused(false);
                log.info("auth rejected: account '{s}' is rate limited", .{username});
                break :blk .policy_violation;
            },
            .unavailable => blk: {
                metrics.accountRefused(false);
                log.warn("rate state cannot track the request: failing closed", .{});
                break :blk .temporary_auth_failure;
            },
        };
    }

    /// IdP PLAIN pre-password check: locks first, then the typed account
    /// window, without counting. A locked account keeps its lock reply; a
    /// full window gives right and wrong passwords the same policy-violation
    /// before the IdP is called.
    pub fn checkIdpPreAuth(
        self: Policy,
        username: []const u8,
        client_ip: []const u8,
    ) ?FailureReason {
        if (self.check(username, client_ip)) |reason| return reason;
        return self.checkAccountWindow(username);
    }

    /// Record the outcome of an attempt already counted at admission.
    pub fn recordOutcome(self: Policy, username: []const u8, client_ip: []const u8, outcome: Outcome) void {
        const limiter = self.limiter orelse return;
        var buf: [account_key_max]u8 = undefined;
        const account = if (username.len > 0) accountKey(username, &buf) else "";
        limiter.recordOutcome(account, client_ip, outcome == .success);
    }
};

test "Policy: no checks configured admits" {
    const policy = Policy{};
    try std.testing.expect(policy.admit("alice", "10.0.0.1") == null);
    policy.recordOutcome("alice", "10.0.0.1", .failure);
}

test "Policy: a locked account is denied and a store error fails closed" {
    const S = struct {
        var result: LockCheckResult = .unlocked;
        fn check(_: *anyopaque, _: []const u8) LockCheckResult {
            return result;
        }
    };
    var dummy: u8 = 0;
    const policy = Policy{ .lock_checker = .{ .ctx = @ptrCast(&dummy), .checkFn = &S.check } };

    S.result = .unlocked;
    try std.testing.expect(policy.admit("alice", "") == null);

    S.result = .locked;
    try std.testing.expectEqual(.account_disabled, policy.admit("alice", "").?);

    S.result = .store_error;
    try std.testing.expectEqual(.temporary_auth_failure, policy.admit("alice", "").?);
}

test "Policy: the lock is keyed by the identity localpart" {
    const S = struct {
        var seen: []const u8 = "";
        fn check(_: *anyopaque, username: []const u8) LockCheckResult {
            seen = username;
            return .unlocked;
        }
    };
    var dummy: u8 = 0;
    const policy = Policy{ .lock_checker = .{ .ctx = @ptrCast(&dummy), .checkFn = &S.check } };
    _ = policy.admit("Alice@morante.dev", "");
    try std.testing.expectEqualStrings("Alice", S.seen);
}

test "Policy: admission counts the account and IP keys once" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 1,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    try std.testing.expect(policy.admit("alice", "10.0.0.1") == null);
    try std.testing.expectEqual(.policy_violation, policy.admit("alice", "10.0.0.1") orelse return error.ExpectedDenial);
    try std.testing.expect(policy.admit("bob", "10.0.0.1") == null);

    var other = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 1,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer other.deinit();
    const ip_policy = Policy{ .limiter = &other };
    try std.testing.expect(ip_policy.admitIp("10.0.0.9") == null);
    try std.testing.expectEqual(.policy_violation, ip_policy.admitIp("10.0.0.9").?);
}

test "Policy: a re-check does not count a second account attempt" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 1,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    try std.testing.expect(policy.admitAccount("alice") == null);
    try std.testing.expect(policy.check("alice", "") == null);
    try std.testing.expectEqual(.policy_violation, policy.admitAccount("alice") orelse return error.ExpectedDenial);
}

test "Policy: a full account window denies the IdP pre-check" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 1,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    try std.testing.expect(policy.checkIdpPreAuth("alice", "10.0.0.1") == null);
    try std.testing.expect(policy.admitAccount("alice") == null);
    const denied = policy.checkIdpPreAuth("alice", "10.0.0.1") orelse return error.ExpectedDenial;
    try std.testing.expectEqual(.policy_violation, denied);
    // The pre-check does not record a failure, so the account stays unlocked.
    try std.testing.expect(policy.check("alice", "10.0.0.1") == null);
}

test "Policy: Kelvin sign variants share the account budget" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 2,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    policy.recordOutcome("\u{212A}", "10.0.0.1", .failure);
    policy.recordOutcome("k", "10.0.0.2", .failure);

    // Both names fold to k, so the second failure locks the one budget.
    try std.testing.expectEqual(.account_disabled, policy.admit("k", "10.0.0.3") orelse return error.ExpectedDenial);
}

test "Policy: check folds case against a temporary lock" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 1,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    policy.recordOutcome("alice", "10.0.0.1", .failure);

    // The folded ALICE@x must hit the same temporary lock as alice.
    try std.testing.expectEqual(.account_disabled, policy.check("ALICE@x", "10.0.0.2") orelse return error.ExpectedDenial);
}

test "Policy: RFC 7622 variants share the account budget" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 2,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    policy.recordOutcome("\u{039F}\u{0394}\u{039F}\u{03A3}", "10.0.0.1", .failure);
    policy.recordOutcome("\u{03BF}\u{03B4}\u{03BF}\u{03C3}@us.example", "10.0.0.2", .failure);

    // Greek capitals and the domain form prepare to the same localpart.
    try std.testing.expectEqual(.account_disabled, policy.admit("\u{03BF}\u{03B4}\u{03BF}\u{03C3}", "10.0.0.3") orelse return error.ExpectedDenial);
}

test "Policy: invalid names get no account key but charge the IP" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 1,
        .ip_lockout_threshold = 1,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    policy.recordOutcome("bad name", "10.0.0.9", .failure);

    // No account key was created, so the account side admits; the failed
    // attempt still charged and locked the IP key.
    try std.testing.expect(policy.admitAccount("bad name") == null);
    try std.testing.expectEqual(.policy_violation, policy.admitIp("10.0.0.9") orelse return error.ExpectedDenial);
}

test "Policy: an untrackable prepared key fails closed" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    var big: [account_key_max + 1]u8 = undefined;
    @memset(&big, 'a');
    try std.testing.expectEqual(.temporary_auth_failure, policy.admitAccount(&big) orelse return error.ExpectedDenial);
}

test "Policy: an unpreparable name is unlocked, not a store error" {
    const allocator = std.testing.allocator;
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    var locks = lock_store_mod.LockStore(backend_mod.MemoryBackend).init(&db);
    var checker: LockStoreChecker(backend_mod.MemoryBackend) = undefined;
    checker.init(&locks, allocator);
    const policy = Policy{ .lock_checker = checker.checker };

    // A raw invalid name cannot own a lock row, so policy.check must not
    // surface temporary-auth-failure.
    try std.testing.expect(policy.check("bad name", "10.0.0.1") == null);
}

test "Policy: account keys fold case and domain to one localpart" {
    var limiter = try rate_limiter.RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 60,
        .lockout_duration = 300,
        .lockout_threshold = 2,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    const policy = Policy{ .limiter = &limiter };

    policy.recordOutcome("Alice@example", "10.0.0.1", .failure);
    policy.recordOutcome("ALICE", "10.0.0.2", .failure);

    // Both failures keyed the same folded localpart: alice is locked.
    try std.testing.expectEqual(.account_disabled, policy.admit("alice", "10.0.0.3") orelse return error.ExpectedDenial);
}
