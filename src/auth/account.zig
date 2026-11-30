//! # Account management: registration, password change, delete
//!
//! The IPC account operations: in-band registration gated by
//! RegistrationConfig and an optional invite validator, password change
//! with credential-cache invalidation, and account delete. Each operation
//! gates on the matching store capability (add_user, change_password,
//! remove_user).

const std = @import("std");
const protocol = @import("ipc_protocol");
const crypto_pool_mod = @import("crypto_pool");
const handler_mod = @import("handler.zig");

const log = std.log.scoped(.auth_handler);

/// Interface for invite code validation. The auth daemon sets this to
/// a closure over the InviteStore.
pub const InviteValidator = struct {
    ctx: *anyopaque,
    validateFn: *const fn (ctx: *anyopaque, code: []const u8) bool,

    pub fn validate(self: InviteValidator, code: []const u8) bool {
        return self.validateFn(self.ctx, code);
    }
};

/// Registration configuration.
pub const RegistrationConfig = struct {
    enabled: bool = false,
    require_invite: bool = true,
};

/// Account mutation parked while the worker pool performs its KDF/store
/// write. Fixed inline in the handler table: no allocation happens after a
/// pool job is accepted.
pub const PendingAccount = struct {
    occupied: bool = false,
    slot: u32 = 0,
    slot_gen: u32 = 0,
    conn_id: u32 = 0,
    job_id: u64 = 0,
    op: crypto_pool_mod.AccountOp = .register_user,
};

fn resultReason(op: crypto_pool_mod.AccountOp, result: crypto_pool_mod.AccountResult) []const u8 {
    if (result == .success) return "";
    return switch (op) {
        .register_user => if (result == .conflict) "conflict" else if (result == .not_allowed) "not-allowed" else "internal-server-error",
        .password_change => if (result == .item_not_found) "item-not-found" else "internal-server-error",
        .account_delete => "internal-server-error",
    };
}

fn resultMessage(op: crypto_pool_mod.AccountOp, conn_id: u32, result: crypto_pool_mod.AccountResult) protocol.Message {
    const success = result == .success;
    const reason = resultReason(op, result);
    return switch (op) {
        .register_user => .{ .register_result = .{ .conn_id = conn_id, .success = success, .reason = reason } },
        .password_change => .{ .password_change_result = .{ .conn_id = conn_id, .success = success, .reason = reason } },
        .account_delete => .{ .account_delete_result = .{ .conn_id = conn_id, .success = success, .reason = reason } },
    };
}

fn immediateResult(op: crypto_pool_mod.AccountOp, conn_id: u32, reason: []const u8) handler_mod.HandleResult {
    const msg: protocol.Message = switch (op) {
        .register_user => .{ .register_result = .{ .conn_id = conn_id, .success = false, .reason = reason } },
        .password_change => .{ .password_change_result = .{ .conn_id = conn_id, .success = false, .reason = reason } },
        .account_delete => .{ .account_delete_result = .{ .conn_id = conn_id, .success = false, .reason = reason } },
    };
    return .{ .reply = msg };
}

/// Execute the mutation and cache invalidation on a worker. Account writes
/// never run on a lane: admission without a worker pool is rejected before
/// invite validation or any store mutation. Logging is outside the
/// credential-cache mutex.
fn executeAccountOperation(comptime Store: type, self: *handler_mod.AuthHandler(Store), op: crypto_pool_mod.AccountOp, username: []const u8, password: []const u8, invite_code: []const u8, consume_invite: bool) crypto_pool_mod.AccountResult {
    switch (op) {
        .register_user => {
            if (consume_invite) {
                const validator = self.invite_validator orelse {
                    log.info("registration rejected: invite validator unavailable for '{s}'", .{username});
                    return .not_allowed;
                };
                if (!validator.validate(invite_code)) {
                    log.info("registration rejected: invalid invite code for '{s}'", .{username});
                    return .not_allowed;
                }
            }
            self.store.addUser(self.allocator, username, password) catch |err| {
                const result: crypto_pool_mod.AccountResult = if (err == error.UserExists or err == error.OidcBound) .conflict else .internal_error;
                log.info("registration failed for '{s}': {s}", .{ username, resultReason(op, result) });
                return result;
            };
            log.info("user registered: '{s}'", .{username});
            return .success;
        },
        .password_change => {
            self.store.changePassword(self.allocator, username, password) catch |err| {
                const result: crypto_pool_mod.AccountResult = if (err == error.UserNotFound) .item_not_found else .internal_error;
                log.info("password change failed for '{s}': {s}", .{ username, resultReason(op, result) });
                return result;
            };
            self.cacheInvalidate(username);
            log.info("password changed for '{s}'", .{username});
            return .success;
        },
        .account_delete => {
            self.store.removeUser(self.allocator, username) catch |err| switch (err) {
                error.UserNotFound => {},
                else => {
                    log.err("account delete failed for '{s}': store error", .{username});
                    return .internal_error;
                },
            };
            self.cacheInvalidate(username);
            log.info("account deleted (auth): '{s}'", .{username});
            return .success;
        },
    }
}

/// Store-specialized type erasure installed in each account job. The worker
/// owns no lane state; it touches only the thread-safe store and the small
/// cache-invalidation critical section.
pub fn accountExecutor(comptime Store: type) crypto_pool_mod.AccountExecuteFn {
    return struct {
        fn run(ctx: *anyopaque, job: *const crypto_pool_mod.Job) crypto_pool_mod.AccountResult {
            const self: *handler_mod.AuthHandler(Store) = @ptrCast(@alignCast(ctx));
            return executeAccountOperation(Store, self, job.account_op, job.accountUsername(), job.accountPassword(), job.accountInvite(), job.account_consume_invite);
        }
    }.run;
}

/// Publish the pending record before the worker's completion can be taken.
/// The mutex is held across pool submission and publication: a completion
/// routed to the owning lane blocks on the same mutex rather than observing
/// a half-published job. The table is fixed at MAX_JOBS, so the scan cannot
/// fail independently of the pool's own outstanding-job bound.
fn enqueueAccountJob(comptime Store: type, self: *handler_mod.AuthHandler(Store), op: crypto_pool_mod.AccountOp, username: []const u8, password: []const u8, invite_code: []const u8, consume_invite: bool, conn_id: u32, slot: u32, slot_gen: u32) !void {
    const pool = self.crypto_pool orelse return error.NoWorkerPool;
    self.pending_account_mutex.lock();
    defer self.pending_account_mutex.unlock();

    var free_index: ?usize = null;
    for (self.pending_account, 0..) |entry, i| {
        if (!entry.occupied) {
            free_index = i;
            break;
        }
    }
    const index = free_index orelse return error.QueueFull;
    const job_id = pool.putAccountLane(
        handler_mod.current_lane_id,
        op,
        username,
        password,
        invite_code,
        consume_invite,
        self,
        accountExecutor(Store),
    ) catch |err| return err;
    self.pending_account[index] = .{
        .occupied = true,
        .slot = slot,
        .slot_gen = slot_gen,
        .conn_id = conn_id,
        .job_id = job_id,
        .op = op,
    };
}

fn deferAccountOperation(comptime Store: type, self: *handler_mod.AuthHandler(Store), op: crypto_pool_mod.AccountOp, username: []const u8, password: []const u8, invite_code: []const u8, consume_invite: bool, conn_id: u32, slot: u32, slot_gen: u32) handler_mod.HandleResult {
    if (self.crypto_pool == null) {
        return immediateResult(op, conn_id, "resource-constraint");
    }
    enqueueAccountJob(Store, self, op, username, password, invite_code, consume_invite, conn_id, slot, slot_gen) catch |err| {
        const reason: []const u8 = if (err == error.QueueFull) "resource-constraint" else "internal-server-error";
        return immediateResult(op, conn_id, reason);
    };
    return .deferred;
}

/// Render a finished account job on the owning lane. Unknown ids are stale
/// or belong to a job abandoned during shutdown and are intentionally
/// ignored by the caller.
pub fn takeAccountReply(comptime Store: type, self: *handler_mod.AuthHandler(Store), completion: crypto_pool_mod.Completion) ?handler_mod.DeferredReply {
    self.pending_account_mutex.lock();
    var found: ?usize = null;
    for (self.pending_account, 0..) |entry, i| {
        if (entry.occupied and entry.job_id == completion.id) {
            found = i;
            break;
        }
    }
    const index = found orelse {
        self.pending_account_mutex.unlock();
        return null;
    };
    const pending = self.pending_account[index];
    self.pending_account[index].occupied = false;
    self.pending_account_mutex.unlock();

    return .{
        .slot = pending.slot,
        .slot_gen = pending.slot_gen,
        .msg = resultMessage(pending.op, pending.conn_id, completion.account_result),
    };
}

pub fn handlePasswordChange(comptime Store: type, self: *handler_mod.AuthHandler(Store), req: protocol.PasswordChangeRequest, slot: u32, slot_gen: u32) handler_mod.HandleResult {
    const caps = handler_mod.AuthHandler(Store).capabilities;
    const auth_precis_scratch = &handler_mod.auth_precis_scratch;
    if (req.username.len == 0 or req.new_password.len == 0) {
        return immediateResult(.password_change, req.conn_id, "bad-request");
    }

    if (comptime !caps.change_password) {
        return immediateResult(.password_change, req.conn_id, "not-allowed");
    }

    // Resolve the account through the one RFC 7622 localpart function.
    const account_username = auth_precis_scratch.localpart(
        req.username,
    ) catch {
        return immediateResult(.password_change, req.conn_id, "not-acceptable");
    };

    return deferAccountOperation(Store, self, .password_change, account_username, req.new_password, "", false, req.conn_id, slot, slot_gen);
}

pub fn handleAccountDelete(comptime Store: type, self: *handler_mod.AuthHandler(Store), req: protocol.AccountDeleteRequest, slot: u32, slot_gen: u32) handler_mod.HandleResult {
    const caps = handler_mod.AuthHandler(Store).capabilities;
    const auth_precis_scratch = &handler_mod.auth_precis_scratch;
    if (req.username.len == 0) {
        return immediateResult(.account_delete, req.conn_id, "bad-request");
    }

    if (comptime !caps.remove_user) {
        return immediateResult(.account_delete, req.conn_id, "not-allowed");
    }

    // Resolve the account through the one RFC 7622 localpart function.
    const account_username = auth_precis_scratch.localpart(
        req.username,
    ) catch {
        return immediateResult(.account_delete, req.conn_id, "not-acceptable");
    };

    // Lock rows are intentionally left to xmppctl unlock/expiry; the worker
    // removes only the credential row and invalidates the auth cache.
    return deferAccountOperation(Store, self, .account_delete, account_username, "", "", false, req.conn_id, slot, slot_gen);
}

pub fn handleRegisterRequest(comptime Store: type, self: *handler_mod.AuthHandler(Store), req: protocol.RegisterRequest, slot: u32, slot_gen: u32) handler_mod.HandleResult {
    const caps = handler_mod.AuthHandler(Store).capabilities;
    const auth_precis_scratch = &handler_mod.auth_precis_scratch;

    // OIDC backends don't support registration
    if (comptime !caps.add_user) {
        return immediateResult(.register_user, req.conn_id, "not-allowed");
    }

    // Privileged admin requests (xmppctl) bypass registration policy.
    // The marker remains a convention between local daemons; the
    // socket itself is now peer-credential checked at accept (T258),
    // so only root or the daemon uid may even open it.
    const is_admin = std.mem.eql(u8, req.client_ip, "ctl");

    // Check if registration is enabled (skip for admin)
    if (!is_admin and !self.reg_config.enabled) {
        return immediateResult(.register_user, req.conn_id, "not-allowed");
    }

    // Count and rate limit registration attempts (skip for admin).
    // Registration outcomes are not authentication outcomes.
    if (!is_admin) {
        if (self.policy.admitIp(req.client_ip)) |reason| {
            return immediateResult(.register_user, req.conn_id, reason.text());
        }
    }

    // Validate input
    if (req.username.len == 0 or req.password.len == 0) {
        return immediateResult(.register_user, req.conn_id, "bad-request");
    }

    // RFC 7622 Section 3.3: store and compare canonical localparts
    // only. Core prepares the name before the IPC hop; preparing
    // again is idempotent (RFC 8264 Section 7 stability), and the
    // xmppctl admin path arrives raw. Buffer contract of
    // xmppLocalpart: buf 6x input.len, scratch 3x input.len each;
    // input over max_input_octets is rejected by the profile itself.
    const canon_username = auth_precis_scratch.localpart(
        req.username,
    ) catch {
        log.info("registration rejected: '{s}' is not a valid UsernameCaseMapped name", .{req.username});
        return immediateResult(.register_user, req.conn_id, "not-acceptable");
    };

    // Invitation consumption is part of the account job: it must happen
    // only after the pool reservation succeeds, never before admission on
    // this lane. Presence and shape checks remain here so malformed requests
    // do not consume worker capacity.
    var invite_code: []const u8 = "";
    var consume_invite = false;
    if (!is_admin and self.reg_config.require_invite) {
        if (req.invite_code.len == 0 or req.invite_code.len > crypto_pool_mod.ACCOUNT_INVITE_LEN_MAX) {
            return immediateResult(.register_user, req.conn_id, "not-allowed");
        }
        if (self.invite_validator == null) {
            return immediateResult(.register_user, req.conn_id, "not-allowed");
        }
        invite_code = req.invite_code;
        consume_invite = true;
    }

    return deferAccountOperation(Store, self, .register_user, canon_username, req.password, invite_code, consume_invite, req.conn_id, slot, slot_gen);
}

// ============================================================================
// Tests
// ============================================================================

const testkit = @import("testkit.zig");
const backend_mod = @import("backend");
const oidc_ids = @import("oidc_identity_store");
const user_store_mod = @import("user_store");
const invite_store_mod = @import("invite_store");
const MemoryBackend = backend_mod.MemoryBackend;
const TestUserStore = user_store_mod.UserStore(MemoryBackend);
const TestInviteStore = invite_store_mod.InviteStore(MemoryBackend);
const TestHandler = handler_mod.AuthHandler(TestUserStore);
const handleSync = testkit.handleSync;
const plainPayload = testkit.plainPayload;
const plainRequest = testkit.plainRequest;
const RateLimiter = @import("rate_limiter").RateLimiter;

const TestInviteCtx = struct {
    store: *TestInviteStore,
    allocator: std.mem.Allocator,
    calls: u32 = 0,
};

fn testInviteValidate(raw_ctx: *anyopaque, code: []const u8) bool {
    const ctx: *TestInviteCtx = @ptrCast(@alignCast(raw_ctx));
    ctx.calls += 1;
    if (ctx.store.validate(ctx.allocator, code)) |valid| {
        return valid;
    } else |_| {
        return false;
    }
}

fn testInviteValidator(ctx: *TestInviteCtx) InviteValidator {
    return .{ .ctx = ctx, .validateFn = testInviteValidate };
}

fn putHeldPoolJob(pool: *testkit.TestCryptoPool, password: []const u8) !u64 {
    return pool.put(password, @splat(2), 1, @splat(3));
}

test "AuthHandler: denied registrations do not count as auth failures" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    try store.addUser(allocator, "alice", "secret123");

    var limiter = try RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 120,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 2,
    });
    defer limiter.deinit();
    var handler = try TestHandler.init(allocator, &store, .{});
    handler.setRateLimiter(&limiter);
    defer handler.deinit();

    // Registration is disabled (the default): two denied registrations from
    // the same IP must not count as authentication failures.
    var i: u32 = 0;
    while (i < 2) : (i += 1) {
        const reply = handleSync(&handler, .{ .register_request = .{
            .conn_id = 150 + i,
            .username = "newuser",
            .password = "pw",
            .invite_code = "",
            .client_ip = "10.0.0.9",
        } }) orelse return error.NoResponse;
        if (reply != .register_result) return error.UnexpectedReply;
        try std.testing.expect(!reply.register_result.success);
        try std.testing.expectEqualStrings("not-allowed", reply.register_result.reason);
    }

    var buf: [24]u8 = undefined;
    const success = handleSync(&handler, plainRequest(152, "10.0.0.9", plainPayload(&buf, "alice", "secret123"))) orelse return error.NoResponse;
    if (success != .auth_success) return error.ExpectedAuthSuccess;
    try std.testing.expectEqualStrings("alice", success.auth_success.username);
}

test "AuthHandler: registration counts the IP before adding a user" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);

    var limiter = try RateLimiter.init(std.testing.allocator, .{
        .max_per_account = 100,
        .max_per_ip = 1,
        .window_seconds = 120,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 100,
    });
    defer limiter.deinit();
    var handler = try TestHandler.init(allocator, &store, .{});
    handler.setRateLimiter(&limiter);
    handler.reg_config = .{ .enabled = true, .require_invite = false };
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    const first = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
        .conn_id = 180,
        .username = "new1",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.12",
    } }) orelse return error.NoResponse;
    if (first != .register_result or !first.register_result.success) return error.ExpectedRegisterSuccess;

    const second = handleSync(&handler, .{ .register_request = .{
        .conn_id = 181,
        .username = "new2",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.12",
    } }) orelse return error.NoResponse;
    if (second != .register_result) return error.UnexpectedReply;
    try std.testing.expect(!second.register_result.success);
    try std.testing.expectEqualStrings("policy-violation", second.register_result.reason);
}

test "AuthHandler: registration stores the PRECIS canonical name" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    var limiter = try RateLimiter.init(allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 120,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 2,
    });
    defer limiter.deinit();
    var handler = try TestHandler.init(allocator, &store, .{});
    handler.setRateLimiter(&limiter);
    handler.reg_config = .{ .enabled = true, .require_invite = false };
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    // "ΟΔΟΣ" prepares to "οδοσ": U+03A3 folds to U+03C3 unconditionally (no
    // final-sigma rule), so the account is stored under the canonical name
    // and the typed name is not a key of its own.
    const reply = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
        .conn_id = 300,
        .username = "\u{039F}\u{0394}\u{039F}\u{03A3}",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.20",
    } }) orelse return error.NoResponse;
    if (reply != .register_result or !reply.register_result.success) return error.ExpectedRegisterSuccess;

    try std.testing.expect((try store.lookup(allocator, "\u{03BF}\u{03B4}\u{03BF}\u{03C3}")) != null);
    try std.testing.expect((try store.lookup(allocator, "\u{039F}\u{0394}\u{039F}\u{03A3}")) == null);
}

test "AuthHandler: registration conflict is on the canonical name" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    var limiter = try RateLimiter.init(allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 120,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 2,
    });
    defer limiter.deinit();
    var handler = try TestHandler.init(allocator, &store, .{});
    handler.setRateLimiter(&limiter);
    handler.reg_config = .{ .enabled = true, .require_invite = false };
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    // Case variants of one name collide on the canonical form.
    const first = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
        .conn_id = 310,
        .username = "Alice",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.21",
    } }) orelse return error.NoResponse;
    if (first != .register_result or !first.register_result.success) return error.ExpectedRegisterSuccess;

    for ([_][]const u8{ "alice", "ALICE" }) |variant| {
        const dup = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
            .conn_id = 311,
            .username = variant,
            .password = "pw",
            .invite_code = "",
            .client_ip = "10.0.0.21",
        } }) orelse return error.NoResponse;
        if (dup != .register_result) return error.UnexpectedReply;
        try std.testing.expect(!dup.register_result.success);
        try std.testing.expectEqualStrings("conflict", dup.register_result.reason);
    }

    // The Kelvin sign folds to 'k': U+212A and "k" are one account name.
    const kelvin = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
        .conn_id = 312,
        .username = "\u{212A}",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.22",
    } }) orelse return error.NoResponse;
    if (kelvin != .register_result or !kelvin.register_result.success) return error.ExpectedRegisterSuccess;
    try std.testing.expect((try store.lookup(allocator, "k")) != null);

    const kdup = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
        .conn_id = 313,
        .username = "k",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.22",
    } }) orelse return error.NoResponse;
    if (kdup != .register_result) return error.UnexpectedReply;
    try std.testing.expect(!kdup.register_result.success);
    try std.testing.expectEqualStrings("conflict", kdup.register_result.reason);
}

test "AuthHandler: registration of an OIDC-bound localpart is refused" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    // A reverse-index row ('l' ++ localpart) binds the name to a subject.
    try db.put(oidc_ids.NAMESPACE, "lbound-lp", "row");

    var store = TestUserStore.init(&db);
    var limiter = try RateLimiter.init(allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 120,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 2,
    });
    defer limiter.deinit();
    var handler = try TestHandler.init(allocator, &store, .{});
    handler.setRateLimiter(&limiter);
    handler.reg_config = .{ .enabled = true, .require_invite = false };
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    const reply = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
        .conn_id = 320,
        .username = "bound-lp",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.30",
    } }) orelse return error.NoResponse;
    if (reply != .register_result) return error.UnexpectedReply;
    try std.testing.expect(!reply.register_result.success);
    try std.testing.expectEqualStrings("conflict", reply.register_result.reason);
    // No account credential was created under the bound name.
    try std.testing.expect((try store.lookup(allocator, "bound-lp")) == null);
}

test "AuthHandler: password change resolves the RFC 7622 account name" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    try store.addUser(allocator, "naplestb", "oldpw");
    var handler = try TestHandler.init(allocator, &store, .{});
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    const changed = try testkit.handleAccountPooledSync(&handler, &pool, .{ .password_change_request = .{
        .conn_id = 330,
        .username = "NaplesTB",
        .new_password = "newpw",
    } }) orelse return error.NoResponse;
    try std.testing.expect(changed.password_change_result.success);

    var buf: [64]u8 = undefined;
    try std.testing.expect(handleSync(&handler, plainRequest(331, "10.0.0.31", plainPayload(&buf, "NAPLESTB", "newpw"))) == null);
    try testkit.waitForPoolWake(&pool);
    const completion = pool.popCompletion() orelse return error.NoCompletion;
    var login_reply = handler.takeCryptoReply(completion) orelse return error.NoReply;
    defer login_reply.deinit(allocator);
    try std.testing.expect(login_reply.msg == .auth_success);
    try std.testing.expectEqualStrings("naplestb", login_reply.msg.auth_success.username);

    const invalid = handleSync(&handler, .{ .password_change_request = .{
        .conn_id = 332,
        .username = "bad name",
        .new_password = "pw",
    } }) orelse return error.NoResponse;
    try std.testing.expect(!invalid.password_change_result.success);
    try std.testing.expectEqualStrings("not-acceptable", invalid.password_change_result.reason);
}

test "AuthHandler: account delete resolves the RFC 7622 account name" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    try store.addUser(allocator, "naplestb", "pw");
    try store.addUser(allocator, "bad name", "pw");
    var handler = try TestHandler.init(allocator, &store, .{});
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    const deleted = try testkit.handleAccountPooledSync(&handler, &pool, .{ .account_delete_request = .{
        .conn_id = 340,
        .username = "NaplesTB",
    } }) orelse return error.NoResponse;
    try std.testing.expect(deleted.account_delete_result.success);
    try std.testing.expect((try store.lookup(allocator, "naplestb")) == null);

    // An invalid name cannot delete even an exact raw legacy row.
    const invalid = handleSync(&handler, .{ .account_delete_request = .{
        .conn_id = 341,
        .username = "bad name",
    } }) orelse return error.NoResponse;
    try std.testing.expect(!invalid.account_delete_result.success);
    try std.testing.expectEqualStrings("not-acceptable", invalid.account_delete_result.reason);
    try std.testing.expect((try store.lookup(allocator, "bad name")) != null);
}

test "AuthHandler: account delete drops the daemon credential cache entry" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    try store.addUser(allocator, "alice", "pw");
    var handler = try TestHandler.init(allocator, &store, .{});
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    // Populate the daemon cred cache with alice's real params.
    const real = handleSync(&handler, .{ .scram_params_request = .{
        .conn_id = 350,
        .username = "alice",
        .client_ip = "10.0.0.1",
    } }) orelse return error.NoResponse;
    try std.testing.expect(real == .scram_params);
    var real_salt: [32]u8 = undefined;
    @memcpy(&real_salt, real.scram_params.salt);

    const deleted = try testkit.handleAccountPooledSync(&handler, &pool, .{ .account_delete_request = .{
        .conn_id = 351,
        .username = "alice",
    } }) orelse return error.NoResponse;
    try std.testing.expect(deleted.account_delete_result.success);

    // A params read after the delete must miss the cache: the deterministic
    // fake salt differs from the real one that was cached.
    const after = handleSync(&handler, .{ .scram_params_request = .{
        .conn_id = 352,
        .username = "alice",
        .client_ip = "10.0.0.1",
    } }) orelse return error.NoResponse;
    try std.testing.expect(after == .scram_params);
    try std.testing.expect(!std.mem.eql(u8, &real_salt, after.scram_params.salt));
}

test "AuthHandler: account mutations defer through the crypto pool" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    var handler = try TestHandler.init(allocator, &store, .{});
    defer handler.deinit();
    handler.reg_config = .{ .enabled = true, .require_invite = false };

    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    const register_initial = handler.handleMessage(.{ .register_request = .{
        .conn_id = 700,
        .username = "alice",
        .password = "oldpw",
        .invite_code = "",
        .client_ip = "ctl",
    } }, 7, 3);
    try std.testing.expect(register_initial == .deferred);
    try testkit.waitForPoolWake(&pool);
    const register_completion = pool.popCompletion() orelse return error.NoCompletion;
    var register_reply = handler.takeCryptoReply(register_completion) orelse return error.NoPendingReply;
    defer register_reply.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 7), register_reply.slot);
    try std.testing.expectEqual(@as(u32, 3), register_reply.slot_gen);
    try std.testing.expect(register_reply.msg == .register_result);
    try std.testing.expect(register_reply.msg.register_result.success);
    try std.testing.expect((try store.lookup(allocator, "alice")) != null);

    // Populate the credential cache before the mutation; the worker-side
    // invalidation must clear it before the deferred success is rendered.
    const params = handleSync(&handler, .{ .scram_params_request = .{
        .conn_id = 701,
        .username = "alice",
        .client_ip = "10.0.0.70",
    } }) orelse return error.NoResponse;
    try std.testing.expect(params == .scram_params);
    const hash = handler_mod.hashUsername("alice");
    try std.testing.expect(handler.cacheLookup(hash, std.time.timestamp()) != null);

    const change_initial = handler.handleMessage(.{ .password_change_request = .{
        .conn_id = 702,
        .username = "alice",
        .new_password = "newpw",
    } }, 8, 4);
    try std.testing.expect(change_initial == .deferred);
    try testkit.waitForPoolWake(&pool);
    const change_completion = pool.popCompletion() orelse return error.NoCompletion;
    var change_reply = handler.takeCryptoReply(change_completion) orelse return error.NoPendingReply;
    defer change_reply.deinit(allocator);
    try std.testing.expect(change_reply.msg == .password_change_result);
    try std.testing.expect(change_reply.msg.password_change_result.success);
    try std.testing.expect(handler.cacheLookup(hash, std.time.timestamp()) == null);

    const delete_initial = handler.handleMessage(.{ .account_delete_request = .{
        .conn_id = 703,
        .username = "alice",
    } }, 9, 5);
    try std.testing.expect(delete_initial == .deferred);
    try testkit.waitForPoolWake(&pool);
    const delete_completion = pool.popCompletion() orelse return error.NoCompletion;
    var delete_reply = handler.takeCryptoReply(delete_completion) orelse return error.NoPendingReply;
    defer delete_reply.deinit(allocator);
    try std.testing.expect(delete_reply.msg == .account_delete_result);
    try std.testing.expect(delete_reply.msg.account_delete_result.success);
    try std.testing.expect((try store.lookup(allocator, "alice")) == null);
}

test "AuthHandler: deferred registration consumes the invite in the account job" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    var invites = TestInviteStore.init(&db);
    try invites.create("INV-one", 1, 0);

    var handler = try TestHandler.init(allocator, &store, .{});
    defer handler.deinit();
    handler.reg_config = .{ .enabled = true, .require_invite = true };
    var invite_ctx = TestInviteCtx{ .store = &invites, .allocator = allocator };
    handler.invite_validator = testInviteValidator(&invite_ctx);

    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    const initial = handler.handleMessage(.{ .register_request = .{
        .conn_id = 720,
        .username = "alice",
        .password = "pw",
        .invite_code = "INV-one",
        .client_ip = "10.0.0.40",
    } }, 10, 6);
    try std.testing.expect(initial == .deferred);

    try testkit.waitForPoolWake(&pool);
    const completion = pool.popCompletion() orelse return error.NoCompletion;
    var reply = handler.takeCryptoReply(completion) orelse return error.NoPendingReply;
    defer reply.deinit(allocator);
    try std.testing.expect(reply.msg == .register_result);
    try std.testing.expect(reply.msg.register_result.success);
    try std.testing.expect((try store.lookup(allocator, "alice")) != null);
    try std.testing.expectEqual(@as(u32, 1), invite_ctx.calls);
    const consumed = (try invites.get(allocator, "INV-one")).?;
    try std.testing.expectEqual(@as(u16, 1), consumed.current_uses);

    const exhausted_initial = handler.handleMessage(.{ .register_request = .{
        .conn_id = 721,
        .username = "bob",
        .password = "pw",
        .invite_code = "INV-one",
        .client_ip = "10.0.0.41",
    } }, 11, 7);
    try std.testing.expect(exhausted_initial == .deferred);
    try testkit.waitForPoolWake(&pool);
    const exhausted_completion = pool.popCompletion() orelse return error.NoCompletion;
    var exhausted_reply = handler.takeCryptoReply(exhausted_completion) orelse return error.NoPendingReply;
    defer exhausted_reply.deinit(allocator);
    try std.testing.expect(exhausted_reply.msg == .register_result);
    try std.testing.expect(!exhausted_reply.msg.register_result.success);
    try std.testing.expectEqualStrings("not-allowed", exhausted_reply.msg.register_result.reason);
    try std.testing.expect((try store.lookup(allocator, "bob")) == null);
    try std.testing.expectEqual(@as(u32, 2), invite_ctx.calls);
}

test "AuthHandler: a rejected account admission leaves the invite untouched" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    var invites = TestInviteStore.init(&db);
    try invites.create("INV-unused", 1, 0);

    var handler = try TestHandler.init(allocator, &store, .{});
    defer handler.deinit();
    handler.reg_config = .{ .enabled = true, .require_invite = true };
    var invite_ctx = TestInviteCtx{ .store = &invites, .allocator = allocator };
    handler.invite_validator = testInviteValidator(&invite_ctx);

    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    defer pool.stop();
    for (0..crypto_pool_mod.MAX_JOBS) |_| {
        _ = try putHeldPoolJob(&pool, "held");
    }
    handler.enableCryptoPool(&pool);

    const reply = handleSync(&handler, .{ .register_request = .{
        .conn_id = 722,
        .username = "carol",
        .password = "pw",
        .invite_code = "INV-unused",
        .client_ip = "10.0.0.42",
    } }) orelse return error.NoResponse;
    try std.testing.expect(reply == .register_result);
    try std.testing.expect(!reply.register_result.success);
    try std.testing.expectEqualStrings("resource-constraint", reply.register_result.reason);
    try std.testing.expectEqual(@as(u32, 0), invite_ctx.calls);
    const record = (try invites.get(allocator, "INV-unused")).?;
    try std.testing.expectEqual(@as(u16, 0), record.current_uses);
    try std.testing.expect((try store.lookup(allocator, "carol")) == null);
}

test "AuthHandler: missing crypto pool rejects mutations without consuming the invite" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    try store.addUser(allocator, "alice", "oldpw");
    var invites = TestInviteStore.init(&db);
    try invites.create("INV-nopool", 1, 0);

    var handler = try TestHandler.init(allocator, &store, .{});
    defer handler.deinit();
    handler.reg_config = .{ .enabled = true, .require_invite = true };
    var invite_ctx = TestInviteCtx{ .store = &invites, .allocator = allocator };
    handler.invite_validator = testInviteValidator(&invite_ctx);

    const register_reply = handleSync(&handler, .{ .register_request = .{
        .conn_id = 730,
        .username = "dave",
        .password = "pw",
        .invite_code = "INV-nopool",
        .client_ip = "10.0.0.43",
    } }) orelse return error.NoResponse;
    try std.testing.expect(register_reply == .register_result);
    try std.testing.expect(!register_reply.register_result.success);
    try std.testing.expectEqualStrings("resource-constraint", register_reply.register_result.reason);

    const password_reply = handleSync(&handler, .{ .password_change_request = .{
        .conn_id = 731,
        .username = "alice",
        .new_password = "newpw",
    } }) orelse return error.NoResponse;
    try std.testing.expect(password_reply == .password_change_result);
    try std.testing.expect(!password_reply.password_change_result.success);
    try std.testing.expectEqualStrings("resource-constraint", password_reply.password_change_result.reason);

    const delete_reply = handleSync(&handler, .{ .account_delete_request = .{
        .conn_id = 732,
        .username = "alice",
    } }) orelse return error.NoResponse;
    try std.testing.expect(delete_reply == .account_delete_result);
    try std.testing.expect(!delete_reply.account_delete_result.success);
    try std.testing.expectEqualStrings("resource-constraint", delete_reply.account_delete_result.reason);

    try std.testing.expectEqual(@as(u32, 0), invite_ctx.calls);
    const record = (try invites.get(allocator, "INV-nopool")).?;
    try std.testing.expectEqual(@as(u16, 0), record.current_uses);
    try std.testing.expect((try store.lookup(allocator, "dave")) == null);
    try std.testing.expect((try store.lookup(allocator, "alice")) != null);

    var buf: [64]u8 = undefined;
    const login = handleSync(&handler, plainRequest(733, "10.0.0.43", plainPayload(&buf, "alice", "oldpw"))) orelse return error.NoResponse;
    try std.testing.expect(login == .auth_success);
}

test "AuthHandler: registration rejects PRECIS-invalid names with not-acceptable" {
    const allocator = std.testing.allocator;

    var db = try MemoryBackend.open("", .{});
    defer db.close();
    var store = TestUserStore.init(&db);
    var limiter = try RateLimiter.init(allocator, .{
        .max_per_account = 100,
        .max_per_ip = 100,
        .window_seconds = 120,
        .lockout_duration = 300,
        .lockout_threshold = 100,
        .ip_lockout_threshold = 2,
    });
    defer limiter.deinit();
    var handler = try TestHandler.init(allocator, &store, .{});
    handler.setRateLimiter(&limiter);
    handler.reg_config = .{ .enabled = true, .require_invite = false };
    defer handler.deinit();
    var pool = testkit.TestCryptoPool{ .allocator = allocator };
    try pool.start(1);
    defer pool.stop();
    handler.enableCryptoPool(&pool);

    // Spaces and symbols fail the IdentifierClass; "@" is PVALID there but
    // excluded from XMPP localparts by RFC 7622 Section 3.3.1.
    for ([_][]const u8{ "a b", "\u{2603}", "\u{00A0}x", "a@b" }) |bad| {
        const reply = handleSync(&handler, .{ .register_request = .{
            .conn_id = 320,
            .username = bad,
            .password = "pw",
            .invite_code = "",
            .client_ip = "10.0.0.23",
        } }) orelse return error.NoResponse;
        if (reply != .register_result) return error.UnexpectedReply;
        try std.testing.expect(!reply.register_result.success);
        try std.testing.expectEqualStrings("not-acceptable", reply.register_result.reason);
    }
    try std.testing.expect((try store.lookup(allocator, "a b")) == null);

    // Printable ASCII punctuation is PVALID (RFC 8264 section 8.2 ASCII7):
    // "a!" is a valid account name and registers.
    const ok = try testkit.handleAccountPooledSync(&handler, &pool, .{ .register_request = .{
        .conn_id = 321,
        .username = "a!",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.23",
    } }) orelse return error.NoResponse;
    if (ok != .register_result or !ok.register_result.success) return error.ExpectedRegisterSuccess;

    // An empty name stays a bad request (the form-level check runs first).
    const empty = handleSync(&handler, .{ .register_request = .{
        .conn_id = 322,
        .username = "",
        .password = "pw",
        .invite_code = "",
        .client_ip = "10.0.0.23",
    } }) orelse return error.NoResponse;
    if (empty != .register_result) return error.UnexpectedReply;
    try std.testing.expect(!empty.register_result.success);
    try std.testing.expectEqualStrings("bad-request", empty.register_result.reason);
}
