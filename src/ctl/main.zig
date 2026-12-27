//! # xmppctl — User management CLI
//!
//! Administrative tool for managing xmppd user accounts. Operates directly
//! on the storage backend (LMDB by default). After modifications, send SIGHUP
//! to xmppd-auth (no-op for LMDB — it sees changes immediately).
//!
//! ## Commands
//!
//! ```
//! xmppctl adduser alice@example.com       # prompts for password
//! xmppctl deluser alice@example.com
//! xmppctl passwd  alice@example.com       # change password
//! xmppctl listusers
//! ```

const std = @import("std");
const xmppd_log = @import("xmppd_log");
const root_allocator = @import("root_allocator");
pub const std_options = xmppd_log.std_options;

const posix = std.posix;
const OpBackendType = @import("op_backend").Backend;
const ArchiveBackendType = @import("archive_backend").Backend;
const migrate_precis = @import("migrate_precis");
const migrate_archive = @import("migrate_archive");
const user_store_mod = @import("user_store");
const UserStore = user_store_mod.UserStore(OpBackendType);
const lock_store_mod = @import("lock_store");
const LockStore = lock_store_mod.LockStore(OpBackendType);
const invite_store_mod = @import("invite_store");
const InviteStore = invite_store_mod.InviteStore(OpBackendType);
const oidc_ids = @import("oidc_identity_store");
const BindingStore = oidc_ids.Store(OpBackendType);
const ipc_protocol = @import("ipc_protocol");
const precis = @import("precis_username");
const conf = @import("conf");
const schema = @import("schema");
const procinfo = @import("procinfo");

threadlocal var ctl_precis_scratch: precis.Scratch = undefined;
const backend_mod = @import("backend");

const log = std.log.scoped(.xmppctl);

pub fn main() !void {
    var root = root_allocator.Root.init();
    defer root.deinit();
    const allocator = root.allocator();

    var args = try std.process.argsWithAllocator(allocator);
    defer args.deinit();
    _ = args.next(); // Skip argv[0]
    var argv = std.ArrayList([]const u8).empty;
    defer argv.deinit(allocator);
    while (args.next()) |arg| try argv.append(allocator, arg);

    // --rename OLD NEW and the repeatable --hosted-domain do not fit the
    // CLI table (two values, a list), so they are lifted out of argv
    // first; the loader sees only schema options and the positionals.
    var prescanned = try prescanCtlArgv(allocator, argv.items);
    defer prescanned.deinit(allocator);
    const rename_old = prescanned.rename_old;
    const rename_new = prescanned.rename_new;
    const hosted_domains = prescanned.hosted_domains.items;

    // Configuration: lib/conf applies default < file < CLI (ADR-9).
    // xmppctl has no master and no --conf-fd; --config is prescanned so
    // the file loads before the CLI applies. Unknown options, unknown
    // file keys and bad values are startup errors with the Diag.
    var diag: conf.Diag = .{};
    var loaded = loadCtlConfig(allocator, prescanned.args.items, &diag) catch |err| {
        log.err("{f}", .{&diag});
        return err;
    };
    defer loaded.deinit();
    const v = &loaded.values;

    if (v.meta.help) {
        var buf: [4096]u8 = undefined;
        var stdout = std.fs.File.stdout().writer(&buf);
        try writeUsage(&stdout.interface);
        try stdout.interface.flush();
        return;
    }

    const db_path = v.server.db_path;
    const auth_socket = v.auth.socket;
    const cli_password: ?[]const u8 = if (loaded.provenanceOf("ctl", "password") == .cli) v.ctl.password else null;
    const password_file: ?[]const u8 = if (loaded.provenanceOf("ctl", "password_file") == .cli) v.ctl.password_file else null;
    const apply = v.ctl.apply;
    const raw = v.ctl.raw;
    const run_dir = v.master.run_dir;
    const pos = loaded.positionals();

    if (pos.len == 0) {
        var err_buf: [0]u8 = .{};
        var stderr = std.fs.File.stderr().writer(&err_buf);
        try writeUsage(&stderr.interface);
        return error.InvalidArgs;
    }

    const command = pos[0];

    const is_db_write = std.mem.eql(u8, command, "adduser") or
        std.mem.eql(u8, command, "deluser") or
        std.mem.eql(u8, command, "passwd") or
        std.mem.eql(u8, command, "lock") or
        std.mem.eql(u8, command, "unlock") or
        std.mem.eql(u8, command, "invite");
    if (is_db_write and try migrate_precis.recoveryPending(allocator, db_path)) {
        printErr("a migrate-precis recovery is pending; finish it with 'xmppctl migrate-precis --apply' before any other write\n");
        return error.RecoveryPending;
    }

    if (std.mem.eql(u8, command, "migrate-precis")) {
        const forced: ?migrate_precis.ForcedRename = if (rename_old) |old|
            .{ .old_localpart = old, .new_localpart = rename_new.? }
        else
            null;
        return runMigratePrecis(allocator, db_path, run_dir, apply, hosted_domains, forced);
    }

    if (std.mem.eql(u8, command, "migrate-archive")) {
        return runMigrateArchive(allocator, db_path, run_dir, apply, hosted_domains);
    }

    if (raw and std.mem.eql(u8, command, "deluser")) {
        if (pos.len < 2) {
            printErr("deluser --raw requires an exact stored key\n");
            return error.InvalidArgs;
        }
        if (hosted_domains.len == 0) {
            printErr("deluser --raw requires at least one --hosted-domain\n");
            return error.InvalidArgs;
        }
        return runDeleteRaw(allocator, db_path, run_dir, hosted_domains, pos[1]);
    }

    // Try IPC to running auth daemon first for adduser/deluser/passwd.
    // This is required for RocksDB (exclusive lock) and preferred for all backends.
    if (!raw and (std.mem.eql(u8, command, "adduser") or std.mem.eql(u8, command, "deluser") or std.mem.eql(u8, command, "passwd"))) {
        if (tryIpcCommand(allocator, command, pos, auth_socket, cli_password, password_file)) {
            return; // IPC succeeded
        }
        // Fall through to direct DB access
    }

    // Build auth-specific sub-path: {db_path}/auth
    var auth_path_buf: [1024]u8 = undefined;
    const auth_path = std.fmt.bufPrint(&auth_path_buf, "{s}/auth", .{db_path}) catch {
        printErr("db path too long\n");
        return error.InvalidArgs;
    };

    // Open storage backend (admin tool: generous map, fixed at open: S9
    // forbids runtime resize).
    var backend = try OpBackendType.open(auth_path, .{ .map_size = 256 * 1024 * 1024 });
    defer backend.close();
    var store = UserStore.init(&backend);
    var lock_store = LockStore.init(&backend);
    var invite_store = InviteStore.init(&backend);
    var binding_store = BindingStore.init(&backend);

    if (std.mem.eql(u8, command, "adduser")) {
        if (pos.len < 2) {
            printErr("adduser requires a JID argument\n");
            return error.InvalidArgs;
        }
        const jid = pos[1];
        const username = extractLocal(jid);

        // Resolve password: --password > --password-file > interactive prompt
        var pass_buf: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &pass_buf);
        var file_buf: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &file_buf);
        const password = blk: {
            if (cli_password) |p| {
                break :blk p;
            } else if (password_file) |pf| {
                const f = std.fs.cwd().openFile(pf, .{}) catch {
                    printErr("cannot open password file\n");
                    return error.InvalidArgs;
                };
                defer f.close();
                // The prompt accepts up to 256 bytes, so a file of exactly
                // that size (255 characters and a newline) must be accepted
                // too: size the file first instead of inferring from a full
                // buffer.
                const size = f.stat() catch {
                    printErr("cannot stat password file\n");
                    return error.InvalidArgs;
                };
                if (size.size > file_buf.len) {
                    printErr("password file exceeds 256 bytes\n");
                    return error.InvalidArgs;
                }
                const n = f.read(&file_buf) catch {
                    printErr("cannot read password file\n");
                    return error.InvalidArgs;
                };
                const content = std.mem.trimRight(u8, file_buf[0..n], "\r\n");
                if (content.len == 0) {
                    printErr("password file is empty\n");
                    return error.InvalidArgs;
                }
                break :blk content;
            } else {
                const p = readPassword("Password: ", &pass_buf) catch return error.InvalidArgs;
                if (p.len < 1) {
                    printErr("password cannot be empty\n");
                    return error.InvalidArgs;
                }
                // Confirm
                var confirm_buf: [256]u8 = undefined;
                defer std.crypto.secureZero(u8, &confirm_buf);
                const confirm = readPassword("Confirm password: ", &confirm_buf) catch return error.InvalidArgs;
                if (!std.mem.eql(u8, p, confirm)) {
                    printErr("passwords do not match\n");
                    return error.InvalidArgs;
                }
                break :blk p;
            }
        };

        addUserCanonical(&store, allocator, username, password) catch |err| {
            if (err == error.OidcBound) {
                printErr("localpart is bound to an OIDC identity (see xmppctl oidc-links)\n");
            } else switch (err) {
                error.InvalidAccountName => printErr("invalid account name\n"),
                error.UserExists => printErr("user already exists\n"),
                else => {
                    printErr("failed to add user\n");
                    return err;
                },
            }
            return err;
        };
        printOut("User ");
        printOut(jid);
        printOut(" created.\n");
        signalAuthDaemon(run_dir);
    } else if (std.mem.eql(u8, command, "deluser")) {
        if (pos.len < 2) {
            printErr("deluser requires a JID argument\n");
            return error.InvalidArgs;
        }
        const jid = pos[1];
        const username = extractLocal(jid);

        removeUserCanonical(&store, allocator, username) catch |err| {
            switch (err) {
                error.InvalidAccountName => printErr("invalid account name\n"),
                error.UserNotFound => printErr("user not found\n"),
                else => return err,
            }
            return err;
        };
        printOut("User ");
        printOut(jid);
        printOut(" removed.\n");
        signalAuthDaemon(run_dir);
    } else if (std.mem.eql(u8, command, "passwd")) {
        if (pos.len < 2) {
            printErr("passwd requires a JID argument\n");
            return error.InvalidArgs;
        }
        const jid = pos[1];
        const username = extractLocal(jid);

        var pass_buf: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &pass_buf);
        const password = readPassword("New password: ", &pass_buf) catch {
            printErr("password must be 1..256 bytes\n");
            return error.InvalidArgs;
        };
        var confirm_buf: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &confirm_buf);
        const confirm = readPassword("Confirm password: ", &confirm_buf) catch {
            printErr("password must be 1..256 bytes\n");
            return error.InvalidArgs;
        };
        if (!std.mem.eql(u8, password, confirm)) {
            printErr("passwords do not match\n");
            return error.InvalidArgs;
        }

        changePasswordCanonical(&store, allocator, username, password) catch |err| {
            switch (err) {
                error.InvalidAccountName => printErr("invalid account name\n"),
                error.UserNotFound => printErr("user not found\n"),
                else => return err,
            }
            return err;
        };
        printOut("Password changed for ");
        printOut(jid);
        printOut(".\n");
        signalAuthDaemon(run_dir);
    } else if (std.mem.eql(u8, command, "listusers")) {
        const users = try store.listUsers(allocator);
        defer {
            for (users) |u| allocator.free(u);
            allocator.free(users);
        }

        if (users.len == 0) {
            printOut("No users.\n");
        } else {
            for (users) |username| {
                printOut(username);
                printOut("\n");
            }
        }
    } else if (std.mem.eql(u8, command, "lock")) {
        if (pos.len < 2) {
            printErr("lock requires a JID argument\n");
            return error.InvalidArgs;
        }
        const jid = pos[1];
        const username = extractLocal(jid);

        lock_store.lock(username, .permanent) catch |err| {
            printErr("failed to lock account\n");
            return err;
        };
        printOut("Account ");
        printOut(jid);
        printOut(" locked.\n");
        signalAuthDaemon(run_dir);
    } else if (std.mem.eql(u8, command, "unlock")) {
        if (pos.len < 2) {
            printErr("unlock requires a JID argument\n");
            return error.InvalidArgs;
        }
        const jid = pos[1];
        const username = extractLocal(jid);

        lock_store.unlock(allocator, username) catch |err| {
            printErr("failed to unlock account\n");
            return err;
        };
        printOut("Account ");
        printOut(jid);
        printOut(" unlocked.\n");
        signalAuthDaemon(run_dir);
    } else if (std.mem.eql(u8, command, "invite")) {
        if (pos.len < 2) {
            printErr("invite requires a subcommand: create, list, revoke\n");
            return error.InvalidArgs;
        }
        const subcmd = pos[1];

        if (std.mem.eql(u8, subcmd, "create")) {
            // --max-uses and --expires are schema options now; an explicit
            // --expires is an absolute deadline from now, and no flag means
            // no expiry.
            const max_uses = v.ctl.max_uses;
            const expires: u32 = if (loaded.provenanceOf("ctl", "expires_hours") == .cli) blk: {
                const now: u32 = @intCast(@as(u64, @bitCast(std.time.timestamp())) & 0xFFFFFFFF);
                break :blk now + v.ctl.expires_hours * 3600;
            } else 0;

            var code_buf: [16]u8 = undefined;
            const code = invite_store_mod.generateCode(&code_buf);

            invite_store.create(code, max_uses, expires) catch |err| {
                printErr("failed to create invite\n");
                return err;
            };
            printOut(code);
            printOut("\n");
        } else if (std.mem.eql(u8, subcmd, "list")) {
            const entries = invite_store.list(allocator) catch |err| {
                printErr("failed to list invites\n");
                return err;
            };
            defer InviteStore.freeEntries(allocator, entries);

            if (entries.len == 0) {
                printOut("No invites.\n");
            } else {
                for (entries) |entry| {
                    printOut(entry.code);
                    printOut("\n");
                }
            }
        } else if (std.mem.eql(u8, subcmd, "revoke")) {
            if (pos.len < 3) {
                printErr("invite revoke requires a code argument\n");
                return error.InvalidArgs;
            }
            const code = pos[2];
            invite_store.revoke(allocator, code) catch |err| {
                printErr("failed to revoke invite\n");
                return err;
            };
            printOut("Invite revoked.\n");
        } else {
            printErr("unknown invite subcommand: ");
            printErr(subcmd);
            printErr("\n");
            return error.InvalidArgs;
        }
    } else if (std.mem.eql(u8, command, "oidc-link")) {
        if (pos.len < 4) {
            printErr("oidc-link requires: <localpart> <issuer> <subject>\n");
            return error.InvalidArgs;
        }
        const lp = prepareAccountName(pos[1]) catch {
            printErr("invalid localpart\n");
            return error.InvalidAccountName;
        };
        const iss = pos[2];
        const sub = pos[3];
        const claimed = binding_store.bind(allocator, iss, sub, lp, .operator, std.time.timestamp(), null) catch |err| {
            printErr("oidc-link failed\n");
            return err;
        };
        switch (claimed) {
            .bound, .already_bound => {
                printOut("Bound ");
                printOut(lp);
                printOut("\n");
            },
            .localpart_taken => {
                printErr("localpart already bound to another subject\n");
                return error.Conflict;
            },
            .subject_taken => {
                printErr("subject already bound to another localpart\n");
                return error.Conflict;
            },
            .local_account, .unclaimed_data => unreachable,
        }
    } else if (std.mem.eql(u8, command, "oidc-unlink")) {
        if (pos.len < 2) {
            printErr("oidc-unlink requires a localpart\n");
            return error.InvalidArgs;
        }
        const lp = prepareAccountName(pos[1]) catch {
            printErr("invalid localpart\n");
            return error.InvalidAccountName;
        };
        const removed = binding_store.unbind(allocator, lp) catch |err| {
            printErr("oidc-unlink failed\n");
            return err;
        };
        if (removed) {
            printOut("Unbound.\n");
        } else {
            printErr("no binding for that localpart\n");
            return error.NotFound;
        }
    } else if (std.mem.eql(u8, command, "oidc-links")) {
        var it = try binding_store.iterateBindings();
        defer it.deinit();
        var out_buf: [4096]u8 = undefined;
        var stdout = std.fs.File.stdout().writer(&out_buf);
        try printOidcBindings(&it, &stdout.interface);
        try stdout.interface.flush();
    } else if (std.mem.eql(u8, command, "oidc-link-import")) {
        if (pos.len < 2) {
            printErr("oidc-link-import requires a file\n");
            return error.InvalidArgs;
        }
        const content = std.fs.cwd().readFileAlloc(allocator, pos[1], 16 * 1024 * 1024) catch |err| {
            printErr("cannot read import file\n");
            return err;
        };
        defer allocator.free(content);
        var ok: usize = 0;
        var failed: usize = 0;
        var lines = std.mem.splitScalar(u8, content, '\n');
        while (lines.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0 or trimmed[0] == '#') continue;
            var fields = std.mem.tokenizeAny(u8, trimmed, " \t");
            const lp_raw = fields.next() orelse {
                failed += 1;
                continue;
            };
            const iss = fields.next() orelse {
                failed += 1;
                continue;
            };
            const sub = fields.rest();
            if (sub.len == 0) {
                failed += 1;
                continue;
            }
            const lp = prepareAccountName(lp_raw) catch {
                failed += 1;
                printErr("invalid localpart in import: ");
                printErr(lp_raw);
                printErr("\n");
                continue;
            };
            const claimed = binding_store.bind(allocator, iss, sub, lp, .operator, std.time.timestamp(), null) catch {
                failed += 1;
                continue;
            };
            switch (claimed) {
                .bound, .already_bound => ok += 1,
                else => {
                    failed += 1;
                    printErr("conflict linking localpart ");
                    printErr(lp);
                    printErr("\n");
                },
            }
        }
        var sum_buf: [128]u8 = undefined;
        printOut(std.fmt.bufPrint(&sum_buf, "linked {d}, failed {d}\n", .{ ok, failed }) catch "done\n");
        if (failed > 0) return error.PartialFailure;
    } else if (std.mem.eql(u8, command, "oidc-unclaimed")) {
        try runOidcUnclaimed(allocator, &binding_store, &backend, db_path);
    } else {
        printErr("unknown command: ");
        printErr(command);
        printErr("\n");
        var err_buf: [0]u8 = .{};
        var stderr = std.fs.File.stderr().writer(&err_buf);
        try writeUsage(&stderr.interface);
        return error.InvalidArgs;
    }
}

/// `xmppctl oidc-links` row printer: one tab-separated line per binding,
/// streamed straight to `out`. No fixed line buffer, so a stored row wider
/// than any staging buffer is still listed instead of silently dropped. A
/// cursor that died mid-listing fails the command rather than presenting a
/// truncated audit listing as the whole truth.
fn printOidcBindings(it: anytype, out: *std.Io.Writer) !void {
    while (try it.next()) |b| {
        try out.print("{s}\t{s}\t{s}\t{s}\t{d}\n", .{
            b.localpart, b.iss, b.sub, @tagName(b.source), b.bound_at,
        });
    }
    try it.check();
}

/// Owner set for oidc-unclaimed: deduped localparts drawn from account
/// namespaces. Bounded so a pathological store cannot grow it forever.
const max_unclaimed_owners = 1_000_000;
const OwnerSet = std.StringHashMapUnmanaged(void);

const ROSTERS_NS = backend_mod.registered("rosters");
const OFFLINE_NS = backend_mod.registered("offline");
const VCARDS_NS = backend_mod.registered("vcards");
const LASTACT_NS = backend_mod.registered("lastact");
const PEP_NS = backend_mod.registered("pep");
const BLOCKLIST_NS = backend_mod.registered("blocklist");
const PENDING_SUB_NS = backend_mod.registered("pending_sub");
const ROOM_AFFIL_NS = backend_mod.registered("room_affiliations");
const MESSAGES_NS = backend_mod.registered("messages");
const BY_CONTACT_NS = backend_mod.registered("by_contact");

fn addOwner(owners: *OwnerSet, allocator: std.mem.Allocator, bare: []const u8) !void {
    const lp = extractLocal(bare);
    if (lp.len == 0 or lp.len > oidc_ids.max_localpart_len) return;
    if (owners.count() >= max_unclaimed_owners) return;
    const copy = try allocator.dupe(u8, lp);
    const gop = try owners.getOrPut(allocator, copy);
    if (gop.found_existing) allocator.free(copy);
}

/// Normalize a backend iterator step to a fallible optional. Today's
/// backends return ?Entry from next(); a backend whose next() can fail
/// must propagate the error the same way an open failure does, so an
/// audit never reads a truncated scan as complete.
fn nextEntry(it: anytype) !?backend_mod.Entry {
    const result = it.next();
    if (comptime @typeInfo(@TypeOf(result)) == .error_union) return try result;
    return result;
}

/// Scan one namespace for owner localparts. Keys are either
/// `owner_bare_jid`-prefixed rows (rosters, offline, vcards, lastact,
/// pep, blocklist, pending_sub, messages, by_contact) where the
/// localpart precedes the first '@', or `room\x00member` rows where the
/// member bare JID follows the first NUL. An iterator that cannot be opened, that
/// dies mid-scan or that ends on a read fault propagates: a namespace that cannot
/// be scanned is not "empty".
fn scanOwners(backend: anytype, ns: []const u8, member_suffix: bool, owners: *OwnerSet, allocator: std.mem.Allocator) !void {
    var it = try backend.iterator(ns, "");
    defer it.deinit();
    while (try nextEntry(&it)) |entry| {
        if (member_suffix) {
            const at = std.mem.indexOfScalar(u8, entry.key, 0) orelse continue;
            try addOwner(owners, allocator, entry.key[at + 1 ..]);
        } else {
            try addOwner(owners, allocator, entry.key);
        }
    }
    try it.check();
}

/// One oidc-unclaimed namespace scan. A namespace that cannot be opened
/// or iterated fails the whole audit: report which store and namespace
/// failed and why on err_out, then propagate so the command exits
/// non-zero. A partial audit presented as complete under-reports
/// unclaimed localparts.
fn scanOwnersOrReport(backend: anytype, ns: []const u8, member_suffix: bool, owners: *OwnerSet, allocator: std.mem.Allocator, store_label: []const u8, err_out: *std.Io.Writer) !void {
    scanOwners(backend, ns, member_suffix, owners, allocator) catch |err| {
        try err_out.print("oidc-unclaimed: cannot scan {s} namespace {s}: {s}\n", .{ store_label, ns, @errorName(err) });
        return err;
    };
}

/// Process entry point for `xmppctl oidc-unclaimed`. Both writers are unbuffered
/// like printErr, so a scan-failure report reaches stderr even when the command
/// then returns that error.
fn runOidcUnclaimed(
    allocator: std.mem.Allocator,
    binding_store: anytype,
    auth_backend: anytype,
    db_path: []const u8,
) !void {
    var err_buf: [0]u8 = .{};
    var out_buf: [0]u8 = .{};
    var stderr = std.fs.File.stderr().writer(&err_buf);
    var stdout = std.fs.File.stdout().writer(&out_buf);
    try cmdOidcUnclaimed(
        allocator,
        binding_store,
        auth_backend,
        db_path,
        &stderr.interface,
        &stdout.interface,
    );
}

/// `xmppctl oidc-unclaimed`: list localparts that own account data or a
/// provisioned users row but have no OIDC binding row. These are the
/// accounts the first-login rule refuses to auto-claim and must be
/// linked explicitly. Owner lines go to `out`, scan and lookup failures to
/// `err_out`, so the command stays checkable without the process stdout.
fn cmdOidcUnclaimed(
    allocator: std.mem.Allocator,
    binding_store: anytype,
    auth_backend: anytype,
    db_path: []const u8,
    err_out: *std.Io.Writer,
    out: *std.Io.Writer,
) !void {
    var owners: OwnerSet = .empty;
    defer {
        var it = owners.keyIterator();
        while (it.next()) |k| allocator.free(k.*);
        owners.deinit(allocator);
    }

    try scanOwnersOrReport(auth_backend, user_store_mod.NAMESPACE, false, &owners, allocator, "auth", err_out);

    var op_path_buf: [1024]u8 = undefined;
    const op_path = try std.fmt.bufPrint(&op_path_buf, "{s}/op", .{db_path});
    var op_be = OpBackendType.open(op_path, .{ .read_only = true, .create = false }) catch |err| blk: {
        if (lock_store_mod.isMissingStoreError(err)) break :blk null;
        return err;
    };
    defer if (op_be) |*b| b.close();
    if (op_be) |*op| {
        const probe_nss = [_][]const u8{
            ROSTERS_NS, OFFLINE_NS,   VCARDS_NS,      LASTACT_NS,
            PEP_NS,     BLOCKLIST_NS, PENDING_SUB_NS,
        };
        for (probe_nss) |ns| {
            try scanOwnersOrReport(op, ns, false, &owners, allocator, "op", err_out);
        }
        try scanOwnersOrReport(op, ROOM_AFFIL_NS, true, &owners, allocator, "op", err_out);
    }

    var archive_path_buf: [1024]u8 = undefined;
    const archive_path = try std.fmt.bufPrint(&archive_path_buf, "{s}/archive", .{db_path});
    var arch_be = ArchiveBackendType.open(archive_path, .{ .read_only = true, .create = false }) catch |err| blk: {
        if (lock_store_mod.isMissingStoreError(err)) break :blk null;
        return err;
    };
    defer if (arch_be) |*b| b.close();
    if (arch_be) |*arch| {
        try scanOwnersOrReport(arch, MESSAGES_NS, false, &owners, allocator, "archive", err_out);
        try scanOwnersOrReport(arch, BY_CONTACT_NS, false, &owners, allocator, "archive", err_out);
    }

    var it = owners.keyIterator();
    while (it.next()) |k| {
        const found = binding_store.lookupLocalpart(allocator, k.*) catch |err| {
            try err_out.print("binding lookup failed\n", .{});
            return err;
        };
        if (found) |b| {
            allocator.free(b.value);
            continue;
        }
        try out.print("{s}\n", .{k.*});
    }
}

/// Extract the localpart from a JID (before the @).
/// If there's no @, return the whole string as the username.
/// Add a new account under its RFC 7622 Section 3.3 localpart: account names
/// are stored and compared in canonical form only, so the direct-DB path
/// agrees with the daemon's IPC registration path and with xmppd lookups.
/// Error set is the store's plus error.InvalidAccountName when the name fails
/// preparation.
fn addUserCanonical(store: anytype, allocator: std.mem.Allocator, raw: []const u8, password: []const u8) !void {
    // Buffer contract of xmppLocalpart: buf 6x input, scratch 3x input each;
    // input past max_input_octets fails the profile itself.
    const canon = try prepareAccountName(raw);
    try store.addUser(allocator, canon, password);
}

fn prepareAccountName(raw: []const u8) ![]const u8 {
    return ctl_precis_scratch.localpart(raw) catch
        return error.InvalidAccountName;
}

fn changePasswordCanonical(store: anytype, allocator: std.mem.Allocator, raw: []const u8, password: []const u8) !void {
    const canon = try prepareAccountName(raw);
    try store.changePassword(allocator, canon, password);
}

fn removeUserCanonical(store: anytype, allocator: std.mem.Allocator, raw: []const u8) !void {
    const canon = try prepareAccountName(raw);
    try store.removeUser(allocator, canon);
}

/// Open an op/auth backend with the LMDB offline lock already held. LMDB
/// backends take the exclusive lock before env open and keep it until close;
/// a second descriptor opened after env open must never be closed (D5).
fn openOpBackendOffline(comptime Backend: type, path: []const u8, opts: backend_mod.OpenOptions) !Backend {
    if (comptime @hasDecl(Backend, "openOffline")) return Backend.openOffline(path, opts);
    var opened = try Backend.open(path, opts);
    errdefer opened.close();
    if (comptime @hasDecl(Backend, "assertNoActiveReaders")) try opened.assertNoActiveReaders();
    return opened;
}

fn reportOfflineOpenError(err: anyerror) void {
    switch (err) {
        error.DaemonsRunning => printErr("an LMDB process holds the DB; stop every daemon and close all clients\n"),
        error.LmdbCheckFailed => printErr("cannot verify the LMDB lock file; check DB path and permissions\n"),
        else => printErr("failed to open the database\n"),
    }
}

/// Open the archive store for an offline maintenance command. A create=false
/// open reports a missing archive instead of provisioning one, so the operator
/// sees which path is absent rather than an empty store appearing in the DB dir.
fn openArchiveOffline(path: []const u8) !ArchiveBackendType {
    return ArchiveBackendType.open(path, .{ .create = false }) catch |err| {
        if (lock_store_mod.isMissingStoreError(err)) {
            var buf: [1200]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &buf,
                "no archive store at {s}; nothing to read or migrate\n",
                .{path},
            ) catch "no archive store\n";
            printErr(msg);
        }
        return err;
    };
}

fn runDeleteRaw(
    allocator: std.mem.Allocator,
    db_path: []const u8,
    run_dir: []const u8,
    hosted_domains: []const []const u8,
    stored_key: []const u8,
) !void {
    migrate_precis.assertOffline(run_dir) catch |err| {
        printErr("xmppd is running; stop all daemons before deluser --raw\n");
        return err;
    };
    if (try migrate_precis.recoveryPending(allocator, db_path)) {
        printErr("a migrate-precis recovery is pending; finish it before deluser --raw\n");
        return error.RecoveryPending;
    }
    var auth_path_buf: [1024]u8 = undefined;
    const auth_path = try std.fmt.bufPrint(&auth_path_buf, "{s}/auth", .{db_path});
    var op_path_buf: [1024]u8 = undefined;
    const op_path = try std.fmt.bufPrint(&op_path_buf, "{s}/op", .{db_path});
    var archive_path_buf: [1024]u8 = undefined;
    const archive_path = try std.fmt.bufPrint(&archive_path_buf, "{s}/archive", .{db_path});

    var auth = openOpBackendOffline(OpBackendType, auth_path, .{ .create = false, .map_size = 256 * 1024 * 1024 }) catch |err| {
        reportOfflineOpenError(err);
        return err;
    };
    defer auth.close();
    var op = openOpBackendOffline(OpBackendType, op_path, .{ .create = false, .map_size = 256 * 1024 * 1024 }) catch |err| {
        reportOfflineOpenError(err);
        return err;
    };
    defer op.close();
    var archive = try openArchiveOffline(archive_path);
    defer archive.close();

    const kind = migrate_precis.deleteRawAccount(allocator, &auth, &op, &archive, hosted_domains, stored_key) catch |err| {
        switch (err) {
            error.UserNotFound => printErr("user not found\n"),
            error.DataRemaining => printErr("account data remains; inspect the DB and rerun\n"),
            else => printErr("failed to delete account data\n"),
        }
        return err;
    };
    switch (kind) {
        .account => {
            printOut("User ");
            printOut(stored_key);
            printOut(" and all matching account data removed.\n");
        },
        .data_only => {
            printOut("data stored under spelling ");
            printOut(stored_key);
            printOut(" removed\n");
        },
    }
}

fn runMigratePrecis(
    allocator: std.mem.Allocator,
    db_path: []const u8,
    run_dir: []const u8,
    apply: bool,
    hosted_domains: []const []const u8,
    forced: ?migrate_precis.ForcedRename,
) !void {
    if (hosted_domains.len == 0) {
        printErr("migrate-precis requires at least one --hosted-domain\n");
        return error.InvalidArgs;
    }
    // The master and its children are detected through their pid files. A dry
    // run is offline too: it must observe a quiescent, complete keyspace.
    migrate_precis.assertOffline(run_dir) catch |err| {
        printErr("xmppd is running; stop all daemons before migrate-precis\n");
        return err;
    };

    var auth_path_buf: [1024]u8 = undefined;
    const auth_path = try std.fmt.bufPrint(&auth_path_buf, "{s}/auth", .{db_path});
    var op_path_buf: [1024]u8 = undefined;
    const op_path = try std.fmt.bufPrint(&op_path_buf, "{s}/op", .{db_path});
    var archive_path_buf: [1024]u8 = undefined;
    const archive_path = try std.fmt.bufPrint(&archive_path_buf, "{s}/archive", .{db_path});

    var auth = openOpBackendOffline(OpBackendType, auth_path, .{ .create = false, .map_size = 256 * 1024 * 1024 }) catch |err| {
        reportOfflineOpenError(err);
        return err;
    };
    defer auth.close();
    var op = openOpBackendOffline(OpBackendType, op_path, .{ .create = false, .map_size = 256 * 1024 * 1024 }) catch |err| {
        reportOfflineOpenError(err);
        return err;
    };
    defer op.close();
    var archive = try openArchiveOffline(archive_path);
    defer archive.close();

    if (try migrate_precis.recoveryPending(allocator, db_path)) {
        if (forced != null) {
            printErr("a migrate-precis recovery is pending; rerun --apply without --rename\n");
            return error.RecoveryPending;
        }
        if (!apply) {
            printErr("a migrate-precis recovery is pending; rerun with --apply to finish it\n");
            return error.RecoveryPending;
        }
        const resumed = migrate_precis.resumeMigration(allocator, &auth, &op, &archive, db_path) catch |err| {
            if (err == error.RecoveryDigestMismatch) {
                printErr("migration marker is torn or does not match the resume plan; if the interrupted run never committed, delete migrate-precis.pending and migrate-precis.resume and rerun the dry run, otherwise restore from backup\n");
            }
            return err;
        };
        var resumed_buf: [96]u8 = undefined;
        const resumed_line = try std.fmt.bufPrint(&resumed_buf, "resumed {d} renames\n", .{resumed});
        printOut(resumed_line);
        return;
    }

    var plan = try migrate_precis.planMigration(allocator, &auth, &op, &archive, hosted_domains, forced);
    defer plan.deinit();
    var out_buf: [0]u8 = .{};
    var stdout = std.fs.File.stdout().writer(&out_buf);
    var err_buf: [0]u8 = .{};
    var stderr = std.fs.File.stderr().writer(&err_buf);
    try printMigrationPlan(allocator, &plan, &stdout.interface, &stderr.interface);
    if (plan.hasBlockingIssues()) {
        printErr("migration blocked; resolve every collision or invalid name and rerun\n");
        return error.MigrationBlocked;
    }
    if (!apply) {
        printOut("dry run: no changes applied (use --apply to migrate)\n");
        return;
    }

    try migrate_precis.applyPlan(allocator, &auth, &op, &archive, &plan, .{ .journal_dir = db_path });
    var count_buf: [96]u8 = undefined;
    const line = try std.fmt.bufPrint(&count_buf, "applied {d} renames\n", .{plan.renames.items.len});
    printOut(line);
}

/// Reports a post-commit journal cleanup failure: the migration ops are
/// durable, but the named journal artifact remains and a rerun replays.
fn reportCleanupFailure(allocator: std.mem.Allocator, cleanup_path: *const std.ArrayList(u8), err: anyerror) !void {
    if (cleanup_path.items.len == 0) return;
    const msg = try std.fmt.allocPrint(allocator, "migration applied, cleanup failed: {s} ({s})\n", .{ cleanup_path.items, @errorName(err) });
    defer allocator.free(msg);
    printErr(msg);
}

fn runMigrateArchive(
    allocator: std.mem.Allocator,
    db_path: []const u8,
    run_dir: []const u8,
    apply: bool,
    hosted_domains: []const []const u8,
) !void {
    // The master and its children are detected through their pid files. A
    // dry run is offline too: it must observe a quiescent, complete keyspace.
    migrate_precis.assertOffline(run_dir) catch |err| {
        printErr("xmppd is running; stop all daemons before migrate-archive\n");
        return err;
    };

    var archive_path_buf: [1024]u8 = undefined;
    const archive_path = try std.fmt.bufPrint(&archive_path_buf, "{s}/archive", .{db_path});
    var archive = try openArchiveOffline(archive_path);
    defer archive.close();

    var cleanup_path: std.ArrayList(u8) = .empty;
    defer cleanup_path.deinit(allocator);

    if (try migrate_archive.journalPending(allocator, db_path)) {
        if (!apply) {
            printErr("a migrate-archive recovery is pending; rerun with --apply to finish it\n");
            return error.RecoveryPending;
        }
        const resumed = migrate_archive.resumeMigration(allocator, &archive, db_path, &cleanup_path) catch |err| {
            if (err == error.JournalDigestMismatch) {
                printErr("migration journal is torn or does not match the marker; restore the archive from backup, or delete migrate-archive.pending and migrate-archive.resume and rerun the dry run\n");
            }
            try reportCleanupFailure(allocator, &cleanup_path, err);
            return err;
        };
        var resumed_buf: [96]u8 = undefined;
        const resumed_line = try std.fmt.bufPrint(&resumed_buf, "resumed {d} ops\n", .{resumed});
        printOut(resumed_line);
        return;
    }

    var plan = try migrate_archive.planMigration(allocator, &archive, hosted_domains);
    defer plan.deinit();
    var out_buf: [0]u8 = .{};
    var stdout = std.fs.File.stdout().writer(&out_buf);
    var err_buf: [0]u8 = .{};
    var stderr = std.fs.File.stderr().writer(&err_buf);
    try printArchivePlan(allocator, &plan, &stdout.interface, &stderr.interface);
    if (!apply) {
        printOut("dry run: no changes applied (use --apply to migrate)\n");
        return;
    }

    migrate_archive.applyPlan(allocator, &archive, &plan, db_path, &cleanup_path) catch |err| {
        try reportCleanupFailure(allocator, &cleanup_path, err);
        return err;
    };
    var count_buf: [96]u8 = undefined;
    const line = try std.fmt.bufPrint(&count_buf, "applied {d} ops\n", .{plan.ops.items.len});
    printOut(line);
}

fn printArchivePlan(
    allocator: std.mem.Allocator,
    plan: *const migrate_archive.Plan,
    out: *std.Io.Writer,
    errw: *std.Io.Writer,
) !void {
    for (plan.ops.items) |op| {
        try out.writeAll(@tagName(op.kind));
        try out.writeAll(" archive by_contact ");
        if (op.old_key) |old| {
            const old_hex = try migrate_precis.hexKey(allocator, old);
            defer allocator.free(old_hex);
            try out.writeAll(old_hex);
            try out.writeAll(" -> ");
        }
        const new_hex = try migrate_precis.hexKey(allocator, op.new_key);
        defer allocator.free(new_hex);
        try out.writeAll(new_hex);
        try out.writeAll("\n");
    }
    for (plan.issues.items) |issue| {
        const key_hex = try migrate_precis.hexKey(allocator, issue.key);
        defer allocator.free(key_hex);
        try errw.writeAll(@tagName(issue.kind));
        try errw.writeAll(" archive by_contact ");
        try errw.writeAll(key_hex);
        try errw.writeAll(" ");
        const detail = try escapeBytesAlloc(allocator, issue.detail);
        defer allocator.free(detail);
        try errw.writeAll(detail);
        try errw.writeAll("\n");
    }
}

fn printMigrationPlan(
    allocator: std.mem.Allocator,
    plan: *const migrate_precis.Plan,
    out: *std.Io.Writer,
    errw: *std.Io.Writer,
) !void {
    for (plan.renames.items) |rename| {
        const old_hex = try migrate_precis.hexKey(allocator, rename.old_key);
        defer allocator.free(old_hex);
        const new_hex = try migrate_precis.hexKey(allocator, rename.new_key);
        defer allocator.free(new_hex);
        if (rename.delete_only) {
            try out.writeAll("dedupe-drop ");
        } else if (rename.same_key) {
            try out.writeAll("rewrite-value ");
        } else {
            try out.writeAll("rename ");
        }
        try out.writeAll(@tagName(rename.db));
        try out.writeAll(" ");
        try out.writeAll(rename.namespace);
        try out.writeAll(" ");
        try out.writeAll(old_hex);
        try out.writeAll(" -> ");
        try out.writeAll(new_hex);
        try out.writeAll("\n");
    }
    for (plan.issues.items) |issue| {
        const key_hex = try migrate_precis.hexKey(allocator, issue.key);
        defer allocator.free(key_hex);
        try errw.writeAll(@tagName(issue.kind));
        try errw.writeAll(" ");
        try errw.writeAll(@tagName(issue.db));
        try errw.writeAll(" ");
        try errw.writeAll(issue.namespace);
        try errw.writeAll(" ");
        try errw.writeAll(key_hex);
        if (issue.target.len != 0) {
            const target = try escapeBytesAlloc(allocator, issue.target);
            defer allocator.free(target);
            try errw.writeAll(" -> ");
            try errw.writeAll(target);
        }
        try errw.writeAll("\n");
    }
}

fn escapeBytesAlloc(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const hex = "0123456789abcdef";
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (bytes) |byte| {
        if (byte >= 0x20 and byte <= 0x7e and byte != '\\') {
            try out.append(allocator, byte);
        } else {
            try out.appendSlice(allocator, &[_]u8{ '\\', 'x', hex[byte >> 4], hex[byte & 0x0f] });
        }
    }
    return out.toOwnedSlice(allocator);
}

fn extractLocal(jid: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, jid, '@')) |at| {
        return jid[0..at];
    }
    return jid;
}

/// Read a password from stdin into a caller-provided buffer.
/// Returns a slice of `out` containing the password.
fn readPassword(prompt: []const u8, out: *[256]u8) ![]const u8 {
    printErr(prompt);

    // Try to disable echo
    const stdin_fd = std.posix.STDIN_FILENO;
    var old_termios: std.c.termios = undefined;
    var termios_saved = false;
    if (std.c.tcgetattr(stdin_fd, &old_termios) == 0) {
        var new_termios = old_termios;
        new_termios.lflag.ECHO = false;
        _ = std.c.tcsetattr(stdin_fd, .NOW, &new_termios);
        termios_saved = true;
    }
    defer {
        if (termios_saved) {
            _ = std.c.tcsetattr(stdin_fd, .NOW, &old_termios);
            printErr("\n");
        }
    }

    // Read one byte at a time until newline (handles piped input correctly)
    var len: usize = 0;
    while (true) {
        var byte: [1]u8 = undefined;
        const n = posix.read(stdin_fd, &byte) catch return error.ReadFailed;
        if (n == 0) break; // EOF
        if (byte[0] == '\n') break;
        if (byte[0] == '\r') continue;
        // A password longer than the buffer is refused, never truncated: the
        // account would otherwise be created with a prefix the operator does
        // not know is only part of the password.
        if (len == out.len) return error.PasswordTooLong;
        out[len] = byte[0];
        len += 1;
    }

    if (len == 0) return error.ReadFailed;

    return out[0..len];
}

/// The daemons an auth pid file may name. The basename comes from the file
/// itself, so it is checked against this list rather than trusted: a stale
/// or forged file must not make xmppctl signal some other process.
fn isAuthDaemonBase(base: []const u8) bool {
    return std.mem.eql(u8, base, "xmppd-auth") or std.mem.eql(u8, base, "xmppd-auth-oidc");
}

/// One "PID START_SECONDS COMMBASE" pid-file line (src/master/procinfo.zig).
const PidLine = struct { pid: posix.pid_t, start_sec: i64, base: []const u8 };

fn parsePidLine(line: []const u8) ?PidLine {
    var fields = std.mem.tokenizeScalar(u8, line, ' ');
    const pid_field = fields.next() orelse return null;
    const start_field = fields.next() orelse return null;
    const base = fields.next() orelse return null;
    const pid = std.fmt.parseInt(posix.pid_t, pid_field, 10) catch return null;
    const start_sec = std.fmt.parseInt(i64, start_field, 10) catch return null;
    return .{ .pid = pid, .start_sec = start_sec, .base = base };
}

/// Signal xmppd-auth that the accounts may have changed, so it drops its
/// credential cache. Pid numbers recycle, so the recorded start time and
/// command name must match a live auth daemon before anything is signalled
/// (T259); SIGHUP's default action terminates the process.
fn signalAuthDaemon(run_dir: []const u8) void {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pid_path = std.fmt.bufPrint(&path_buf, "{s}/auth.pid", .{run_dir}) catch {
        printErr("cannot build the auth pid path\n");
        return;
    };
    const file = std.fs.cwd().openFile(pid_path, .{}) catch return;
    defer file.close();

    var buf: [80]u8 = undefined;
    const n = file.read(&buf) catch return;
    const line = parsePidLine(std.mem.trim(u8, buf[0..n], " \t\r\n")) orelse {
        printErr("auth.pid is not a PID START_SECONDS COMMBASE line; not signalling\n");
        return;
    };
    if (!isAuthDaemonBase(line.base)) {
        printErr("auth.pid does not name an auth daemon; not signalling\n");
        return;
    }
    if (!procinfo.procMatchesIdentity(line.pid, line.base, line.start_sec)) {
        printErr("auth.pid does not name a live auth daemon; its credential cache may stay stale for 30 s\n");
        return;
    }
    if (std.c.kill(line.pid, posix.SIG.HUP) != 0) {
        printErr("cannot signal the auth daemon; its credential cache may stay stale for 30 s\n");
    }
}

test "xmppctl: the auth pid line is parsed and the identity is checked" {
    const parsed = parsePidLine("1234 1700000000 xmppd-auth") orelse return error.NoParse;
    try std.testing.expectEqual(@as(posix.pid_t, 1234), parsed.pid);
    try std.testing.expectEqual(@as(i64, 1_700_000_000), parsed.start_sec);
    try std.testing.expectEqualStrings("xmppd-auth", parsed.base);

    try std.testing.expect(parsePidLine("1234 1700000000") == null);
    try std.testing.expect(parsePidLine("not-a-pid 1700000000 xmppd-auth") == null);
    try std.testing.expect(parsePidLine("1234 not-a-time xmppd-auth") == null);

    try std.testing.expect(isAuthDaemonBase("xmppd-auth"));
    try std.testing.expect(isAuthDaemonBase("xmppd-auth-oidc"));
    try std.testing.expect(!isAuthDaemonBase("xmppd-core"));

    // The test process is live: its own start time and comm match, and a
    // wrong basename or start time does not.
    const pid = std.c.getpid();
    const start = procinfo.childStartSec(pid) orelse return error.NoKinfo;
    try std.testing.expect(procinfo.procMatchesIdentity(pid, "xmppctl", start));
    try std.testing.expect(!procinfo.procMatchesIdentity(pid, "xmppd-auth", start));
    try std.testing.expect(!procinfo.procMatchesIdentity(pid, "xmppctl", start + 1));
}

fn printOut(msg: []const u8) void {
    var buf: [0]u8 = .{};
    var stdout = std.fs.File.stdout().writer(&buf);
    stdout.interface.writeAll(msg) catch {};
}

fn printErr(msg: []const u8) void {
    var buf: [0]u8 = .{};
    var stderr = std.fs.File.stderr().writer(&buf);
    stderr.interface.writeAll(msg) catch {};
}

/// Try to execute a management command via IPC to the running auth daemon.
/// Returns true if IPC succeeded, false if daemon is unreachable (fall back to direct DB).
fn tryIpcCommand(
    allocator: std.mem.Allocator,
    command: []const u8,
    cmd_args: []const []const u8,
    socket_path: []const u8,
    cli_password: ?[]const u8,
    password_file: ?[]const u8,
) bool {
    // Connect to auth daemon (blocking)
    const sock = posix.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0) catch |err| {
        log.info("auth IPC socket unavailable ({s}); using the store directly", .{@errorName(err)});
        return false;
    };
    defer posix.close(sock);

    var addr: std.c.sockaddr.un = std.mem.zeroes(std.c.sockaddr.un);
    addr.family = posix.AF.UNIX;
    if (socket_path.len >= addr.path.len) return false;
    @memcpy(addr.path[0..socket_path.len], socket_path);

    posix.connect(sock, @ptrCast(&addr), @sizeOf(std.c.sockaddr.un)) catch |err| {
        log.info("auth daemon not reachable on {s} ({s}); using the store directly", .{ socket_path, @errorName(err) });
        return false;
    };

    if (cmd_args.len < 2) {
        printErr(command);
        printErr(" requires a JID argument\n");
        return true; // Consumed — don't fall through
    }
    const jid = cmd_args[1];
    const username = extractLocal(jid);

    // Build IPC message
    var frame_buf: [4096]u8 = undefined;
    const conn_id: u32 = 0; // xmppctl uses conn_id 0

    if (std.mem.eql(u8, command, "adduser") or std.mem.eql(u8, command, "passwd")) {
        // Resolve password
        var pass_buf: [256]u8 = undefined;
        var file_buf: [256]u8 = undefined;
        const password = blk: {
            if (cli_password) |p| break :blk p;
            if (password_file) |pf| {
                const f = std.fs.cwd().openFile(pf, .{}) catch {
                    printErr("cannot open password file\n");
                    return true;
                };
                defer f.close();
                const n = f.read(&file_buf) catch {
                    printErr("cannot read password file\n");
                    return true;
                };
                const content = std.mem.trimRight(u8, file_buf[0..n], "\r\n");
                if (content.len == 0) {
                    printErr("password file is empty\n");
                    return true;
                }
                break :blk content;
            }
            const p = readPassword("Password: ", &pass_buf) catch return true;
            if (p.len < 1) {
                printErr("password cannot be empty\n");
                return true;
            }
            var confirm_buf: [256]u8 = undefined;
            const confirm = readPassword("Confirm password: ", &confirm_buf) catch return true;
            if (!std.mem.eql(u8, p, confirm)) {
                printErr("passwords do not match\n");
                return true;
            }
            break :blk p;
        };

        const msg: ipc_protocol.Message = if (std.mem.eql(u8, command, "adduser"))
            .{ .register_request = .{ .conn_id = conn_id, .username = username, .password = password, .invite_code = "", .client_ip = "ctl" } }
        else
            .{ .password_change_request = .{ .conn_id = conn_id, .username = username, .new_password = password } };

        const frame_len = ipc_protocol.encode(msg, &frame_buf) catch return false;
        _ = writeAll(sock, frame_buf[0..frame_len]) catch return false;
    } else if (std.mem.eql(u8, command, "deluser")) {
        const msg = ipc_protocol.Message{ .account_delete_request = .{ .conn_id = conn_id, .username = username } };
        const frame_len = ipc_protocol.encode(msg, &frame_buf) catch return false;
        _ = writeAll(sock, frame_buf[0..frame_len]) catch return false;
    } else {
        return false;
    }

    // Read response (blocking). Auth daemon sends MechanismList on connect
    // before our command response, so we must skip non-result frames.
    // The buffer holds one full wire frame; parseFrame walks it by offset
    // so a 64 KiB result frame cannot wedge the loop the way the old
    // 4 KiB buffer did.
    const recv_buf = allocator.alloc(u8, ipc_protocol.MAX_FRAME_SIZE) catch return false;
    defer allocator.free(recv_buf);
    var recv_len: usize = 0;
    var consumed: usize = 0;
    while (true) {
        // Parse every complete frame already buffered before reading more
        while (true) {
            const frame = ipc_protocol.parseFrame(recv_buf[consumed..recv_len]) catch {
                printErr("invalid response from auth daemon\n");
                return true;
            } orelse break;
            const resp = ipc_protocol.decode(frame.payload) catch {
                printErr("invalid response from auth daemon\n");
                return true;
            };

            switch (resp) {
                .register_result => |r| {
                    if (r.success) {
                        printOut("User ");
                        printOut(jid);
                        printOut(" created.\n");
                    } else {
                        printErr("registration failed: ");
                        printErr(r.reason);
                        printErr("\n");
                    }
                    return true;
                },
                .password_change_result => |r| {
                    if (r.success) {
                        printOut("Password changed for ");
                        printOut(jid);
                        printOut(".\n");
                    } else {
                        printErr("password change failed: ");
                        printErr(r.reason);
                        printErr("\n");
                    }
                    return true;
                },
                .account_delete_result => |r| {
                    if (r.success) {
                        printOut("User ");
                        printOut(jid);
                        printOut(" removed.\n");
                    } else {
                        printErr("deletion failed: ");
                        printErr(r.reason);
                        printErr("\n");
                    }
                    return true;
                },
                else => {
                    // Skip non-result messages (e.g. mechanism_list) and try next frame
                    consumed += frame.consumed;
                },
            }
        }

        // Fold the consumed prefix away, then read more
        if (consumed > 0) {
            const remaining = recv_len - consumed;
            std.mem.copyForwards(u8, recv_buf[0..remaining], recv_buf[consumed..recv_len]);
            recv_len = remaining;
            consumed = 0;
        }
        const n = posix.read(sock, recv_buf[recv_len..]) catch break;
        if (n == 0) break;
        recv_len += n;
    }

    printErr("no response from auth daemon\n");
    return true;
}

/// Blocking write-all helper.
fn writeAll(fd: posix.fd_t, data: []const u8) !void {
    var written: usize = 0;
    while (written < data.len) {
        const n = posix.write(fd, data[written..]) catch |err| {
            return switch (err) {
                error.WouldBlock => continue,
                else => error.WriteFailed,
            };
        };
        written += n;
    }
}

/// The arguments the loader does not see: --rename OLD NEW and the
/// repeatable --hosted-domain, plus the filtered argv it does see.
const PrescannedArgv = struct {
    args: std.ArrayList([]const u8),
    hosted_domains: std.ArrayList([]const u8),
    rename_old: ?[]const u8 = null,
    rename_new: ?[]const u8 = null,

    fn deinit(self: *PrescannedArgv, allocator: std.mem.Allocator) void {
        self.args.deinit(allocator);
        self.hosted_domains.deinit(allocator);
    }
};

/// Value-taking option spellings ctl accepts, so the pre-scan can skip
/// their values: a password or path that happens to spell --rename or
/// --hosted-domain stays a value. Mirrors the ctl_cli table.
fn ctlOptionTakesValue(arg: []const u8) bool {
    if (std.mem.indexOfScalar(u8, arg, '=') != null) return false;
    const names = [_][]const u8{
        "--db",      "--auth-socket", "--password", "--password-file",
        "--run-dir", "--max-uses",    "--expires",  "--config",
        "-c",
    };
    for (names) |n| if (std.mem.eql(u8, arg, n)) return true;
    return false;
}

/// Lifts --rename OLD NEW and repeatable --hosted-domain D out of argv
/// before the loader runs: a two-value option and a list do not fit the
/// CLI table. Every other argument keeps its place so the loader can
/// diagnose unknown spellings itself.
fn prescanCtlArgv(allocator: std.mem.Allocator, argv: []const []const u8) !PrescannedArgv {
    var out = PrescannedArgv{ .args = .empty, .hosted_domains = .empty };
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--rename")) {
            if (i + 2 >= argv.len) {
                printErr("--rename requires an old and a new localpart\n");
                return error.InvalidArgs;
            }
            out.rename_old = argv[i + 1];
            out.rename_new = argv[i + 2];
            i += 2;
            continue;
        }
        if (std.mem.eql(u8, arg, "--hosted-domain")) {
            if (i + 1 >= argv.len) {
                printErr("--hosted-domain requires a value\n");
                return error.InvalidArgs;
            }
            try out.hosted_domains.append(allocator, argv[i + 1]);
            i += 1;
            continue;
        }
        try out.args.append(allocator, arg);
        if (ctlOptionTakesValue(arg) and i + 1 < argv.len) {
            i += 1;
            try out.args.append(allocator, argv[i]);
        }
    }
    return out;
}

/// Loads the xmppctl configuration through the shared loader (ADR-9).
/// xmppctl has no master and no --conf-fd: a --config file is read
/// directly and precedence is default < file < CLI.
fn loadCtlConfig(gpa: std.mem.Allocator, argv: []const []const u8, diag: *conf.Diag) conf.Error!schema.CtlLoader {
    return schema.CtlLoader.load(gpa, .{
        .path = schema.configPathArg(argv),
        .args = argv,
    }, diag);
}

/// The bespoke command grammar; the loader's generated option help does
/// not cover subcommands, so usage stays handwritten.
fn writeUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage: xmppctl [--db PATH] [--auth-socket PATH] COMMAND [ARGS]
        \\
        \\Commands:
        \\  adduser JID     Create a user account
        \\  deluser JID     Remove a user account
        \\  deluser --raw KEY  Offline: delete KEY's data in every namespace
        \\  passwd  JID     Change a user's password
        \\  listusers       List all users
        \\  lock JID        Permanently lock an account
        \\  unlock JID      Unlock a locked account
        \\  migrate-precis  Plan RFC 7622 key renames (dry run unless --apply)
        \\                  Requires --hosted-domain DOMAIN (repeatable)
        \\                  --rename OLD NEW explicitly renames one stored localpart
        \\  migrate-archive Rebuild the MAM by_contact index on the v2 key
        \\                  format (dry run unless --apply). --hosted-domain
        \\                  distinguishes local senders from s2s wire forms.
        \\  invite create   Create invitation code [--max-uses N] [--expires HOURS]
        \\  invite list     List all invitation codes
        \\  invite revoke   Revoke an invitation code
        \\  oidc-link LP ISS SUB  Bind an XMPP localpart to an OIDC (iss, sub)
        \\  oidc-unlink LP        Remove an OIDC binding
        \\  oidc-links            List all OIDC bindings
        \\  oidc-unclaimed        List data-owning localparts with no OIDC binding
        \\  oidc-link-import F    Link localparts from a file (LP ISS SUB per line)
        \\
        \\Options:
        \\  --db PATH           Storage directory (default: /var/db/xmppd/users.db)
        \\  --auth-socket PATH  Auth daemon IPC socket (default: /var/run/xmppd/auth.sock)
        \\  --password PASS     Provide password on command line (non-interactive)
        \\  --password-file F   Read password from file (first line, trailing newline stripped)
        \\  --apply             Apply migrate-precis/migrate-archive ops (default is a dry run)
        \\  --raw               deluser: exact source localpart; requires --hosted-domain
        \\  --run-dir PATH      Daemon pid-file directory (default: /var/run/xmppd)
        \\  --max-uses N        invite create: maximum uses (default 1)
        \\  --expires HOURS     invite create: hours until expiry
        \\  --hosted-domain D   Hosted account domain; repeat for each domain
        \\  --rename OLD NEW    migrate-precis: explicitly rename one localpart
        \\  -c, --config FILE   Read the shared config file
        \\  -h, --help          Show this help
        \\
    );
}

// ============================================================================
// Tests
// ============================================================================

test "xmppctl escapes control bytes in collision targets" {
    const allocator = std.testing.allocator;
    const escaped = try escapeBytesAlloc(allocator, "alice@us.example\x00naplestb@us.example");
    defer allocator.free(escaped);
    try std.testing.expectEqualStrings("alice@us.example\\x00naplestb@us.example", escaped);
}

test "xmppctl printMigrationPlan escapes NUL in dedupe targets" {
    const allocator = std.testing.allocator;
    var plan = migrate_precis.Plan.init(allocator);
    defer plan.deinit();
    try plan.issues.append(allocator, .{
        .db = .op,
        .namespace = "by_contact",
        .kind = .deduplicated,
        .key = try allocator.dupe(u8, "dedupe-key"),
        .target = try allocator.dupe(u8, "alice@us.example\x00naplestb@us.example"),
    });
    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var err_buf: [512]u8 = undefined;
    var errw: std.Io.Writer = .fixed(&err_buf);
    try printMigrationPlan(allocator, &plan, &out, &errw);
    try std.testing.expect(std.mem.indexOf(u8, errw.buffered(), "alice@us.example\\x00naplestb@us.example") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, errw.buffered(), 0) == null);
}

test "xmppctl refuses recovery writes and resumes the stored plan" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const auth_path = try std.fs.path.join(allocator, &.{ base, "auth" });
    defer allocator.free(auth_path);
    const op_path = try std.fs.path.join(allocator, &.{ base, "op" });
    defer allocator.free(op_path);
    const archive_path = try std.fs.path.join(allocator, &.{ base, "archive" });
    defer allocator.free(archive_path);
    var auth = try OpBackendType.open(auth_path, .{});
    auth.close();
    var op = try OpBackendType.open(op_path, .{});
    op.close();
    var archive = try ArchiveBackendType.open(archive_path, .{});
    archive.close();

    const marker_path = try std.fs.path.join(allocator, &.{ base, "migrate-precis.pending" });
    defer allocator.free(marker_path);
    var marker = try std.fs.cwd().createFile(marker_path, .{});
    try marker.writeAll("deadbeef\n");
    marker.close();

    const domains = [_][]const u8{"us.example"};
    try std.testing.expectError(error.RecoveryPending, runMigratePrecis(allocator, base, base, true, &domains, .{
        .old_localpart = "bob",
        .new_localpart = "bob2",
    }));
    try std.testing.expectError(error.RecoveryPending, runDeleteRaw(allocator, base, base, &domains, "bob"));
    // With no stored resume plan, a plain rerun must fail rather than plan
    // afresh from the half-migrated DB.
    try std.testing.expectError(error.FileNotFound, runMigratePrecis(allocator, base, base, true, &domains, null));
}

test "extractLocal: JID with domain" {
    try std.testing.expectEqualStrings("alice", extractLocal("alice@example.com"));
}

test "extractLocal: bare username" {
    try std.testing.expectEqualStrings("alice", extractLocal("alice"));
}

test "extractLocal: JID with resource" {
    try std.testing.expectEqualStrings("alice", extractLocal("alice@example.com/phone"));
}

test "addUserCanonical: stores the PRECIS canonical name" {
    const allocator = std.testing.allocator;
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    var store = user_store_mod.UserStore(backend_mod.MemoryBackend).init(&db);

    // Greek capital ODeltaSigma prepares to omicron-delta-omicron-sigma
    // (U+03A3 folds to U+03C3 unconditionally; no final-sigma rule).
    try addUserCanonical(&store, allocator, "\u{039F}\u{0394}\u{039F}\u{03A3}", "pw");
    try std.testing.expect((try store.lookup(allocator, "\u{03BF}\u{03B4}\u{03BF}\u{03C3}")) != null);
    try std.testing.expect((try store.lookup(allocator, "\u{039F}\u{0394}\u{039F}\u{03A3}")) == null);
}

test "password change and deletion resolve the RFC 7622 account name" {
    const allocator = std.testing.allocator;
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    var store = user_store_mod.UserStore(backend_mod.MemoryBackend).init(&db);

    try addUserCanonical(&store, allocator, "naplestb", "oldpw");
    try changePasswordCanonical(&store, allocator, "NaplesTB", "newpw");
    try removeUserCanonical(&store, allocator, "NAPLESTB");
    try std.testing.expect((try store.lookup(allocator, "naplestb")) == null);

    try store.addUser(allocator, "bad name", "pw");
    try std.testing.expectError(error.InvalidAccountName, changePasswordCanonical(&store, allocator, "bad name", "pw"));
    try std.testing.expectError(error.InvalidAccountName, removeUserCanonical(&store, allocator, "bad name"));
    try std.testing.expect((try store.lookup(allocator, "bad name")) != null);
}

test "addUserCanonical: invalid names refused; conflicts are on the canonical name" {
    const allocator = std.testing.allocator;
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    var store = user_store_mod.UserStore(backend_mod.MemoryBackend).init(&db);

    for ([_][]const u8{ "a b", "\u{2603}", "a@b" }) |bad| {
        try std.testing.expectError(error.InvalidAccountName, addUserCanonical(&store, allocator, bad, "pw"));
    }

    // Case variants of one name collide on the canonical form.
    try addUserCanonical(&store, allocator, "Alice", "pw");
    try std.testing.expectError(error.UserExists, addUserCanonical(&store, allocator, "ALICE", "pw"));

    // The Kelvin sign folds to 'k' under the account-key preparation.
    try addUserCanonical(&store, allocator, "\u{212A}", "pw");
    try std.testing.expectError(error.UserExists, addUserCanonical(&store, allocator, "k", "pw"));
}

test "oidc-links lists a binding row wider than any fixed line buffer" {
    // Goal: every stored binding row reaches the audit listing, uncut.
    // Method: stage a reverse-index row whose printed form exceeds the old
    // 1024-byte line buffer (bind() caps iss/sub below that, so the row is
    // written directly, as a pre-cap or hand-edited store would hold it)
    // and require its full text in the output.
    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    var store = oidc_ids.Store(backend_mod.MemoryBackend).init(&db);

    const lp = "l" ** 255;
    const iss = "i" ** 1500;
    const sub = "s" ** 500;
    var vbuf: [2048]u8 = undefined;
    std.mem.writeInt(u16, vbuf[0..2], @intCast(iss.len), .big);
    @memcpy(vbuf[2..][0..iss.len], iss);
    @memcpy(vbuf[2 + iss.len ..][0..sub.len], sub);
    vbuf[2 + iss.len + sub.len] = @intFromEnum(oidc_ids.Source.operator);
    std.mem.writeInt(i64, vbuf[2 + iss.len + sub.len + 1 ..][0..8], 1_763_000_000, .big);
    const val = vbuf[0 .. 2 + iss.len + sub.len + 9];
    var key_buf: [512]u8 = undefined;
    const key = try oidc_ids.reverseKey(&key_buf, lp);
    try db.put(oidc_ids.NAMESPACE, key, val);

    var it = try store.iterateBindings();
    defer it.deinit();
    var out_buf: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    try printOidcBindings(&it, &out);
    const want = lp ++ "\t" ++ iss ++ "\t" ++ sub ++ "\toperator\t1763000000\n";
    try std.testing.expectEqualStrings(want, out.buffered());
}

/// Iterator stand-in for the bindings listing: serves one row and then ends the way a
/// dead cursor does, null at next() with the fault waiting at check(). That is the
/// shape a corrupt block gives a real backend.
const FaultingBindings = struct {
    served: usize = 0,
    const Row = oidc_ids.Store(backend_mod.MemoryBackend).Binding;

    pub fn next(self: *FaultingBindings) !?Row {
        self.served += 1;
        if (self.served > 1) return null;
        return .{
            .iss = "https://idp.example",
            .sub = "sub-1",
            .localpart = "alice",
            .source = .operator,
            .bound_at = 1_763_000_000,
        };
    }

    pub fn check(_: *FaultingBindings) !void {
        return error.ScanFault;
    }

    pub fn deinit(_: *FaultingBindings) void {}
};

test "oidc-links fails the listing when the scan ended on a fault" {
    // Goal: the audit listing is evidence, so a truncated one must not exit 0.
    // Method: an iterator that stops after one row and reports the fault at check();
    // the rows it did read are still printed, and the fault is what fails the command.
    var it = FaultingBindings{};
    var out_buf: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    try std.testing.expectError(error.ScanFault, printOidcBindings(&it, &out));
    try std.testing.expectEqualStrings("alice\thttps://idp.example\tsub-1\toperator\t1763000000\n", out.buffered());
}

/// Test double: iterator() fails when fail_open is set; otherwise next() serves
/// one row and then fails, modelling a cursor that dies mid-scan. With fail_check
/// the range ends cleanly and check() reports the fault, which is the shape the
/// real backends use.
const FailingIterBackend = struct {
    fail_open: bool = false,
    fail_check: bool = false,

    pub const Iterator = struct {
        served: usize = 0,
        fail_check: bool = false,

        pub fn next(self: *Iterator) !?backend_mod.Entry {
            self.served += 1;
            if (self.fail_check) {
                if (self.served > 1) return null;
                return .{ .key = "alice@us.example", .value = "x" };
            }
            if (self.served > 1) return error.CursorLost;
            return .{ .key = "alice@us.example", .value = "x" };
        }

        pub fn check(self: *Iterator) !void {
            if (self.fail_check) return error.ScanFault;
        }

        pub fn deinit(_: *Iterator) void {}
    };

    pub fn iterator(self: *FailingIterBackend, _: []const u8, _: []const u8) !Iterator {
        if (self.fail_open) return error.NamespaceGone;
        return .{ .fail_check = self.fail_check };
    }
};

test "oidc-unclaimed: scanOwners propagates iterator open, next and check errors" {
    // Goal: a namespace that cannot be scanned is never read as "no
    // owners". Method: a backend whose iterator() fails must surface that
    // error, a next() that dies mid-iteration must surface the same way, and so
    // must the check() that ends a scan the real backends report faults
    // through.
    const allocator = std.testing.allocator;
    var owners: OwnerSet = .empty;
    defer {
        var kit = owners.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        owners.deinit(allocator);
    }

    var open_fail: FailingIterBackend = .{ .fail_open = true };
    try std.testing.expectError(error.NamespaceGone, scanOwners(&open_fail, "users", false, &owners, allocator));

    var mid_fail: FailingIterBackend = .{};
    try std.testing.expectError(error.CursorLost, scanOwners(&mid_fail, "users", false, &owners, allocator));

    var check_fail: FailingIterBackend = .{ .fail_check = true };
    try std.testing.expectError(error.ScanFault, scanOwners(&check_fail, "users", false, &owners, allocator));
}

test "oidc-unclaimed: an unscannable namespace is reported and fails the audit" {
    // Goal: the operator sees which namespace failed and why, and the
    // command fails instead of listing a partial owner set. Method:
    // scanOwnersOrReport writes the store label, namespace and error to
    // err_out, then returns the scan error; cmdOidcUnclaimed propagates
    // it (non-zero exit) with the report already on stderr.
    const allocator = std.testing.allocator;
    var owners: OwnerSet = .empty;
    defer {
        var kit = owners.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        owners.deinit(allocator);
    }

    var open_fail: FailingIterBackend = .{ .fail_open = true };
    var err_buf: [256]u8 = undefined;
    var errw: std.Io.Writer = .fixed(&err_buf);
    try std.testing.expectError(
        error.NamespaceGone,
        scanOwnersOrReport(&open_fail, "users", false, &owners, allocator, "auth", &errw),
    );
    const msg = errw.buffered();
    try std.testing.expect(std.mem.indexOf(u8, msg, "auth") != null);
    try std.testing.expect(std.mem.indexOf(u8, msg, "users") != null);
    try std.testing.expect(std.mem.indexOf(u8, msg, "NamespaceGone") != null);

    var db = try backend_mod.MemoryBackend.open("", .{});
    defer db.close();
    var store = oidc_ids.Store(backend_mod.MemoryBackend).init(&db);
    var cmd_err_buf: [256]u8 = undefined;
    var cmd_errw: std.Io.Writer = .fixed(&cmd_err_buf);
    var cmd_out_buf: [256]u8 = undefined;
    var cmd_outw: std.Io.Writer = .fixed(&cmd_out_buf);
    try std.testing.expectError(
        error.NamespaceGone,
        cmdOidcUnclaimed(
            allocator,
            &store,
            &open_fail,
            "/nonexistent-xmppd-db",
            &cmd_errw,
            &cmd_outw,
        ),
    );
    try std.testing.expect(std.mem.indexOf(u8, cmd_errw.buffered(), "users") != null);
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

/// Entries in a directory, or null when the directory is absent.
fn dirEntryCount(path: []const u8) !?usize {
    var dir = std.fs.cwd().openDir(path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer dir.close();
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next()) |_| n += 1;
    return n;
}

/// True when nothing holds the store's write lock, measured the way a running
/// core measures it: a read-write open succeeds. A LOCK file on disk proves
/// nothing, because RocksDB leaves the file behind after a clean close.
fn archiveLockIsFree(db_path: []const u8) !bool {
    var store = ArchiveBackendType.open(db_path, .{ .create = false }) catch |err| switch (err) {
        error.RocksDbOpenFailed => return false,
        else => return err,
    };
    store.close();
    return true;
}

/// Binding store stub that records the localparts the audit looked up, so a test
/// can see which owners a scan found without capturing stdout.
const RecordingBindings = struct {
    asked: *std.ArrayList([]const u8),
    const Binding = struct { value: []const u8 };

    fn lookupLocalpart(
        self: *RecordingBindings,
        allocator: std.mem.Allocator,
        localpart: []const u8,
    ) !?Binding {
        try self.asked.append(allocator, try allocator.dupe(u8, localpart));
        return null;
    }

    fn wasAsked(self: *RecordingBindings, localpart: []const u8) bool {
        for (self.asked.items) |asked| {
            if (std.mem.eql(u8, asked, localpart)) return true;
        }
        return false;
    }
};

fn ownerLineLess(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Owner lines are emitted from a hash set, so their order is not fixed. Compare
/// the complete set of lines, not just that each expected name appears.
fn expectOwnerLines(
    allocator: std.mem.Allocator,
    text: []const u8,
    expected: []const []const u8,
) !void {
    var got = std.ArrayList([]const u8).empty;
    defer got.deinit(allocator);
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| try got.append(allocator, line);
    const want = try allocator.dupe([]const u8, expected);
    defer allocator.free(want);
    std.mem.sort([]const u8, got.items, {}, ownerLineLess);
    std.mem.sort([]const u8, want, {}, ownerLineLess);
    try std.testing.expectEqualDeep(want, got.items);
}

test "xmppctl offline commands refuse a missing archive instead of creating one" {
    // Goal: deluser --raw, migrate-precis and migrate-archive open the archive
    // with create=false, so an archive that was never created stays absent and
    // the command fails. Method: real auth and op fixtures, no archive
    // directory, then check each error and that nothing appeared on disk.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const auth_path = try std.fs.path.join(allocator, &.{ base, "auth" });
    defer allocator.free(auth_path);
    const op_path = try std.fs.path.join(allocator, &.{ base, "op" });
    defer allocator.free(op_path);
    const archive_path = try std.fs.path.join(allocator, &.{ base, "archive" });
    defer allocator.free(archive_path);

    var auth = try OpBackendType.open(auth_path, .{});
    auth.close();
    var op = try OpBackendType.open(op_path, .{});
    op.close();
    try std.testing.expect(!(try pathExists(archive_path)));

    const domains = [_][]const u8{"us.example"};
    try std.testing.expectError(
        error.FileNotFound,
        runMigrateArchive(allocator, base, base, false, &domains),
    );
    try std.testing.expectError(
        error.FileNotFound,
        runMigratePrecis(allocator, base, base, false, &domains, null),
    );
    try std.testing.expectError(
        error.FileNotFound,
        runDeleteRaw(allocator, base, base, &domains, "bob"),
    );
    try std.testing.expect(!(try pathExists(archive_path)));
}

test "oidc-unclaimed reads a real archive without locking or creating it" {
    // Goal: the audit's one-shot read-only opens must see stored account rows and
    // leave both stores untouched. Method: real LMDB op plus real RocksDB archive
    // fixtures holding one owner row each, then check both owners reached the
    // binding lookup, the archive gained no files and still accepts a writable
    // open, and that a fresh install with no archive at all still succeeds and
    // creates none.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const auth_path = try std.fs.path.join(allocator, &.{ base, "auth" });
    defer allocator.free(auth_path);
    const op_path = try std.fs.path.join(allocator, &.{ base, "op" });
    defer allocator.free(op_path);
    const archive_path = try std.fs.path.join(allocator, &.{ base, "archive" });
    defer allocator.free(archive_path);

    var op = try OpBackendType.open(op_path, .{});
    try op.put(ROSTERS_NS, "alice@us.example\x00buddy@us.example", "1");
    op.close();
    var arch = try ArchiveBackendType.open(archive_path, .{});
    try arch.put(MESSAGES_NS, "carol@us.example\x00peer@us.example\x001", "stanza");
    arch.close();
    const seeded = try dirEntryCount(archive_path);

    var auth = try OpBackendType.open(auth_path, .{});
    defer auth.close();
    var asked = std.ArrayList([]const u8).empty;
    defer {
        for (asked.items) |name| allocator.free(name);
        asked.deinit(allocator);
    }
    var bindings = RecordingBindings{ .asked = &asked };
    var err_buf: [512]u8 = undefined;
    var out_buf: [1024]u8 = undefined;
    var errw: std.Io.Writer = .fixed(&err_buf);
    var outw: std.Io.Writer = .fixed(&out_buf);
    try cmdOidcUnclaimed(allocator, &bindings, &auth, base, &errw, &outw);

    try std.testing.expectEqual(@as(usize, 0), errw.buffered().len);
    try std.testing.expect(bindings.wasAsked("alice"));
    try std.testing.expect(bindings.wasAsked("carol"));
    try expectOwnerLines(allocator, outw.buffered(), &.{ "alice", "carol" });
    try std.testing.expectEqual(seeded, try dirEntryCount(archive_path));
    try std.testing.expect(try archiveLockIsFree(archive_path));

    // Fresh install: neither op nor archive exists. Both are skipped as "no
    // data", and the audit must not provision either store.
    var fresh_base_buf: [512]u8 = undefined;
    var fresh_op_buf: [512]u8 = undefined;
    var fresh_archive_buf: [512]u8 = undefined;
    try tmp.dir.makePath("fresh");
    const fresh_base = try std.fmt.bufPrint(&fresh_base_buf, "{s}/fresh", .{base});
    const fresh_op = try std.fmt.bufPrint(&fresh_op_buf, "{s}/op", .{fresh_base});
    const fresh_archive = try std.fmt.bufPrint(&fresh_archive_buf, "{s}/archive", .{fresh_base});
    var fresh_err_buf: [512]u8 = undefined;
    var fresh_out_buf: [256]u8 = undefined;
    var fresh_errw: std.Io.Writer = .fixed(&fresh_err_buf);
    var fresh_outw: std.Io.Writer = .fixed(&fresh_out_buf);
    try cmdOidcUnclaimed(allocator, &bindings, &auth, fresh_base, &fresh_errw, &fresh_outw);
    try std.testing.expectEqual(@as(usize, 0), fresh_errw.buffered().len);
    try std.testing.expectEqual(@as(usize, 0), fresh_outw.buffered().len);
    try std.testing.expect(!(try pathExists(fresh_archive)));
    try std.testing.expect(!(try pathExists(fresh_op)));
}

test "ctl pre-scan lifts --rename and --hosted-domain, loader sees the rest" {
    const allocator = std.testing.allocator;
    var p = try prescanCtlArgv(allocator, &.{
        "migrate-precis", "--hosted-domain", "a.example",
        "--apply",        "--rename",        "old",
        "new",            "--hosted-domain", "b.example",
    });
    defer p.deinit(allocator);
    try std.testing.expectEqualStrings("old", p.rename_old.?);
    try std.testing.expectEqualStrings("new", p.rename_new.?);
    try std.testing.expectEqualDeep(&[_][]const u8{ "a.example", "b.example" }, p.hosted_domains.items);

    var diag: conf.Diag = .{};
    var l = try loadCtlConfig(allocator, p.args.items, &diag);
    defer l.deinit();
    try std.testing.expectEqualStrings("migrate-precis", l.positionals()[0]);
    try std.testing.expect(l.values.ctl.apply);
}

test "ctl pre-scan keeps a value that spells a lifted option" {
    // Goal: "--password --rename" means the password is the literal text
    // --rename, exactly as the old sequential parser read it; lifting it
    // would both drop the password and misparse the option.
    const allocator = std.testing.allocator;
    var p = try prescanCtlArgv(allocator, &.{ "adduser", "a@x", "--password", "--rename" });
    defer p.deinit(allocator);
    try std.testing.expect(p.rename_old == null);

    var diag: conf.Diag = .{};
    var l = try loadCtlConfig(allocator, p.args.items, &diag);
    defer l.deinit();
    try std.testing.expectEqualStrings("--rename", l.values.ctl.password);
    try std.testing.expectEqual(@as(usize, 2), l.positionals().len);
}

test "ctl load rejects an unknown option instead of making it the command" {
    var diag: conf.Diag = .{};
    try std.testing.expectError(
        error.UnknownArgument,
        loadCtlConfig(std.testing.allocator, &.{ "--bogus", "listusers" }, &diag),
    );
}

test "ctl --config loads file values and rejects an unknown key at file:line" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const f = try tmp.dir.createFile("ctl.ini", .{});
    try f.writeAll("[server]\ndb_path = /file/db\nbogus_key = 1\n");
    f.close();
    var path_buf: [4096]u8 = undefined;
    const path = try tmp.dir.realpath("ctl.ini", &path_buf);

    var diag: conf.Diag = .{};
    try std.testing.expectError(
        error.UnknownKey,
        loadCtlConfig(allocator, &.{ "--config", path, "listusers" }, &diag),
    );
    try std.testing.expectEqual(@as(u32, 3), diag.line);

    const g = try tmp.dir.createFile("ok.ini", .{});
    try g.writeAll("[server]\ndb_path = /file/db\n");
    g.close();
    const ok_path = try tmp.dir.realpath("ok.ini", &path_buf);
    var diag2: conf.Diag = .{};
    var l = try loadCtlConfig(allocator, &.{ "-c", ok_path, "listusers" }, &diag2);
    defer l.deinit();
    try std.testing.expectEqualStrings("/file/db", l.values.server.db_path);
    try std.testing.expectEqual(.file, l.provenanceOf("server", "db_path"));
}
