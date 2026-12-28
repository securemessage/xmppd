//! # OidcIdentityStore — stable (iss, sub) to XMPP localpart bindings
//!
//! OIDC account identity is the (issuer, subject) pair (OIDC Core 5.7);
//! every other claim is mutable and only ever a localpart suggestion on
//! first login. This module owns the `oidc_identities` namespace in the
//! auth environment ({db}/auth), holding two indexes written atomically by
//! WriteBatch.putIfAbsent:
//!
//!   forward: 's' ++ u16be(iss.len) ++ iss ++ sub        -> localpart
//!   reverse: 'l' ++ localpart                           -> u16be(iss.len)
//!            ++ iss ++ sub ++ u8(source) ++ i64be(bound_at)
//!
//! The forward row is the permanent account identity: once written, a
//! renamed IdP claim can never re-map the subject. The reverse row is how
//! a suggested localpart is claimed exactly once and how operator tools
//! enumerate bindings.
//!
//! Resolver drives first-login resolution on IdP worker threads: bind
//! first, and only for unmapped subjects walk suggestion -> PRECIS
//! preparation -> Store.bind, whose write transaction holds every check
//! (reverse row, users row, account-data probe) and both index writes as
//! one serialized decide-and-write unit. Anything present blocks
//! auto-claim and points the operator at `xmppctl oidc-link`.

const std = @import("std");
const backend_mod = @import("backend");
const precis = @import("precis_username");

const log = std.log.scoped(.oidc_identity_store);

pub const NAMESPACE = backend_mod.registered("oidc_identities");
const USERS_NS = backend_mod.registered("users");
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

pub const max_iss_len = 192;
pub const max_sub_len = 256;
pub const max_localpart_len = 255;
const fwd_prefix: u8 = 's';
const rev_prefix: u8 = 'l';

/// Rows that end a room-affiliation scan without a verdict: keeps the
/// upgrade probe bounded on very large MUC deployments.
pub const room_scan_cap: u32 = 65536;

pub const Source = enum(u8) {
    auto = 0,
    operator = 1,
};

/// Test seam for the localpart claim race; null in production. When set,
/// UserStore.addUser and Store.bind call it just before opening the write
/// transaction that decides and writes the claim, so a test can land a
/// competing registration or binding inside the window a split
/// check-then-write sequence would leave open.
pub var claim_window_hook: ?*const fn () void = null;

pub const StoreError = error{
    IssuerTooLong,
    SubjectTooLong,
    LocalpartTooLong,
    CorruptRow,
};

const RevRow = struct {
    iss: []const u8,
    sub: []const u8,
    source: Source,
    bound_at: i64,
};

fn forwardKey(buf: *[512]u8, iss: []const u8, sub: []const u8) StoreError![]const u8 {
    if (iss.len == 0 or iss.len > max_iss_len) return error.IssuerTooLong;
    if (sub.len == 0 or sub.len > max_sub_len) return error.SubjectTooLong;
    const need = 1 + 2 + iss.len + sub.len;
    buf[0] = fwd_prefix;
    std.mem.writeInt(u16, buf[1..3], @intCast(iss.len), .big);
    @memcpy(buf[3..][0..iss.len], iss);
    @memcpy(buf[3 + iss.len ..][0..sub.len], sub);
    return buf[0..need];
}

pub fn reverseKey(buf: *[512]u8, localpart: []const u8) StoreError![]const u8 {
    if (localpart.len == 0 or localpart.len > max_localpart_len) return error.LocalpartTooLong;
    buf[0] = rev_prefix;
    @memcpy(buf[1..][0..localpart.len], localpart);
    return buf[0 .. 1 + localpart.len];
}

fn decodeRevValue(data: []const u8) StoreError!RevRow {
    if (data.len < 2 + 1 + 8) return error.CorruptRow;
    const iss_len = std.mem.readInt(u16, data[0..2], .big);
    const fixed = 2 + @as(usize, iss_len) + 9;
    if (data.len <= fixed) return error.CorruptRow;
    const sub_end = data.len - 9;
    return .{
        .iss = data[2 .. 2 + iss_len],
        .sub = data[2 + iss_len .. sub_end],
        .source = std.enums.fromInt(Source, data[sub_end]) orelse return error.CorruptRow,
        .bound_at = std.mem.readInt(i64, data[sub_end + 1 ..][0..8], .big),
    };
}

fn encodeRevValue(buf: *[512]u8, iss: []const u8, sub: []const u8, source: Source, bound_at: i64) StoreError![]const u8 {
    const need = 2 + iss.len + sub.len + 9;
    if (need > buf.len) return error.SubjectTooLong;
    std.mem.writeInt(u16, buf[0..2], @intCast(iss.len), .big);
    @memcpy(buf[2..][0..iss.len], iss);
    @memcpy(buf[2 + iss.len ..][0..sub.len], sub);
    buf[2 + iss.len + sub.len] = @intFromEnum(source);
    std.mem.writeInt(i64, buf[2 + iss.len + sub.len + 1 ..][0..8], bound_at, .big);
    return buf[0..need];
}

/// The outcome of resolving an identity to an account.
pub const Resolution = union(enum) {
    /// lp_out holds the bound localpart; the value is its length.
    bound: usize,
    refused: Refusal,
    unavailable,
};

pub const Refusal = enum {
    /// iss or sub empty/oversized, or sub missing outright.
    no_subject,
    /// No usable suggestion claim on first login.
    no_suggestion,
    /// Suggestion failed prefix/domain/normalization checks.
    bad_suggestion,
    /// Suggested localpart is already bound to another subject.
    localpart_taken,
    /// A users-store row exists for the localpart (provisioned account).
    local_account,
    /// Existing account data was found; operator must oidc-link.
    unclaimed_data,
};

/// Type-erased resolver entry point registered on OidcStore: the daemon
/// builds a typed Resolver and hands the store this pair, keeping OidcStore
/// itself free of backend types.
pub const BindingOps = struct {
    ctx: *anyopaque,
    resolve_fn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, iss: []const u8, sub: []const u8, suggestion: []const u8, lp_out: *[max_localpart_len]u8) anyerror!Resolution,
};

/// Key/value access on the oidc_identities namespace of one backend.
pub fn Store(comptime Backend: type) type {
    return struct {
        backend: *Backend,

        const Self = @This();

        pub fn init(backend: *Backend) Self {
            return .{ .backend = backend };
        }

        /// Localpart bound to (iss, sub), or null. Caller owns the slice.
        pub fn lookupSubject(self: *Self, allocator: std.mem.Allocator, iss: []const u8, sub: []const u8) !?[]u8 {
            var kbuf: [512]u8 = undefined;
            const key = try forwardKey(&kbuf, iss, sub);
            return try self.backend.get(allocator, NAMESPACE, key);
        }

        /// Reverse row for a localpart, or null. iss/sub borrow `value`,
        /// which the caller frees.
        pub const LocalpartBinding = struct {
            iss: []const u8,
            sub: []const u8,
            source: Source,
            bound_at: i64,
            value: []u8,
        };

        pub fn lookupLocalpart(self: *Self, allocator: std.mem.Allocator, localpart: []const u8) !?LocalpartBinding {
            var kbuf: [512]u8 = undefined;
            const key = try reverseKey(&kbuf, localpart);
            const v = (try self.backend.get(allocator, NAMESPACE, key)) orelse return null;
            errdefer allocator.free(v);
            const d = try decodeRevValue(v);
            return .{
                .iss = d.iss,
                .sub = d.sub,
                .source = d.source,
                .bound_at = d.bound_at,
                .value = v,
            };
        }

        /// Outcome of a bind attempt; which side lost is reported so the
        /// caller can log and classify. already_bound means the reverse
        /// row already maps this localpart to this (iss, sub).
        pub const Claimed = enum {
            bound,
            already_bound,
            localpart_taken,
            subject_taken,
            local_account,
            unclaimed_data,
        };

        /// Optional probe run inside the claim transaction before the
        /// index rows are written; returning true aborts the claim as
        /// .unclaimed_data. Must be read-only.
        pub const PreClaimCheck = struct {
            ctx: *anyopaque,
            run: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, localpart: []const u8) anyerror!bool,
        };

        /// Atomically claim (iss, sub) -> localpart with both index rows.
        /// The reverse-row check, the users-row check (auto claims only;
        /// operator binds must be able to link provisioned accounts), the
        /// caller's pre_claim probe and both index writes run inside one
        /// serialized write transaction, so a registration or a competing
        /// login cannot split the localpart between a local account and a
        /// subject.
        pub fn bind(self: *Self, allocator: std.mem.Allocator, iss: []const u8, sub: []const u8, localpart: []const u8, source: Source, bound_at: i64, pre_claim: ?PreClaimCheck) !Claimed {
            if (claim_window_hook) |hook| hook();

            var kbuf: [512]u8 = undefined;
            var vbuf: [512]u8 = undefined;
            const fkey = try forwardKey(&kbuf, iss, sub);
            const rkey = try reverseKey(&vbuf, localpart);
            var rbuf2: [512]u8 = undefined;
            const rval = try encodeRevValue(&rbuf2, iss, sub, source, bound_at);

            var batch = try self.backend.writeBatch();
            var ended = false;
            defer if (!ended) batch.abort();

            // The reverse row decides the claim: the same subject keeps
            // its localpart, a different subject loses.
            if (try batch.get(allocator, NAMESPACE, rkey)) |row| {
                defer allocator.free(row);
                const existing = try decodeRevValue(row);
                if (std.mem.eql(u8, existing.iss, iss) and std.mem.eql(u8, existing.sub, sub))
                    return .already_bound;
                return .localpart_taken;
            }

            if (source == .auto) {
                if (try batch.get(allocator, USERS_NS, localpart)) |row| {
                    allocator.free(row);
                    return .local_account;
                }
            }

            if (pre_claim) |probe| {
                if (try probe.run(probe.ctx, allocator, localpart)) return .unclaimed_data;
            }

            batch.putIfAbsent(NAMESPACE, rkey, rval) catch |err| switch (err) {
                error.Conflict => return .localpart_taken,
                else => return err,
            };
            batch.putIfAbsent(NAMESPACE, fkey, localpart) catch |err| switch (err) {
                error.Conflict => return .subject_taken,
                else => return err,
            };
            try batch.commit();
            ended = true;
            return .bound;
        }

        /// Remove both rows for a localpart. False when it was not bound.
        pub fn unbind(self: *Self, allocator: std.mem.Allocator, localpart: []const u8) !bool {
            const found = try self.lookupLocalpart(allocator, localpart) orelse return false;
            defer allocator.free(found.value);

            var kbuf: [512]u8 = undefined;
            var kbuf2: [512]u8 = undefined;
            const fkey = try forwardKey(&kbuf, found.iss, found.sub);
            const rkey = try reverseKey(&kbuf2, localpart);

            var batch = try self.backend.writeBatch();
            try batch.delete(NAMESPACE, fkey);
            try batch.delete(NAMESPACE, rkey);
            try batch.commit();
            return true;
        }

        /// One binding row, borrowing the iterator's buffers until the
        /// next next() call (fine for ctl listing).
        pub const Binding = struct {
            iss: []const u8,
            sub: []const u8,
            localpart: []const u8,
            source: Source,
            bound_at: i64,
        };

        pub const BindingIterator = struct {
            inner: Backend.Iterator,

            pub fn next(self: *BindingIterator) !?Binding {
                while (self.inner.next()) |entry| {
                    if (entry.key.len < 2 or entry.key[0] != rev_prefix) continue;
                    const d = decodeRevValue(entry.value) catch continue;
                    return .{
                        .iss = d.iss,
                        .sub = d.sub,
                        .localpart = entry.key[1..],
                        .source = d.source,
                        .bound_at = d.bound_at,
                    };
                }
                return null;
            }

            /// Why the scan ended: null from next() covers both the last row and
            /// a dead cursor, so a listing is only complete when this says so.
            pub fn check(self: *BindingIterator) !void {
                try self.inner.check();
            }

            pub fn deinit(self: *BindingIterator) void {
                self.inner.deinit();
            }
        };

        /// Iterate the reverse index (every binding, localpart order).
        pub fn iterateBindings(self: *Self) !BindingIterator {
            return .{ .inner = try self.backend.iterator(NAMESPACE, "l") };
        }
    };
}

/// Prepared-localpart scratch: precis.Scratch is one slot per thread and
/// the prepared slice is copied out of it immediately.
threadlocal var precis_scratch: precis.Scratch = undefined;

/// Localpart preparation: the same RFC 7622 UsernameCaseMapped plus
/// section 3.3.1 exclusion function registration, SASL, the lock store
/// and ingress use (precis.xmppLocalpart). Returns the prepared length
/// written to out, or null when the raw value cannot form a localpart at
/// all. A prepared form over max_localpart_len cannot be a store key, so
/// it fails the same way.
pub fn normalizeLocalpart(raw: []const u8, out: *[max_localpart_len]u8) ?usize {
    if (raw.len == 0) return null;
    const prepared = precis_scratch.localpart(raw) catch return null;
    if (prepared.len > max_localpart_len) return null;
    @memcpy(out[0..prepared.len], prepared);
    return prepared.len;
}

/// First-login and operator-binding resolution. Generic over the
/// operational backend (used for both the auth env that holds the
/// bindings/users namespaces and the op env data probe) and the archive
/// backend (MAM probe). The probe reads op_path and archive_path unless a
/// test seam supplies a live handle: a missing store is "no data", any other
/// open fault refuses the claim rather than answering from a store it could
/// not read. Callers must deinit() the resolver to release the long-lived
/// op handle.
pub fn Resolver(comptime Backend: type, comptime ArchiveBackend: type) type {
    return struct {
        store: Store(Backend),
        /// {db}/op path for the claim probe's read-only handle. Null means the
        /// probe has no op env of its own.
        op_path: ?[]const u8 = null,
        /// {db}/archive path, opened settled read-only once per claim resolve.
        /// Both paths borrow the caller's configuration and must outlive the
        /// resolver.
        archive_path: ?[]const u8 = null,
        /// Live handles injected by tests. Production leaves both null and the
        /// probe opens the paths above; a seam stands in for the whole store, so
        /// the probe neither opens nor closes anything for it.
        op_backend: ?*Backend = null,
        archive_backend: ?*ArchiveBackend = null,
        /// Long-lived read-only op handle: opened once on the first claim that
        /// needs it, reused by every later claim, closed only by deinit(). LMDB
        /// releases this process's lock on lock.mdb when an environment is
        /// opened on a path the process already has open (D5), so the probe must
        /// not cycle environments per login.
        op_probe: ?*Backend = null,
        op_probe_mutex: std.Thread.Mutex = .{},
        /// Held across a whole resolve while that resolve's archive handle is
        /// open, so this process keeps at most one probe archive environment
        /// open at a time. Lock order is archive, then op, then the auth write
        /// transaction; no path takes them in another order.
        archive_probe_mutex: std.Thread.Mutex = .{},
        /// Probe accounting for the test suites: settled handles the claim path
        /// opened. The startup check takes its own archive handle and does not
        /// count it; the claim decision never reads these counters.
        archive_probe_opens: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        op_probe_opens: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        /// Configured XMPP domain: suggestion domain checks and the
        /// localpart -> bare-JID probe prefix derive from it.
        user_domain: ?[]const u8 = null,
        /// Prefix stripped from the suggestion claim before normalization
        /// (e.g. "user:" for identity-oidc handle-form subjects).
        localpart_claim_prefix: []const u8 = "",
        /// Allow lp-2 .. lp-99 retries when the suggestion is taken.
        auto_suffix: bool = false,
        /// Row cap for the room_affiliations upgrade scan.
        room_scan_limit: u32 = room_scan_cap,

        const Self = @This();

        /// Startup bounds for the archive probe. openStableReadOnly already retries
        /// its own marker window; this outer loop only waits out a transient open
        /// fault (core mid-flush, store still being restored).
        const startup_open_attempts = 5;
        const startup_retry_ns = 100 * std.time.ns_per_ms;

        /// Prove before serving that the claim probe can read the stores it needs:
        /// take the long-lived op handle now and take one settled archive open and
        /// close it. A store that is not there is a fresh install; a fault that
        /// outlives the retries is returned so the daemon refuses to start rather
        /// than accept logins it cannot decide claims for.
        pub fn validateStartup(self: *Self) !void {
            _ = try self.opHandle();
            try self.checkArchiveStartup();
        }

        fn checkArchiveStartup(self: *Self) !void {
            if (self.archive_backend != null) return;
            const path = self.archive_path orelse return;
            var attempt: usize = 1;
            while (true) : (attempt += 1) {
                var db = ArchiveBackend.openStableReadOnly(path, .{}) catch |err| {
                    if (backend_mod.isMissingStoreError(err)) return;
                    if (attempt >= startup_open_attempts) return err;
                    log.warn("archive probe open of {s} failed ({s}), retry {d}/{d}", .{
                        path, @errorName(err), attempt, startup_open_attempts,
                    });
                    std.Thread.sleep(startup_retry_ns);
                    continue;
                };
                db.close();
                return;
            }
        }

        /// Release the probe handles. Only the daemon's shutdown path calls this:
        /// an op handle closed while the process is still resolving logins would
        /// leave a later open to drop LMDB's lock again (D5). Injected seams are
        /// the caller's handles and stay open.
        pub fn deinit(self: *Self) void {
            self.op_probe_mutex.lock();
            defer self.op_probe_mutex.unlock();
            const h = self.op_probe orelse return;
            self.op_probe = null;
            h.close();
            std.heap.page_allocator.destroy(h);
        }

        /// Type-erased entry point for OidcStore's bindings field.
        pub fn bindingOps(self: *Self) BindingOps {
            return .{ .ctx = self, .resolve_fn = resolveThunk };
        }

        fn resolveThunk(ctx: *anyopaque, allocator: std.mem.Allocator, iss: []const u8, sub: []const u8, suggestion: []const u8, lp_out: *[max_localpart_len]u8) anyerror!Resolution {
            const self: *Self = @ptrCast(@alignCast(ctx));
            var len: usize = 0;
            const out = try self.resolve(allocator, iss, sub, suggestion, lp_out, &len);
            return switch (out) {
                .bound => .{ .bound = len },
                .refused => |r| .{ .refused = r },
                .unavailable => .unavailable,
            };
        }

        /// Resolve (iss, sub) to the account localpart. Only the
        /// subject-bound mapping selects an account; the suggestion claim
        /// is a first-login hint and never binds identity.
        pub fn resolve(self: *Self, allocator: std.mem.Allocator, iss: []const u8, sub: []const u8, suggestion: []const u8, lp_out: *[max_localpart_len]u8, lp_len: *usize) anyerror!Resolution {
            if (sub.len == 0 or iss.len == 0 or iss.len > max_iss_len or sub.len > max_sub_len) {
                if (sub.len == 0 or iss.len == 0) {
                    log.info("oidc: refusing login with empty issuer or subject", .{});
                    return .{ .refused = .no_subject };
                }
                log.info("oidc: refusing login with oversized issuer ({d}) or subject ({d})", .{ iss.len, sub.len });
                return .{ .refused = .no_subject };
            }

            if (self.store.lookupSubject(allocator, iss, sub) catch |err| {
                log.warn("oidc: binding lookup failed for sub: {s}", .{@errorName(err)});
                return .unavailable;
            }) |lp| {
                defer allocator.free(lp);
                if (lp.len > lp_out.len) return .unavailable;
                @memcpy(lp_out[0..lp.len], lp);
                lp_len.* = lp.len;
                return .{ .bound = lp.len };
            }

            const base = self.suggestLocalpart(suggestion) orelse {
                log.info("oidc: no usable localpart suggestion for new subject (iss={s})", .{iss});
                return .{ .refused = .no_suggestion };
            };

            // One settled archive open for this resolve, released when it ends.
            // Every auto-suffix candidate is checked against that snapshot, so a
            // row the core commits mid-loop cannot make a later candidate look
            // free after an earlier one was refused.
            var archive = ArchiveProbe{ .resolver = self };
            archive.acquire() catch |err| {
                log.warn("oidc: archive probe faulted, refusing claim: {s}", .{@errorName(err)});
                return .unavailable;
            };
            defer archive.release();

            const max_attempts: usize = if (self.auto_suffix) 98 else 1;
            var attempt: usize = 0;
            while (attempt < max_attempts) : (attempt += 1) {
                var cand_buf: [max_localpart_len]u8 = undefined;
                var cand_len: usize = undefined;
                if (attempt == 0) {
                    cand_len = normalizeLocalpart(base, &cand_buf) orelse {
                        log.info("oidc: suggestion '{s}' cannot form a localpart", .{suggestion});
                        return .{ .refused = .bad_suggestion };
                    };
                } else {
                    cand_len = suffixCandidate(base, &cand_buf, attempt + 1) orelse {
                        return .{ .refused = .localpart_taken };
                    };
                }
                const cand = cand_buf[0..cand_len];

                switch (try self.tryClaim(&archive, allocator, iss, sub, cand, lp_out, lp_len)) {
                    .bound => return .{ .bound = lp_len.* },
                    .refused => |r| {
                        if (r != .localpart_taken or !self.auto_suffix) return .{ .refused = r };
                    },
                    .unavailable => return .unavailable,
                }
            }
            log.info("oidc: localpart '{s}' and all suffix candidates are taken", .{base});
            return .{ .refused = .localpart_taken };
        }

        /// The full first-login claim path for one candidate localpart.
        /// The reverse-row, users-row and account-data checks all run
        /// inside bind's write transaction through the pre_claim probe,
        /// so a registration or a competing login cannot slip between the
        /// checks and the index writes.
        ///
        /// Accepted gap: the archive view is the snapshot this resolve opened, so a
        /// row the core commits between that open and this transaction is not seen
        /// here, and every suffix candidate of one login is judged on the same
        /// snapshot. Re-opening per candidate would not close the gap, because the
        /// writer is another process; it would only widen the window and multiply
        /// the opens.
        fn tryClaim(
            self: *Self,
            archive: *ArchiveProbe,
            allocator: std.mem.Allocator,
            iss: []const u8,
            sub: []const u8,
            cand: []const u8,
            lp_out: *[max_localpart_len]u8,
            lp_len: *usize,
        ) anyerror!Resolution {
            const probe = Store(Backend).PreClaimCheck{
                .ctx = archive,
                .run = accountDataProbe,
            };
            switch (self.store.bind(allocator, iss, sub, cand, .auto, std.time.timestamp(), probe) catch |err| {
                log.warn("oidc: bind failed for '{s}': {s}", .{ cand, @errorName(err) });
                return .unavailable;
            }) {
                .bound, .already_bound => {
                    @memcpy(lp_out[0..cand.len], cand);
                    lp_len.* = cand.len;
                    log.info("oidc: bound sub of iss={s} to localpart '{s}'", .{ iss, cand });
                    return .{ .bound = cand.len };
                },
                .localpart_taken => {
                    log.info("oidc: localpart '{s}' is already bound to another subject", .{cand});
                    return .{ .refused = .localpart_taken };
                },
                .local_account => {
                    log.info("oidc: refusing auto-claim of '{s}': provisioned account exists; use xmppctl oidc-link", .{cand});
                    return .{ .refused = .local_account };
                },
                .unclaimed_data => {
                    log.info("oidc: refusing auto-claim of '{s}': existing account data found; use xmppctl oidc-link", .{cand});
                    return .{ .refused = .unclaimed_data };
                },
                .subject_taken => {
                    // Lost the forward race to another login of the same
                    // subject: adopt the winner's localpart.
                    const winner = (self.store.lookupSubject(allocator, iss, sub) catch return .unavailable) orelse return .unavailable;
                    defer allocator.free(winner);
                    if (winner.len > lp_out.len) return .unavailable;
                    @memcpy(lp_out[0..winner.len], winner);
                    lp_len.* = winner.len;
                    return .{ .bound = winner.len };
                },
            }
        }

        /// The pre_claim hook. Its context is the resolve's archive probe, which
        /// carries the resolver as well. True refuses the claim; an error aborts the
        /// write transaction, so no index row is written against a store the probe
        /// could not read.
        fn accountDataProbe(ctx: *anyopaque, allocator: std.mem.Allocator, localpart: []const u8) anyerror!bool {
            const archive: *ArchiveProbe = @ptrCast(@alignCast(ctx));
            return archive.resolver.accountHasData(archive, allocator, localpart);
        }

        /// The archive view one resolve reads: a settled read-only open taken before
        /// the first claim attempt and released when the resolve ends, so all of its
        /// candidates see one snapshot. The archive mutex is held while the handle is
        /// open because the probe archive backend allows a single environment per
        /// process on a path (D5). A missing archive is no data; any other open
        /// result is returned as a fault so the caller refuses the claim.
        const ArchiveProbe = struct {
            resolver: *Self,
            handle: ?ArchiveBackend = null,
            locked: bool = false,

            fn acquire(self: *ArchiveProbe) !void {
                const r = self.resolver;
                if (r.archive_backend != null) return;
                const path = r.archive_path orelse return;
                r.archive_probe_mutex.lock();
                const db = ArchiveBackend.openStableReadOnly(path, .{}) catch |err| {
                    r.archive_probe_mutex.unlock();
                    if (backend_mod.isMissingStoreError(err)) return;
                    return err;
                };
                self.handle = db;
                self.locked = true;
                _ = r.archive_probe_opens.fetchAdd(1, .monotonic);
            }

            /// The handle this resolve reads through, or null when there is no
            /// archive to read.
            fn reader(self: *ArchiveProbe) ?*ArchiveBackend {
                if (self.resolver.archive_backend) |inj| return inj;
                if (self.handle) |*h| return h;
                return null;
            }

            fn release(self: *ArchiveProbe) void {
                if (self.handle) |*h| h.close();
                self.handle = null;
                if (!self.locked) return;
                self.locked = false;
                self.resolver.archive_probe_mutex.unlock();
            }
        };

        /// Read-only handle on the op env: the injected seam, else the long-lived
        /// handle opened once under the op mutex and kept until deinit(). Null means
        /// there is no op env to read (no path configured, or the store is not
        /// created yet, in which case the next claim tries again because core
        /// provisions it on first use). An open fault propagates: the claim cannot
        /// be decided without the op data.
        fn opHandle(self: *Self) !?*Backend {
            if (self.op_backend) |inj| return inj;
            const path = self.op_path orelse return null;
            self.op_probe_mutex.lock();
            defer self.op_probe_mutex.unlock();
            if (self.op_probe) |held| return held;
            var db = Backend.openStableReadOnly(path, .{}) catch |err| {
                if (backend_mod.isMissingStoreError(err)) return null;
                return err;
            };
            const h = std.heap.page_allocator.create(Backend) catch {
                db.close();
                return error.OutOfMemory;
            };
            h.* = db;
            self.op_probe = h;
            _ = self.op_probe_opens.fetchAdd(1, .monotonic);
            return h;
        }

        /// Derive the raw localpart suggestion: strip the configured claim
        /// prefix (required when set), then enforce the domain rule (a
        /// suggestion carrying @domain must match user_domain; the
        /// localpart is the part before @).
        fn suggestLocalpart(self: *Self, suggestion: []const u8) ?[]const u8 {
            var s = suggestion;
            if (s.len == 0) return null;
            if (self.localpart_claim_prefix.len > 0) {
                if (!std.mem.startsWith(u8, s, self.localpart_claim_prefix)) return null;
                s = s[self.localpart_claim_prefix.len..];
                if (s.len == 0) return null;
            }
            if (std.mem.indexOfScalar(u8, s, '@')) |at| {
                const domain = s[at + 1 ..];
                if (self.user_domain) |dom| {
                    if (!std.mem.eql(u8, domain, dom)) return null;
                }
                return s[0..at];
            }
            return s;
        }

        /// Bare-JID probe prefix for a localpart: "lp@dom" with a
        /// configured domain, else "lp@".
        fn barePrefix(self: *Self, buf: *[512]u8, localpart: []const u8) ![]const u8 {
            const dom_len = if (self.user_domain) |d| d.len else 0;
            if (localpart.len + 1 + dom_len > buf.len) return error.DomainTooLong;
            var len: usize = 0;
            @memcpy(buf[0..localpart.len], localpart);
            len += localpart.len;
            buf[len] = '@';
            len += 1;
            if (self.user_domain) |dom| {
                @memcpy(buf[len..][0..dom.len], dom);
                len += dom.len;
            }
            return buf[0..len];
        }

        /// Any namespace row owned by the localpart in the op or archive
        /// envs. A store that is not there is no data; an open fault, a read fault
        /// and a scan that ends on a fault all propagate, so a storage failure
        /// never allows a claim.
        fn accountHasData(
            self: *Self,
            archive: *ArchiveProbe,
            allocator: std.mem.Allocator,
            localpart: []const u8,
        ) !bool {
            _ = allocator;
            var pbuf: [512]u8 = undefined;
            const bare = try self.barePrefix(&pbuf, localpart);

            if (try self.opHandle()) |op| {
                const probe_nss = [_][]const u8{ ROSTERS_NS, OFFLINE_NS, VCARDS_NS, LASTACT_NS, PEP_NS, BLOCKLIST_NS, PENDING_SUB_NS };
                for (probe_nss) |ns| {
                    if (try hasPrefixRow(op, ns, bare)) return true;
                }
                switch (try self.roomAffiliationScan(op, bare)) {
                    .hit => return true,
                    .none => {},
                    .capped => {
                        log.warn("oidc: room_affiliations scan hit the {d}-row cap for '{s}'; refusing auto-claim, use xmppctl oidc-link", .{ self.room_scan_limit, bare });
                        return true;
                    },
                }
            }
            if (archive.reader()) |arch| {
                if (try hasPrefixRow(arch, MESSAGES_NS, bare)) return true;
                if (try hasPrefixRow(arch, BY_CONTACT_NS, bare)) return true;
            }
            return false;
        }

        const AffilScan = enum { none, hit, capped };

        /// room_affiliations keys are room\x00member_bare_jid, so a member
        /// lookup needs a suffix match over the whole table, bounded by
        /// room_scan_limit rows. A scan that reaches the end without a match is
        /// .none only if it ended cleanly: a read fault is not "no affiliation".
        fn roomAffiliationScan(self: *Self, op: *Backend, bare: []const u8) !AffilScan {
            var suffix_buf: [512]u8 = undefined;
            suffix_buf[0] = 0;
            @memcpy(suffix_buf[1..][0..bare.len], bare);
            const suffix = suffix_buf[0 .. 1 + bare.len];

            var it = try op.iterator(ROOM_AFFIL_NS, "");
            defer it.deinit();
            var scanned: u32 = 0;
            while (it.next()) |entry| {
                scanned += 1;
                if (scanned > self.room_scan_limit) return .capped;
                if (std.mem.endsWith(u8, entry.key, suffix)) return .hit;
            }
            try it.check();
            return .none;
        }
    };
}

/// True when the namespace holds a row with this prefix. The end of a scan is not
/// the same answer as its failure: a read fault (a corrupt block, an unreadable
/// table) propagates through the iterator's check(), so a probe never reports "no
/// data" for rows it could not read. A row found on the first step needs no
/// check; the answer is already "data".
fn hasPrefixRow(backend: anytype, ns: []const u8, prefix: []const u8) !bool {
    var it = try backend.iterator(ns, prefix);
    defer it.deinit();
    if (it.next() != null) return true;
    try it.check();
    return false;
}

/// Suffix candidate "base-N" for N in 2..99. The whole candidate is
/// prepared as one string: an ASCII tail on a prepared base can still
/// break the profile (the Bidi Rule on RTL input), and a suffix past the
/// localpart cap is refused rather than merged elsewhere.
fn suffixCandidate(base: []const u8, buf: *[max_localpart_len]u8, n: usize) ?usize {
    var nb: [8]u8 = undefined;
    const num = std.fmt.bufPrint(&nb, "-{d}", .{n}) catch return null;
    var input: [precis.max_input_octets + 8]u8 = undefined;
    if (base.len + num.len > input.len) return null;
    @memcpy(input[0..base.len], base);
    @memcpy(input[base.len..][0..num.len], num);
    const prepared = precis_scratch.localpart(input[0 .. base.len + num.len]) catch return null;
    if (prepared.len > max_localpart_len) return null;
    @memcpy(buf[0..prepared.len], prepared);
    return prepared.len;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;
const lmdb_backend_mod = @import("lmdb_backend");

test "key and value codecs round-trip" {
    var kbuf: [512]u8 = undefined;
    var vbuf: [512]u8 = undefined;

    const fk = try forwardKey(&kbuf, "https://idp.example", "sub-123");
    try testing.expectEqualStrings("s", fk[0..1]);
    const rk = try reverseKey(&kbuf, "alice");
    try testing.expectEqualStrings("lalice", rk);

    const rv = try encodeRevValue(&vbuf, "https://idp.example", "sub-123", .operator, 42);
    const d = try decodeRevValue(rv);
    try testing.expectEqualStrings("https://idp.example", d.iss);
    try testing.expectEqualStrings("sub-123", d.sub);
    try testing.expectEqual(Source.operator, d.source);
    try testing.expectEqual(@as(i64, 42), d.bound_at);

    try testing.expectError(error.IssuerTooLong, forwardKey(&kbuf, &[_]u8{'x'} ** 200, "s"));
    try testing.expectError(error.SubjectTooLong, forwardKey(&kbuf, "i", &[_]u8{'x'} ** 300));
    try testing.expectError(error.SubjectTooLong, forwardKey(&kbuf, "i", ""));
    try testing.expectError(error.LocalpartTooLong, reverseKey(&kbuf, ""));
    try testing.expectError(error.CorruptRow, decodeRevValue("ab"));
}

const MemStore = Store(backend_mod.MemoryBackend);
const MemResolver = Resolver(backend_mod.MemoryBackend, backend_mod.MemoryBackend);

fn memResolver(auth: *backend_mod.MemoryBackend, op: *backend_mod.MemoryBackend, arch: *backend_mod.MemoryBackend) MemResolver {
    return .{
        .store = MemStore.init(auth),
        .op_backend = op,
        .archive_backend = arch,
        .user_domain = "morante.dev",
    };
}

test "Resolver: first login binds, rename keeps the account" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out1 = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "Alice", &lp, &len);
    try testing.expectEqual(out1, Resolution{ .bound = 5 });
    try testing.expectEqualStrings("alice", lp[0..len]);

    // The IdP renames preferred_username: the binding still wins.
    const out2 = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "mallory", &lp, &len);
    try testing.expectEqual(out2, Resolution{ .bound = 5 });
    try testing.expectEqualStrings("alice", lp[0..len]);

    // Reverse row decodes.
    const rev = (try r.store.lookupLocalpart(testing.allocator, "alice")).?;
    defer testing.allocator.free(rev.value);
    try testing.expectEqualStrings("sub-1", rev.sub);
    try testing.expectEqual(Source.auto, rev.source);
}

test "Resolver: second subject with a taken suggestion is refused" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    _ = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-2", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .refused = .localpart_taken });
}

test "Resolver: claims that prepare to the same localpart do not share an account" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    // Fullwidth "Ａｌｉｃｅ" (U+FF21 U+FF4C U+FF49 U+FF43 U+FF45) width- and
    // case-folds to "alice" under precis.xmppLocalpart.
    const out1 = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "\u{FF21}\u{FF4C}\u{FF49}\u{FF43}\u{FF45}", &lp, &len);
    try testing.expectEqual(out1, Resolution{ .bound = 5 });
    try testing.expectEqualStrings("alice", lp[0..len]);

    // A second subject whose claim prepares onto the bound localpart is
    // refused, not merged and not suffixed (auto_suffix is off).
    const out2 = try r.resolve(testing.allocator, "https://idp.example", "sub-2", "ALICE", &lp, &len);
    try testing.expectEqual(out2, Resolution{ .refused = .localpart_taken });

    // sub-2 gained no forward binding; "alice" still names sub-1 only.
    const s2 = try r.store.lookupSubject(testing.allocator, "https://idp.example", "sub-2");
    defer if (s2) |v| testing.allocator.free(v);
    try testing.expect(s2 == null);
    const rev = (try r.store.lookupLocalpart(testing.allocator, "alice")).?;
    defer testing.allocator.free(rev.value);
    try testing.expectEqualStrings("sub-1", rev.sub);
}

test "Resolver: existing users row blocks auto-claim" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    try auth.put(USERS_NS, "alice", "creds");
    var r = memResolver(&auth, &op, &arch);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .refused = .local_account });
}

test "Resolver: existing account data blocks auto-claim" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    try op.put(ROSTERS_NS, "alice@morante.dev\x00bob@morante.dev", "{}");
    var r = memResolver(&auth, &op, &arch);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .refused = .unclaimed_data });
}

test "Resolver: room_affiliations cap refuses with data" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);
    r.room_scan_limit = 2;
    try op.put(ROOM_AFFIL_NS, "room1\x00m@x", "owner");
    try op.put(ROOM_AFFIL_NS, "room2\x00m@x", "owner");
    try op.put(ROOM_AFFIL_NS, "room3\x00alice@morante.dev", "member");

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .refused = .unclaimed_data });
}

test "Resolver: suggestion prefix and domain rules" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);
    r.localpart_claim_prefix = "user:";

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "user:Alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .bound = 5 });
    try testing.expectEqualStrings("alice", lp[0..len]);

    // Missing prefix is not a usable suggestion.
    const bad = try r.resolve(testing.allocator, "https://idp.example", "sub-2", "alice", &lp, &len);
    try testing.expectEqual(bad, Resolution{ .refused = .no_suggestion });

    // Foreign domain is rejected.
    const foreign = try r.resolve(testing.allocator, "https://idp.example", "sub-3", "user:eve@evil.example", &lp, &len);
    try testing.expectEqual(foreign, Resolution{ .refused = .no_suggestion });
}

test "Resolver: an existing account only binds through an operator link" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    try auth.put(USERS_NS, "alice", "creds");
    var r = memResolver(&auth, &op, &arch);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    // Upgrade path: the first OIDC login never claims a provisioned
    // account, and the refusal writes no binding rows.
    const refused = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(refused, Resolution{ .refused = .local_account });
    const stray = try r.store.lookupSubject(testing.allocator, "https://idp.example", "sub-1");
    defer if (stray) |v| testing.allocator.free(v);
    try testing.expect(stray == null);

    // xmppctl oidc-link binds the account to the subject; the next login
    // resolves to the linked localpart.
    const claimed = try r.store.bind(testing.allocator, "https://idp.example", "sub-1", "alice", .operator, 1, null);
    try testing.expectEqual(MemStore.Claimed.bound, claimed);
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "ignored", &lp, &len);
    try testing.expectEqual(out, Resolution{ .bound = 5 });
    try testing.expectEqualStrings("alice", lp[0..len]);
}

test "Resolver: operator bind wins over later auto claims" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);

    const claimed = try r.store.bind(testing.allocator, "https://idp.example", "sub-9", "legacy-acct", .operator, 1, null);
    try testing.expectEqual(Store(backend_mod.MemoryBackend).Claimed.bound, claimed);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-9", "whatever", &lp, &len);
    try testing.expectEqual(out, Resolution{ .bound = 11 });
    try testing.expectEqualStrings("legacy-acct", lp[0..len]);

    // unbind frees the localpart for a new subject.
    try testing.expect(try r.store.unbind(testing.allocator, "legacy-acct"));
    const out2 = try r.resolve(testing.allocator, "https://idp.example", "sub-10", "legacy-acct", &lp, &len);
    try testing.expectEqual(out2, Resolution{ .bound = 11 });
}

test "Resolver: two subjects claiming one localpart bind exactly once" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    // Serialized putIfAbsent claims: two subjects, one localpart.
    const o1 = try r.resolve(testing.allocator, "https://idp.example", "s1", "race", &lp, &len);
    const o2 = try r.resolve(testing.allocator, "https://idp.example", "s2", "race", &lp, &len);
    const results = [_]Resolution{ o1, o2 };
    var bound: usize = 0;
    var refused: usize = 0;
    for (results) |o| switch (o) {
        .bound => bound += 1,
        .refused => |why| {
            refused += 1;
            try testing.expectEqual(Refusal.localpart_taken, why);
        },
        .unavailable => {},
    };
    try testing.expectEqual(@as(usize, 1), bound);
    try testing.expectEqual(@as(usize, 1), refused);
}

test "Resolver: auto_suffix finds a free candidate" {
    var auth = try backend_mod.MemoryBackend.open("", .{});
    defer auth.close();
    var op = try backend_mod.MemoryBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    var r = memResolver(&auth, &op, &arch);
    r.auto_suffix = true;

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    _ = try r.resolve(testing.allocator, "https://idp.example", "s1", "alice", &lp, &len);
    const out = try r.resolve(testing.allocator, "https://idp.example", "s2", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .bound = 7 });
    try testing.expectEqualStrings("alice-2", lp[0..len]);
}

test "Resolver: concurrent first logins for one localpart bind exactly one" {
    // LMDB serializes write transactions, so four subjects racing for the
    // same suggestion end with exactly one binding.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [160]u8 = undefined;
    const path = try std.fmt.bufPrint(&dir_buf, ".zig-cache/tmp/{s}/db", .{&tmp.sub_path});
    try std.fs.cwd().makePath(path);

    var auth = try Lmdb.open(path, .{ .create = false, .map_size = 16 * 1024 * 1024 });
    defer auth.close();

    const R = Resolver(Lmdb, Lmdb);
    const Ctx = struct {
        auth: *Lmdb,
        sub: []const u8,
        out: *Resolution,
        lp: *[max_localpart_len]u8,
    };
    const worker = struct {
        fn run(ctx: Ctx) void {
            var r = R{ .store = Store(Lmdb).init(ctx.auth), .user_domain = "morante.dev" };
            var len: usize = 0;
            ctx.out.* = r.resolve(std.heap.c_allocator, "https://idp.example", ctx.sub, "race", ctx.lp, &len) catch .unavailable;
        }
    }.run;

    const threads_n = 4;
    var results: [threads_n]Resolution = undefined;
    var lp_bufs: [threads_n][max_localpart_len]u8 = undefined;
    var threads: [threads_n]std.Thread = undefined;
    var subs: [threads_n][]const u8 = undefined;
    defer for (subs) |s| std.heap.c_allocator.free(s);
    for (0..threads_n) |i| {
        subs[i] = std.fmt.allocPrint(std.heap.c_allocator, "sub-{d}", .{i}) catch unreachable;
    }

    var spawned: usize = 0;
    for (0..threads_n) |i| {
        threads[i] = std.Thread.spawn(.{}, worker, .{Ctx{
            .auth = &auth,
            .sub = subs[i],
            .out = &results[i],
            .lp = &lp_bufs[i],
        }}) catch break;
        spawned += 1;
    }
    for (threads[0..spawned]) |t| t.join();

    var bound: usize = 0;
    for (results[0..spawned]) |o| switch (o) {
        .bound => bound += 1,
        .refused => |why| try testing.expectEqual(Refusal.localpart_taken, why),
        .unavailable => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(@as(usize, 1), bound);

    // Exactly one reverse row exists.
    var verify_store = Store(Lmdb).init(&auth);
    var it = try verify_store.iterateBindings();
    defer it.deinit();
    var rows: usize = 0;
    while (try it.next()) |_| rows += 1;
    try it.check();
    try testing.expectEqual(@as(usize, 1), rows);
}

// --- Claim probe over stored paths (the daemon wires paths, not handles) ---

const Lmdb = lmdb_backend_mod.Backend;
const probe_map_size = 16 * 1024 * 1024;

/// Cwd-relative env path inside a testing.tmpDir: the suites never write to
/// /tmp, and the fixture removes the tree with the test.
fn envPath(tmp: *std.testing.TmpDir, buf: *[160]u8, name: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/{s}", .{ &tmp.sub_path, name });
}

/// Create an environment and its canonical namespaces, then close the handle so
/// the probe's read-only open is the process's only handle on that path (D5).
fn provisionEnv(path: []const u8) !void {
    var db = try Lmdb.open(path, .{ .map_size = probe_map_size });
    db.close();
}

/// Seed one row through a short-lived writable handle. Call it before the probe
/// opens the path; two environments on one path in one process are what D5 warns
/// about.
fn seedEnv(path: []const u8, ns: []const u8, key: []const u8, value: []const u8) !void {
    var db = try Lmdb.open(path, .{ .map_size = probe_map_size });
    defer db.close();
    try db.put(ns, key, value);
}

/// Child body for the cross-process claim test: commit one op row the probe keys
/// on, tell the parent it landed, then exit without running inherited cleanup.
/// Each process holds its own environment on the path, which is the shape the
/// daemon pair has (core writes op, this resolver reads it).
fn writeOpRowChild(op_path: []const u8, ready_w: std.posix.fd_t) noreturn {
    var db = Lmdb.open(op_path, .{ .map_size = probe_map_size }) catch std.posix.exit(1);
    db.put(ROSTERS_NS, "alice@morante.dev\x00bob@morante.dev", "{}") catch std.posix.exit(2);
    db.close();
    _ = std.posix.write(ready_w, "k") catch std.posix.exit(3);
    std.posix.close(ready_w);
    std.posix.exit(0);
}

fn bindingRows(store: *Store(Lmdb)) !usize {
    var it = try store.iterateBindings();
    defer it.deinit();
    var rows: usize = 0;
    while (try it.next()) |_| rows += 1;
    try it.check();
    return rows;
}

/// Archive stand-in whose settled open fails a fixed number of times, then
/// serves an in-memory store. It stands in for a store the core holds or a
/// manifest that will not settle, which no in-process fixture fails on a
/// schedule a test can depend on.
var flaky_archive_fails: usize = 0;
var flaky_archive_attempts: usize = 0;

const FlakyArchive = struct {
    inner: backend_mod.MemoryBackend,

    pub fn openStableReadOnly(path: []const u8, opts: backend_mod.OpenOptions) !FlakyArchive {
        flaky_archive_attempts += 1;
        if (flaky_archive_fails > 0) {
            flaky_archive_fails -= 1;
            return error.RocksDbUnstable;
        }
        const db = try backend_mod.MemoryBackend.open(path, opts);
        return .{ .inner = db };
    }

    pub fn close(self: *FlakyArchive) void {
        self.inner.close();
    }

    pub const Iterator = backend_mod.MemoryBackend.Iterator;

    pub fn iterator(self: *FlakyArchive, ns: []const u8, prefix: []const u8) !Iterator {
        return self.inner.iterator(ns, prefix);
    }
};

fn resetFlakyArchive(fails: usize) void {
    flaky_archive_fails = fails;
    flaky_archive_attempts = 0;
}

test "Resolver: op rows behind op_path block the auto-claim" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var op_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const op_path = try envPath(&tmp, &op_buf, "op");
    try seedEnv(op_path, ROSTERS_NS, "alice@morante.dev\x00bob@morante.dev", "{}");

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    var r = Resolver(Lmdb, Lmdb){
        .store = Store(Lmdb).init(&auth),
        .op_path = op_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .refused = .unclaimed_data });
    // One settled handle, opened on the claim path, and no index rows written.
    try testing.expectEqual(@as(usize, 1), r.op_probe_opens.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), try bindingRows(&r.store));
}

test "Resolver: clean stores claim, and a missing archive is never created" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var op_buf: [160]u8 = undefined;
    var arch_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const op_path = try envPath(&tmp, &op_buf, "op");
    const archive_path = try envPath(&tmp, &arch_buf, "archive");
    try provisionEnv(op_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    var r = Resolver(Lmdb, Lmdb){
        .store = Store(Lmdb).init(&auth),
        .op_path = op_path,
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const o1 = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    const o2 = try r.resolve(testing.allocator, "https://idp.example", "sub-2", "bob", &lp, &len);
    try testing.expectEqual(o1, Resolution{ .bound = 5 });
    try testing.expectEqual(o2, Resolution{ .bound = 3 });
    try testing.expectEqual(@as(usize, 0), r.archive_probe_opens.load(.monotonic));
    // The second claim reused the one op handle instead of opening another env.
    try testing.expectEqual(@as(usize, 1), r.op_probe_opens.load(.monotonic));
    try testing.expectError(error.FileNotFound, std.fs.cwd().access(archive_path, .{}));
}

test "Resolver: concurrent first logins on one resolver share the op handle" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var op_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const op_path = try envPath(&tmp, &op_buf, "op");
    try provisionEnv(op_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    const R = Resolver(Lmdb, Lmdb);
    var r = R{
        .store = Store(Lmdb).init(&auth),
        .op_path = op_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    const Ctx = struct {
        r: *R,
        sub: []const u8,
        out: *Resolution,
        lp: *[max_localpart_len]u8,
    };
    const worker = struct {
        fn run(ctx: Ctx) void {
            var len: usize = 0;
            ctx.out.* = ctx.r.resolve(std.heap.c_allocator, "https://idp.example", ctx.sub, "race", ctx.lp, &len) catch .unavailable;
        }
    }.run;

    const threads_n = 4;
    var results: [threads_n]Resolution = undefined;
    var lp_bufs: [threads_n][max_localpart_len]u8 = undefined;
    var subs: [threads_n][]const u8 = undefined;
    var threads: [threads_n]std.Thread = undefined;
    defer for (subs) |s| std.heap.c_allocator.free(s);
    for (0..threads_n) |i| {
        subs[i] = std.fmt.allocPrint(std.heap.c_allocator, "sub-{d}", .{i}) catch unreachable;
    }
    var spawned: usize = 0;
    for (0..threads_n) |i| {
        threads[i] = std.Thread.spawn(.{}, worker, .{Ctx{
            .r = &r,
            .sub = subs[i],
            .out = &results[i],
            .lp = &lp_bufs[i],
        }}) catch break;
        spawned += 1;
    }
    for (threads[0..spawned]) |t| t.join();

    var bound: usize = 0;
    for (results[0..spawned]) |o| switch (o) {
        .bound => bound += 1,
        .refused => |why| try testing.expectEqual(Refusal.localpart_taken, why),
        .unavailable => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(@as(usize, 1), bound);
    // Four racing claims, one environment opened by the process that got there
    // first; the others waited on the op mutex and took the same handle.
    try testing.expectEqual(@as(usize, 1), r.op_probe_opens.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), try bindingRows(&r.store));
}

test "Resolver: one archive open serves a whole auto_suffix walk" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var arch_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const archive_path = try envPath(&tmp, &arch_buf, "archive");
    try provisionEnv(archive_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    var st = Store(Lmdb).init(&auth);

    // Take the base and all 97 suffix candidates with other subjects, so the
    // walk runs to its end. bind's reverse-row check answers the taken
    // candidates, so a per-candidate open would show up here as 98.
    var name_buf: [32]u8 = undefined;
    var sub_buf: [32]u8 = undefined;
    for (0..98) |i| {
        const name = if (i == 0) "alice" else try std.fmt.bufPrint(&name_buf, "alice-{d}", .{i + 1});
        const sub = try std.fmt.bufPrint(&sub_buf, "taken-{d}", .{i});
        const claimed = try st.bind(testing.allocator, "https://idp.example", sub, name, .operator, 1, null);
        try testing.expectEqual(Store(Lmdb).Claimed.bound, claimed);
    }

    resetFlakyArchive(0);
    var r = Resolver(Lmdb, FlakyArchive){
        .store = st,
        .archive_path = archive_path,
        .user_domain = "morante.dev",
        .auto_suffix = true,
    };
    defer r.deinit();

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "new-sub", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .refused = .localpart_taken });
    try testing.expectEqual(@as(usize, 1), flaky_archive_attempts);
    try testing.expectEqual(@as(usize, 1), r.archive_probe_opens.load(.monotonic));
}

test "Resolver: a faulted archive open refuses the claim and writes nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var arch_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const archive_path = try envPath(&tmp, &arch_buf, "archive");

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    resetFlakyArchive(99);
    var r = Resolver(Lmdb, FlakyArchive){
        .store = Store(Lmdb).init(&auth),
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution.unavailable);
    // The claim path does not loop: it reads the store or refuses. Only the
    // startup check retries, because a daemon that cannot probe at all should
    // not serve logins.
    try testing.expectEqual(@as(usize, 1), flaky_archive_attempts);
    try testing.expectEqual(@as(usize, 0), try bindingRows(&r.store));
    const bound = try r.store.lookupSubject(testing.allocator, "https://idp.example", "sub-1");
    defer if (bound) |v| testing.allocator.free(v);
    try testing.expect(bound == null);
}

test "Resolver: an unreadable op store refuses the claim and writes nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var op_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    // "blocker" is a file, so the op path is not a directory: a fault, never the
    // "nothing stored there" answer a fresh install gives.
    var blocker = try tmp.dir.createFile("blocker", .{});
    blocker.close();
    const op_path = try envPath(&tmp, &op_buf, "blocker/op");

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    var r = Resolver(Lmdb, Lmdb){
        .store = Store(Lmdb).init(&auth),
        .op_path = op_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution.unavailable);
    try testing.expectEqual(@as(usize, 0), r.op_probe_opens.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), try bindingRows(&r.store));
}

test "Resolver: validateStartup retries a faulted archive and keeps the op handle" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var op_buf: [160]u8 = undefined;
    var arch_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const op_path = try envPath(&tmp, &op_buf, "op");
    const archive_path = try envPath(&tmp, &arch_buf, "archive");
    try provisionEnv(op_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    resetFlakyArchive(2);
    var r = Resolver(Lmdb, FlakyArchive){
        .store = Store(Lmdb).init(&auth),
        .op_path = op_path,
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    try r.validateStartup();
    try testing.expectEqual(@as(usize, 3), flaky_archive_attempts);
    try testing.expectEqual(@as(usize, 1), r.op_probe_opens.load(.monotonic));

    // The retained op handle serves the first login without another open. The
    // startup check closed the archive handle it took, so the claim settles a
    // fresh one and reads whatever core committed since startup.
    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .bound = 5 });
    try testing.expectEqual(@as(usize, 1), r.op_probe_opens.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), r.archive_probe_opens.load(.monotonic));

    r.deinit();
    try testing.expect(r.op_probe == null);
    try provisionEnv(op_path);
}

test "Resolver: a row another process writes after startup blocks the next claim" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var op_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const op_path = try envPath(&tmp, &op_buf, "op");
    try provisionEnv(op_path);

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    var r = Resolver(Lmdb, Lmdb){
        .store = Store(Lmdb).init(&auth),
        .op_path = op_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    // Startup takes the handle the whole process keeps using.
    try r.validateStartup();
    try testing.expectEqual(@as(usize, 1), r.op_probe_opens.load(.monotonic));

    const pipe_fds = try std.posix.pipe();
    const pid = try std.posix.fork();
    if (pid == 0) {
        std.posix.close(pipe_fds[0]);
        writeOpRowChild(op_path, pipe_fds[1]);
    }
    std.posix.close(pipe_fds[1]);
    defer _ = std.posix.waitpid(pid, 0);
    var ready: [1]u8 = undefined;
    if (try std.posix.read(pipe_fds[0], &ready) != 1 or ready[0] != 'k') {
        return error.TestUnexpectedResult;
    }
    std.posix.close(pipe_fds[0]);

    // The retained handle serves every probe from a new read transaction, so a
    // row core commits after startup blocks the next claim instead of being
    // written over. Retaining the handle is not retaining a snapshot.
    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .refused = .unclaimed_data });
    try testing.expectEqual(@as(usize, 1), r.op_probe_opens.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), try bindingRows(&r.store));
}

test "Resolver: validateStartup refuses a store it never reads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var arch_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const archive_path = try envPath(&tmp, &arch_buf, "archive");

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    resetFlakyArchive(99);
    var r = Resolver(Lmdb, FlakyArchive){
        .store = Store(Lmdb).init(&auth),
        .archive_path = archive_path,
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    try testing.expectError(error.RocksDbUnstable, r.validateStartup());
    try testing.expectEqual(@as(usize, 5), flaky_archive_attempts);
}

test "Resolver: a bound subject resolves without an archive open" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var auth_buf: [160]u8 = undefined;
    var arch_buf: [160]u8 = undefined;
    const auth_path = try envPath(&tmp, &auth_buf, "auth");
    const archive_path = try envPath(&tmp, &arch_buf, "archive");

    var auth = try Lmdb.open(auth_path, .{ .map_size = probe_map_size });
    defer auth.close();
    var r = Resolver(Lmdb, Lmdb){
        .store = Store(Lmdb).init(&auth),
        .user_domain = "morante.dev",
    };
    defer r.deinit();

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const first = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(first, Resolution{ .bound = 5 });

    // Now the archive exists and holds a row for the bound localpart. A repeat
    // login reads its binding and never opens the probe store, so a replayed
    // credential costs no archive I/O.
    try seedEnv(archive_path, MESSAGES_NS, "alice@morante.dev\x00m-1", "{}");
    r.archive_path = archive_path;
    const again = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "mallory", &lp, &len);
    try testing.expectEqual(again, Resolution{ .bound = 5 });
    try testing.expectEqualStrings("alice", lp[0..len]);
    try testing.expectEqual(@as(usize, 0), r.archive_probe_opens.load(.monotonic));
}

/// Records every write op's namespace; the daemon-facing API may only
/// ever write oidc_identities rows through the store.
const WriteSpy = struct {
    inner: backend_mod.MemoryBackend,
    writes: std.ArrayList([]const u8) = .empty,

    const Self = @This();

    pub fn open(path: []const u8, opts: backend_mod.OpenOptions) !Self {
        return .{ .inner = try backend_mod.MemoryBackend.open(path, opts) };
    }

    /// Tests using this double inject the live handle, so no claim path opens a
    /// path through it; the resolver still instantiates that code, which needs the
    /// entry point to exist.
    pub fn openStableReadOnly(path: []const u8, opts: backend_mod.OpenOptions) !Self {
        return open(path, opts);
    }
    pub fn close(self: *Self) void {
        self.writes.deinit(std.testing.allocator);
        self.inner.close();
    }
    pub fn get(self: *Self, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
        return self.inner.get(allocator, ns, key);
    }
    fn note(self: *Self, ns: []const u8) void {
        // Namespace args are comptime-registered constants; borrow them.
        self.writes.append(std.testing.allocator, ns) catch unreachable;
    }
    pub fn put(self: *Self, ns: []const u8, key: []const u8, value: []const u8) !void {
        self.note(ns);
        return self.inner.put(ns, key, value);
    }
    pub fn delete(self: *Self, ns: []const u8, key: []const u8) !void {
        self.note(ns);
        return self.inner.delete(ns, key);
    }
    pub const Iterator = backend_mod.MemoryBackend.Iterator;
    pub fn iterator(self: *Self, ns: []const u8, prefix: []const u8) !Iterator {
        return self.inner.iterator(ns, prefix);
    }
    pub const WriteBatch = struct {
        owner: *Self,
        inner: backend_mod.MemoryBackend.WriteBatch,
        pub fn put(self: *WriteBatch, ns: []const u8, key: []const u8, value: []const u8) !void {
            self.owner.note(ns);
            return self.inner.put(ns, key, value);
        }
        pub fn putIfAbsent(self: *WriteBatch, ns: []const u8, key: []const u8, value: []const u8) !void {
            self.owner.note(ns);
            return self.inner.putIfAbsent(ns, key, value);
        }
        pub fn get(self: *WriteBatch, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
            return self.inner.get(allocator, ns, key);
        }
        pub fn delete(self: *WriteBatch, ns: []const u8, key: []const u8) !void {
            self.owner.note(ns);
            return self.inner.delete(ns, key);
        }
        pub fn commit(self: *WriteBatch) !void {
            return self.inner.commit();
        }
        pub fn abort(self: *WriteBatch) void {
            return self.inner.abort();
        }
    };
    pub fn writeBatch(self: *Self) !WriteBatch {
        return .{ .owner = self, .inner = try self.inner.writeBatch() };
    }
};

test "write surface: every store write targets only oidc_identities" {
    var auth = try WriteSpy.open("", .{});
    defer auth.close();
    var op = try WriteSpy.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();

    var r = Resolver(WriteSpy, backend_mod.MemoryBackend){
        .store = Store(WriteSpy).init(&auth),
        .op_backend = &op,
        .archive_backend = &arch,
        .user_domain = "morante.dev",
    };

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    _ = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    _ = try r.store.bind(testing.allocator, "https://idp.example", "sub-2", "bob", .operator, 1, null);
    _ = try r.store.unbind(testing.allocator, "bob");

    for (auth.writes.items) |ns| {
        try testing.expectEqualStrings(NAMESPACE, ns);
    }
}

/// Backend stand-in whose scan of one namespace ends on a read fault instead of at
/// the end of the range, the shape a real backend reports through
/// Iterator.check(). Everything else forwards to MemoryBackend.
const ScanFaultBackend = struct {
    inner: backend_mod.MemoryBackend,
    fault_ns: []const u8 = "",

    const Self = @This();

    pub fn open(path: []const u8, opts: backend_mod.OpenOptions) !Self {
        return .{ .inner = try backend_mod.MemoryBackend.open(path, opts) };
    }

    pub fn openStableReadOnly(path: []const u8, opts: backend_mod.OpenOptions) !Self {
        return open(path, opts);
    }

    pub fn close(self: *Self) void {
        self.inner.close();
    }

    pub fn get(self: *Self, allocator: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
        return self.inner.get(allocator, ns, key);
    }

    pub fn put(self: *Self, ns: []const u8, key: []const u8, value: []const u8) !void {
        return self.inner.put(ns, key, value);
    }

    pub fn delete(self: *Self, ns: []const u8, key: []const u8) !void {
        return self.inner.delete(ns, key);
    }

    pub fn writeBatch(self: *Self) !backend_mod.MemoryBackend.WriteBatch {
        return self.inner.writeBatch();
    }

    pub const Iterator = struct {
        inner: backend_mod.MemoryBackend.Iterator,
        fault: bool,

        pub fn next(self: *Iterator) ?backend_mod.Entry {
            return self.inner.next();
        }

        pub fn check(self: *Iterator) !void {
            if (self.fault) return error.RocksDbReadFailed;
        }

        pub fn deinit(self: *Iterator) void {
            self.inner.deinit();
        }
    };

    pub fn iterator(self: *Self, ns: []const u8, prefix: []const u8) !Iterator {
        return .{
            .inner = try self.inner.iterator(ns, prefix),
            .fault = std.mem.eql(u8, ns, self.fault_ns),
        };
    }
};

/// Binding rows the store holds, counted through the reverse index. Generic over
/// the backend so the fault-injecting doubles can assert it too. The count is only
/// trustworthy when the scan says it reached the end of the range.
fn bindingCount(store: anytype) !usize {
    var it = try store.iterateBindings();
    defer it.deinit();
    var n: usize = 0;
    while (try it.next()) |_| n += 1;
    try it.check();
    return n;
}

test "BindingIterator: a faulted reverse-index scan is reported, not read as the end" {
    // Goal: xmppctl oidc-links lists bindings from iterateBindings, so the wrapper
    // must forward the inner cursor's fault instead of ending the listing short.
    // Method: bind one account, then make the bindings namespace scan report a read
    // fault after its rows.
    var auth = try ScanFaultBackend.open("", .{});
    defer auth.close();
    var store = Store(ScanFaultBackend).init(&auth);
    _ = try store.bind(testing.allocator, "https://idp.example", "sub-1", "alice", .operator, 1, null);
    try testing.expectEqual(@as(usize, 1), try bindingCount(&store));

    auth.fault_ns = NAMESPACE;
    try testing.expectError(error.RocksDbReadFailed, bindingCount(&store));
}

test "Resolver: an archive scan that ends on a read fault refuses the claim" {
    // Goal: "the archive holds no row for this localpart" and "the archive could
    // not be read to the end" are different answers, and only the first allows a
    // claim. Method: an archive whose messages scan yields nothing and then
    // reports a read fault (Iterator.check(), the shape a corrupt block gives)
    // must give .unavailable, where the same empty store without the fault binds.
    var auth = try ScanFaultBackend.open("", .{});
    defer auth.close();
    var op = try ScanFaultBackend.open("", .{});
    defer op.close();
    var arch = try ScanFaultBackend.open("", .{});
    defer arch.close();
    arch.fault_ns = MESSAGES_NS;

    var r = Resolver(ScanFaultBackend, ScanFaultBackend){
        .store = Store(ScanFaultBackend).init(&auth),
        .op_backend = &op,
        .archive_backend = &arch,
        .user_domain = "morante.dev",
    };

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution.unavailable);
    try testing.expectEqual(@as(usize, 0), try bindingCount(&r.store));
}

test "Resolver: a room-affiliation scan that ends on a read fault refuses the claim" {
    // Goal: the unbounded room_affiliations suffix scan is the one probe scan that
    // walks the whole table, so a fault part-way through it must not read as "no
    // affiliation". Method: the op backend faults only that namespace's scan.
    var auth = try ScanFaultBackend.open("", .{});
    defer auth.close();
    var op = try ScanFaultBackend.open("", .{});
    defer op.close();
    var arch = try backend_mod.MemoryBackend.open("", .{});
    defer arch.close();
    op.fault_ns = ROOM_AFFIL_NS;

    var r = Resolver(ScanFaultBackend, backend_mod.MemoryBackend){
        .store = Store(ScanFaultBackend).init(&auth),
        .op_backend = &op,
        .archive_backend = &arch,
        .user_domain = "morante.dev",
    };

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution.unavailable);
    try testing.expectEqual(@as(usize, 0), try bindingCount(&r.store));
}

test "Resolver: the same stores without a scan fault bind" {
    // Control for the two tests above: the fault, not the empty store, is what
    // refuses the claim.
    var auth = try ScanFaultBackend.open("", .{});
    defer auth.close();
    var op = try ScanFaultBackend.open("", .{});
    defer op.close();
    var arch = try ScanFaultBackend.open("", .{});
    defer arch.close();

    var r = Resolver(ScanFaultBackend, ScanFaultBackend){
        .store = Store(ScanFaultBackend).init(&auth),
        .op_backend = &op,
        .archive_backend = &arch,
        .user_domain = "morante.dev",
    };

    var lp: [max_localpart_len]u8 = undefined;
    var len: usize = 0;
    const out = try r.resolve(testing.allocator, "https://idp.example", "sub-1", "alice", &lp, &len);
    try testing.expectEqual(out, Resolution{ .bound = 5 });
    try testing.expectEqual(@as(usize, 1), try bindingCount(&r.store));
}
