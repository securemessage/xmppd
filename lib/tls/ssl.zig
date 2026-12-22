//! # SSL — OpenSSL C FFI for socket-level TLS
//!
//! Provides Zig-idiomatic wrappers around OpenSSL 3.x for server-side TLS.
//! Designed for non-blocking integration with kqueue — handshake, read, and
//! write operations return `want_read` / `want_write` when the socket isn't
//! ready, allowing the caller to re-arm the appropriate kqueue filter.
//!
//! ## Lifecycle
//!
//! 1. `SslContext.initServer(cert, key)` — once at startup, shared across connections
//! 2. `SslConn.init(ctx, fd)` — per accepted connection
//! 3. `SslConn.doHandshake()` — called repeatedly until `.complete`
//! 4. `SslConn.read()` / `SslConn.write()` — data transfer
//! 5. `SslConn.deinit()` — cleanup
//!
//! ## DANE Integration
//!
//! Verification runs inside the handshake. Build the state with `initDane()`,
//! arm it on the connection with `prepareDane()` before `doHandshake()`, and
//! read the outcome with `daneVerdict()` afterwards. The records, the
//! usability filter, digest agility and the verdict all come from the shared
//! `buenapp/dane-zig` module; this file only bridges it to `SSL_CTX`/`SSL`.
//!
//! Inbound S2S learns the peer domain only after TLS, so it cannot arm the
//! handshake. `verifyPeerDane()` verifies the presented chain afterwards on a
//! dedicated context from `initDaneVerifier()`.
//!
//! ## Build Requirements
//!
//! Link against base system OpenSSL:
//! ```zig
//! mod.linkSystemLibrary("ssl");
//! mod.linkSystemLibrary("crypto");
//! ```

const std = @import("std");
const builtin = @import("builtin");

const c = @cImport({
    @cInclude("openssl/ssl.h");
    @cInclude("openssl/err.h");
    @cInclude("openssl/x509.h");
    @cInclude("openssl/x509v3.h");
});

// The DANE backend keeps its own extern declarations and opaque types, so
// every crossing between the two type worlds happens in this file.
const dane = @import("dane");
const dane_openssl = @import("dane-openssl");
pub const x509_verify = @import("x509_verify.zig");

/// Result of a non-blocking TLS handshake attempt.
pub const HandshakeResult = enum {
    /// Handshake completed successfully.
    complete,
    /// Handshake needs to read from the socket. Register EVFILT_READ and retry.
    want_read,
    /// Handshake needs to write to the socket. Register EVFILT_WRITE and retry.
    want_write,
};

/// Result of a non-blocking TLS read or write operation.
pub const IoResult = union(enum) {
    /// Operation completed, `n` bytes transferred.
    ok: usize,
    /// Socket not ready for reading. Register EVFILT_READ and retry.
    want_read,
    /// Socket not ready for writing. Register EVFILT_WRITE and retry.
    want_write,
};

pub const SslError = error{
    /// SSL_CTX or SSL initialization failed.
    SslInitFailed,
    /// Failed to load certificate file.
    CertLoadFailed,
    /// Failed to load private key file.
    KeyLoadFailed,
    /// Private key does not match the certificate.
    KeyMismatch,
    /// TLS handshake failed (peer sent alert, protocol error, etc.).
    HandshakeFailed,
    /// TLS read failed (connection reset, protocol error).
    ReadFailed,
    /// TLS write failed (connection reset, protocol error).
    WriteFailed,
    /// The peer closed the TLS connection cleanly (SSL_ERROR_ZERO_RETURN).
    ConnectionClosed,
    /// Out of memory.
    OutOfMemory,
};

// ============================================================================
// SslContext — shared across all connections
// ============================================================================

/// Custom OpenSSL verify callback that always accepts the peer certificate.
/// DANE verification is performed separately after the handshake completes.
/// This allows us to request a peer cert without OpenSSL rejecting it for
/// PKIX reasons (self-signed, unknown CA, etc).
fn alwaysAcceptVerify(_: c_int, _: ?*c.X509_STORE_CTX) callconv(.c) c_int {
    return 1; // Always OK
}

/// Where one trust store lives: a PEM bundle and a list of directories in
/// the hashed format of openssl-rehash(1), separated by the path delimiter.
const TrustLocation = struct {
    file: [*:0]const u8,
    dirs: [*:0]const u8,
};

/// The certctl(8) store of the FreeBSD base system. OpenSSL from ports
/// looks under /usr/local/openssl, which holds no CA certificate by
/// default.
const freebsd_trust_location: TrustLocation = .{
    .file = "/etc/ssl/cert.pem",
    .dirs = "/etc/ssl/certs",
};

/// The variable's value, or null when it is unset or the process runs
/// with elevated privileges, where OpenSSL ignores its environment too.
fn trustEnv(name: [*:0]const u8) ?[*:0]const u8 {
    if (c.OPENSSL_issetugid() != 0) return null;
    return std.c.getenv(name);
}

/// One `<hash>.<n>` entry name in canonical form, parsed. The hash is the
/// certificate subject hash the lazy lookup would probe with, lowercase hex
/// exactly as openssl-rehash(1) writes it; the suffix is the decimal chain
/// index. Uppercase hex digits and leading-zero suffixes are unreachable by
/// the lookup's `%08lx.%d` construction, so they are not accepted here.
const HashedEntryName = struct {
    hash: u32,
    suffix: u32,
};

fn parseHashedEntryName(name: []const u8) ?HashedEntryName {
    if (name.len < 10 or name[8] != '.') return null;
    var hash: u32 = 0;
    for (name[0..8]) |digit| {
        const value: u32 = switch (digit) {
            '0'...'9' => digit - '0',
            'a'...'f' => digit - 'a' + 10,
            else => return null,
        };
        hash = hash * 16 + value;
    }
    const digits = name[9..];
    if (digits.len > 1 and digits[0] == '0') return null;
    for (digits) |digit| {
        if (!std.ascii.isDigit(digit)) return null;
    }
    const suffix = std.fmt.parseInt(u32, digits, 10) catch return null;
    return .{ .hash = hash, .suffix = suffix };
}

extern "c" fn mkdtemp(template: [*:0]u8) ?[*:0]u8;

/// The chain-walk semantics of the linked OpenSSL's `by_dir` lookup.
/// Upstream OpenSSL 3.5.8 changed the walk of `<hash>.<n>` entries:
/// before it, an entry that is a broken symlink or yields no parseable
/// certificate ends the chain exactly like a missing name; since it,
/// only a missing name ends the chain and unusable entries are skipped
/// (upstream `crypto/x509/by_dir.c`, the only behavioural change in the
/// 3.5.7 to 3.5.8 diff). Which semantics a build links is not a function
/// of the OpenSSL version number, since downstreams backport, so it is
/// probed behaviourally once per process, never inferred. Both variants
/// are supported: the walk applies whichever the probe finds, and when
/// the probe cannot run the trust load fails closed instead of guessing.
const CapathChainSemantics = enum {
    /// Upstream OpenSSL before 3.5.8: a missing name, a broken symlink
    /// or an entry with no usable certificate load all end the chain.
    legacy,
    /// Upstream OpenSSL 3.5.8 and later: only a missing name ends the
    /// chain; broken symlinks and unusable entries are skipped.
    modern,
};

// 0 = unprobed, 1 = legacy, 2 = modern. A racing second probe is benign:
// it is read-only outside its own temporary directory and both racers
// publish the same value.
var probed_chain_semantics = std.atomic.Value(u8).init(0);

fn capathChainSemantics() error{CapathProbeFailed}!CapathChainSemantics {
    const cached = probed_chain_semantics.load(.acquire);
    if (cached != 0) return if (cached == 2) .modern else .legacy;
    const probed = try probeCapathChainSemantics();
    probed_chain_semantics.store(if (probed == .modern) 2 else 1, .release);
    return probed;
}

/// Determine the chain-walk semantics of the linked OpenSSL by feeding
/// its own lazy lookup a discriminating fixture: in a fresh temporary
/// directory a garbage `<hash>.0` sits in front of the probe CA at
/// `<hash>.1`. The continuation walk skips the garbage and finds the
/// issuer; the terminating walk ends at `.0` and reports not-found. The
/// certificate is generated in memory (no fixed point in the filesystem
/// matters), runs once per process and costs one EC key generation.
fn probeCapathChainSemantics() error{CapathProbeFailed}!CapathChainSemantics {
    const x = try genCapathProbeCert();
    defer c.X509_free(x);

    var template = "/tmp/xmppd-capath-probe.XXXXXX".*;
    const dir_z = mkdtemp(&template) orelse return error.CapathProbeFailed;
    // Debris in the system temporary directory on a removal failure is
    // not actionable; the directory is two small files at most.
    defer std.fs.deleteTreeAbsolute(std.mem.span(dir_z)) catch {};
    const dir_path = std.mem.span(dir_z);

    const hash: u32 = @truncate(c.X509_subject_name_hash(x));
    try writeCapathProbeFixture(dir_path, hash, x);
    const found = try capathProbeLookupFindsIssuer(x, dir_z);
    return if (found) .modern else .legacy;
}

/// The probe certificate: self-signed, freshly generated each time, so
/// the probe never depends on a fixed point in the filesystem. One EC
/// key generation per process.
fn genCapathProbeCert() error{CapathProbeFailed}!*c.X509 {
    const key = c.EVP_PKEY_Q_keygen(null, null, "EC", "P-256") orelse
        return error.CapathProbeFailed;
    defer c.EVP_PKEY_free(key);
    const x = c.X509_new() orelse return error.CapathProbeFailed;
    errdefer c.X509_free(x);
    if (c.X509_set_version(x, 2) != 1) return error.CapathProbeFailed;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(x), 1) != 1)
        return error.CapathProbeFailed;
    if (c.X509_gmtime_adj(c.X509_getm_notBefore(x), -3600) == null)
        return error.CapathProbeFailed;
    if (c.X509_gmtime_adj(c.X509_getm_notAfter(x), 86400) == null)
        return error.CapathProbeFailed;
    const name = c.X509_get_subject_name(x) orelse return error.CapathProbeFailed;
    const cn = c.X509_NAME_add_entry_by_txt(
        name,
        "CN",
        c.MBSTRING_ASC,
        "xmppd-capath-probe",
        -1,
        -1,
        0,
    );
    if (cn != 1) return error.CapathProbeFailed;
    if (c.X509_set_issuer_name(x, name) != 1) return error.CapathProbeFailed;
    if (c.X509_set_pubkey(x, key) != 1) return error.CapathProbeFailed;
    if (c.X509_sign(x, key, c.EVP_sha256()) == 0) return error.CapathProbeFailed;
    return x;
}

/// Write the discriminating fixture: a garbage `<hash>.0` in front of
/// the probe certificate at `<hash>.1`. The continuation walk skips the
/// garbage and reads `.1`; the terminating walk ends at `.0`.
fn writeCapathProbeFixture(
    dir_path: []const u8,
    hash: u32,
    x: *c.X509,
) error{CapathProbeFailed}!void {
    var buf: [256]u8 = undefined;
    const entry0 = std.fmt.bufPrintZ(&buf, "{s}/{x:0>8}.0", .{ dir_path, hash }) catch
        return error.CapathProbeFailed;
    std.fs.cwd().writeFile(.{ .sub_path = entry0, .data = "not a certificate\n" }) catch
        return error.CapathProbeFailed;
    const entry1 = std.fmt.bufPrintZ(&buf, "{s}/{x:0>8}.1", .{ dir_path, hash }) catch
        return error.CapathProbeFailed;
    const bio = c.BIO_new_file(entry1.ptr, "w") orelse return error.CapathProbeFailed;
    defer _ = c.BIO_free(bio);
    if (c.PEM_write_bio_X509(bio, x) != 1) return error.CapathProbeFailed;
}

/// True when the linked library's own lazy lookup, fed only the probe
/// directory, finds the issuer of the self-signed probe certificate
/// behind the garbage chain start.
fn capathProbeLookupFindsIssuer(
    x: *c.X509,
    dir_z: [*:0]u8,
) error{CapathProbeFailed}!bool {
    const store = c.X509_STORE_new() orelse return error.CapathProbeFailed;
    defer c.X509_STORE_free(store);
    if (c.X509_STORE_load_locations_ex(store, null, dir_z, null, null) != 1)
        return error.CapathProbeFailed;
    const vctx = c.X509_STORE_CTX_new() orelse return error.CapathProbeFailed;
    defer c.X509_STORE_CTX_free(vctx);
    if (c.X509_STORE_CTX_init(vctx, store, x, null) != 1)
        return error.CapathProbeFailed;
    var issuer: ?*c.X509 = null;
    const found = c.X509_STORE_CTX_get1_issuer(&issuer, vctx, x);
    if (issuer) |iss| c.X509_free(iss);
    // The fixture lookups leave PEM parse errors of the garbage entry on
    // the queue; they must not leak into the handshake error reporting.
    c.ERR_clear_error();
    if (found == 1) return true;
    if (found == 0) return false;
    return error.CapathProbeFailed;
}

/// One canonical hashed-directory entry collected for grouping: the hash
/// bucket it belongs to, its chain suffix and a private copy of the name
/// (the directory iterator reuses its name memory).
const HashedEntry = struct {
    hash: u32,
    suffix: u32,
    name: []const u8,
};

fn hashedEntryAscending(_: void, a: HashedEntry, b: HashedEntry) bool {
    if (a.hash != b.hash) return a.hash < b.hash;
    return a.suffix < b.suffix;
}

// PEM_R_NO_START_LINE of openssl/pemerr.h. Reason codes are stable
// public API: error reporting keys off them.
const pem_r_no_start_line: c_ulong = 108;

/// ERR_GET_REASON of OpenSSL 3.x: library reason codes sit in the low 23
/// bits; system errors (top bit set) use the low 31 bits instead.
fn errReason(code: c_ulong) c_ulong {
    if (code & 0x8000_0000 != 0) return code & 0x7FFF_FFFF;
    return code & 0x7F_FFFF;
}

/// Scan one hashed-directory entry the way X509_load_cert_file_ex does:
/// read every certificate with the AUX reader, so trust and reject
/// metadata survives on the objects, and append the ones whose subject
/// hash matches the entry to `yields` in file order. The caller owns the
/// yielded references. Returns the load verdict the lazy chain walk
/// applies: false when the file cannot be opened, holds no certificate
/// at all or the scan ends on a fatal PEM error, because
/// X509_load_cert_file_ex fails the whole load then, even though the
/// certificates read before the error stay in the lookup cache, exactly
/// as they stay in `yields` here.
fn scanVerifyDirEntry(
    alloc: std.mem.Allocator,
    dir_path: []const u8,
    name: []const u8,
    want_hash: u32,
    yields: *std.ArrayList(*c.X509),
) error{OutOfMemory}!bool {
    var buf: [1024]u8 = undefined;
    const len = dir_path.len + 1 + name.len;
    if (len >= buf.len) return false;
    @memcpy(buf[0..dir_path.len], dir_path);
    buf[dir_path.len] = '/';
    @memcpy(buf[dir_path.len + 1 ..][0..name.len], name);
    buf[len] = 0;

    const bio = c.BIO_new_file(buf[0..len :0], "r") orelse return false;
    defer _ = c.BIO_free(bio);

    var certs: u32 = 0;
    // PEM_read_bio_X509_AUX reads both plain and TRUSTED PEM blocks;
    // PEM_read_bio_X509 would skip TRUSTED blocks whole.
    while (c.PEM_read_bio_X509_AUX(bio, null, null, null)) |cert| {
        certs += 1;
        if (c.X509_subject_name_hash(cert) == want_hash) {
            yields.append(alloc, cert) catch |err| {
                c.X509_free(cert);
                return err;
            };
        } else {
            c.X509_free(cert);
        }
    }
    if (certs == 0) return false;
    return errReason(c.ERR_peek_last_error()) == pem_r_no_start_line;
}

/// Read one trust directory's canonical entries as a sorted slice: grouped
/// by hash with ascending numeric suffixes, because the lazy lookup probes
/// suffixes numerically from zero upward, never in directory enumeration
/// order. Null when the directory cannot be opened at all, an expected
/// outcome for the default locations; an iteration failure partway through
/// surfaces in the log and ends the enumeration there. Memory belongs to
/// the caller's allocator.
fn readHashedEntries(path: []const u8, alloc: std.mem.Allocator) error{OutOfMemory}!?[]HashedEntry {
    var dir = std.fs.cwd().openDir(path, .{ .iterate = true }) catch return null;
    defer dir.close();

    var entries: std.ArrayList(HashedEntry) = .empty;
    var iter = dir.iterate();
    while (true) {
        const entry = iter.next() catch |err| {
            const log = std.log.scoped(.ssl);
            log.warn(
                "trust directory {s}: iteration failed ({}); anchors may be missing",
                .{ path, err },
            );
            break;
        } orelse break;
        const parsed = parseHashedEntryName(entry.name) orelse continue;
        try entries.append(alloc, .{
            .hash = parsed.hash,
            .suffix = parsed.suffix,
            .name = try alloc.dupe(u8, entry.name),
        });
    }
    std.mem.sort(HashedEntry, entries.items, {}, hashedEntryAscending);
    return entries.items;
}

/// One TLSA record as the caller sees it: the fields of the DNSSEC RR that
/// participate in verification (RFC 6698 section 2.1).
pub const DaneRecord = struct {
    usage: u8,
    selector: u8,
    matching_type: u8,
    data: []const u8,
};

/// DANE policy for a single handshake. XMPP disables the DANE-EE name check
/// (RFC 7671 section 5.1) and supplies the service domain plus the SRV target
/// as reference identifiers (RFC 7673 section 4).
pub const DanePolicy = struct {
    /// First entry is the SNI value and the base domain for OpenSSL.
    names: []const []const u8,
};

/// A prepared DANE handshake: the record set plus the identifier copies the
/// handshake needs. Owns one allocation, released by `deinit`.
pub const DaneState = struct {
    arena: std.heap.ArenaAllocator,
    set: dane.RecordSet,
    names: []const []const u8,
    policy: dane.Policy,

    pub fn deinit(self: *DaneState) void {
        self.arena.deinit();
    }

    /// Reference identifiers in the form the backend wants them.
    fn refs(self: *const DaneState) dane.ReferenceIds {
        return .{ .names = self.names };
    }

    /// Whether the usable records demand DANE or, with none surviving
    /// filtering, PKIX against the reference identifiers (module plan
    /// section 7). An empty set never means "skip verification".
    pub fn mode(self: *const DaneState) dane.Mode {
        return dane.set.mode(&self.set);
    }
};

/// Verification mode an RRset implies: `.pkix` when no record survives
/// filtering, so a caller can fall back to the system store instead of
/// treating an unusable-only RRset as a match or as a hard failure.
pub const DaneMode = dane.Mode;

/// Upper bound on records and identifiers per handshake, matching the
/// module's own limits so an oversized RRset is rejected, never truncated.
pub const dane_max_records = dane.max_records;

/// Build the DANE state for a handshake from raw TLSA records.
///
/// `records` may contain unusable entries: the module filters them and
/// applies digest agility. An RRset whose usable survivors exceed the
/// module's cap is `error.TooManyRecords`, never truncated. The caller
/// decides what an empty surviving set means; it reads `.pkix` from `mode`.
pub fn initDane(alloc: std.mem.Allocator, policy: DanePolicy, records: []const DaneRecord) DaneError!DaneState {
    if (policy.names.len == 0) return error.NoReferenceIds;
    if (policy.names.len > dane.max_names) return error.TooManyReferenceIds;

    var arena = std.heap.ArenaAllocator.init(alloc);
    errdefer arena.deinit();
    const a = arena.allocator();

    const names = a.alloc([]const u8, policy.names.len) catch return error.OutOfMemory;
    for (policy.names, 0..) |n, i| names[i] = a.dupe(u8, n) catch return error.OutOfMemory;

    const recs = a.alloc(dane.Record, records.len) catch return error.OutOfMemory;
    for (records, 0..) |r, i| {
        recs[i] = .{
            .usage = @enumFromInt(r.usage),
            .selector = @enumFromInt(r.selector),
            .matching_type = @enumFromInt(r.matching_type),
            .data = a.dupe(u8, r.data) catch return error.OutOfMemory,
        };
    }
    const set = dane.RecordSet.init(recs) catch return error.TooManyRecords;

    return .{
        .arena = arena,
        .set = set,
        .names = names,
        .policy = .{ .dane_ee_name_check = false },
    };
}

pub const DaneError = error{
    OutOfMemory,
    TooManyRecords,
    NoReferenceIds,
    TooManyReferenceIds,
};

/// Outcome of `SslConn.daneVerdict`: verified, or failed with a named
/// failure. Re-exported so callers need not import the module directly.
pub const DaneVerdict = dane.Verdict;
pub const Outcome = dane.Outcome;
pub const Failure = dane.Failure;
pub const Usage = dane.Usage;
pub const DanePrepared = dane_openssl.Prepared;

/// Classification of OpenSSL's terminal certificate verification result.
/// The exhaustive table and its rationale live in `x509_verify.zig` so the
/// pooled and direct handshake paths share one decision.
pub const CertificateVerification = x509_verify.Class;

/// OpenSSL verify-result constants exported for fault-injection tests.
pub const x509_v_err_unspecified = c.X509_V_ERR_UNSPECIFIED;
pub const x509_v_err_unable_to_get_crl = c.X509_V_ERR_UNABLE_TO_GET_CRL;
pub const x509_v_err_cert_has_expired = c.X509_V_ERR_CERT_HAS_EXPIRED;
pub const x509_v_err_out_of_mem = c.X509_V_ERR_OUT_OF_MEM;
pub const x509_v_err_unable_to_get_issuer_cert_locally = c.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
pub const x509_v_err_cert_revoked = c.X509_V_ERR_CERT_REVOKED;
pub const x509_v_err_hostname_mismatch = c.X509_V_ERR_HOSTNAME_MISMATCH;
pub const x509_v_err_dane_no_match = c.X509_V_ERR_DANE_NO_MATCH;
pub const x509_v_err_invalid_call = c.X509_V_ERR_INVALID_CALL;
pub const x509_v_err_store_lookup = c.X509_V_ERR_STORE_LOOKUP;
pub const x509_v_err_ocsp_verify_failed = c.X509_V_ERR_OCSP_VERIFY_FAILED;

/// An OpenSSL `SSL_CTX` wrapper. Create once at server startup, share across
/// all connections. Thread-safe after initialization (OpenSSL 3.x guarantee).
pub const SslContext = struct {
    ctx: *c.SSL_CTX,

    /// Initialize a server-side TLS context with certificate and private key.
    ///
    /// - `cert_path` — path to PEM-encoded certificate file (may include chain)
    /// - `key_path` — path to PEM-encoded private key file
    ///
    /// Uses `TLS_server_method()` which negotiates the highest TLS version
    /// supported by both sides (TLS 1.2 or 1.3).
    pub fn initServer(cert_path: [*:0]const u8, key_path: [*:0]const u8) SslError!SslContext {
        const method = c.TLS_server_method() orelse return SslError.SslInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return SslError.SslInitFailed;
        errdefer c.SSL_CTX_free(ctx);

        // Load certificate
        if (c.SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1) {
            return SslError.CertLoadFailed;
        }

        // Load private key
        if (c.SSL_CTX_use_PrivateKey_file(ctx, key_path, c.SSL_FILETYPE_PEM) != 1) {
            return SslError.KeyLoadFailed;
        }

        // Verify key matches cert
        if (c.SSL_CTX_check_private_key(ctx) != 1) {
            return SslError.KeyMismatch;
        }

        // Request (but don't require) a client certificate for DANE verification.
        // SSL_VERIFY_PEER without SSL_VERIFY_FAIL_IF_NO_PEER_CERT means:
        // - Ask the client for a cert (CertificateRequest message)
        // - If they provide one, we can inspect it (for DANE)
        // - If they don't provide one, the handshake still succeeds (dialback fallback)
        // Custom callback always returns OK — we do DANE ourselves after handshake.
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, &alwaysAcceptVerify);

        // Set session ID context — required when SSL_VERIFY_PEER is active,
        // otherwise OpenSSL rejects the second concurrent handshake with
        // SSL_R_SESSION_ID_CONTEXT_UNINITIALIZED (error 0x0A000115).
        const sid_ctx = "xmppd";
        _ = c.SSL_CTX_set_session_id_context(ctx, sid_ctx, sid_ctx.len);

        // Enable FreeBSD KTLS — offloads symmetric crypto to kernel.
        // Silently ignored if kernel or OpenSSL lacks KTLS support.
        // SSL_OP_ENABLE_KTLS = SSL_OP_BIT(3) = 1 << 3 = 0x8
        _ = c.SSL_CTX_set_options(ctx, 0x8);

        return SslContext{ .ctx = ctx };
    }

    /// Initialize a client-side TLS context for outbound connections.
    ///
    /// Loads our certificate for presentation to the remote server (needed for
    /// SASL EXTERNAL authentication with DANE). PKIX verification of the remote
    /// peer is disabled because we use DANE verification ourselves.
    pub fn initClient() SslError!SslContext {
        return initClientWithCert(null, null);
    }

    /// Initialize a client-side TLS context with standard PKIX verification:
    /// chain validation and per-connection hostname checking
    /// (SslConn.setHostname). This is the fallback path when no DANE TLSA
    /// records exist for the target. The caller loads the trust store
    /// explicitly with `loadSystemTrust`: SSL_CTX_set_default_verify_paths
    /// reports success even when nothing loaded, so it is not used here.
    pub fn initClientVerified() SslError!SslContext {
        const method = c.TLS_client_method() orelse return SslError.SslInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return SslError.SslInitFailed;
        errdefer c.SSL_CTX_free(ctx);

        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
        return .{ .ctx = ctx };
    }

    /// Initialize a client-side TLS context that verifies through DANE.
    ///
    /// SSL_VERIFY_PEER makes the handshake fail unless a TLSA record matches.
    /// No verify callback is installed: nothing may override the result.
    /// Kernel TLS is armed as in `initClient`; callers disable it when the
    /// peer may also offload.
    ///
    /// TLSA usages 0 and 1 (PKIX-TA/PKIX-EE) additionally require the PKIX
    /// trust store: call `loadSystemTrust` once after creation. Usages 2 and
    /// 3 never take an anchor from the store (OpenSSL matches them against
    /// TLSA records only), so they verify with or without it.
    pub fn initClientDane() SslError!SslContext {
        return initClientDaneWithCert(null, null);
    }

    /// Initialize a client-side TLS context that verifies through DANE and
    /// presents our certificate (SASL EXTERNAL needs it).
    ///
    /// `SSL_VERIFY_PEER` makes the handshake fail unless a TLSA record
    /// matches. No verify callback is installed: nothing may override the
    /// result. Kernel TLS is armed as in `initClient`; callers disable it when
    /// the peer may also offload. TLSA usages 0 and 1 need the PKIX trust
    /// store; see `initClientDane`.
    pub fn initClientDaneWithCert(cert_path: ?[*:0]const u8, key_path: ?[*:0]const u8) SslError!SslContext {
        const method = c.TLS_client_method() orelse return SslError.SslInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return SslError.SslInitFailed;
        errdefer c.SSL_CTX_free(ctx);

        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
        dane_openssl.enableContext(@ptrCast(ctx)) catch return SslError.SslInitFailed;

        if (cert_path) |cp| {
            if (c.SSL_CTX_use_certificate_chain_file(ctx, cp) != 1) {
                return SslError.CertLoadFailed;
            }
        }
        if (key_path) |kp| {
            if (c.SSL_CTX_use_PrivateKey_file(ctx, kp, c.SSL_FILETYPE_PEM) != 1) {
                return SslError.KeyLoadFailed;
            }
            if (c.SSL_CTX_check_private_key(ctx) != 1) {
                return SslError.KeyMismatch;
            }
        }

        _ = c.SSL_CTX_set_options(ctx, 0x8);
        return .{ .ctx = ctx };
    }

    /// Initialize a context used only to verify a peer chain after the
    /// handshake (`SslConn.verifyPeerDane`). It carries the DANE settings and
    /// is never used for a connection. Its cert store is the PKIX trust
    /// store for TLSA usages 0 and 1: call `loadSystemTrust` once after
    /// creation. Usages 2 and 3 verify with or without it.
    pub fn initDaneVerifier() SslError!SslContext {
        const method = c.TLS_client_method() orelse return SslError.SslInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return SslError.SslInitFailed;
        errdefer c.SSL_CTX_free(ctx);

        dane_openssl.enableContext(@ptrCast(ctx)) catch return SslError.SslInitFailed;
        return .{ .ctx = ctx };
    }

    /// Initialize a client-side TLS context with a certificate for mutual TLS.
    ///
    /// The cert/key are presented to the remote server so it can authenticate us
    /// (required for XMPP S2S SASL EXTERNAL after DANE verification).
    pub fn initClientWithCert(cert_path: ?[*:0]const u8, key_path: ?[*:0]const u8) SslError!SslContext {
        const method = c.TLS_client_method() orelse return SslError.SslInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return SslError.SslInitFailed;
        errdefer c.SSL_CTX_free(ctx);

        // Disable OpenSSL's built-in certificate verification — we do DANE ourselves
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);

        // Load our certificate for presentation to remote peer
        if (cert_path) |cp| {
            if (c.SSL_CTX_use_certificate_chain_file(ctx, cp) != 1) {
                return SslError.CertLoadFailed;
            }
        }
        if (key_path) |kp| {
            if (c.SSL_CTX_use_PrivateKey_file(ctx, kp, c.SSL_FILETYPE_PEM) != 1) {
                return SslError.KeyLoadFailed;
            }
            if (c.SSL_CTX_check_private_key(ctx) != 1) {
                return SslError.KeyMismatch;
            }
        }

        // Enable FreeBSD KTLS — offloads symmetric crypto to kernel.
        // Silently ignored if kernel or OpenSSL lacks KTLS support.
        // SSL_OP_ENABLE_KTLS = SSL_OP_BIT(3) = 1 << 3 = 0x8
        _ = c.SSL_CTX_set_options(ctx, 0x8);

        return SslContext{ .ctx = ctx };
    }

    /// Load the system PKIX trust store into this context, once, at setup.
    /// Needed to verify TLSA usages 0 and 1 and for the PKIX fallback when
    /// a peer publishes no usable records; usages 2 and 3 never consult it.
    /// The store locations are the linked OpenSSL's defaults or those named
    /// by SSL_CERT_FILE/SSL_CERT_DIR, falling back to the FreeBSD base
    /// system store in /etc/ssl. Returns error.NoTrustAnchors when no
    /// location holds a CA certificate, in which case nothing was loaded.
    ///
    /// Every anchor lands in memory here, including the hashed-directory
    /// anchors. A directory registered through SSL_CTX_load_verify_dir is a
    /// lazy lookup OpenSSL consults during verification, negative results
    /// are never cached, and no public API removes a registered lookup, so
    /// preloading can never suppress it: a chain missing its issuer would
    /// cost filesystem I/O on whatever thread verifies, and inbound chains
    /// verify on the s2s event loop. The walk therefore happens once at
    /// setup and the lazy lookup is never registered.
    pub fn loadSystemTrust(
        self: *SslContext,
    ) error{ NoTrustAnchors, OutOfMemory, CapathProbeFailed }!void {
        const file_env = trustEnv(c.X509_get_default_cert_file_env());
        const dirs_env = trustEnv(c.X509_get_default_cert_dir_env());
        if (try self.loadTrustLocation(.{
            .file = file_env orelse c.X509_get_default_cert_file(),
            .dirs = dirs_env orelse c.X509_get_default_cert_dir(),
        })) return;

        const configured = file_env != null or dirs_env != null;
        if (builtin.os.tag == .freebsd and !configured) {
            if (try self.loadTrustLocation(freebsd_trust_location)) return;
        }
        return error.NoTrustAnchors;
    }

    /// Add one store location to the context, true when it supplied at
    /// least one anchor. A missing file or directory is an expected
    /// outcome, so the failures stay off the error queue. Bookkeeping
    /// allocation failures and a failed chain-semantics probe propagate:
    /// loading on from either would build a trust store whose contents
    /// depend on the failure rather than the configuration.
    fn loadTrustLocation(
        self: *SslContext,
        location: TrustLocation,
    ) error{ OutOfMemory, CapathProbeFailed }!bool {
        _ = c.ERR_set_mark();
        defer _ = c.ERR_pop_to_mark();

        const file_loaded = c.SSL_CTX_load_verify_file(self.ctx, location.file) == 1;
        const dirs_loaded = try self.loadVerifyDirs(std.mem.span(location.dirs));
        return file_loaded or dirs_loaded;
    }

    /// Eagerly load every reachable certificate of the hashed directories
    /// in the openssl-rehash(1) layout, so verification never consults the
    /// filesystem. Reachable is what the lazy CApath lookup could find on
    /// a cold lookup, under the chain-walk semantics of the linked OpenSSL
    /// itself, probed behaviourally once per process rather than inferred
    /// from a version number: upstream OpenSSL 3.5.8 changed whether a
    /// broken symlink or an unusable entry ends the `<hash>.<n>` chain,
    /// and downstreams backport. The lookup constructs `%08lx.%d` names,
    /// so only lowercase canonical names exist for it; the chain starts
    /// at `<hash>.0` and walks ascending numeric suffixes, so entries
    /// insert in that order regardless of directory enumeration order and
    /// the earliest suffix's copy supplies the effective trust policy of
    /// a duplicated certificate; and a certificate inside an entry is
    /// found only when the entry sits under its own subject hash. Entries
    /// and certificates failing any of these rules are skipped.
    ///
    /// The cold-lookup qualification is deliberate: the lazy lookup reads
    /// whole entries into the store cache, so once a shared store has
    /// verified a leaf of the hash-matching certificate, a foreign
    /// certificate sharing its entry is cached as well and chains can
    /// then build through it, while this walk never imports it here.
    /// That asymmetry is kept as a fail-closed exclusion: a certificate
    /// the lookup was never asked about stays out of the trust store
    /// rather than widening what the store accepts.
    fn loadVerifyDirs(
        self: *SslContext,
        dirs: []const u8,
    ) error{ OutOfMemory, CapathProbeFailed }!bool {
        // Directories are consulted in list order and a hash is owned by
        // the first directory whose chain yields a certificate for it:
        // later directories contribute nothing for that hash, even if the
        // owning certificates fail the verification at hand. A directory
        // that yields nothing for the hash (no chain start, unparseable,
        // foreign subjects only) does not own it, so the next directory
        // is consulted; probed on OpenSSL 3.5.9.
        var claimed = std.AutoHashMap(u32, void).init(std.heap.c_allocator);
        defer claimed.deinit();

        var loaded = false;
        var semantics: ?CapathChainSemantics = null;
        var paths = std.mem.tokenizeScalar(u8, dirs, std.fs.path.delimiter);
        while (paths.next()) |path| {
            if (semantics == null) semantics = try capathChainSemantics();
            if (try self.loadVerifyDir(path, &claimed, semantics.?)) loaded = true;
        }
        return loaded;
    }

    fn loadVerifyDir(
        self: *SslContext,
        path: []const u8,
        claimed: *std.AutoHashMap(u32, void),
        semantics: CapathChainSemantics,
    ) error{OutOfMemory}!bool {
        var arena = std.heap.ArenaAllocator.init(std.heap.c_allocator);
        defer arena.deinit();
        const alloc = arena.allocator();

        const entries = try readHashedEntries(path, alloc) orelse return false;
        var loaded = false;
        var index: usize = 0;
        while (index < entries.len) {
            const hash = entries[index].hash;
            var end = index + 1;
            while (end < entries.len and entries[end].hash == hash) end += 1;
            if (!claimed.contains(hash)) {
                const group = entries[index..end];
                if (try self.loadHashChain(path, group, semantics, claimed, alloc))
                    loaded = true;
            }
            index = end;
        }
        return loaded;
    }

    /// Walk one hash's chain in one directory in ascending suffix order,
    /// committing the certificates the lazy lookup would find. The chain
    /// starts at suffix zero and a gap ends it in either semantics; what
    /// else ends it depends on the probed semantics of the linked
    /// OpenSSL. Insertion happens in walk order, so where a certificate
    /// appears at several suffixes the earliest one supplies the
    /// effective trust policy, exactly as the lazy lookup's insertion
    /// order does. Ownership of the hash is reserved before the first
    /// anchor commits: a bookkeeping allocation failure then propagates
    /// and aborts the whole load instead of leaving the hash unclaimed
    /// for lower-priority directories.
    fn loadHashChain(
        self: *SslContext,
        dir_path: []const u8,
        entries: []const HashedEntry,
        semantics: CapathChainSemantics,
        claimed: *std.AutoHashMap(u32, void),
        alloc: std.mem.Allocator,
    ) error{OutOfMemory}!bool {
        var yields: std.ArrayList(*c.X509) = .empty;
        defer {
            for (yields.items) |cert| c.X509_free(cert);
            yields.deinit(alloc);
        }

        var expected: u32 = 0;
        var chain_open = true;
        for (entries) |entry| {
            if (!chain_open or entry.suffix != expected) break;
            expected += 1;
            const load_succeeds = try scanVerifyDirEntry(
                alloc,
                dir_path,
                entry.name,
                entries[0].hash,
                &yields,
            );
            if (semantics == .legacy and !load_succeeds) chain_open = false;
        }

        if (yields.items.len == 0) return false;
        try claimed.put(entries[0].hash, {});
        var loaded = false;
        const store = c.SSL_CTX_get_cert_store(self.ctx);
        for (yields.items) |cert| {
            // Duplicates report success without error on OpenSSL 3.x, so
            // overlapping anchors cost nothing (probed on 3.5.9).
            if (c.X509_STORE_add_cert(store, cert) == 1) loaded = true;
        }
        return loaded;
    }

    /// Add every CA certificate of one PEM bundle file to this context's
    /// store, on top of anything already loaded. Usages 2 and 3 never take
    /// an anchor from the store, so this can only widen what usages 0 and 1
    /// and the PKIX fallback accept.
    pub fn loadVerifyFile(self: *SslContext, path: []const u8) error{VerifyFileLoadFailed}!void {
        var buf: [1024]u8 = undefined;
        if (path.len == 0 or path.len >= buf.len) return error.VerifyFileLoadFailed;
        @memcpy(buf[0..path.len], path);
        buf[path.len] = 0;
        if (c.SSL_CTX_load_verify_file(self.ctx, buf[0..path.len :0]) != 1)
            return error.VerifyFileLoadFailed;
    }

    /// Disarm kernel-TLS offload on this context (clears the
    /// SSL_OP_ENABLE_KTLS option the initializers above set).
    ///
    /// Client-side escape hatch for paths where the peer may also arm KTLS:
    /// two KTLS-armed endpoints desync across an interface without
    /// IFCAP_MEXTPG (lo0, epair, bridge) — FreeBSD PR 296498, EBADMSG /
    /// "bad record mac". Local rigs and same-host tooling cross exactly
    /// such interfaces, so they must run one end in userland TLS. Safe to
    /// call before any connection is created from this context.
    pub fn disableKtls(self: *SslContext) void {
        _ = c.SSL_CTX_clear_options(self.ctx, 0x8); // SSL_OP_ENABLE_KTLS
    }

    /// Release the SSL_CTX. All SslConns created from this context must be
    /// freed first.
    pub fn deinit(self: *SslContext) void {
        c.SSL_CTX_free(self.ctx);
        self.ctx = undefined;
    }
};

// ============================================================================
// SslConn — per-connection TLS state
// ============================================================================

/// A per-connection TLS wrapper around OpenSSL's `SSL` object.
/// Provides non-blocking handshake, read, and write operations.
pub const SslConn = struct {
    ssl: *c.SSL,
    /// The socket this connection is bound to (kept for callers that swap
    /// transports — e.g. lib/xmppc's Transport union — and need the fd back).
    sock_fd: std.posix.fd_t = -1,
    /// Client role (initClient): channel binding picks the PEER certificate
    /// for tls-server-end-point, not our own (T263).
    is_client: bool = false,
    /// A non-want SSL_get_error result ended the conn. SSL_shutdown is
    /// skipped on a fatal conn: it would only push more entries onto the
    /// thread's shared error queue.
    fatal: bool = false,
    /// errno captured when a call fails with SSL_ERROR_SYSCALL, kept for
    /// the caller's close diagnostics (the queue entry does not carry it).
    syscall_errno: c_int = 0,

    pub fn sockFd(self: *const SslConn) std.posix.fd_t {
        return self.sock_fd;
    }

    /// Create a new server-side TLS connection from an SSL_CTX and a socket fd.
    ///
    /// The fd must already be connected and set to non-blocking mode.
    /// After init, call `doHandshake()` to perform the TLS handshake.
    pub fn init(ctx: SslContext, fd: std.posix.fd_t) SslError!SslConn {
        const ssl = c.SSL_new(ctx.ctx) orelse return SslError.SslInitFailed;
        errdefer c.SSL_free(ssl);

        // Attach the socket fd
        if (c.SSL_set_fd(ssl, @intCast(fd)) != 1) {
            return SslError.SslInitFailed;
        }

        // Server mode — we accept connections
        c.SSL_set_accept_state(ssl);

        return SslConn{ .ssl = ssl, .sock_fd = fd };
    }

    /// Create a new client-side TLS connection for outbound use.
    ///
    /// Sets `SSL_set_connect_state` (client role) and optionally sets the
    /// SNI hostname via `SSL_set_tlsext_host_name` for virtual hosting.
    /// After init, call `doHandshake()` to perform the TLS handshake.
    pub fn initClient(ctx: SslContext, fd: std.posix.fd_t, hostname: ?[*:0]const u8) SslError!SslConn {
        const ssl = c.SSL_new(ctx.ctx) orelse return SslError.SslInitFailed;
        errdefer c.SSL_free(ssl);

        if (c.SSL_set_fd(ssl, @intCast(fd)) != 1) {
            return SslError.SslInitFailed;
        }

        // Client mode — we initiate connections
        c.SSL_set_connect_state(ssl);

        // Set SNI hostname if provided
        if (hostname) |h| {
            // SSL_set_tlsext_host_name is a macro in C; use the underlying ctrl call
            _ = c.SSL_ctrl(ssl, c.SSL_CTRL_SET_TLSEXT_HOSTNAME, c.TLSEXT_NAMETYPE_host_name, @ptrCast(@constCast(h)));
        }

        return SslConn{ .ssl = ssl, .sock_fd = fd, .is_client = true };
    }

    /// Require the peer certificate to match `hostname` (PKIX path only;
    /// DANE mode authenticates via TLSA instead). Uses the connection's
    /// X509_VERIFY_PARAM — call after initClient, before the handshake.
    pub fn setHostname(self: *SslConn, hostname: [*:0]const u8) SslError!void {
        const param = c.SSL_get0_param(self.ssl) orelse return SslError.SslInitFailed;
        if (c.X509_VERIFY_PARAM_set1_host(param, hostname, 0) != 1) {
            return SslError.SslInitFailed;
        }
    }

    /// Perform (or continue) the TLS handshake.
    ///
    /// For non-blocking sockets, this may return `want_read` or `want_write`.
    /// The caller should register the appropriate kqueue filter and call
    /// `doHandshake()` again when the socket is ready.
    ///
    /// Returns `.complete` when the handshake finishes successfully.
    pub fn doHandshake(self: *SslConn) SslError!HandshakeResult {
        // The error queue is per-thread and shared by every conn: a stale
        // entry left by another conn would mis-classify this call.
        c.ERR_clear_error();
        const ret = c.SSL_do_handshake(self.ssl);
        if (ret == 1) return .complete;

        const err = c.SSL_get_error(self.ssl, ret);
        return switch (err) {
            c.SSL_ERROR_WANT_READ => .want_read,
            c.SSL_ERROR_WANT_WRITE => .want_write,
            else => {
                self.fatal = true;
                if (err == c.SSL_ERROR_SYSCALL) self.syscall_errno = std.c._errno().*;
                // Log the OpenSSL error queue for diagnostics. warn, not
                // err: handshake failures are client-caused routine noise
                // (bad certs, port scans, aborted probes), not daemon
                // errors, and the caller reports the failure itself.
                var err_buf: [256]u8 = undefined;
                while (true) {
                    const e = c.ERR_get_error();
                    if (e == 0) break;
                    c.ERR_error_string_n(e, &err_buf, err_buf.len);
                    const log = std.log.scoped(.ssl);
                    log.warn("TLS handshake error: SSL_get_error={d} detail={s}", .{ err, @as([*:0]const u8, @ptrCast(&err_buf)) });
                }
                return SslError.HandshakeFailed;
            },
        };
    }

    /// Raw terminal verify result OpenSSL left on this connection.
    pub fn verifyResult(self: *const SslConn) c_long {
        return c.SSL_get_verify_result(self.ssl);
    }

    /// Classify OpenSSL certificate verification after a failed handshake.
    /// The shared table decides whether a nonzero result is positive peer or
    /// proof rejection; local, unknown and backend-inconsistent states stay
    /// inconclusive even though `SSL_get_verify_result` is nonzero.
    pub fn certificateVerification(self: *const SslConn) CertificateVerification {
        return x509_verify.classify(self.verifyResult());
    }

    /// Test seam: force the result `SSL_get_verify_result` reports. Never
    /// call outside a test build; production verification state is OpenSSL's.
    pub fn setVerifyResultForTest(self: *SslConn, result: c_long) void {
        if (!builtin.is_test) @compileError("setVerifyResultForTest is test-only");
        c.SSL_set_verify_result(self.ssl, result);
    }

    /// Arm DANE on this connection before the handshake runs. Must be called
    /// after `initClient` and before the first `doHandshake`.
    ///
    /// Returns `.no_usable_records` when the module kept no record; OpenSSL
    /// then verifies against traditional trust anchors, so the caller applies
    /// its own fallback instead of reading a DANE result.
    pub fn prepareDane(self: *SslConn, state: *const DaneState) SslError!dane_openssl.Prepared {
        return dane_openssl.prepare(@ptrCast(self.ssl), &state.set, state.refs(), state.policy) catch
            return SslError.SslInitFailed;
    }

    /// Install PKIX verification for a target whose RRset held no usable
    /// record: the reference identifiers are checked against DNS names only
    /// (never a subject CN), and SNI is set when the connection has none.
    pub fn applyPkixFallback(self: *SslConn, state: *const DaneState) SslError!void {
        dane_openssl.pkixFallback(@ptrCast(self.ssl), state.refs()) catch return SslError.SslInitFailed;
    }

    /// Map the completed handshake's verification state to a verdict.
    /// `prepared` is what `prepareDane` returned.
    pub fn daneVerdict(self: *SslConn, prepared: dane_openssl.Prepared, state: *const DaneState) dane.Verdict {
        return dane_openssl.verdict(@ptrCast(self.ssl), prepared, &state.set, state.policy);
    }

    /// Verify this connection's peer chain against DANE records after the
    /// handshake (inbound S2S: the peer domain arrives after TLS, so the
    /// handshake could not be armed). `verify_ctx` must be a dedicated
    /// context from `initDaneVerifier`. Its store is consulted only for
    /// TLSA usages 0 and 1; usages 2 and 3 anchor on TLSA-matched
    /// certificates only, never on a store anchor.
    ///
    /// Chain building and the signature checks run on the calling thread.
    /// ADR-11/F7 moves that work to the handshake pool; until then this runs
    /// on the event loop and callers must keep the input bounded.
    pub fn verifyPeerDane(self: *SslConn, verify_ctx: *const SslContext, state: *const DaneState) dane.Verdict {
        return dane_openssl.verifyPeer(@ptrCast(self.ssl), @ptrCast(verify_ctx.ctx), &state.set, state.refs(), state.policy);
    }

    /// Read decrypted data from the TLS connection.
    ///
    /// Returns the number of bytes read, or `want_read`/`want_write` if
    /// the underlying socket isn't ready.
    ///
    /// A return of `ConnectionClosed` means the peer sent a TLS close_notify.
    pub fn read(self: *SslConn, buf: []u8) SslError!IoResult {
        c.ERR_clear_error();
        const ret = c.SSL_read(self.ssl, buf.ptr, @intCast(buf.len));
        if (ret > 0) return .{ .ok = @intCast(ret) };

        const err = c.SSL_get_error(self.ssl, ret);
        return switch (err) {
            c.SSL_ERROR_WANT_READ => .want_read,
            c.SSL_ERROR_WANT_WRITE => .want_write,
            c.SSL_ERROR_ZERO_RETURN => SslError.ConnectionClosed,
            else => {
                self.fatal = true;
                if (err == c.SSL_ERROR_SYSCALL) self.syscall_errno = std.c._errno().*;
                return SslError.ReadFailed;
            },
        };
    }

    /// Write data through the TLS connection.
    ///
    /// Returns the number of bytes written, or `want_read`/`want_write` if
    /// the underlying socket isn't ready.
    pub fn write(self: *SslConn, data: []const u8) SslError!IoResult {
        c.ERR_clear_error();
        const ret = c.SSL_write(self.ssl, data.ptr, @intCast(data.len));
        if (ret > 0) return .{ .ok = @intCast(ret) };

        const err = c.SSL_get_error(self.ssl, ret);
        return switch (err) {
            c.SSL_ERROR_WANT_READ => .want_read,
            c.SSL_ERROR_WANT_WRITE => .want_write,
            else => {
                self.fatal = true;
                if (err == c.SSL_ERROR_SYSCALL) self.syscall_errno = std.c._errno().*;
                return SslError.WriteFailed;
            },
        };
    }

    /// Returns the number of bytes available for immediate read from the
    /// SSL internal buffer (already decrypted, not yet returned to the app).
    /// A non-zero value means `read()` can return data without a syscall.
    pub fn pending(self: *SslConn) usize {
        const ret = c.SSL_pending(self.ssl);
        return if (ret > 0) @intCast(ret) else 0;
    }

    /// Whether kernel-TLS offload engaged for the send direction. Mirrors
    /// BIO_get_ktls_send: queried on the write BIO. Fallback to userland
    /// crypto is silent, so this is the only way to confirm offload.
    pub fn ktlsSend(self: *SslConn) bool {
        // BIO_CTRL_GET_KTLS_SEND = 73.
        const wbio = c.SSL_get_wbio(self.ssl) orelse return false;
        return c.BIO_ctrl(wbio, 73, 0, null) > 0;
    }

    /// Whether kernel-TLS offload engaged for the receive direction. Mirrors
    /// BIO_get_ktls_recv: queried on the read BIO.
    pub fn ktlsRecv(self: *SslConn) bool {
        // BIO_CTRL_GET_KTLS_RECV = 76.
        const rbio = c.SSL_get_rbio(self.ssl) orelse return false;
        return c.BIO_ctrl(rbio, 76, 0, null) > 0;
    }

    /// Negotiated protocol version and cipher names (e.g. "TLSv1.3",
    /// "TLS_AES_256_GCM_SHA384"). Empty when unset (pre-handshake).
    pub fn versionName(self: *SslConn) []const u8 {
        const v = c.SSL_get_version(self.ssl) orelse return "";
        return std.mem.span(v);
    }

    pub fn cipherName(self: *SslConn) []const u8 {
        const cipher = c.SSL_get_current_cipher(self.ssl) orelse return "";
        const name = c.SSL_CIPHER_get_name(cipher) orelse return "";
        return std.mem.span(name);
    }

    /// Channel binding type identifiers (matches IPC cb_type field).
    pub const CbType = enum(u8) {
        none = 0,
        tls_server_end_point = 1,
        tls_exporter = 2,
    };

    /// Channel binding result — type + 32-byte binding data.
    pub const ChannelBinding = struct {
        cb_type: CbType,
        data: [32]u8,
    };

    /// Extract channel binding data from the TLS session.
    ///
    /// - TLS 1.3: uses `tls-exporter` (RFC 9266) via `SSL_export_keying_material`
    /// - TLS 1.2: uses `tls-server-end-point` (RFC 5929) — SHA-256 of server cert DER
    ///
    /// Returns null if the handshake hasn't completed or binding data
    /// cannot be extracted.
    pub fn getChannelBinding(self: *SslConn) ?ChannelBinding {
        // Check TLS version to determine binding type
        const version = c.SSL_version(self.ssl);
        if (version >= c.TLS1_3_VERSION) {
            // tls-exporter (RFC 9266): export keying material
            var data: [32]u8 = undefined;
            const label = "EXPORTER-Channel-Binding";
            const ret = c.SSL_export_keying_material(
                self.ssl,
                &data,
                32,
                label.ptr,
                label.len,
                "",
                0,
                0, // no context
            );
            if (ret == 1) {
                return .{ .cb_type = .tls_exporter, .data = data };
            }
            return null;
        } else if (version >= c.TLS1_2_VERSION) {
            // tls-server-end-point (RFC 5929): SHA-256 hash of the SERVER
            // certificate: our local cert when we are the server (TLS
            // accept), the PEER's cert when we are the client (T263).
            const x509 = (if (self.is_client) c.SSL_get0_peer_certificate(self.ssl) else c.SSL_get_certificate(self.ssl)) orelse return null;
            const der_len = c.i2d_X509(x509, null);
            if (der_len <= 0 or der_len > 65535) return null;

            // Stack-allocate a buffer for the DER (typical cert is 1-4KB)
            var der_buf: [8192]u8 = undefined;
            if (@as(usize, @intCast(der_len)) > der_buf.len) return null;

            var ptr: [*c]u8 = &der_buf;
            const written = c.i2d_X509(x509, &ptr);
            if (written != der_len) return null;

            // SHA-256 hash of the DER-encoded certificate
            var data: [32]u8 = undefined;
            const Sha256 = std.crypto.hash.sha2.Sha256;
            Sha256.hash(der_buf[0..@intCast(der_len)], &data, .{});

            return .{ .cb_type = .tls_server_end_point, .data = data };
        }
        return null;
    }

    /// Initiate a clean TLS shutdown (sends close_notify alert).
    /// Non-blocking — may need to be called again after kqueue signals
    /// readiness. Skipped on a fatal conn: the conn is already broken and
    /// the call would only add entries to the shared error queue.
    pub fn shutdown(self: *SslConn) void {
        if (self.fatal) return;
        _ = c.SSL_shutdown(self.ssl);
    }

    /// Release the SSL object.
    pub fn deinit(self: *SslConn) void {
        c.SSL_free(self.ssl);
        self.ssl = undefined;
    }
};

// ============================================================================
// Tests
// ============================================================================

const test_support = @import("test_support");

/// Parse the first PEM certificate in `pem`; the fixture helper for the
/// store tests, which verify chains below the TLS layer.
fn pemCertForTest(pem: []const u8) ?*c.X509 {
    const bio = c.BIO_new_mem_buf(pem.ptr, @intCast(pem.len)) orelse return null;
    defer _ = c.BIO_free(bio);
    return c.PEM_read_bio_X509(bio, null, null, null);
}

/// Verify `leaf` presented alone against the context's store: the issuer
/// is not presented, so the chain can only build through an anchor the
/// store already holds. The shape the s2s inbound verifier sees for a peer
/// that sends only its own certificate.
fn verifyLeafOnlyChain(ctx: *SslContext, leaf: *c.X509) bool {
    return verifyLeafOnlyChainPurpose(ctx, leaf, 0);
}

/// As verifyLeafOnlyChain, with the verification purpose the TLS layer
/// would set. Trust and reject metadata on an anchor applies only against
/// a named purpose; zero keeps the unset-purpose behavior. The purpose
/// goes onto the store before the store context initialises, because the
/// trust ordinal is inferred from the purpose inside X509_STORE_CTX_init;
/// setting it afterwards leaves the default anyEKU trust query in force.
fn verifyLeafOnlyChainPurpose(ctx: *SslContext, leaf: *c.X509, purpose: c_int) bool {
    const store_ctx = c.X509_STORE_CTX_new() orelse return false;
    defer c.X509_STORE_CTX_free(store_ctx);
    c.ERR_clear_error();
    const store = c.SSL_CTX_get_cert_store(ctx.ctx);
    if (purpose != 0) {
        const sparam = c.X509_STORE_get0_param(store);
        if (c.X509_VERIFY_PARAM_set_purpose(sparam, purpose) != 1) return false;
    }
    if (c.X509_STORE_CTX_init(store_ctx, store, leaf, null) != 1) return false;
    return c.X509_verify_cert(store_ctx) == 1;
}

/// Rig in `dir`: the CA and leaf of the shared fixture, plus the CA's
/// subject hash in the lowercase hex form openssl-rehash(1) writes.
/// Caller owns the returned slice.
fn genRigWithHash(alloc: std.mem.Allocator, dir: std.fs.Dir) ![]u8 {
    try test_support.genDaneTaRig(alloc, dir);
    const argv = [_][]const u8{ "openssl", "x509", "-in", "ca.pem", "-noout", "-hash" };
    const out = try test_support.capture(alloc, dir, &argv);
    defer alloc.free(out);
    return try alloc.dupe(u8, std.mem.trim(u8, out, &std.ascii.whitespace));
}

/// Write `contents` as `certs/<hash>.<suffix>` inside `dir`.
fn writeHashedEntry(
    alloc: std.mem.Allocator,
    dir: std.fs.Dir,
    hash: []const u8,
    suffix: u32,
    contents: []const u8,
) !void {
    const name = try std.fmt.allocPrint(alloc, "certs/{s}.{d}", .{ hash, suffix });
    defer alloc.free(name);
    try test_support.writeFile(dir, name, contents);
}

/// The absolute path of `dir`'s `certs` subdirectory. Caller owns the
/// returned slice.
fn certsPath(alloc: std.mem.Allocator, dir: std.fs.Dir) ![]u8 {
    const base = try dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    return try std.fmt.allocPrint(alloc, "{s}/certs", .{base});
}

/// Whether `dir`'s leaf verifies against the context's store when
/// presented alone.
fn leafVerifies(alloc: std.mem.Allocator, ctx: *SslContext, dir: std.fs.Dir) !bool {
    return leafVerifiesPurpose(alloc, ctx, dir, 0);
}

/// As leafVerifies, with the verification purpose the TLS layer would
/// set; see verifyLeafOnlyChainPurpose.
fn leafVerifiesPurpose(
    alloc: std.mem.Allocator,
    ctx: *SslContext,
    dir: std.fs.Dir,
    purpose: c_int,
) !bool {
    const leaf_pem = try dir.readFileAlloc(alloc, "leaf.pem", 64 * 1024);
    defer alloc.free(leaf_pem);
    const leaf = pemCertForTest(leaf_pem) orelse return error.BadPemFixture;
    defer c.X509_free(leaf);
    return verifyLeafOnlyChainPurpose(ctx, leaf, purpose);
}

/// A second CA carrying the rig CA's subject under its own key, written
/// as shadow_ca.pem: the same-subject different-key shape the directory
/// ownership cases probe.
fn genShadowCa(alloc: std.mem.Allocator, dir: std.fs.Dir) !void {
    try test_support.run(alloc, dir, &.{
        "openssl", "req",                   "-x509",   "-newkey",                           "rsa:2048", "-nodes",
        "-subj",   "/CN=DANE TA Test Root", "-addext", "basicConstraints=critical,CA:TRUE", "-days",    "1",
        "-keyout", "shadow_key.pem",        "-out",    "shadow_ca.pem",
    });
}

/// Write `contents` as `<hash>.<suffix>` directly in `dir`.
fn writeEntryIn(
    alloc: std.mem.Allocator,
    dir: std.fs.Dir,
    hash: []const u8,
    suffix: u32,
    contents: []const u8,
) !void {
    const name = try std.fmt.allocPrint(alloc, "{s}.{d}", .{ hash, suffix });
    defer alloc.free(name);
    try test_support.writeFile(dir, name, contents);
}

test "parseHashedEntryName accepts only the canonical lookup form" {
    const parsed = parseHashedEntryName("63d66383.0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 0x63d66383), parsed.hash);
    try std.testing.expectEqual(@as(u32, 0), parsed.suffix);
    const later = parseHashedEntryName("63d66383.12") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 12), later.suffix);

    // Uppercase hex, leading-zero suffixes, CRL entries and non-digit
    // suffixes are all names the lazy lookup never constructs, so they are
    // unreachable and rejected here (probed on OpenSSL 3.5.9).
    try std.testing.expect(parseHashedEntryName("63D66383.0") == null);
    try std.testing.expect(parseHashedEntryName("63d66383.00") == null);
    try std.testing.expect(parseHashedEntryName("63d66383.01") == null);
    try std.testing.expect(parseHashedEntryName("63d66383.r0") == null);
    try std.testing.expect(parseHashedEntryName("63d66383.x") == null);
    try std.testing.expect(parseHashedEntryName("63d6638.0") == null);
    try std.testing.expect(parseHashedEntryName("63d66383") == null);
}

test "SslContext: initServer fails with bad cert path" {
    const result = SslContext.initServer("/nonexistent/cert.pem", "/nonexistent/key.pem");
    try std.testing.expectError(SslError.CertLoadFailed, result);
}

test "SslContext: initClient succeeds without cert/key" {
    var ctx = try SslContext.initClient();
    defer ctx.deinit();
    // Client context created successfully — no cert/key needed
}

test "SslContext: disableKtls is accepted on a fresh context" {
    var ctx = try SslContext.initClient();
    defer ctx.deinit();
    // Clearing the option the initializer set must not disturb the context.
    ctx.disableKtls();
    ctx.disableKtls(); // idempotent
}

test "SslConn: verification classification separates peer rejection from local verifier errors" {
    var ctx = try SslContext.initClient();
    defer ctx.deinit();

    var fds: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    defer std.posix.close(fds[0]);
    defer std.posix.close(fds[1]);

    var conn = try SslConn.initClient(ctx, fds[0], null);
    defer conn.deinit();

    try std.testing.expectEqual(CertificateVerification.not_rejected, conn.certificateVerification());

    const peer_codes = [_]c_long{
        c.X509_V_ERR_DANE_NO_MATCH,
        c.X509_V_ERR_CERT_HAS_EXPIRED,
        c.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
        c.X509_V_ERR_CERT_REVOKED,
        c.X509_V_ERR_HOSTNAME_MISMATCH,
    };
    for (peer_codes) |code| {
        conn.setVerifyResultForTest(code);
        try std.testing.expectEqual(CertificateVerification.peer_rejected, conn.certificateVerification());
    }

    const inconclusive_codes = [_]c_long{
        c.X509_V_ERR_UNSPECIFIED,
        c.X509_V_ERR_OUT_OF_MEM,
        c.X509_V_ERR_UNABLE_TO_GET_CRL,
        c.X509_V_ERR_INVALID_CALL,
        c.X509_V_ERR_STORE_LOOKUP,
        c.X509_V_ERR_OCSP_VERIFY_FAILED,
    };
    for (inconclusive_codes) |code| {
        conn.setVerifyResultForTest(code);
        try std.testing.expectEqual(CertificateVerification.inconclusive, conn.certificateVerification());
    }
}

test "HandshakeResult: enum values" {
    // Verify the enum variants exist and are distinct
    const complete: HandshakeResult = .complete;
    const want_read: HandshakeResult = .want_read;
    const want_write: HandshakeResult = .want_write;
    try std.testing.expect(complete != want_read);
    try std.testing.expect(want_read != want_write);
}

test "IoResult: ok variant carries byte count" {
    const result: IoResult = .{ .ok = 42 };
    switch (result) {
        .ok => |n| try std.testing.expectEqual(@as(usize, 42), n),
        else => return error.TestUnexpectedResult,
    }
}

test "IoResult: want_read and want_write are distinct" {
    const wr: IoResult = .want_read;
    const ww: IoResult = .want_write;
    try std.testing.expect(std.meta.activeTag(wr) != std.meta.activeTag(ww));
}

test "SslContext: hashed-directory anchors verify after the directory is gone" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try writeHashedEntry(alloc, tmp.dir, hash, 0, ca_pem);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(try ctx.loadVerifyDirs(certs));

    // Nothing verifies before this point on purpose: a positive lookup
    // caches its anchor in memory, so a verification ahead of the deletion
    // would let even a lazy lookup pass the one after it. The chain builds
    // here only when the anchor was in memory from the start.
    try tmp.dir.deleteTree("certs");
    try std.testing.expect(try leafVerifies(alloc, &ctx, tmp.dir));

    // Control: the same chain against an empty store cannot verify, so the
    // success above is the store and not a vacuous pass.
    var empty = try SslContext.initDaneVerifier();
    defer empty.deinit();
    try std.testing.expect(!try leafVerifies(alloc, &empty, tmp.dir));
}

test "SslContext: hashed-directory loading skips entries that are not certificates" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // One garbage entry with a well-formed hashed name, one entry whose
    // name only resembles the layout: neither supplies an anchor, and the
    // walk reports the directory as not loaded rather than failing.
    try tmp.dir.makeDir("certs");
    try test_support.writeFile(tmp.dir, "certs/deadbeef.0", "not a certificate\n");
    try test_support.writeFile(tmp.dir, "certs/deadbeef.r0", "not a crl either\n");

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const certs = try std.fmt.allocPrint(alloc, "{s}/certs", .{base});
    defer alloc.free(certs);

    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(!(try ctx.loadVerifyDirs(certs)));
}

test "SslContext: a hashed entry with no chain start is not imported" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // `<hash>.1` with no `<hash>.0`: the lazy chain starts at suffix zero,
    // so a missing zero makes every later suffix unreachable.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try writeHashedEntry(alloc, tmp.dir, hash, 1, ca_pem);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(!(try ctx.loadVerifyDirs(certs)));
    try std.testing.expect(!try leafVerifies(alloc, &ctx, tmp.dir));
}

test "SslContext: a hashed entry behind a suffix gap is not imported" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // `<hash>.0` exists, `<hash>.1` does not, `<hash>.2` holds the CA: the
    // lazy chain stops at the first missing suffix, so the valid entry
    // behind the gap is unreachable.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try writeHashedEntry(alloc, tmp.dir, hash, 0, "not a certificate\n");
    try writeHashedEntry(alloc, tmp.dir, hash, 2, ca_pem);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(!(try ctx.loadVerifyDirs(certs)));
    try std.testing.expect(!try leafVerifies(alloc, &ctx, tmp.dir));
}

test "SslContext: a certificate under a foreign hash is not imported" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The CA under deadbeef.0 while its subject hashes elsewhere: the lazy
    // lookup only reads an entry when probing the entry's hash, so this
    // certificate is never found and must not be trusted.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const foreign = if (std.mem.eql(u8, hash, "deadbeef")) "deadbee0" else "deadbeef";
    try writeHashedEntry(alloc, tmp.dir, foreign, 0, ca_pem);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(!(try ctx.loadVerifyDirs(certs)));
    try std.testing.expect(!try leafVerifies(alloc, &ctx, tmp.dir));
}

test "SslContext: the suffix chain continues past an unparseable entry" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // `<hash>.0` exists but is not a certificate: the lazy walk continues
    // to `<hash>.1`, so the valid entry there is reachable. Existence, not
    // parseability, carries the chain.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try writeHashedEntry(alloc, tmp.dir, hash, 0, "not a certificate\n");
    try writeHashedEntry(alloc, tmp.dir, hash, 1, ca_pem);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(try ctx.loadVerifyDirs(certs));
    try std.testing.expect(try leafVerifies(alloc, &ctx, tmp.dir));
}

test "SslContext: a multi-certificate entry yields only its matching certificates" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // One entry holding the CA behind a foreign certificate: the lazy
    // lookup scans every certificate of an entry it reads, so the CA is
    // reachable, but the foreign certificate is not trusted under this
    // hash. Exactly one anchor lands in memory.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try tmp.dir.makeDir("foreign");
    var foreign_dir = try tmp.dir.openDir("foreign", .{});
    defer foreign_dir.close();
    try test_support.genSelfSigned(alloc, foreign_dir);
    const foreign = try foreign_dir.readFileAlloc(alloc, "cert.pem", 64 * 1024);
    defer alloc.free(foreign);
    const bundle = try std.fmt.allocPrint(alloc, "{s}{s}", .{ foreign, ca_pem });
    defer alloc.free(bundle);
    try writeHashedEntry(alloc, tmp.dir, hash, 0, bundle);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(try ctx.loadVerifyDirs(certs));
    try std.testing.expect(try leafVerifies(alloc, &ctx, tmp.dir));

    const objects = c.X509_STORE_get0_objects(c.SSL_CTX_get_cert_store(ctx.ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.OPENSSL_sk_num(@ptrCast(objects)));
}

test "SslContext: a duplicate anchor still counts as loaded" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The certctl overlap shape: the same anchor in the bundle file and in
    // the hashed directory. The directory walk adds nothing new, yet the
    // anchor is in memory, so the directory counts as loaded exactly as
    // SSL_CTX_load_verify_file would report it.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try writeHashedEntry(alloc, tmp.dir, hash, 0, ca_pem);
    try writeHashedEntry(alloc, tmp.dir, hash, 1, ca_pem);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const ca_file = try std.fmt.allocPrint(alloc, "{s}/ca.pem", .{base});
    defer alloc.free(ca_file);

    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try ctx.loadVerifyFile(ca_file);

    // Every directory add now meets a certificate the store already holds.
    // The walk still reports loaded, and verification uses the anchor.
    try std.testing.expect(try ctx.loadVerifyDirs(certs));
    try std.testing.expect(try leafVerifies(alloc, &ctx, tmp.dir));
}

test "SslContext: the first yielding directory owns the hash" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Two trust directories, the shadow CA (same subject, wrong key) and
    // the real issuer behind one hash. The lazy lookup resolves the hash
    // in the first directory whose chain yields and never consults the
    // second, so the order decides the outcome.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try genShadowCa(alloc, tmp.dir);
    try tmp.dir.makeDir("d1");
    try tmp.dir.makeDir("d2");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const shadow_pem = try tmp.dir.readFileAlloc(alloc, "shadow_ca.pem", 64 * 1024);
    defer alloc.free(shadow_pem);

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const dirs = try std.fmt.allocPrint(alloc, "{s}/d1:{s}/d2", .{ base, base });
    defer alloc.free(dirs);

    var d1 = try tmp.dir.openDir("d1", .{});
    defer d1.close();
    var d2 = try tmp.dir.openDir("d2", .{});
    defer d2.close();

    // Shadow first: its chain yields, so the real issuer in the second
    // directory is never consulted and the chain cannot build.
    try writeEntryIn(alloc, d1, hash, 0, shadow_pem);
    try writeEntryIn(alloc, d2, hash, 0, ca_pem);
    var shadow_first = try SslContext.initDaneVerifier();
    defer shadow_first.deinit();
    try std.testing.expect(try shadow_first.loadVerifyDirs(dirs));
    try std.testing.expect(!try leafVerifies(alloc, &shadow_first, tmp.dir));

    // Issuer first: the same two certificates in the opposite order
    // verify, because ownership never reaches the shadow's directory.
    const entry0 = try std.fmt.allocPrint(alloc, "{s}.0", .{hash});
    defer alloc.free(entry0);
    try d1.deleteFile(entry0);
    try d2.deleteFile(entry0);
    try writeEntryIn(alloc, d1, hash, 0, ca_pem);
    try writeEntryIn(alloc, d2, hash, 0, shadow_pem);
    var issuer_first = try SslContext.initDaneVerifier();
    defer issuer_first.deinit();
    try std.testing.expect(try issuer_first.loadVerifyDirs(dirs));
    try std.testing.expect(try leafVerifies(alloc, &issuer_first, tmp.dir));
}

test "SslContext: a directory yielding nothing does not shadow the hash" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("d1");
    try tmp.dir.makeDir("d2");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);

    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const dirs = try std.fmt.allocPrint(alloc, "{s}/d1:{s}/d2", .{ base, base });
    defer alloc.free(dirs);

    var d1 = try tmp.dir.openDir("d1", .{});
    defer d1.close();
    var d2 = try tmp.dir.openDir("d2", .{});
    defer d2.close();
    try writeEntryIn(alloc, d2, hash, 0, ca_pem);

    // The first directory is empty: no chain start, nothing yields, the
    // second directory is consulted.
    var empty_first = try SslContext.initDaneVerifier();
    defer empty_first.deinit();
    try std.testing.expect(try empty_first.loadVerifyDirs(dirs));
    try std.testing.expect(try leafVerifies(alloc, &empty_first, tmp.dir));

    // A garbage chain start in the first directory yields nothing either,
    // so it does not shadow the second directory's issuer.
    try writeEntryIn(alloc, d1, hash, 0, "not a certificate\n");
    var garbage_first = try SslContext.initDaneVerifier();
    defer garbage_first.deinit();
    try std.testing.expect(try garbage_first.loadVerifyDirs(dirs));
    try std.testing.expect(try leafVerifies(alloc, &garbage_first, tmp.dir));
}

test "SslContext: a dangling symlink chain link does not stop the chain" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The lazy lookup stats chain links with AT_SYMLINK_NOFOLLOW, so a
    // dangling symlink exists as a link, yields nothing, and the chain
    // continues to the next suffix.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try writeHashedEntry(alloc, tmp.dir, hash, 1, ca_pem);
    const link = try std.fmt.allocPrint(alloc, "certs/{s}.0", .{hash});
    defer alloc.free(link);
    try tmp.dir.symLink("/nonexistent-target", link, .{});

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(try ctx.loadVerifyDirs(certs));
    try std.testing.expect(try leafVerifies(alloc, &ctx, tmp.dir));

    // Removing the link makes the chain start genuinely missing, and the
    // valid entry behind the gap becomes unreachable again.
    try tmp.dir.deleteTree("certs");
    try tmp.dir.makeDir("certs");
    try writeHashedEntry(alloc, tmp.dir, hash, 1, ca_pem);
    var gap = try SslContext.initDaneVerifier();
    defer gap.deinit();
    try std.testing.expect(!(try gap.loadVerifyDirs(certs)));
    try std.testing.expect(!try leafVerifies(alloc, &gap, tmp.dir));
}

test "SslContext: trusted-certificate entries keep their trust policy" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // BEGIN TRUSTED CERTIFICATE entries carry trust and reject metadata.
    // The anchor trusted for both TLS roles verifies for a matching
    // purpose; the one rejecting both roles is rejected rather than
    // dropped or imported as a plain anchor.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try tmp.dir.makeDir("certs");
    const trusted = try test_support.capture(alloc, tmp.dir, &.{
        "openssl",   "x509",       "-in",       "ca.pem", "-addtrust", "serverAuth",
        "-addtrust", "clientAuth", "-trustout",
    });
    defer alloc.free(trusted);
    try writeHashedEntry(alloc, tmp.dir, hash, 0, trusted);

    const certs = try certsPath(alloc, tmp.dir);
    defer alloc.free(certs);
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    try std.testing.expect(try ctx.loadVerifyDirs(certs));
    const server = c.X509_PURPOSE_SSL_SERVER;
    try std.testing.expect(try leafVerifiesPurpose(alloc, &ctx, tmp.dir, server));

    const rejected = try test_support.capture(alloc, tmp.dir, &.{
        "openssl",    "x509",       "-in",       "ca.pem", "-addreject", "serverAuth",
        "-addreject", "clientAuth", "-trustout",
    });
    defer alloc.free(rejected);
    try tmp.dir.deleteTree("certs");
    try tmp.dir.makeDir("certs");
    try writeHashedEntry(alloc, tmp.dir, hash, 0, rejected);
    var refusing = try SslContext.initDaneVerifier();
    defer refusing.deinit();
    try std.testing.expect(try refusing.loadVerifyDirs(certs));
    try std.testing.expect(!try leafVerifiesPurpose(alloc, &refusing, tmp.dir, server));
}

test "hashedEntryAscending orders by hash then numeric suffix" {
    var entries = [_]HashedEntry{
        .{ .hash = 0xbb, .suffix = 2, .name = "bb.2" },
        .{ .hash = 0xaa, .suffix = 10, .name = "aa.10" },
        .{ .hash = 0xaa, .suffix = 2, .name = "aa.2" },
        .{ .hash = 0xaa, .suffix = 0, .name = "aa.0" },
        .{ .hash = 0xbb, .suffix = 0, .name = "bb.0" },
    };
    std.mem.sort(HashedEntry, &entries, {}, hashedEntryAscending);
    const want = [_]struct { hash: u32, suffix: u32 }{
        .{ .hash = 0xaa, .suffix = 0 },
        .{ .hash = 0xaa, .suffix = 2 },
        .{ .hash = 0xaa, .suffix = 10 },
        .{ .hash = 0xbb, .suffix = 0 },
        .{ .hash = 0xbb, .suffix = 2 },
    };
    for (entries, want) |got, expected| {
        try std.testing.expectEqual(expected.hash, got.hash);
        try std.testing.expectEqual(expected.suffix, got.suffix);
    }
}

test "SslContext: duplicate certificate trust policy follows ascending suffix order" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // One certificate in two renderings with identical fingerprints: the
    // plain PEM and the AUX PEM rejecting both TLS roles. The lazy lookup
    // inserts entries in ascending suffix order and a later duplicate
    // never replaces the first copy, so the copy at the lower suffix
    // supplies the effective trust policy (probed on OpenSSL 3.5.9). The
    // outcome must not depend on the directory enumeration order, so
    // every permutation runs in both creation orders.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const rejected = try test_support.capture(alloc, tmp.dir, &.{
        "openssl",    "x509",       "-in",       "ca.pem", "-addreject", "serverAuth",
        "-addreject", "clientAuth", "-trustout",
    });
    defer alloc.free(rejected);
    const server = c.X509_PURPOSE_SSL_SERVER;

    const permutations = [_]struct {
        zero: []const u8,
        one: []const u8,
        verifies: bool,
    }{
        .{ .zero = rejected, .one = ca_pem, .verifies = false },
        .{ .zero = ca_pem, .one = rejected, .verifies = true },
    };
    for (permutations, 0..) |permutation, p| {
        for ([_]bool{ true, false }, 0..) |zero_first, o| {
            const case = try std.fmt.allocPrint(alloc, "case{d}{d}", .{ p, o });
            defer alloc.free(case);
            try tmp.dir.makeDir(case);
            var case_dir = try tmp.dir.openDir(case, .{});
            defer case_dir.close();
            if (zero_first) {
                try writeEntryIn(alloc, case_dir, hash, 0, permutation.zero);
                try writeEntryIn(alloc, case_dir, hash, 1, permutation.one);
            } else {
                try writeEntryIn(alloc, case_dir, hash, 1, permutation.one);
                try writeEntryIn(alloc, case_dir, hash, 0, permutation.zero);
            }

            const base = try case_dir.realpathAlloc(alloc, ".");
            defer alloc.free(base);
            var ctx = try SslContext.initDaneVerifier();
            defer ctx.deinit();
            try std.testing.expect(try ctx.loadVerifyDirs(base));
            try std.testing.expectEqual(
                permutation.verifies,
                try leafVerifiesPurpose(alloc, &ctx, tmp.dir, server),
            );
        }
    }
}

test "SslContext: chain continuation past unusable entries follows the given semantics" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The two upstream walk variants, selected at runtime by the probe:
    // before OpenSSL 3.5.8 a broken symlink or an entry without a usable
    // certificate ends the chain; since 3.5.8 only a missing name does.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);

    const cases = [_]struct {
        name: []const u8,
        zero: enum { valid, garbage, dangling, missing },
        modern_verifies: bool,
        legacy_verifies: bool,
    }{
        .{ .name = "cvalid", .zero = .valid, .modern_verifies = true, .legacy_verifies = true },
        .{ .name = "cgarbage", .zero = .garbage, .modern_verifies = true, .legacy_verifies = false },
        .{ .name = "cdangling", .zero = .dangling, .modern_verifies = true, .legacy_verifies = false },
        .{ .name = "cmissing", .zero = .missing, .modern_verifies = false, .legacy_verifies = false },
    };
    for (cases) |case| {
        try tmp.dir.makeDir(case.name);
        var case_dir = try tmp.dir.openDir(case.name, .{});
        defer case_dir.close();
        switch (case.zero) {
            .valid => try writeEntryIn(alloc, case_dir, hash, 0, ca_pem),
            .garbage => try writeEntryIn(alloc, case_dir, hash, 0, "not a certificate\n"),
            .dangling => {
                const link = try std.fmt.allocPrint(alloc, "{s}.0", .{hash});
                defer alloc.free(link);
                try case_dir.symLink("/nonexistent-target", link, .{});
            },
            .missing => {},
        }
        try writeEntryIn(alloc, case_dir, hash, 1, ca_pem);

        const base = try case_dir.realpathAlloc(alloc, ".");
        defer alloc.free(base);
        const variants = .{ .modern, .legacy };
        const wants = .{ case.modern_verifies, case.legacy_verifies };
        inline for (variants, wants) |semantics, want| {
            var ctx = try SslContext.initDaneVerifier();
            defer ctx.deinit();
            var claimed = std.AutoHashMap(u32, void).init(alloc);
            defer claimed.deinit();
            _ = try ctx.loadVerifyDir(base, &claimed, semantics);
            try std.testing.expectEqual(want, try leafVerifies(alloc, &ctx, tmp.dir));
        }
    }
}

test "capathChainSemantics probes the linked OpenSSL once and stably" {
    const first = try capathChainSemantics();
    const second = try capathChainSemantics();
    try std.testing.expectEqual(first, second);
}
