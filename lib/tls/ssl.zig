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
/// Upstream OpenSSL 3.5.8 changed the walk of `<hash>.<n>` entries in
/// two independent ways: a broken symlink stopped ending the chain, and
/// an entry whose load fails stopped ending it (upstream
/// `crypto/x509/by_dir.c`, the only behavioural change in the 3.5.7 to
/// 3.5.8 diff). Before it, both end the chain exactly like a missing
/// name. The two dimensions are independent because a downstream may
/// backport one change without the other, so they are probed separately
/// and carried separately. Which semantics a build links is not a
/// function of the OpenSSL version number, since downstreams backport,
/// so they are probed behaviourally, never inferred. Proven dimensions
/// are cached for the process; an unproven dimension is probed again at
/// the next setup, so a transient scratch fault does not degrade the
/// process permanently.
/// Every combination is supported: the walk continues past unusable
/// entries in a dimension only when the probe has positively proven the
/// continuation, and stops otherwise. The stop points then match a
/// genuinely terminating library exactly, while the paired omission of
/// undecidable ownership is deliberately stricter than one, so the
/// stop cannot move a hash to another directory. A probe that cannot
/// execute at all still fails the trust load closed.
const CapathChainSemantics = struct {
    /// A broken symlink does not end the chain: it counts as an entry
    /// and the walk continues past it.
    skip_broken_link: bool,
    /// An entry whose load fails does not end the chain: it counts as
    /// an entry and the walk continues past it, keeping whatever
    /// certificates were read before the failure.
    skip_load_failure: bool,
    /// The broken-link dimension is unproven: the walk stops at broken
    /// links not because the library is known to, but because
    /// continuation could not be proven. A chain that meets one before
    /// the truncated walk has established the directory as the hash's
    /// owner has an undecidable owner and is omitted from every
    /// directory. Always false in the forced test presets, which
    /// emulate one library exactly.
    unproven_broken_link: bool = false,
    /// The load-failure dimension is unproven, with the same omission
    /// rule as unproven_broken_link.
    unproven_load_failure: bool = false,

    /// Upstream OpenSSL before 3.5.8.
    const legacy: CapathChainSemantics = .{
        .skip_broken_link = false,
        .skip_load_failure = false,
    };
    /// Upstream OpenSSL 3.5.8 and later.
    const modern: CapathChainSemantics = .{
        .skip_broken_link = true,
        .skip_load_failure = true,
    };
    /// The production fallback when neither dimension could be proven:
    /// the walk stops at every unusable entry and ambiguous ownership
    /// is omitted rather than handed to the next directory.
    const unproven: CapathChainSemantics = .{
        .skip_broken_link = false,
        .skip_load_failure = false,
        .unproven_broken_link = true,
        .unproven_load_failure = true,
    };
};

// Per-dimension proof bits: bit 1 = chain continuation past broken
// links proven, bit 2 = continuation past load failures proven. Bits
// accumulate monotonically with fetchOr and are never cleared: a proof
// is a fact about the linked library, while the absence of a bit is
// not a fact at all - it means the dimension has not been proven yet,
// so a later setup probes it again. A racing second probe is benign:
// it writes only inside its own private directory and whatever it
// proves merges into the same bits.
var probed_chain_semantics = std.atomic.Value(u8).init(0);

const proven_skip_broken_link: u8 = 2;
const proven_skip_load_failure: u8 = 4;

fn decodeChainSemantics(value: u8) CapathChainSemantics {
    return .{
        .skip_broken_link = value & proven_skip_broken_link != 0,
        .skip_load_failure = value & proven_skip_load_failure != 0,
        .unproven_broken_link = value & proven_skip_broken_link == 0,
        .unproven_load_failure = value & proven_skip_load_failure == 0,
    };
}

/// The chain-walk semantics the trust load applies, per dimension:
/// continuation where the probe has proven it, termination everywhere
/// else. Termination alone is not conservative across an ordered
/// directory list - which directory owns a hash can depend on where
/// the chain stopped - so the walk pairs it with the omission of
/// undecidable ownership, and that pair is the fail-closed outcome in
/// both dimensions: it can drop anchors behind unusable entries, never
/// move a subject's trust from one anchor of it to another. The pair
/// is a deliberate choice, stricter than upstream even on a genuinely
/// terminating library, where the lookup would hand the hash to the
/// next directory: the omission exists exactly because that hand-off
/// can substitute the anchor. An unproven dimension degrades to the
/// pair with a warning rather than being published as a classification
/// of the library.
fn capathChainSemantics(scratch_dir: []const u8) error{CapathProbeFailed}!CapathChainSemantics {
    const both = proven_skip_broken_link | proven_skip_load_failure;
    var proven = probed_chain_semantics.load(.acquire);
    if (proven & both == both) return decodeChainSemantics(proven);
    const evidence = try probeCapathChainSemantics(scratch_dir);
    var bits: u8 = 0;
    if (evidence.skip_broken_link) bits |= proven_skip_broken_link;
    if (evidence.skip_load_failure) bits |= proven_skip_load_failure;
    if (bits != 0)
        proven = probed_chain_semantics.fetchOr(bits, .acq_rel) | bits;
    const log = std.log.scoped(.ssl);
    if (proven & proven_skip_broken_link == 0)
        log.warn(
            "capath probe: continuation of hash chains past broken links is unproven; " ++
                "the trust walk stops at them and a hash whose owner that leaves " ++
                "undecidable is omitted from every directory - the deliberate fail-closed " ++
                "choice; on a continuing library anchors may be missing",
            .{},
        );
    if (proven & proven_skip_load_failure == 0)
        log.warn(
            "capath probe: continuation of hash chains past unloadable entries is unproven; " ++
                "the trust walk stops at them and a hash whose owner that leaves " ++
                "undecidable is omitted from every directory - the deliberate fail-closed " ++
                "choice; on a continuing library anchors may be missing",
            .{},
        );
    return decodeChainSemantics(proven);
}

/// Probe the chain-walk behaviour of the linked OpenSSL by feeding its
/// own lazy lookup discriminating fixtures in a private scratch tree,
/// one directory per dimension. Each directory's discriminant chain
/// puts garbage (`lf`) or a dangling symlink (`bl`) at `<hashA>.0`,
/// with the probe certificate at both `<hashA>.1` and `<hashA>.2`.
///
/// Only a positive answer is evidence: finding the issuer behind the
/// unusable start proves the library continues chains past it, and no
/// fault can produce that positive falsely - it requires the library
/// itself to open, parse and match the certificate. The copy at `.2`
/// strengthens the proof against read faults: a library that continues
/// treats an unreadable `.1` as one more entry to skip and still
/// reaches `.2`. A negative answer proves nothing, because a scratch
/// fault can terminate the walk exactly the way a genuinely
/// terminating library does (in upstream 3.5.9 any failed metadata
/// lookup ends the suffix walk, not only a missing name, so even a
/// faulted stat on one entry is indistinguishable from termination).
/// The caller therefore treats negatives as inconclusive and never
/// publishes them as a classification.
///
/// The certificate is generated in memory (no fixed point in the
/// filesystem matters) and the probe costs one EC key generation per
/// execution. `scratch_dir` must be a directory the caller trusts for
/// private scratch; the tree below it is removed again before the
/// probe returns, and a removal failure surfaces in the log. A probe
/// that cannot execute at all - no scratch, no key generation, no
/// fixture writes - fails closed, since nothing about the environment
/// can be trusted then.
fn probeCapathChainSemantics(
    scratch_dir: []const u8,
) error{CapathProbeFailed}!CapathChainSemantics {
    const xa = try genCapathProbeCert("xmppd-capath-probe");
    defer c.X509_free(xa);

    if (scratch_dir.len == 0 or scratch_dir.len > 180) return error.CapathProbeFailed;
    var root_buf: [256]u8 = undefined;
    @memcpy(root_buf[0..scratch_dir.len], scratch_dir);
    const suffix = "/xmppd-capath-probe.XXXXXX";
    @memcpy(root_buf[scratch_dir.len..][0..suffix.len], suffix);
    root_buf[scratch_dir.len + suffix.len] = 0;
    const root_z: [*:0]u8 = @ptrCast(&root_buf);
    if (mkdtemp(root_z) == null) return error.CapathProbeFailed;
    const root_len = std.mem.len(root_z);
    const root = root_buf[0..root_len];
    defer cleanupProbeTree(root);

    const pem_a = try pemEncodeProbeCert(xa);
    defer std.heap.c_allocator.free(pem_a);

    try writeProbeFixtures(root, xa, pem_a);
    return classifyProbeResults(xa, root);
}

/// The subject hash of one probe certificate, truncated to the 32 bits
/// the rehash filename format uses.
fn probeSubjectHash(x: *c.X509) u32 {
    return @truncate(c.X509_subject_name_hash(x));
}

/// Write the two discriminating fixture directories, each holding the
/// discriminant chain of the probe certificate: `lf` puts garbage at
/// the chain start, `bl` a dangling symlink, and the certificate waits
/// behind both at `.1` and `.2`.
fn writeProbeFixtures(
    root: []const u8,
    xa: *c.X509,
    pem_a: []const u8,
) error{CapathProbeFailed}!void {
    const hash_a = probeSubjectHash(xa);
    for ([_][]const u8{ "lf", "bl" }) |sub| {
        try writeProbeEntry(root, sub, hash_a, 1, pem_a);
        try writeProbeEntry(root, sub, hash_a, 2, pem_a);
    }
    try writeProbeEntry(root, "lf", hash_a, 0, "not a certificate\n");
    try writeProbeLink(root, "bl", hash_a);
}

/// Ask the linked library's lazy lookup the discriminating questions.
/// True answers are proof of continuation; false answers are not proof
/// of termination and simply mean the dimension stays unproven.
fn classifyProbeResults(
    xa: *c.X509,
    root: []const u8,
) error{CapathProbeFailed}!CapathChainSemantics {
    return .{
        .skip_broken_link = try capathProbeLookupFindsIssuer(xa, root, "bl"),
        .skip_load_failure = try capathProbeLookupFindsIssuer(xa, root, "lf"),
    };
}

/// Remove the probe tree, reporting a removal failure instead of
/// discarding it: debris in a private scratch directory points at a
/// filesystem problem the operator should know about.
fn cleanupProbeTree(root: []const u8) void {
    // cwd-relative rather than deleteTreeAbsolute: the scratch directory
    // the caller passes may be spelled either way.
    std.fs.cwd().deleteTree(root) catch |err| {
        const log = std.log.scoped(.ssl);
        log.warn("capath probe scratch tree {s}: removal failed ({})", .{ root, err });
    };
}

/// The probe certificate: self-signed, freshly generated each time, so
/// the probe never depends on a fixed point in the filesystem.
fn genCapathProbeCert(cn: [:0]const u8) error{CapathProbeFailed}!*c.X509 {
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
    const added = c.X509_NAME_add_entry_by_txt(
        name,
        "CN",
        c.MBSTRING_ASC,
        cn.ptr,
        -1,
        -1,
        0,
    );
    if (added != 1) return error.CapathProbeFailed;
    if (c.X509_set_issuer_name(x, name) != 1) return error.CapathProbeFailed;
    if (c.X509_set_pubkey(x, key) != 1) return error.CapathProbeFailed;
    if (c.X509_sign(x, key, c.EVP_sha256()) == 0) return error.CapathProbeFailed;
    return x;
}

/// PEM-encode the certificate in memory. Caller owns the returned slice.
fn pemEncodeProbeCert(x: *c.X509) error{CapathProbeFailed}![]u8 {
    const bio = c.BIO_new(c.BIO_s_mem()) orelse return error.CapathProbeFailed;
    defer _ = c.BIO_free(bio);
    if (c.PEM_write_bio_X509(bio, x) != 1) return error.CapathProbeFailed;
    var ptr: ?[*]u8 = null;
    const len = c.BIO_get_mem_data(bio, &ptr);
    if (len <= 0 or ptr == null) return error.CapathProbeFailed;
    return std.heap.c_allocator.dupe(u8, ptr.?[0..@intCast(len)]) catch
        return error.CapathProbeFailed;
}

/// The fixture path `<root>/<sub>`; the subdirectory is created on first
/// use. Writes the result into `buf` as a sentinel-terminated string.
fn probeSubdir(buf: []u8, root: []const u8, sub: []const u8) error{CapathProbeFailed}![:0]u8 {
    const path = std.fmt.bufPrintZ(buf, "{s}/{s}", .{ root, sub }) catch
        return error.CapathProbeFailed;
    std.posix.mkdir(path, 0o700) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return error.CapathProbeFailed,
    };
    return path;
}

/// Write one probe fixture file, checking the open, the write and the
/// flush: a truncated fixture would silently weaken the probe's
/// evidence.
fn writeProbeEntry(
    root: []const u8,
    sub: []const u8,
    hash: u32,
    suffix: u32,
    contents: []const u8,
) error{CapathProbeFailed}!void {
    var dir_buf: [320]u8 = undefined;
    const dir_z = try probeSubdir(&dir_buf, root, sub);
    var buf: [360]u8 = undefined;
    const file_z = std.fmt.bufPrintZ(&buf, "{s}/{x:0>8}.{d}", .{ dir_z, hash, suffix }) catch
        return error.CapathProbeFailed;
    const bio = c.BIO_new_file(file_z.ptr, "w") orelse return error.CapathProbeFailed;
    const want_len: c_int = @intCast(contents.len);
    var ok = c.BIO_write(bio, contents.ptr, want_len) == want_len;
    if (ok and c.BIO_ctrl(bio, c.BIO_CTRL_FLUSH, 0, null) != 1) ok = false;
    if (c.BIO_free(bio) != 1) return error.CapathProbeFailed;
    if (!ok) return error.CapathProbeFailed;
}

/// The dangling-symlink chain start of the broken-link discriminant.
fn writeProbeLink(root: []const u8, sub: []const u8, hash: u32) error{CapathProbeFailed}!void {
    var dir_buf: [320]u8 = undefined;
    const dir_z = try probeSubdir(&dir_buf, root, sub);
    var buf: [360]u8 = undefined;
    const link_z = std.fmt.bufPrintZ(&buf, "{s}/{x:0>8}.0", .{ dir_z, hash }) catch
        return error.CapathProbeFailed;
    std.posix.symlink("xmppd-capath-probe-nonexistent-target", link_z) catch
        return error.CapathProbeFailed;
}

/// True when the linked library's own lazy lookup, fed only the named
/// probe fixture directory, finds the issuer of the self-signed probe
/// certificate. The lookup runs in a fresh store so no earlier probe
/// directory's cache can leak into the answer. False covers the miss
/// and the internal-error outcome alike: neither is evidence of
/// anything.
fn capathProbeLookupFindsIssuer(
    x: *c.X509,
    root: []const u8,
    sub: []const u8,
) error{CapathProbeFailed}!bool {
    var buf: [360]u8 = undefined;
    const dir_z = std.fmt.bufPrintZ(&buf, "{s}/{s}", .{ root, sub }) catch
        return error.CapathProbeFailed;
    const store = c.X509_STORE_new() orelse return error.CapathProbeFailed;
    defer c.X509_STORE_free(store);
    if (c.X509_STORE_load_locations_ex(store, null, dir_z.ptr, null, null) != 1)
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
    // Only the positive is evidence. A miss and an internal lookup error
    // are both the absence of evidence - a scratch fault produces them
    // exactly the way a genuinely terminating library does - so they
    // share the inconclusive outcome rather than failing the probe.
    return found == 1;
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

/// Per-hash state of a directory-list walk. `inserted` accumulates across
/// directories exactly the way the lazy lookup's object cache does: the
/// cache is shared, so a certificate a directory retains - even one read
/// before a fatal load error in a chain that never counts an entry - is
/// visible to the next directory's cache consult. `claimed` ends the
/// walk for the hash: once a directory's consult hits, later directories
/// are never queried for it again.
const HashWalkState = struct {
    inserted: bool = false,
    claimed: bool = false,
    /// Ownership of the hash is undecidable: an unproven dimension's
    /// unusable entry ended a chain before the truncated walk had
    /// established the directory as the owner, so whether a continuing
    /// library would have claimed the hash here cannot be known. The
    /// hash is omitted from every directory rather than handed to the
    /// next one: a wrong-key certificate of the same subject must
    /// never gain the trust the real issuer loses to the omission.
    poisoned: bool = false,
};

/// Load every CA certificate of one PEM bundle file into the store,
/// replicating X509_load_cert_file_ex semantics exactly: certificates
/// read before a fatal mid-file PEM error stay in the store even though
/// the load as a whole fails, and the verdict is false when the file
/// cannot be opened, holds no certificate or ends on a fatal error.
/// Plain and TRUSTED blocks both read through the AUX reader, so trust
/// and reject metadata survives on the objects.
fn loadTrustBundle(store: *c.X509_STORE, path: [*:0]const u8) error{OutOfMemory}!bool {
    const bio = c.BIO_new_file(path, "r") orelse return false;
    defer _ = c.BIO_free(bio);

    var certs: u32 = 0;
    while (c.PEM_read_bio_X509_AUX(bio, null, null, null)) |cert| {
        certs += 1;
        // Duplicates report success without error on OpenSSL 3.x, so a
        // failure here is genuine: the anchor did not reach the store,
        // and reporting the file as loaded behind that is not an option.
        if (c.X509_STORE_add_cert(store, cert) != 1) {
            c.X509_free(cert);
            return error.OutOfMemory;
        }
        c.X509_free(cert);
    }
    if (certs == 0) return false;
    return errReason(c.ERR_peek_last_error()) == pem_r_no_start_line;
}

/// The existence classification of one hashed-directory entry. The lazy
/// lookup's two OpenSSL variants differ exactly in how they treat the
/// non-present cases, so the walk needs all three states rather than a
/// boolean: genuinely absent, present-but-dangling (lstat succeeds,
/// following the link fails) and present.
const EntryPresence = enum { missing, dangling, present };

fn classifyVerifyDirEntry(dir_path: []const u8, name: []const u8) EntryPresence {
    var buf: [1024]u8 = undefined;
    const len = dir_path.len + 1 + name.len;
    if (len >= buf.len) return .missing;
    @memcpy(buf[0..dir_path.len], dir_path);
    buf[dir_path.len] = '/';
    @memcpy(buf[dir_path.len + 1 ..][0..name.len], name);
    buf[len] = 0;

    const path_z: [:0]const u8 = buf[0..len :0];
    _ = std.posix.fstatatZ(std.posix.AT.FDCWD, path_z, std.posix.AT.SYMLINK_NOFOLLOW) catch
        return .missing;
    _ = std.posix.fstatatZ(std.posix.AT.FDCWD, path_z, 0) catch
        return .dangling;
    return .present;
}

/// The result of walking one hash's chain in one directory: how many
/// entries count toward the lazy lookup's cache-consult gate under the
/// probed semantics, and whether the chain yielded any certificate whose
/// subject hash matches. The yielded certificates themselves are already
/// in the store by then, exactly as the lazy lookup's cache retains even
/// the certificates read before a fatal load error.
const ChainWalk = struct {
    counted: u32,
    yielded: bool,
    /// The chain met an unproven dimension's unusable entry before the
    /// truncated walk established this directory as the owner: whether
    /// a continuing library would have owned the hash here is
    /// undecidable.
    owner_undecidable: bool = false,
};

/// Whether the truncated walk has already established the directory as
/// the owner of the hash, gated exactly the way the cache consult is:
/// at least one counted entry here and a matching certificate visible,
/// retained by this chain or inserted by an earlier directory's walk.
/// Once ownership is established a later stop can only drop anchors of
/// the suffixes past it; the owner is the same under every semantics.
fn walkOwnershipEstablished(counted: u32, prior_inserted: bool, chain_yields: usize) bool {
    return counted > 0 and (prior_inserted or chain_yields > 0);
}

/// Walk one hash's chain in one directory in ascending suffix order,
/// inserting the certificates the lazy lookup would retain. The chain
/// starts at suffix zero and a numeric gap ends it in every semantics;
/// what else ends it depends on the probed dimensions of the linked
/// OpenSSL: a dangling symlink ends it unless skip_broken_link, a failed
/// load ends it unless skip_load_failure. Entries counted toward the
/// cache-consult gate are the ones the walk steps past in either
/// direction, mirroring the upstream counter: successful loads always
/// count, skipped unusable entries count, the entry that ends the chain
/// never does. Insertion happens in walk order, so where a certificate
/// appears at several suffixes the earliest one supplies the effective
/// trust policy, exactly as the lazy lookup's insertion order does.
///
/// `prior_inserted` is the cross-directory visibility of the shared
/// object cache: a matching certificate an earlier directory retained.
/// A counted entry alone does not establish ownership, because a
/// correctly parsed entry can count while yielding no certificate of
/// the hash - a foreign subject sharing the entry, or an unusable
/// entry skipped under a proven continuation dimension.
fn walkHashChain(
    store: *c.X509_STORE,
    dir_path: []const u8,
    entries: []const HashedEntry,
    semantics: CapathChainSemantics,
    prior_inserted: bool,
    alloc: std.mem.Allocator,
) error{OutOfMemory}!ChainWalk {
    var yields: std.ArrayList(*c.X509) = .empty;
    defer {
        for (yields.items) |cert| c.X509_free(cert);
        yields.deinit(alloc);
    }

    var expected: u32 = 0;
    var counted: u32 = 0;
    var undecidable = false;
    for (entries) |entry| {
        if (entry.suffix != expected) break;
        switch (classifyVerifyDirEntry(dir_path, entry.name)) {
            .missing => break,
            .dangling => {
                if (!semantics.skip_broken_link) {
                    if (semantics.unproven_broken_link and
                        !walkOwnershipEstablished(counted, prior_inserted, yields.items.len))
                        undecidable = true;
                    break;
                }
                expected += 1;
                counted += 1;
                continue;
            },
            .present => {
                const load_ok = try scanVerifyDirEntry(
                    alloc,
                    dir_path,
                    entry.name,
                    entries[0].hash,
                    &yields,
                );
                // Ownership is judged after the scan, so the
                // certificates a fatally failing entry retains count
                // toward visibility exactly as the lazy lookup's cache
                // consult counts them.
                if (!load_ok and !semantics.skip_load_failure) {
                    if (semantics.unproven_load_failure and
                        !walkOwnershipEstablished(counted, prior_inserted, yields.items.len))
                        undecidable = true;
                    break;
                }
                expected += 1;
                counted += 1;
            },
        }
    }

    // An undecidable hash is omitted, not inserted: even certificates
    // retained before a fatal load error stay out, since an omitted
    // hash must contribute no anchor at all.
    if (!undecidable) {
        for (yields.items) |cert| {
            // Duplicates report success without error on OpenSSL 3.x, so
            // overlapping anchors cost nothing (probed on 3.5.9) and a
            // failure here is genuine: the certificate did not reach the
            // store and the walk must not report it as inserted.
            if (c.X509_STORE_add_cert(store, cert) != 1) return error.OutOfMemory;
        }
    }
    return .{
        .counted = counted,
        .yielded = yields.items.len > 0 and !undecidable,
        .owner_undecidable = undecidable,
    };
}

/// What one location's hashed directories produced: whether at least
/// one anchor loaded, and whether any hash was omitted as undecidable.
/// The distinction matters to the trust-source selection: a location
/// emptied by deliberate omission is present, not absent, so the
/// absence signal must never be derived from the load count alone.
const DirsLoad = struct {
    loaded: bool,
    omitted: bool,
};

/// Eagerly load every reachable certificate of the hashed directories
/// in the openssl-rehash(1) layout into the store, so verification never
/// consults the filesystem. Reachable is what the lazy CApath lookup
/// could find on a cold lookup, under the chain-walk semantics of the
/// linked OpenSSL itself, probed behaviourally rather than inferred
/// from a version number: upstream OpenSSL 3.5.8 changed
/// whether a broken symlink or an unusable entry ends the `<hash>.<n>`
/// chain, and downstreams backport either change independently. The
/// probe runs only when some directory actually holds canonical
/// entries, so a bundle-only configuration never needs the scratch
/// directory at all, and a dimension it cannot prove stays unproven
/// rather than cached, so the next setup probes it again. `forced`
/// overrides the probe and exists for the test-suite; production
/// passes null.
///
/// The lookup constructs `%08lx.%d` names, so only lowercase canonical
/// names exist for it; the chain starts at `<hash>.0` and walks
/// ascending numeric suffixes, so entries insert in that order
/// regardless of directory enumeration order and the earliest suffix's
/// copy supplies the effective trust policy of a duplicated certificate;
/// and a certificate inside an entry is found only when the entry sits
/// under its own subject hash. Entries and certificates failing any of
/// these rules are skipped.
///
/// Directories are consulted in list order. A hash is owned by the
/// first directory whose cache consult would hit, and the consult is
/// gated exactly the way the lazy lookup gates it: the directory must
/// have counted at least one chain entry (a successful load, or a
/// skipped unusable entry under the continuation dimensions), and a
/// matching certificate must be visible - inserted by this walk so far,
/// including a certificate an earlier directory retained before a fatal
/// load error without ever counting an entry. A directory that counts
/// nothing, or whose consult would miss, does not own the hash and the
/// next directory is consulted. One exception owns nothing and stops
/// the list: when a dimension is unproven and a chain meets one of its
/// unusable entries before the truncated walk has satisfied that
/// ownership gate, whether a continuing library would have claimed the
/// hash there is undecidable - the counted prefix alone does not
/// decide it, because an entry can count while yielding no certificate
/// of the hash. Handing the hash to the next directory could then
/// substitute one anchor of the subject for another, so the hash is
/// omitted from every directory instead, with a warning naming it.
///
/// Parity with the lazy lookup is therefore exact only where the probe
/// has positively proven both continuation dimensions; where it has
/// not, the walk is the terminating walk with the omission above, and
/// the anchors it can drop are the ones past unusable entries and the
/// hashes whose ownership is undecidable. Substitution is what the
/// omission exists to prevent: an inconclusive probe must never move
/// the trust of a subject from one anchor of it to another.
///
/// The cold-lookup qualification is deliberate: the lazy lookup reads
/// whole entries into the store cache, so once a shared store has
/// verified a leaf of the hash-matching certificate, a foreign
/// certificate sharing its entry is cached as well and chains can then
/// build through it, while this walk never imports it here. That
/// asymmetry is kept as a fail-closed exclusion: a certificate the
/// lookup was never asked about stays out of the trust store rather
/// than widening what the store accepts.
fn loadVerifyDirs(
    store: *c.X509_STORE,
    dirs: []const u8,
    probe_dir: []const u8,
    forced: ?CapathChainSemantics,
) error{ OutOfMemory, CapathProbeFailed }!DirsLoad {
    var states = std.AutoHashMap(u32, HashWalkState).init(std.heap.c_allocator);
    defer states.deinit();

    var loaded = false;
    var semantics: ?CapathChainSemantics = forced;
    var paths = std.mem.tokenizeScalar(u8, dirs, std.fs.path.delimiter);
    while (paths.next()) |path| {
        if (try loadVerifyDir(store, path, &states, &semantics, probe_dir)) loaded = true;
    }
    var omitted = false;
    var it = states.valueIterator();
    while (it.next()) |state| {
        if (state.poisoned) omitted = true;
    }
    return .{ .loaded = loaded, .omitted = omitted };
}

fn loadVerifyDir(
    store: *c.X509_STORE,
    path: []const u8,
    states: *std.AutoHashMap(u32, HashWalkState),
    semantics: *?CapathChainSemantics,
    probe_dir: []const u8,
) error{ OutOfMemory, CapathProbeFailed }!bool {
    var arena = std.heap.ArenaAllocator.init(std.heap.c_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const entries = try readHashedEntries(path, alloc) orelse return false;
    if (entries.len == 0) return false;
    if (semantics.* == null) semantics.* = try capathChainSemantics(probe_dir);
    const walk_semantics = semantics.*.?;

    var loaded = false;
    var index: usize = 0;
    while (index < entries.len) {
        var end = index + 1;
        while (end < entries.len and entries[end].hash == entries[index].hash) end += 1;
        if (try walkHashGroup(
            store,
            path,
            entries[index..end],
            states,
            walk_semantics,
            alloc,
        )) loaded = true;
        index = end;
    }
    return loaded;
}

/// Walk one hash's entries of a directory and update the hash's walk
/// state: anything the chain yields is visible to later directories,
/// exactly like the shared object cache of the lazy lookup, and the hash
/// is claimed when this directory's cache consult would hit - at least
/// one counted entry here and a matching certificate visible from
/// anything inserted so far, this directory's own yields included.
fn walkHashGroup(
    store: *c.X509_STORE,
    path: []const u8,
    group: []const HashedEntry,
    states: *std.AutoHashMap(u32, HashWalkState),
    semantics: CapathChainSemantics,
    alloc: std.mem.Allocator,
) error{OutOfMemory}!bool {
    const gop = try states.getOrPut(group[0].hash);
    if (!gop.found_existing) gop.value_ptr.* = .{};
    if (gop.value_ptr.claimed or gop.value_ptr.poisoned) return false;
    const walk = try walkHashChain(store, path, group, semantics, gop.value_ptr.inserted, alloc);
    if (walk.owner_undecidable) {
        gop.value_ptr.poisoned = true;
        const log = std.log.scoped(.ssl);
        log.warn(
            "trust directory {s}: hash {x:0>8} omitted from every directory: continuation " ++
                "unproven and an unusable chain entry stopped the walk before ownership was established",
            .{ path, group[0].hash },
        );
        return false;
    }
    if (walk.yielded) gop.value_ptr.inserted = true;
    if (walk.counted > 0 and gop.value_ptr.inserted)
        gop.value_ptr.claimed = true;
    return walk.yielded;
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
    /// system store in /etc/ssl only when the primary location is
    /// genuinely absent - nothing to load and nothing deliberately
    /// omitted. Probe uncertainty never selects the fallback: a primary
    /// location emptied by omission is committed as the trust source
    /// without those hashes, with a warning. Returns
    /// error.NoTrustAnchors when no location holds a CA certificate, in
    /// which case nothing was loaded.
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
        probe_dir: []const u8,
    ) error{ NoTrustAnchors, OutOfMemory, CapathProbeFailed }!void {
        const file_env = trustEnv(c.X509_get_default_cert_file_env());
        const dirs_env = trustEnv(c.X509_get_default_cert_dir_env());
        if (try self.stageAndCommit(.{
            .file = file_env orelse c.X509_get_default_cert_file(),
            .dirs = dirs_env orelse c.X509_get_default_cert_dir(),
        }, probe_dir, null)) return;

        const configured = file_env != null or dirs_env != null;
        if (builtin.os.tag == .freebsd and !configured) {
            if (try self.stageAndCommit(freebsd_trust_location, probe_dir, null)) return;
        }
        return error.NoTrustAnchors;
    }

    /// Stage one store location in a scratch X509_STORE and commit it
    /// atomically on success. True when the location is present - it
    /// supplied at least one anchor, or deliberate omission decided
    /// what it contributes. The transaction is what the startup warning
    /// means: when this returns an error the context's store is
    /// untouched, so "usages 0/1 and the PKIX fallback will fail" is
    /// exactly true - not a bundle that made it in before the failure
    /// while the diagnostic claims otherwise. Pre-existing anchors are
    /// copied into the staging store first, so a successful load never
    /// narrows what was already trusted. A missing file or directory is
    /// an expected outcome and stays off the error queue; bookkeeping
    /// allocation failures and a failed chain-semantics probe
    /// propagate.
    ///
    /// The omission case commits rather than reporting absence: when
    /// probe uncertainty empties the location of every anchor it could
    /// have supplied, the location is still the configured trust
    /// source, so the store is committed without those hashes - with a
    /// warning - instead of letting the caller select another trust
    /// source. The commit publishes only what a genuinely empty
    /// location would: the pre-existing anchors and verification
    /// parameters, never certificate material a failed load retained
    /// before reporting failure. Absence is only the genuine kind:
    /// nothing to load and nothing omitted.
    fn stageAndCommit(
        self: *SslContext,
        location: TrustLocation,
        probe_dir: []const u8,
        forced: ?CapathChainSemantics,
    ) error{ OutOfMemory, CapathProbeFailed }!bool {
        var staging = c.X509_STORE_new() orelse return error.OutOfMemory;
        var committed = false;
        defer if (!committed) c.X509_STORE_free(staging);

        try self.copyStoreAnchorsInto(staging);
        const outcome = try stageTrustLocation(staging, location, probe_dir, forced);
        if (!outcome.loaded and !outcome.omitted) return false;
        if (!outcome.loaded) {
            const log = std.log.scoped(.ssl);
            log.warn(
                "trust location {s}: no anchor of the location loads outside the hashes " ++
                    "omitted as undecidable; the commit carries the pre-existing anchors " ++
                    "alone rather than selecting another trust source",
                .{std.mem.span(location.dirs)},
            );
            // The omission keeps the location selected; it does not
            // publish anything the failed loads produced. The staging
            // store can hold certificates a fatally failing bundle read
            // before its error, exactly the material the discarded
            // transaction of a genuinely absent location would never
            // publish, so the commit starts over from the pre-existing
            // anchors and verification parameters alone.
            const clean = c.X509_STORE_new() orelse return error.OutOfMemory;
            errdefer c.X509_STORE_free(clean);
            try self.copyStoreAnchorsInto(clean);
            c.X509_STORE_free(staging);
            staging = clean;
        }
        // Ownership of the staging store passes to the context here and
        // the previous store is released inside OpenSSL.
        c.SSL_CTX_set_cert_store(self.ctx, staging);
        committed = true;
        return true;
    }

    /// Copy the certificate anchors already in the context's store into
    /// the staging store, so the atomic commit never drops trust that
    /// was loaded before loadSystemTrust ran. The objects are shared by
    /// reference: trust and reject metadata rides on them unchanged.
    /// The verification parameters come along too: the store swap would
    /// otherwise silently drop a purpose or flags configured before the
    /// load.
    fn copyStoreAnchorsInto(self: *SslContext, staging: *c.X509_STORE) error{OutOfMemory}!void {
        const current = c.SSL_CTX_get_cert_store(self.ctx);
        const params = c.X509_STORE_get0_param(staging);
        if (c.X509_VERIFY_PARAM_set1(params, c.X509_STORE_get0_param(current)) != 1)
            return error.OutOfMemory;
        const objects = c.X509_STORE_get0_objects(current);
        const count = c.OPENSSL_sk_num(@ptrCast(objects));
        var index: c_int = 0;
        while (index < count) : (index += 1) {
            const obj: ?*c.X509_OBJECT = @ptrCast(c.OPENSSL_sk_value(@ptrCast(objects), index));
            const object = obj orelse continue;
            if (c.X509_OBJECT_get_type(object) != c.X509_LU_X509) continue;
            const cert = c.X509_OBJECT_get0_X509(object) orelse continue;
            if (c.X509_STORE_add_cert(staging, cert) != 1) return error.OutOfMemory;
        }
    }

    /// Add one store location to the staging store. Nothing leaves the
    /// staging store here: the commit is stageAndCommit's store swap
    /// alone.
    fn stageTrustLocation(
        staging: *c.X509_STORE,
        location: TrustLocation,
        probe_dir: []const u8,
        forced: ?CapathChainSemantics,
    ) error{ OutOfMemory, CapathProbeFailed }!DirsLoad {
        _ = c.ERR_set_mark();
        defer _ = c.ERR_pop_to_mark();

        const file_loaded = try loadTrustBundle(staging, location.file);
        const dirs = std.mem.span(location.dirs);
        const outcome = try loadVerifyDirs(staging, dirs, probe_dir, forced);
        return .{
            .loaded = file_loaded or outcome.loaded,
            .omitted = outcome.omitted,
        };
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

/// The number of certificate anchors in the context's store: ownership
/// regressions pin which anchors made it in, not only the verdict.
fn countStoreCerts(ctx: *SslContext) usize {
    const objects = c.X509_STORE_get0_objects(c.SSL_CTX_get_cert_store(ctx.ctx));
    const count = c.OPENSSL_sk_num(@ptrCast(objects));
    var certs: usize = 0;
    var index: c_int = 0;
    while (index < count) : (index += 1) {
        const obj: ?*c.X509_OBJECT = @ptrCast(c.OPENSSL_sk_value(@ptrCast(objects), index));
        const object = obj orelse continue;
        if (c.X509_OBJECT_get_type(object) == c.X509_LU_X509) certs += 1;
    }
    return certs;
}

/// Load hashed directories into the context's store with explicit chain
/// semantics. The scenario tests pin behaviour per variant, so they must
/// not depend on which library the host happens to link: forcing the
/// semantics keeps them deterministic everywhere, and the probe never
/// runs, so no scratch directory is needed either.
fn loadDirsExplicit(
    ctx: *SslContext,
    dirs: []const u8,
    semantics: CapathChainSemantics,
) error{ OutOfMemory, CapathProbeFailed }!bool {
    const store = c.SSL_CTX_get_cert_store(ctx.ctx) orelse return error.OutOfMemory;
    return (try loadVerifyDirs(store, dirs, "", semantics)).loaded;
}

/// Load hashed directories through the production probing path, exactly
/// as the daemon does. The probe's scratch tree lives inside the test's
/// own temporary directory.
fn loadDirsProbed(
    alloc: std.mem.Allocator,
    ctx: *SslContext,
    dirs: []const u8,
    scratch_base: std.fs.Dir,
) error{ OutOfMemory, CapathProbeFailed }!bool {
    const probe_dir = scratch_base.realpathAlloc(alloc, ".") catch return error.OutOfMemory;
    defer alloc.free(probe_dir);
    const store = c.SSL_CTX_get_cert_store(ctx.ctx) orelse return error.OutOfMemory;
    return (try loadVerifyDirs(store, dirs, probe_dir, null)).loaded;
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
    try std.testing.expect(try loadDirsProbed(alloc, &ctx, certs, tmp.dir));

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
    try std.testing.expect(!(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern)));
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
    try std.testing.expect(!(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern)));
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
    try std.testing.expect(!(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern)));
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
    try std.testing.expect(!(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern)));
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
    try std.testing.expect(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern));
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
    try std.testing.expect(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern));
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
    try std.testing.expect(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern));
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
    try std.testing.expect(try loadDirsExplicit(&shadow_first, dirs, CapathChainSemantics.modern));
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
    try std.testing.expect(try loadDirsExplicit(&issuer_first, dirs, CapathChainSemantics.modern));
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
    try std.testing.expect(try loadDirsExplicit(&empty_first, dirs, CapathChainSemantics.modern));
    try std.testing.expect(try leafVerifies(alloc, &empty_first, tmp.dir));

    // A garbage chain start in the first directory yields nothing either,
    // so it does not shadow the second directory's issuer.
    try writeEntryIn(alloc, d1, hash, 0, "not a certificate\n");
    var garbage_first = try SslContext.initDaneVerifier();
    defer garbage_first.deinit();
    try std.testing.expect(try loadDirsExplicit(&garbage_first, dirs, CapathChainSemantics.modern));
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
    try std.testing.expect(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern));
    try std.testing.expect(try leafVerifies(alloc, &ctx, tmp.dir));

    // Removing the link makes the chain start genuinely missing, and the
    // valid entry behind the gap becomes unreachable again.
    try tmp.dir.deleteTree("certs");
    try tmp.dir.makeDir("certs");
    try writeHashedEntry(alloc, tmp.dir, hash, 1, ca_pem);
    var gap = try SslContext.initDaneVerifier();
    defer gap.deinit();
    try std.testing.expect(!(try loadDirsExplicit(&gap, certs, CapathChainSemantics.modern)));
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
    try std.testing.expect(try loadDirsExplicit(&ctx, certs, CapathChainSemantics.modern));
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
    try std.testing.expect(try loadDirsExplicit(&refusing, certs, CapathChainSemantics.modern));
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
            try std.testing.expect(try loadDirsExplicit(&ctx, base, CapathChainSemantics.modern));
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

    // The two independent upstream dimensions, selected at runtime by
    // the probe: before OpenSSL 3.5.8 a broken symlink or an entry
    // without a usable certificate ends the chain; since 3.5.8 only a
    // missing name does. A downstream may backport one change without
    // the other, so all four combinations are pinned, not just the two
    // upstream ends.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);

    const combos = [_]struct {
        semantics: CapathChainSemantics,
        garbage_verifies: bool,
        dangling_verifies: bool,
    }{
        .{
            .semantics = CapathChainSemantics.legacy,
            .garbage_verifies = false,
            .dangling_verifies = false,
        },
        .{
            .semantics = CapathChainSemantics.modern,
            .garbage_verifies = true,
            .dangling_verifies = true,
        },
        .{
            .semantics = .{ .skip_broken_link = true, .skip_load_failure = false },
            .garbage_verifies = false,
            .dangling_verifies = true,
        },
        .{
            .semantics = .{ .skip_broken_link = false, .skip_load_failure = true },
            .garbage_verifies = true,
            .dangling_verifies = false,
        },
    };
    const cases = [_]struct {
        name: []const u8,
        zero: enum { valid, garbage, dangling, missing },
    }{
        .{ .name = "cvalid", .zero = .valid },
        .{ .name = "cgarbage", .zero = .garbage },
        .{ .name = "cdangling", .zero = .dangling },
        .{ .name = "cmissing", .zero = .missing },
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
        for (combos) |combo| {
            const want = switch (case.zero) {
                .valid => true,
                .garbage => combo.garbage_verifies,
                .dangling => combo.dangling_verifies,
                .missing => false,
            };
            var ctx = try SslContext.initDaneVerifier();
            defer ctx.deinit();
            _ = try loadDirsExplicit(&ctx, base, combo.semantics);
            try std.testing.expectEqual(want, try leafVerifies(alloc, &ctx, tmp.dir));
        }
    }
}

test "capathChainSemantics returns a stable per-process answer" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const probe_dir = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(probe_dir);
    const first = try capathChainSemantics(probe_dir);
    const second = try capathChainSemantics(probe_dir);
    try std.testing.expectEqual(first, second);
}

/// Build the directory-order ownership shape in `dir`: two ordered
/// directories, the first carrying an unusable `<hash>.0` of the chosen
/// kind ahead of the shadow CA at `.1`, the second the real CA alone at
/// `.0`. Returns the colon-joined directory list, caller frees. The
/// same-subject different-key pair is what makes ownership decisive:
/// which directory claims the hash picks which anchor of the subject is
/// trusted.
fn ownershipShape(
    alloc: std.mem.Allocator,
    dir: std.fs.Dir,
    hash: []const u8,
    dangling: bool,
) ![]u8 {
    const ca_pem = try dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const shadow_pem = try dir.readFileAlloc(alloc, "shadow_ca.pem", 64 * 1024);
    defer alloc.free(shadow_pem);
    for ([_][]const u8{ "first", "second" }) |name| try dir.makeDir(name);
    var first = try dir.openDir("first", .{});
    defer first.close();
    var second = try dir.openDir("second", .{});
    defer second.close();
    if (dangling) {
        const link = try std.fmt.allocPrint(alloc, "{s}.0", .{hash});
        defer alloc.free(link);
        try first.symLink("/nonexistent-target", link, .{});
    } else {
        try writeEntryIn(alloc, first, hash, 0, "not a certificate\n");
    }
    try writeEntryIn(alloc, first, hash, 1, shadow_pem);
    try writeEntryIn(alloc, second, hash, 0, ca_pem);
    const first_base = try first.realpathAlloc(alloc, ".");
    defer alloc.free(first_base);
    const second_base = try second.realpathAlloc(alloc, ".");
    defer alloc.free(second_base);
    return std.fmt.allocPrint(alloc, "{s}:{s}", .{ first_base, second_base });
}

/// One ownership-shape outcome: the leaf verdict and the anchor count of
/// a fresh store loaded with the given semantics.
fn ownershipOutcome(
    alloc: std.mem.Allocator,
    dirs: []const u8,
    dir: std.fs.Dir,
    semantics: CapathChainSemantics,
) !struct { verifies: bool, anchors: usize } {
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    _ = try loadDirsExplicit(&ctx, dirs, semantics);
    return .{
        .verifies = try leafVerifies(alloc, &ctx, dir),
        .anchors = countStoreCerts(&ctx),
    };
}

test "SslContext: an unproven chain start omits the hash rather than handing it on" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The directory-order ownership shape, per unusable-start flavour.
    // Proven continuation: the first directory counts both entries, the
    // shadow CA claims the hash and the real issuer never loads, so the
    // leaf is rejected. Genuine termination: the chain ends at the
    // unusable start with nothing counted, the second directory owns the
    // hash and the leaf verifies - the substitution an inconclusive
    // probe would cause if it handed the hash on. Unproven: the owner is
    // undecidable, so the hash is omitted from every directory instead -
    // no anchor of the subject loads anywhere and the leaf is rejected
    // by omission, never by substitution.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try genShadowCa(alloc, tmp.dir);

    for ([_]bool{ false, true }) |dangling| {
        const dirs = try ownershipShape(alloc, tmp.dir, hash, dangling);
        defer alloc.free(dirs);

        const proven = try ownershipOutcome(alloc, dirs, tmp.dir, CapathChainSemantics.modern);
        try std.testing.expect(!proven.verifies);
        try std.testing.expectEqual(@as(usize, 1), proven.anchors);

        const terminating = try ownershipOutcome(alloc, dirs, tmp.dir, CapathChainSemantics.legacy);
        try std.testing.expect(terminating.verifies);

        const unproven = try ownershipOutcome(alloc, dirs, tmp.dir, CapathChainSemantics.unproven);
        try std.testing.expect(!unproven.verifies);
        try std.testing.expectEqual(@as(usize, 0), unproven.anchors);

        try tmp.dir.deleteTree("first");
        try tmp.dir.deleteTree("second");
    }
}

/// A CA of a different subject than the rig's, written as
/// foreign_ca.pem: an entry made of it parses and counts as a
/// successful load while yielding no certificate of the rig hash.
fn genForeignCa(alloc: std.mem.Allocator, dir: std.fs.Dir) !void {
    try test_support.run(alloc, dir, &.{
        "openssl", "req",                   "-x509",   "-newkey",                           "rsa:2048", "-nodes",
        "-subj",   "/CN=Foreign Test Root", "-addext", "basicConstraints=critical,CA:TRUE", "-days",    "1",
        "-keyout", "foreign_key.pem",       "-out",    "foreign_ca.pem",
    });
}

/// The counted-prefix ownership shape: two ordered directories, the
/// first carrying a `<hash>.0` that counts without yielding (a valid
/// foreign-subject PEM, or a dangling link skipped under a proven
/// broken-link dimension), an unloadable `<hash>.1` and the shadow CA
/// at `<hash>.2`; the second holds the real CA alone at `.0`. Returns
/// the colon-joined directory list, caller frees.
fn countedPrefixShape(
    alloc: std.mem.Allocator,
    dir: std.fs.Dir,
    hash: []const u8,
    dangling_zero: bool,
) ![]u8 {
    const ca_pem = try dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const shadow_pem = try dir.readFileAlloc(alloc, "shadow_ca.pem", 64 * 1024);
    defer alloc.free(shadow_pem);
    const foreign_pem = try dir.readFileAlloc(alloc, "foreign_ca.pem", 64 * 1024);
    defer alloc.free(foreign_pem);
    for ([_][]const u8{ "first", "second" }) |name| try dir.makeDir(name);
    var first = try dir.openDir("first", .{});
    defer first.close();
    var second = try dir.openDir("second", .{});
    defer second.close();
    if (dangling_zero) {
        const link = try std.fmt.allocPrint(alloc, "{s}.0", .{hash});
        defer alloc.free(link);
        try first.symLink("/nonexistent-target", link, .{});
    } else {
        try writeEntryIn(alloc, first, hash, 0, foreign_pem);
    }
    try writeEntryIn(alloc, first, hash, 1, "not a certificate\n");
    try writeEntryIn(alloc, first, hash, 2, shadow_pem);
    try writeEntryIn(alloc, second, hash, 0, ca_pem);
    const first_base = try first.realpathAlloc(alloc, ".");
    defer alloc.free(first_base);
    const second_base = try second.realpathAlloc(alloc, ".");
    defer alloc.free(second_base);
    return std.fmt.allocPrint(alloc, "{s}:{s}", .{ first_base, second_base });
}

test "SslContext: a counted prefix without a matching yield does not establish ownership" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The counted entry is a valid foreign-subject PEM at .0: it parses,
    // so it counts as a successful load in every semantics, but it
    // yields no certificate of the hash. Proven continuation: the walk
    // steps past the unloadable .1 into the shadow CA at .2, which
    // yields and claims, so the leaf is rejected. Genuine termination:
    // the chain ends at .1 with a counted entry and no yield, the
    // ownership gate is unsatisfied, the second directory owns the hash
    // and the leaf verifies - the substitution. Forced unproven: the
    // stop at .1 leaves the same unsatisfied gate, so the hash is
    // omitted from every directory rather than handed on.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try genShadowCa(alloc, tmp.dir);
    try genForeignCa(alloc, tmp.dir);

    const dirs = try countedPrefixShape(alloc, tmp.dir, hash, false);
    defer alloc.free(dirs);

    const proven = try ownershipOutcome(alloc, dirs, tmp.dir, CapathChainSemantics.modern);
    try std.testing.expect(!proven.verifies);
    try std.testing.expectEqual(@as(usize, 1), proven.anchors);

    const terminating = try ownershipOutcome(alloc, dirs, tmp.dir, CapathChainSemantics.legacy);
    try std.testing.expect(terminating.verifies);

    const unproven = try ownershipOutcome(alloc, dirs, tmp.dir, CapathChainSemantics.unproven);
    try std.testing.expect(!unproven.verifies);
    try std.testing.expectEqual(@as(usize, 0), unproven.anchors);
}

test "SslContext: a skipped entry in the proven dimension does not establish ownership either" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The counted entry is a dangling .0 skipped under a proven
    // broken-link dimension: skipped unusable entries count, but the
    // skip yields nothing. The load-failure dimension is the decisive
    // one here, so its genuine-termination emulation keeps broken-link
    // continuation proven, exactly the mixed library the forced
    // unproven state degrades toward.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try genShadowCa(alloc, tmp.dir);
    try genForeignCa(alloc, tmp.dir);

    const dirs = try countedPrefixShape(alloc, tmp.dir, hash, true);
    defer alloc.free(dirs);

    const proven = try ownershipOutcome(alloc, dirs, tmp.dir, CapathChainSemantics.modern);
    try std.testing.expect(!proven.verifies);
    try std.testing.expectEqual(@as(usize, 1), proven.anchors);

    const terminating = try ownershipOutcome(alloc, dirs, tmp.dir, .{
        .skip_broken_link = true,
        .skip_load_failure = false,
    });
    try std.testing.expect(terminating.verifies);

    const unproven = try ownershipOutcome(alloc, dirs, tmp.dir, .{
        .skip_broken_link = true,
        .skip_load_failure = false,
        .unproven_load_failure = true,
    });
    try std.testing.expect(!unproven.verifies);
    try std.testing.expectEqual(@as(usize, 0), unproven.anchors);
}

test "SslContext: a fatal entry neither counts nor claims; the next directory still owns the hash" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // fatal/<hash>.0 holds a wrong-key CA of the same subject followed
    // by a malformed PEM block, so its load fails fatally after
    // retaining the certificate; fatal/<hash>.1 is the real CA, and
    // good/<hash>.0 is the real CA alone. Under legacy
    // semantics the fatal chain ends at .0 without a single counted
    // entry, so the fatal directory cannot claim the hash: the lazy
    // lookup moves on and finds the anchor in good. The eager walk must
    // agree, or the cross-directory case fails closed where OpenSSL
    // verifies - a false rejection.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try genShadowCa(alloc, tmp.dir);
    const wrong_pem = try tmp.dir.readFileAlloc(alloc, "shadow_ca.pem", 64 * 1024);
    defer alloc.free(wrong_pem);
    const malformed = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    const fatal_zero = try std.fmt.allocPrint(alloc, "{s}{s}", .{ wrong_pem, malformed });
    defer alloc.free(fatal_zero);

    for ([_][]const u8{ "fatal", "good" }) |name| try tmp.dir.makeDir(name);
    var fatal_dir = try tmp.dir.openDir("fatal", .{});
    defer fatal_dir.close();
    var good_dir = try tmp.dir.openDir("good", .{});
    defer good_dir.close();
    try writeEntryIn(alloc, fatal_dir, hash, 0, fatal_zero);
    try writeEntryIn(alloc, fatal_dir, hash, 1, ca_pem);
    try writeEntryIn(alloc, good_dir, hash, 0, ca_pem);

    const fatal_base = try fatal_dir.realpathAlloc(alloc, ".");
    defer alloc.free(fatal_base);
    const good_base = try good_dir.realpathAlloc(alloc, ".");
    defer alloc.free(good_base);
    const both_dirs = try std.fmt.allocPrint(alloc, "{s}:{s}", .{ fatal_base, good_base });
    defer alloc.free(both_dirs);

    // Legacy: fatal counts nothing, claims nothing; good owns the hash.
    var legacy_both = try SslContext.initDaneVerifier();
    defer legacy_both.deinit();
    const legacy_both_sem = CapathChainSemantics.legacy;
    try std.testing.expect(try loadDirsExplicit(&legacy_both, both_dirs, legacy_both_sem));
    try std.testing.expect(try leafVerifies(alloc, &legacy_both, tmp.dir));

    // Legacy control: fatal alone never reaches .1, so nothing verifies.
    var legacy_fatal = try SslContext.initDaneVerifier();
    defer legacy_fatal.deinit();
    const legacy_fatal_sem = CapathChainSemantics.legacy;
    try std.testing.expect(try loadDirsExplicit(&legacy_fatal, fatal_base, legacy_fatal_sem));
    try std.testing.expect(!(try leafVerifies(alloc, &legacy_fatal, tmp.dir)));

    // Modern control: the chain continues past the fatal entry into .1,
    // so even fatal alone yields the real CA.
    var modern_fatal = try SslContext.initDaneVerifier();
    defer modern_fatal.deinit();
    const modern_fatal_sem = CapathChainSemantics.modern;
    try std.testing.expect(try loadDirsExplicit(&modern_fatal, fatal_base, modern_fatal_sem));
    try std.testing.expect(try leafVerifies(alloc, &modern_fatal, tmp.dir));
}

/// The cold lazy control of the linked OpenSSL itself: a fresh store
/// with the directories registered as lazy lookups, verifying the leaf
/// exactly as verification-time OpenSSL would. This is the reference the
/// eager production path is compared against, inside the same process,
/// so it always measures the library actually linked.
fn coldLazyControlVerify(dirs_z: [*:0]const u8, leaf: *c.X509) bool {
    const store = c.X509_STORE_new() orelse return false;
    defer c.X509_STORE_free(store);
    var dirs = std.mem.tokenizeScalar(u8, std.mem.span(dirs_z), std.fs.path.delimiter);
    while (dirs.next()) |dir| {
        var buf: [1024]u8 = undefined;
        if (dir.len == 0 or dir.len >= buf.len) return false;
        @memcpy(buf[0..dir.len], dir);
        buf[dir.len] = 0;
        if (c.X509_STORE_load_locations(store, null, buf[0..dir.len :0]) != 1) return false;
    }
    const store_ctx = c.X509_STORE_CTX_new() orelse return false;
    defer c.X509_STORE_CTX_free(store_ctx);
    c.ERR_clear_error();
    if (c.X509_STORE_CTX_init(store_ctx, store, leaf, null) != 1) return false;
    const ok = c.X509_verify_cert(store_ctx) == 1;
    c.ERR_clear_error();
    return ok;
}

test "SslContext: the probed production path agrees with the cold lazy control" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Whichever library is linked, the production probing path must
    // reach the same verdict as the library's own lazy lookup on a cold
    // store. The fixture matrix spans the discriminating shapes: a clean
    // chain start, an unusable entry ahead of the anchor in both flavours,
    // a missing start and the cross-directory fatal case.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const leaf_pem = try tmp.dir.readFileAlloc(alloc, "leaf.pem", 64 * 1024);
    defer alloc.free(leaf_pem);
    const leaf = pemCertForTest(leaf_pem) orelse return error.TestUnexpectedResult;
    defer c.X509_free(leaf);

    const Fixture = struct {
        name: []const u8,
        zero: enum { valid, garbage, dangling, missing },
    };
    const fixtures = [_]Fixture{
        .{ .name = "fvalid", .zero = .valid },
        .{ .name = "fgarbage", .zero = .garbage },
        .{ .name = "fdangling", .zero = .dangling },
        .{ .name = "fmissing", .zero = .missing },
    };
    for (fixtures) |fixture| {
        try tmp.dir.makeDir(fixture.name);
        var fixture_dir = try tmp.dir.openDir(fixture.name, .{});
        defer fixture_dir.close();
        switch (fixture.zero) {
            .valid => try writeEntryIn(alloc, fixture_dir, hash, 0, ca_pem),
            .garbage => try writeEntryIn(alloc, fixture_dir, hash, 0, "not a certificate\n"),
            .dangling => {
                const link = try std.fmt.allocPrint(alloc, "{s}.0", .{hash});
                defer alloc.free(link);
                try fixture_dir.symLink("/nonexistent-target", link, .{});
            },
            .missing => {},
        }
        try writeEntryIn(alloc, fixture_dir, hash, 1, ca_pem);

        const base = try fixture_dir.realpathAlloc(alloc, ".");
        defer alloc.free(base);
        const base_z = try alloc.dupeZ(u8, base);
        defer alloc.free(base_z);

        var ctx = try SslContext.initDaneVerifier();
        defer ctx.deinit();
        _ = try loadDirsProbed(alloc, &ctx, base, tmp.dir);
        const production = verifyLeafOnlyChain(&ctx, leaf);
        const control = coldLazyControlVerify(base_z, leaf);
        try std.testing.expectEqual(control, production);
    }

    // The cross-directory fatal shape: a wrong-key CA of the same
    // subject retained before a fatal load error in one directory, the
    // real CA in the next. Whether the first directory owns the hash
    // depends on the probed semantics of the linked library. Where the
    // probe proves continuation the verdicts must agree exactly; where
    // it cannot, ownership is undecidable and production omits the hash
    // by design, so the pin relaxes to the invariant the omission keeps:
    // production never trusts what the control omits.
    try genShadowCa(alloc, tmp.dir);
    const wrong_pem = try tmp.dir.readFileAlloc(alloc, "shadow_ca.pem", 64 * 1024);
    defer alloc.free(wrong_pem);
    const malformed = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    const fatal_zero = try std.fmt.allocPrint(alloc, "{s}{s}", .{ wrong_pem, malformed });
    defer alloc.free(fatal_zero);
    for ([_][]const u8{ "cfatal", "cgood" }) |name| try tmp.dir.makeDir(name);
    var fatal_dir = try tmp.dir.openDir("cfatal", .{});
    defer fatal_dir.close();
    var good_dir = try tmp.dir.openDir("cgood", .{});
    defer good_dir.close();
    try writeEntryIn(alloc, fatal_dir, hash, 0, fatal_zero);
    try writeEntryIn(alloc, fatal_dir, hash, 1, ca_pem);
    try writeEntryIn(alloc, good_dir, hash, 0, ca_pem);
    const fatal_base = try fatal_dir.realpathAlloc(alloc, ".");
    defer alloc.free(fatal_base);
    const good_base = try good_dir.realpathAlloc(alloc, ".");
    defer alloc.free(good_base);
    const both_dirs = try std.fmt.allocPrint(alloc, "{s}:{s}", .{ fatal_base, good_base });
    defer alloc.free(both_dirs);
    const both_z = try alloc.dupeZ(u8, both_dirs);
    defer alloc.free(both_z);

    var cross_ctx = try SslContext.initDaneVerifier();
    defer cross_ctx.deinit();
    _ = try loadDirsProbed(alloc, &cross_ctx, both_dirs, tmp.dir);
    const cross_production = verifyLeafOnlyChain(&cross_ctx, leaf);
    const cross_control = coldLazyControlVerify(both_z, leaf);
    const probe_dir = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(probe_dir);
    if ((try capathChainSemantics(probe_dir)).skip_load_failure) {
        try std.testing.expectEqual(cross_control, cross_production);
    } else if (cross_production) {
        try std.testing.expect(cross_control);
    }
}

test "SslContext: a failed probe after a bundle load commits nothing" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The transaction contract: the bundle loads into the staging store
    // first, the directory walk then needs the chain-semantics probe,
    // and the probe cannot run without its scratch directory. The error
    // must discard the staging store whole - the context's own store
    // stays empty, so the startup warning that nothing will verify is
    // the truth and not the opposite of what the store holds.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try tmp.dir.makeDir("certs");
    var certs_dir = try tmp.dir.openDir("certs", .{});
    defer certs_dir.close();
    try writeEntryIn(alloc, certs_dir, hash, 0, ca_pem);
    const certs_base = try certs_dir.realpathAlloc(alloc, ".");
    defer alloc.free(certs_base);
    const certs_z = try alloc.dupeZ(u8, certs_base);
    defer alloc.free(certs_z);
    const file_z = try tmp.dir.realpathAlloc(alloc, "ca.pem");
    defer alloc.free(file_z);
    const file = try alloc.dupeZ(u8, file_z);
    defer alloc.free(file);

    const location: TrustLocation = .{ .file = file, .dirs = certs_z };
    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    // The probe result caches process-wide, and a cached success never
    // re-probes, so the failure injection needs the cache cleared. Tests
    // in this binary run sequentially, so the save/restore cannot race.
    const saved_probe = probed_chain_semantics.load(.acquire);
    probed_chain_semantics.store(0, .release);
    defer probed_chain_semantics.store(saved_probe, .release);
    try std.testing.expectError(
        error.CapathProbeFailed,
        ctx.stageAndCommit(location, "/nonexistent-xmppd-probe-parent", null),
    );
    try std.testing.expect(!(try leafVerifies(alloc, &ctx, tmp.dir)));

    // Control: the same location with a valid scratch commits and the
    // leaf verifies, so the failure above is the probe and not the
    // fixture.
    const probe_dir = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(probe_dir);
    try std.testing.expect(try ctx.stageAndCommit(location, probe_dir, null));
    try std.testing.expect(try leafVerifies(alloc, &ctx, tmp.dir));
}

test "SslContext: deliberate omission is not absence in the trust-source selection" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The location's only loadable anchor sits behind an unusable chain
    // start. With continuation unproven the hash is omitted, so the
    // location contributes nothing - but that emptiness is deliberate,
    // not absence: the commit must report the location as present so
    // the caller never falls back to another trust source over probe
    // uncertainty. The store ends up empty of the subject, with the
    // warning, and the leaf is rejected. The controls pin the boundary:
    // a genuinely empty location still reports absence, and proven
    // continuation reaches the anchor behind the garbage.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    try tmp.dir.makeDir("certs");
    var certs_dir = try tmp.dir.openDir("certs", .{});
    defer certs_dir.close();
    try writeEntryIn(alloc, certs_dir, hash, 0, "not a certificate\n");
    try writeEntryIn(alloc, certs_dir, hash, 1, ca_pem);
    try tmp.dir.makeDir("empty");
    var empty_dir = try tmp.dir.openDir("empty", .{});
    defer empty_dir.close();
    const certs_base = try certs_dir.realpathAlloc(alloc, ".");
    defer alloc.free(certs_base);
    const certs_z = try alloc.dupeZ(u8, certs_base);
    defer alloc.free(certs_z);
    const empty_base = try empty_dir.realpathAlloc(alloc, ".");
    defer alloc.free(empty_base);
    const empty_z = try alloc.dupeZ(u8, empty_base);
    defer alloc.free(empty_z);
    const location: TrustLocation = .{ .file = "", .dirs = certs_z };
    const absent: TrustLocation = .{ .file = "", .dirs = empty_z };

    var unproven_ctx = try SslContext.initDaneVerifier();
    defer unproven_ctx.deinit();
    try std.testing.expect(try unproven_ctx.stageAndCommit(
        location,
        "",
        CapathChainSemantics.unproven,
    ));
    try std.testing.expectEqual(@as(usize, 0), countStoreCerts(&unproven_ctx));
    try std.testing.expect(!(try leafVerifies(alloc, &unproven_ctx, tmp.dir)));

    var absent_ctx = try SslContext.initDaneVerifier();
    defer absent_ctx.deinit();
    try std.testing.expect(!(try absent_ctx.stageAndCommit(
        absent,
        "",
        CapathChainSemantics.unproven,
    )));

    var proven_ctx = try SslContext.initDaneVerifier();
    defer proven_ctx.deinit();
    try std.testing.expect(try proven_ctx.stageAndCommit(
        location,
        "",
        CapathChainSemantics.modern,
    ));
    try std.testing.expect(try leafVerifies(alloc, &proven_ctx, tmp.dir));
}

test "SslContext: the omission commit publishes nothing a failed bundle retained" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The bundle holds the rig CA ahead of a fatal malformed block, so
    // its load reports failure after retaining the certificate in the
    // staging store; the directory's only entry is an unloadable chain
    // start with nothing behind it. With continuation unproven the hash
    // is omitted and the commit keeps the location selected - but it
    // must publish only the pre-existing anchors, never the bundle's
    // retention: the leaf chaining to that CA stays rejected exactly as
    // in the proven run, whose discard leaves the store empty of it.
    // The foreign anchor loaded beforehand pins that the rebuild keeps
    // the anchors the context already trusted.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    try genForeignCa(alloc, tmp.dir);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const malformed = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    const fatal_bundle = try std.fmt.allocPrint(alloc, "{s}{s}", .{ ca_pem, malformed });
    defer alloc.free(fatal_bundle);
    try test_support.writeFile(tmp.dir, "bundle.pem", fatal_bundle);
    try tmp.dir.makeDir("certs");
    var certs_dir = try tmp.dir.openDir("certs", .{});
    defer certs_dir.close();
    try writeEntryIn(alloc, certs_dir, hash, 0, "not a certificate\n");
    const bundle_base = try tmp.dir.realpathAlloc(alloc, "bundle.pem");
    defer alloc.free(bundle_base);
    const bundle_z = try alloc.dupeZ(u8, bundle_base);
    defer alloc.free(bundle_z);
    const certs_base = try certs_dir.realpathAlloc(alloc, ".");
    defer alloc.free(certs_base);
    const certs_z = try alloc.dupeZ(u8, certs_base);
    defer alloc.free(certs_z);
    const location: TrustLocation = .{ .file = bundle_z, .dirs = certs_z };
    const foreign_base = try tmp.dir.realpathAlloc(alloc, "foreign_ca.pem");
    defer alloc.free(foreign_base);

    var unproven_ctx = try SslContext.initDaneVerifier();
    defer unproven_ctx.deinit();
    try unproven_ctx.loadVerifyFile(foreign_base);
    try std.testing.expect(try unproven_ctx.stageAndCommit(
        location,
        "",
        CapathChainSemantics.unproven,
    ));
    try std.testing.expectEqual(@as(usize, 1), countStoreCerts(&unproven_ctx));
    try std.testing.expect(!(try leafVerifies(alloc, &unproven_ctx, tmp.dir)));

    // Proven control: nothing is omitted, the location reports absence
    // and the store is untouched - same verdict, same single anchor.
    var proven_ctx = try SslContext.initDaneVerifier();
    defer proven_ctx.deinit();
    try proven_ctx.loadVerifyFile(foreign_base);
    try std.testing.expect(!(try proven_ctx.stageAndCommit(
        location,
        "",
        CapathChainSemantics.modern,
    )));
    try std.testing.expectEqual(@as(usize, 1), countStoreCerts(&proven_ctx));
    try std.testing.expect(!(try leafVerifies(alloc, &proven_ctx, tmp.dir)));
}

test "SslContext: the store swap keeps verification parameters" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // A purpose configured on the store before the trust load must
    // survive the atomic commit: trust and reject metadata applies only
    // against a named purpose, so a dropped parameter would silently
    // turn a rejecting anchor back into a plain one. Set the purpose
    // first, load the rejecting anchor through the transaction, then
    // verify without touching the parameters again.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const rejected = try test_support.capture(alloc, tmp.dir, &.{
        "openssl",    "x509",       "-in",       "ca.pem", "-addreject", "serverAuth",
        "-addreject", "clientAuth", "-trustout",
    });
    defer alloc.free(rejected);
    try tmp.dir.makeDir("certs");
    var certs_dir = try tmp.dir.openDir("certs", .{});
    defer certs_dir.close();
    try writeEntryIn(alloc, certs_dir, hash, 0, rejected);
    const certs_base = try certs_dir.realpathAlloc(alloc, ".");
    defer alloc.free(certs_base);
    const certs_z = try alloc.dupeZ(u8, certs_base);
    defer alloc.free(certs_z);

    var ctx = try SslContext.initDaneVerifier();
    defer ctx.deinit();
    const store = c.SSL_CTX_get_cert_store(ctx.ctx);
    const param = c.X509_STORE_get0_param(store);
    const server_purpose = c.X509_VERIFY_PARAM_set_purpose(param, c.X509_PURPOSE_SSL_SERVER);
    try std.testing.expectEqual(@as(c_int, 1), server_purpose);
    const probe_scratch = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(probe_scratch);
    try std.testing.expect(try ctx.stageAndCommit(
        .{ .file = "", .dirs = certs_z },
        probe_scratch,
        null,
    ));
    const leaf_pem = try tmp.dir.readFileAlloc(alloc, "leaf.pem", 64 * 1024);
    defer alloc.free(leaf_pem);
    const leaf = pemCertForTest(leaf_pem) orelse return error.TestUnexpectedResult;
    defer c.X509_free(leaf);
    try std.testing.expect(!verifyLeafOnlyChain(&ctx, leaf));
}

test "scanVerifyDirEntry keeps pre-error certificates while reporting the fatal load" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // The load verdict and the certificate retention are independent
    // facts of the same scan, exactly as X509_load_cert_file_ex behaves:
    // certificates read before a fatal mid-file error stay visible even
    // though the load itself fails.
    const hash = try genRigWithHash(alloc, tmp.dir);
    defer alloc.free(hash);
    const hash_num = try std.fmt.parseInt(u32, hash, 16);
    const ca_pem = try tmp.dir.readFileAlloc(alloc, "ca.pem", 64 * 1024);
    defer alloc.free(ca_pem);
    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);

    const malformed = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    const fatal = try std.fmt.allocPrint(alloc, "{s}{s}", .{ ca_pem, malformed });
    defer alloc.free(fatal);
    const cases = [_]struct {
        name: []const u8,
        contents: []const u8,
        load_ok: bool,
        yields: usize,
    }{
        .{ .name = "clean", .contents = ca_pem, .load_ok = true, .yields = 1 },
        .{ .name = "fatal", .contents = fatal, .load_ok = false, .yields = 1 },
        .{ .name = "garbage", .contents = "not a certificate\n", .load_ok = false, .yields = 0 },
        .{ .name = "empty", .contents = "", .load_ok = false, .yields = 0 },
    };
    for (cases) |case| {
        try test_support.writeFile(tmp.dir, case.name, case.contents);
        var yields: std.ArrayList(*c.X509) = .empty;
        defer {
            for (yields.items) |cert| c.X509_free(cert);
            yields.deinit(alloc);
        }
        const load_ok = try scanVerifyDirEntry(alloc, base, case.name, hash_num, &yields);
        try std.testing.expectEqual(case.load_ok, load_ok);
        try std.testing.expectEqual(case.yields, yields.items.len);
    }
}

test "probeCapathChainSemantics fails closed without a scratch directory" {
    try std.testing.expectError(error.CapathProbeFailed, probeCapathChainSemantics(""));
    try std.testing.expectError(
        error.CapathProbeFailed,
        probeCapathChainSemantics("/nonexistent-xmppd-probe-parent"),
    );
}
