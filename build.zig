const std = @import("std");

/// Project version — the single source of truth (T168). Exposed to the code
/// via the "build_options" module; consumed by `xmppd --version` and the
/// XEP-0092 Software Version answer. Bump at release time (must equal the
/// git tag without the leading 'v').
const version = "0.9.1";

/// Root allocator kinds for the daemons (ADR-7, Q1): DebugAllocator in
/// Debug builds and tests, libc jemalloc in release builds, the SMP
/// allocator as a measurement alternative. Selected with -Dallocator.
const AllocatorKind = enum { debug, c, smp };

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const version_options = b.addOptions();
    version_options.addOption([]const u8, "version", version);
    const allocator_kind: AllocatorKind = b.option(AllocatorKind, "allocator", "Root allocator for the daemons: debug|c|smp (default: debug in Debug builds, c in release)") orelse switch (optimize) {
        .Debug => .debug,
        else => .c,
    };
    version_options.addOption([]const u8, "allocator", @tagName(allocator_kind));
    const build_options_mod = version_options.createModule();

    // ADR-7/Q1: shared root-allocator selection for the daemon mains.
    const root_allocator_mod = b.createModule(.{
        .root_source_file = b.path("lib/runtime/root_allocator.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    root_allocator_mod.addImport("build_options", build_options_mod);

    const op_storage = b.option([]const u8, "op-storage", "Operational storage backend: lmdb (default), rocksdb, sqlite") orelse "lmdb";
    const archive_storage = b.option([]const u8, "archive-storage", "Archive storage backend: rocksdb (default), lmdb, sqlite") orelse "rocksdb";

    // --- Protocol Library Modules ---

    const xml_mod = b.createModule(.{
        .root_source_file = b.path("lib/xml/reader.zig"),
        .target = target,
        .optimize = optimize,
    });

    const xml_writer_mod = b.createModule(.{
        .root_source_file = b.path("lib/xml/writer.zig"),
        .target = target,
        .optimize = optimize,
    });

    const xmpp_mod = b.createModule(.{
        .root_source_file = b.path("lib/xmpp/xmpp.zig"),
        .target = target,
        .optimize = optimize,
    });
    xmpp_mod.addImport("xml", xml_mod);

    // Shared Unicode NFC engine + generated tables (lib/sasl and lib/precis).
    const unicode_mod = b.createModule(.{
        .root_source_file = b.path("lib/unicode/normalize.zig"),
        .target = target,
        .optimize = optimize,
    });

    const sasl_mod = b.createModule(.{
        .root_source_file = b.path("lib/sasl/sasl.zig"),
        .target = target,
        .optimize = optimize,
    });
    sasl_mod.addImport("unicode", unicode_mod);

    // A1: per-daemon auth counters (T405). A leaf module (std/posix only)
    // shared by the auth and oidc module graphs so one Counters block has
    // a single identity inside each daemon.
    const auth_metrics_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/metrics.zig"),
        .target = target,
        .optimize = optimize,
    });

    // T121: crypto offload thread pool (auth daemon, handler tests). Created
    // early because both binary and test module sections import it.
    const crypto_pool_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/crypto_pool.zig"),
        .target = target,
        .optimize = optimize,
    });
    crypto_pool_mod.addImport("sasl", sasl_mod);
    crypto_pool_mod.addImport("auth_metrics", auth_metrics_mod);

    // T87: async archive write queue — no deps beyond std
    const archive_queue_mod = b.createModule(.{
        .root_source_file = b.path("src/core/archive_queue.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Shared DANE module: core rules plus the OpenSSL backend that performs
    // verification inside the handshake. The dependency is a pinned archive so
    // the port can supply it through ZIG_TUPLE.
    const dane_dep = b.dependency("dane", .{ .target = target, .optimize = optimize });
    const dane_mod = dane_dep.module("dane");
    const dane_openssl_mod = dane_dep.module("dane-openssl");

    const tls_mod = b.createModule(.{
        .root_source_file = b.path("lib/tls/tls.zig"),
        .target = target,
        .optimize = optimize,
    });

    const ssl_mod = b.createModule(.{
        .root_source_file = b.path("lib/tls/ssl.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ssl_mod.linkSystemLibrary("ssl", .{});
    ssl_mod.linkSystemLibrary("crypto", .{});
    ssl_mod.addImport("dane", dane_mod);
    ssl_mod.addImport("dane-openssl", dane_openssl_mod);

    const dns_mod = b.createModule(.{
        .root_source_file = b.path("lib/dns/dns.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    const wire_mod = b.createModule(.{
        .root_source_file = b.path("lib/dns/wire.zig"),
        .target = target,
        .optimize = optimize,
    });
    wire_mod.addImport("dns", dns_mod);
    dns_mod.addImport("wire", wire_mod);
    dns_mod.addImport("dane", dane_mod);

    // X2 shared async resolver (lib/dns/async.zig); owns its own kqueue.
    const dns_async_mod = b.createModule(.{
        .root_source_file = b.path("lib/dns/async.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    dns_async_mod.addImport("dns", dns_mod);
    dns_async_mod.addImport("wire", wire_mod);

    // --- xmppc: client-core library (T32 phase 1) ---
    // Own API boundary from day one: nothing in lib/xmppc imports src/, and
    // src/ does not import lib/xmppc. Reuses the shared protocol primitives
    // (xml, xmpp, sasl, tls, ssl, dns) as named module imports.
    const xmppc_mod = b.addModule("xmppc", .{
        .root_source_file = b.path("lib/xmppc/xmppc.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    xmppc_mod.addImport("xml", xml_mod);
    xmppc_mod.addImport("xmpp", xmpp_mod);
    xmppc_mod.addImport("sasl", sasl_mod);
    xmppc_mod.addImport("tls", tls_mod);
    xmppc_mod.addImport("ssl", ssl_mod);
    xmppc_mod.addImport("dns", dns_mod);
    xmppc_mod.addImport("wire", wire_mod);
    xmppc_mod.addImport("dns_async", dns_async_mod);

    // xmppc-smoke: end-to-end test client for lib/xmppc against a live xmppd
    // rig (doc/TESTING.md). A consumer of the public xmppc module, not part
    // of it; built only by its own step and never installed with the server.
    const smoke_mod = b.createModule(.{
        .root_source_file = b.path("test/xmppc/smoke.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    smoke_mod.addImport("xmppc", xmppc_mod);
    const smoke_exe = b.addExecutable(.{
        .name = "xmppc-smoke",
        .root_module = smoke_mod,
    });
    const smoke_install = b.addInstallArtifact(smoke_exe, .{});
    const smoke_step = b.step("xmppc-smoke", "Build the xmppc end-to-end smoke client (zig-out/bin/xmppc-smoke)");
    smoke_step.dependOn(&smoke_install.step);

    // xmppc-memprobe: per-session allocation shape A/B (T-09BD8909).
    const memprobe_mod = b.createModule(.{
        .root_source_file = b.path("test/xmppc/memprobe.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    memprobe_mod.addImport("xmppc", xmppc_mod);
    const memprobe_exe = b.addExecutable(.{
        .name = "xmppc-memprobe",
        .root_module = memprobe_mod,
    });
    const memprobe_install = b.addInstallArtifact(memprobe_exe, .{});
    const memprobe_step = b.step("xmppc-memprobe", "Build the xmppc per-session memory probe");
    memprobe_step.dependOn(&memprobe_install.step);

    // xmppc-load: T32 load driver — N sessions on one engine loop against a
    // live rig, reporting the T222/T-BC27B154 gate metrics (conn/s, login/s,
    // bytes/session, max loop-iteration stall, RSS/session).
    const load_mod = b.createModule(.{
        .root_source_file = b.path("test/xmppc/load.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    load_mod.addImport("xmppc", xmppc_mod);
    const load_exe = b.addExecutable(.{
        .name = "xmppc-load",
        .root_module = load_mod,
    });
    const load_install = b.addInstallArtifact(load_exe, .{});
    const load_step = b.step("xmppc-load", "Build the xmppc load driver (zig-out/bin/xmppc-load)");
    load_step.dependOn(&load_install.step);

    // --- Tests ---

    const xml_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/xml/reader.zig"),
        .target = target,
        .optimize = optimize,
    });

    const conf_mod = b.createModule(.{
        .root_source_file = b.path("lib/conf/conf.zig"),
        .target = target,
        .optimize = optimize,
    });

    // ADR-9 shared schema: one Sections struct and field table every
    // daemon loads through lib/conf (the file grammar is shared; each
    // daemon keeps its own CLI table).
    const schema_mod = b.createModule(.{
        .root_source_file = b.path("src/config/schema.zig"),
        .target = target,
        .optimize = optimize,
    });
    schema_mod.addImport("conf", conf_mod);

    // Generational addressing (ADR-4): one module instance shared by every
    // importer so the Token type is identical across them; a file may only
    // live in one module per compilation, so nothing imports the file
    // relatively.
    const net_token_mod = b.createModule(.{
        .root_source_file = b.path("lib/net/token.zig"),
        .target = target,
        .optimize = optimize,
    });

    // udata kind tags for kqueue registrations and delivery targets
    // (ADR-4). Leaf file, one module instance for every importer.
    const token_kinds_mod = b.createModule(.{
        .root_source_file = b.path("src/core/token_kinds.zig"),
        .target = target,
        .optimize = optimize,
    });

    const net_mod = b.createModule(.{
        .root_source_file = b.path("lib/net/net.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    net_mod.addImport("ssl", ssl_mod);
    net_mod.addImport("net_token", net_token_mod);
    net_mod.addImport("token_kinds", token_kinds_mod);

    // The core daemons link the net graph through its conn unit rather
    // than the net.zig umbrella: net.zig file-imports frame.zig, whose
    // other owner is the ipc "net_frame" module, and one file cannot
    // belong to two modules in a single compilation. conn.zig supplies
    // every type core needs (Outbox, Transport, Tls, Counters, Conn).
    const net_conn_mod = b.createModule(.{
        .root_source_file = b.path("lib/net/conn.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    net_conn_mod.addImport("ssl", ssl_mod);
    net_conn_mod.addImport("net_token", net_token_mod);
    net_conn_mod.addImport("token_kinds", token_kinds_mod);

    // F7 handshake pool. It imports the same conn module instance so its
    // Tls type is identical to the type core Connection uses.
    const handshake_pool_mod = b.createModule(.{
        .root_source_file = b.path("lib/net/handshake_pool.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    handshake_pool_mod.addImport("net", net_conn_mod);

    const xmpp_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/xmpp/xmpp.zig"),
        .target = target,
        .optimize = optimize,
    });
    xmpp_test_mod.addImport("xml", xml_mod);

    const unicode_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/unicode/normalize.zig"),
        .target = target,
        .optimize = optimize,
    });

    const precis_tables_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/precis/precis_tables.zig"),
        .target = target,
        .optimize = optimize,
    });

    const precis_username_mod = b.createModule(.{
        .root_source_file = b.path("lib/precis/username.zig"),
        .target = target,
        .optimize = optimize,
    });
    precis_username_mod.addImport("unicode", unicode_mod);
    xmpp_mod.addImport("precis_username", precis_username_mod);
    xmpp_test_mod.addImport("precis_username", precis_username_mod);

    const sasl_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/sasl/sasl.zig"),
        .target = target,
        .optimize = optimize,
    });
    sasl_test_mod.addImport("unicode", unicode_mod);

    const tls_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/tls/tls.zig"),
        .target = target,
        .optimize = optimize,
    });

    const dns_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/dns/dns.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    dns_test_mod.addImport("dane", dane_mod);

    const wire_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/dns/wire.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    wire_test_mod.addImport("dns", dns_mod);

    const xmppc_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/xmppc/xmppc.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    xmppc_test_mod.addImport("xml", xml_mod);
    xmppc_test_mod.addImport("xmpp", xmpp_mod);
    xmppc_test_mod.addImport("sasl", sasl_mod);
    xmppc_test_mod.addImport("tls", tls_mod);
    xmppc_test_mod.addImport("ssl", ssl_mod);
    xmppc_test_mod.addImport("dns", dns_mod);
    xmppc_test_mod.addImport("wire", wire_mod);
    xmppc_test_mod.addImport("dns_async", dns_async_mod);

    const xml_tests = b.addTest(.{
        .name = "xml-tests",
        .root_module = xml_test_mod,
    });

    const conf_tests = b.addTest(.{
        .name = "conf-tests",
        .root_module = conf_mod,
    });

    const schema_tests = b.addTest(.{
        .name = "schema-tests",
        .root_module = schema_mod,
    });

    const net_tests = b.addTest(.{
        .name = "net-tests",
        .root_module = net_mod,
    });

    const xml_writer_tests = b.addTest(.{
        .name = "xml-writer-tests",
        .root_module = xml_writer_mod,
    });

    const xmpp_tests = b.addTest(.{
        .name = "xmpp-tests",
        .root_module = xmpp_test_mod,
    });

    const unicode_tests = b.addTest(.{
        .name = "unicode-tests",
        .root_module = unicode_test_mod,
    });

    const precis_tables_tests = b.addTest(.{
        .name = "precis-tables-tests",
        .root_module = precis_tables_test_mod,
    });

    const precis_username_tests = b.addTest(.{
        .name = "precis-username-tests",
        .root_module = precis_username_mod,
    });

    const sasl_tests = b.addTest(.{
        .name = "sasl-tests",
        .root_module = sasl_test_mod,
    });

    const tls_tests = b.addTest(.{
        .name = "tls-tests",
        .root_module = tls_test_mod,
    });

    // Test-only PKI rigs driven by the openssl CLI. Modules with certificate
    // fixtures import it; production modules never analyze the test blocks
    // that reference it, so the files carrying those tests compile unchanged
    // into the daemons.
    const test_support_mod = b.createModule(.{
        .root_source_file = b.path("test/support/pki.zig"),
        .target = target,
        .optimize = optimize,
    });

    // ssl tests get their own module rather than ssl_mod: the trust-store
    // tests use the openssl CLI rigs, an import nothing production may need.
    const ssl_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/tls/ssl.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ssl_test_mod.linkSystemLibrary("ssl", .{});
    ssl_test_mod.linkSystemLibrary("crypto", .{});
    ssl_test_mod.addImport("dane", dane_mod);
    ssl_test_mod.addImport("dane-openssl", dane_openssl_mod);
    ssl_test_mod.addImport("test_support", test_support_mod);

    const ssl_tests = b.addTest(.{
        .name = "ssl-tests",
        .root_module = ssl_test_mod,
    });

    const dns_tests = b.addTest(.{
        .name = "dns-tests",
        .root_module = dns_test_mod,
    });

    const wire_tests = b.addTest(.{
        .name = "wire-tests",
        .root_module = wire_test_mod,
    });

    const xmppc_tests = b.addTest(.{
        .name = "xmppc-tests",
        .root_module = xmppc_test_mod,
    });

    const socketpair_test_mod = b.createModule(.{
        .root_source_file = b.path("test/xmppc/session_socketpair.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    socketpair_test_mod.addImport("xmppc", xmppc_mod);
    socketpair_test_mod.addImport("ssl", ssl_mod);
    socketpair_test_mod.addImport("sasl", sasl_mod);
    socketpair_test_mod.addImport("tls", tls_mod);
    socketpair_test_mod.addImport("dns", dns_mod);
    socketpair_test_mod.addImport("dns_async", dns_async_mod);
    socketpair_test_mod.addImport("dane", dane_mod);
    socketpair_test_mod.addImport("test_support", test_support_mod);

    const socketpair_tests = b.addTest(.{
        .name = "xmppc-socketpair-tests",
        .root_module = socketpair_test_mod,
    });
    const run_socketpair_tests = b.addRunArtifact(socketpair_tests);

    // M4 counting-allocator check (T-4D163119): own module and step so the
    // CI quality lane can run it without the full test suite.
    const alloc_bound_test_mod = b.createModule(.{
        .root_source_file = b.path("test/xmppc/alloc_bound.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    alloc_bound_test_mod.addImport("xmppc", xmppc_mod);
    const alloc_bound_tests = b.addTest(.{
        .name = "xmppc-alloc-bound-tests",
        .root_module = alloc_bound_test_mod,
    });
    const run_alloc_bound_tests = b.addRunArtifact(alloc_bound_tests);
    const alloc_test_step = b.step("alloc-test", "Run the M4 counting-allocator 1:1 path check");
    alloc_test_step.dependOn(&run_alloc_bound_tests.step);

    const run_xml_tests = b.addRunArtifact(xml_tests);
    const run_conf_tests = b.addRunArtifact(conf_tests);
    const run_schema_tests = b.addRunArtifact(schema_tests);
    const run_net_tests = b.addRunArtifact(net_tests);
    const run_xml_writer_tests = b.addRunArtifact(xml_writer_tests);

    // F4 escaper microbenchmark; pinned ReleaseFast per the work item.
    const esc_bench_mod = b.createModule(.{
        .root_source_file = b.path("tools/xml_escape_bench.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    esc_bench_mod.addImport("xml-writer", b.createModule(.{
        .root_source_file = b.path("lib/xml/writer.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    }));
    const esc_bench = b.addExecutable(.{
        .name = "xml-escape-bench",
        .root_module = esc_bench_mod,
    });
    const bench_xml_escape_step = b.step("bench-xml-escape", "Run the F4 XML escaper benchmark");
    bench_xml_escape_step.dependOn(&b.addRunArtifact(esc_bench).step);

    // A9 crypto-pool microbenchmark; pool module pinned ReleaseFast per
    // the work item.
    const pool_bench_mod = b.createModule(.{
        .root_source_file = b.path("tools/crypto_pool_bench.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    const pool_bench_sasl_mod = b.createModule(.{
        .root_source_file = b.path("lib/sasl/sasl.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    const pool_bench_pool_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/crypto_pool.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    pool_bench_pool_mod.addImport("sasl", pool_bench_sasl_mod);
    pool_bench_pool_mod.addImport("auth_metrics", auth_metrics_mod);
    pool_bench_mod.addImport("crypto_pool", pool_bench_pool_mod);
    pool_bench_mod.addImport("sasl", pool_bench_sasl_mod);
    const pool_bench = b.addExecutable(.{
        .name = "crypto-pool-bench",
        .root_module = pool_bench_mod,
    });
    const bench_crypto_pool_step = b.step("bench-crypto-pool", "Run the A9 crypto pool benchmark");
    bench_crypto_pool_step.dependOn(&b.addRunArtifact(pool_bench).step);

    // F2 lib/net loop microbenchmark; pinned ReleaseFast per the work item.
    const net_bench_mod = b.createModule(.{
        .root_source_file = b.path("tools/net_loop_bench.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    const net_bench_net_mod = b.createModule(.{
        .root_source_file = b.path("lib/net/net.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    net_bench_net_mod.addImport("net_token", net_token_mod);
    net_bench_net_mod.addImport("token_kinds", token_kinds_mod);
    net_bench_mod.addImport("net", net_bench_net_mod);
    const net_bench = b.addExecutable(.{
        .name = "net-loop-bench",
        .root_module = net_bench_mod,
    });
    const bench_net_loop_step = b.step("bench-net-loop", "Run the F2 lib/net loop benchmark");
    bench_net_loop_step.dependOn(&b.addRunArtifact(net_bench).step);

    const run_xmpp_tests = b.addRunArtifact(xmpp_tests);
    const run_unicode_tests = b.addRunArtifact(unicode_tests);
    const run_precis_tables_tests = b.addRunArtifact(precis_tables_tests);
    const run_precis_username_tests = b.addRunArtifact(precis_username_tests);
    const run_sasl_tests = b.addRunArtifact(sasl_tests);
    const run_tls_tests = b.addRunArtifact(tls_tests);
    const run_ssl_tests = b.addRunArtifact(ssl_tests);
    const run_dns_tests = b.addRunArtifact(dns_tests);
    const run_wire_tests = b.addRunArtifact(wire_tests);
    const run_xmppc_tests = b.addRunArtifact(xmppc_tests);

    // X2: dns-async tests run against a local fake nameserver (UDP+TCP).
    const dns_async_tests = b.addTest(.{
        .name = "dns-async-tests",
        .root_module = dns_async_mod,
    });
    const run_dns_async_tests = b.addRunArtifact(dns_async_tests);

    const root_allocator_tests = b.addTest(.{
        .name = "root-allocator-tests",
        .root_module = root_allocator_mod,
    });
    const run_root_allocator_tests = b.addRunArtifact(root_allocator_tests);

    // --- Core daemon tests ---

    const event_loop_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/worker/loop.zig"),
        .target = target,
        .optimize = optimize,
    });
    event_loop_test_mod.addImport("net_token", net_token_mod);
    event_loop_test_mod.addImport("token_kinds", token_kinds_mod);

    const event_loop_tests = b.addTest(.{
        .name = "event-loop-tests",
        .root_module = event_loop_test_mod,
    });

    const run_event_loop_tests = b.addRunArtifact(event_loop_tests);

    const connection_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/connection.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    connection_test_mod.addImport("ssl", ssl_mod);
    connection_test_mod.addImport("net", net_conn_mod);
    connection_test_mod.linkSystemLibrary("ssl", .{});
    connection_test_mod.linkSystemLibrary("crypto", .{});

    const connection_tests = b.addTest(.{
        .name = "connection-tests",
        .root_module = connection_test_mod,
    });

    const run_connection_tests = b.addRunArtifact(connection_tests);

    const listener_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/listener.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    listener_test_mod.addImport("ssl", ssl_mod);
    listener_test_mod.addImport("net", net_conn_mod);
    listener_test_mod.linkSystemLibrary("ssl", .{});
    listener_test_mod.linkSystemLibrary("crypto", .{});

    const listener_tests = b.addTest(.{
        .name = "listener-tests",
        .root_module = listener_test_mod,
    });

    const run_listener_tests = b.addRunArtifact(listener_tests);

    // --- IPC tests (before server tests — server depends on IPC modules) ---

    const ipc_protocol_test_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/protocol.zig"),
        .target = target,
        .optimize = optimize,
    });
    // lib/net/frame.zig is self-contained (std only); the F3 codec test
    // proves FrameWriter.begin/commitEncoded hosts encode() in place.
    const net_frame_mod = b.createModule(.{
        .root_source_file = b.path("lib/net/frame.zig"),
        .target = target,
        .optimize = optimize,
    });
    ipc_protocol_test_mod.addImport("net_frame", net_frame_mod);

    const ipc_protocol_tests = b.addTest(.{
        .name = "ipc-protocol-tests",
        .root_module = ipc_protocol_test_mod,
    });

    const run_ipc_protocol_tests = b.addRunArtifact(ipc_protocol_tests);

    const ipc_client_test_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/client.zig"),
        .target = target,
        .optimize = optimize,
    });
    ipc_client_test_mod.addImport("ipc_protocol", ipc_protocol_test_mod);

    const ipc_client_tests = b.addTest(.{
        .name = "ipc-client-tests",
        .root_module = ipc_client_test_mod,
    });

    const run_ipc_client_tests = b.addRunArtifact(ipc_client_tests);

    const ipc_server_test_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/server.zig"),
        .target = target,
        .optimize = optimize,
    });
    ipc_server_test_mod.addImport("ipc_protocol", ipc_protocol_test_mod);

    const ipc_server_tests = b.addTest(.{
        .name = "ipc-server-tests",
        .root_module = ipc_server_test_mod,
    });

    const run_ipc_server_tests = b.addRunArtifact(ipc_server_tests);

    // --- Storage dependency (needed early for server module) ---

    const lmdb_dep = b.dependency("lmdb", .{ .target = target, .optimize = optimize });

    // --- Server tests (depends on IPC modules) ---

    const server_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/worker_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const server_backend_mod = b.createModule(.{
        .root_source_file = b.path("src/store/backend.zig"),
        .target = target,
        .optimize = optimize,
    });
    const store_keys_mod = b.createModule(.{
        .root_source_file = b.path("src/store/keys.zig"),
        .target = target,
        .optimize = optimize,
    });
    const roster_store_mod_for_server = b.createModule(.{
        .root_source_file = b.path("src/store/roster_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    roster_store_mod_for_server.addImport("backend", server_backend_mod);
    roster_store_mod_for_server.addImport("store_keys", store_keys_mod);
    const session_map_mod_for_server = b.createModule(.{
        .root_source_file = b.path("src/core/session_map.zig"),
        .target = target,
        .optimize = optimize,
    });
    session_map_mod_for_server.addImport("net_token", net_token_mod);
    session_map_mod_for_server.addImport("token_kinds", token_kinds_mod);
    const delivery_queue_mod = b.createModule(.{
        .root_source_file = b.path("src/core/xworker/ring.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    delivery_queue_mod.addImport("net_token", net_token_mod);
    delivery_queue_mod.addImport("token_kinds", token_kinds_mod);
    const server_op_backend_mod = createBackendMod(b, op_storage, target, optimize, server_backend_mod, lmdb_dep);
    // Zig forbids two modules sharing a root file in one compilation; reuse
    // the module when both stores select the same backend.
    const server_archive_backend_mod = if (std.mem.eql(u8, archive_storage, op_storage))
        server_op_backend_mod
    else
        createBackendMod(b, archive_storage, target, optimize, server_backend_mod, lmdb_dep);
    const server_archive_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/archive_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_archive_store_mod.addImport("backend", server_backend_mod);
    const server_vcard_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/vcard_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_vcard_store_mod.addImport("backend", server_backend_mod);
    const server_generic_offline_mod = b.createModule(.{
        .root_source_file = b.path("src/store/offline_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_generic_offline_mod.addImport("backend", server_backend_mod);
    const server_mam_handler_mod = b.createModule(.{
        .root_source_file = b.path("src/store/mam_handler.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_mam_handler_mod.addImport("backend", server_backend_mod);
    server_mam_handler_mod.addImport("archive_store", server_archive_store_mod);
    const server_last_activity_mod = b.createModule(.{
        .root_source_file = b.path("src/store/last_activity_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_last_activity_mod.addImport("backend", server_backend_mod);
    server_test_mod.addImport("net_token", net_token_mod);
    server_test_mod.addImport("token_kinds", token_kinds_mod);
    server_test_mod.addImport("xml", xml_mod);
    server_test_mod.addImport("xmpp", xmpp_mod);
    server_test_mod.addImport("sasl", sasl_mod);
    server_test_mod.addImport("precis_username", precis_username_mod);
    server_test_mod.addImport("ssl", ssl_mod);
    server_test_mod.addImport("net", net_conn_mod);
    server_test_mod.addImport("handshake_pool", handshake_pool_mod);
    server_test_mod.addImport("ipc_protocol", ipc_protocol_test_mod);
    server_test_mod.addImport("ipc_client", ipc_client_test_mod);
    server_test_mod.addImport("roster_store", roster_store_mod_for_server);
    server_test_mod.addImport("session_map", session_map_mod_for_server);
    server_test_mod.addImport("delivery_queue", delivery_queue_mod);
    server_test_mod.addImport("generic_offline_store", server_generic_offline_mod);
    server_test_mod.addImport("archive_store", server_archive_store_mod);
    server_test_mod.addImport("archive_queue", archive_queue_mod);
    server_test_mod.addImport("backend", server_backend_mod);
    server_test_mod.addImport("op_backend", server_op_backend_mod);
    server_test_mod.addImport("archive_backend", server_archive_backend_mod);
    server_test_mod.addImport("mam_handler", server_mam_handler_mod);
    server_test_mod.addImport("vcard_store", server_vcard_store_mod);
    server_test_mod.addImport("last_activity_store", server_last_activity_mod);
    const server_room_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/room_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_room_store_mod.addImport("backend", server_backend_mod);
    const server_room_registry_mod = b.createModule(.{
        .root_source_file = b.path("src/core/muc/registry.zig"),
        .target = target,
        .optimize = optimize,
    });
    const server_room_mailbox_mod = b.createModule(.{
        .root_source_file = b.path("src/core/muc/mailbox.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_room_mailbox_mod.addImport("delivery_queue", delivery_queue_mod);
    server_room_registry_mod.addImport("net_token", net_token_mod);
    server_room_registry_mod.addImport("token_kinds", token_kinds_mod);
    server_room_registry_mod.addImport("room_store", server_room_store_mod);
    server_room_registry_mod.addImport("room_mailbox", server_room_mailbox_mod);
    server_test_mod.addImport("room_store", server_room_store_mod);
    server_test_mod.addImport("room_mailbox", server_room_mailbox_mod);
    server_test_mod.addImport("room_registry", server_room_registry_mod);
    const server_block_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/block_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_block_store_mod.addImport("backend", server_backend_mod);
    server_block_store_mod.addImport("store_keys", store_keys_mod);
    server_test_mod.addImport("block_store", server_block_store_mod);
    server_test_mod.addImport("store_keys", store_keys_mod);
    const server_pep_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/pep_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_pep_store_mod.addImport("backend", server_backend_mod);
    server_pep_store_mod.addImport("store_keys", store_keys_mod);
    server_test_mod.addImport("pep_store", server_pep_store_mod);
    // The server namespace-registry test sees every store owner constant.
    const server_user_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/user_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_user_store_mod.addImport("backend", server_backend_mod);
    server_user_store_mod.addImport("sasl", sasl_mod);
    server_user_store_mod.addImport("precis_username", precis_username_mod);
    server_test_mod.addImport("user_store", server_user_store_mod);
    const server_lock_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/lock_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_lock_store_mod.addImport("backend", server_backend_mod);
    server_lock_store_mod.addImport("precis_username", precis_username_mod);
    server_test_mod.addImport("lock_store", server_lock_store_mod);
    const server_invite_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/invite_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_invite_store_mod.addImport("backend", server_backend_mod);
    server_test_mod.addImport("invite_store", server_invite_store_mod);
    const server_oidc_identity_mod = b.createModule(.{
        .root_source_file = b.path("src/store/oidc_identity_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_oidc_identity_mod.addImport("backend", server_backend_mod);
    server_oidc_identity_mod.addImport("precis_username", precis_username_mod);
    server_test_mod.addImport("oidc_identity_store", server_oidc_identity_mod);
    server_user_store_mod.addImport("oidc_identity_store", server_oidc_identity_mod);
    server_test_mod.addImport("build_options", build_options_mod);
    server_test_mod.linkSystemLibrary("ssl", .{});
    server_test_mod.linkSystemLibrary("crypto", .{});

    const server_tests = b.addTest(.{
        .name = "server-tests",
        .root_module = server_test_mod,
    });

    const run_server_tests = b.addRunArtifact(server_tests);

    // --- Storage backend module (needed by auth + ctl tests and executables) ---

    const backend_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/backend.zig"),
        .target = target,
        .optimize = optimize,
    });

    // --- Auth tests ---

    // Generic user store tests (uses MemoryBackend)
    const generic_user_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/user_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    generic_user_store_test_mod.addImport("sasl", sasl_mod);
    generic_user_store_test_mod.addImport("backend", backend_test_mod);
    generic_user_store_test_mod.addImport("precis_username", precis_username_mod);

    const generic_user_store_tests = b.addTest(.{
        .name = "generic-user-store-tests",
        .root_module = generic_user_store_test_mod,
    });

    const run_generic_user_store_tests = b.addRunArtifact(generic_user_store_tests);

    const rate_limiter_test_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/rate_limiter.zig"),
        .target = target,
        .optimize = optimize,
    });

    const rate_limiter_tests = b.addTest(.{
        .name = "rate-limiter-tests",
        .root_module = rate_limiter_test_mod,
    });

    const run_rate_limiter_tests = b.addRunArtifact(rate_limiter_tests);

    const lock_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/lock_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    lock_store_test_mod.addImport("backend", backend_test_mod);
    lock_store_test_mod.addImport("precis_username", precis_username_mod);

    const lock_store_tests = b.addTest(.{
        .name = "lock-store-tests",
        .root_module = lock_store_test_mod,
    });

    const run_lock_store_tests = b.addRunArtifact(lock_store_tests);

    const invite_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/invite_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    invite_store_test_mod.addImport("backend", backend_test_mod);

    const invite_store_tests = b.addTest(.{
        .name = "invite-store-tests",
        .root_module = invite_store_test_mod,
    });

    const run_invite_store_tests = b.addRunArtifact(invite_store_tests);

    const policy_test_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/policy.zig"),
        .target = target,
        .optimize = optimize,
    });
    policy_test_mod.addImport("rate_limiter", rate_limiter_test_mod);
    policy_test_mod.addImport("lock_store", lock_store_test_mod);
    policy_test_mod.addImport("backend", backend_test_mod);
    policy_test_mod.addImport("auth_metrics", auth_metrics_mod);

    const policy_tests = b.addTest(.{
        .name = "policy-tests",
        .root_module = policy_test_mod,
    });
    const run_policy_tests = b.addRunArtifact(policy_tests);

    const auth_handler_test_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/handler.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_handler_test_mod.addImport("sasl", sasl_mod);
    auth_handler_test_mod.addImport("precis_username", precis_username_mod);
    auth_handler_test_mod.addImport("ipc_protocol", ipc_protocol_test_mod);
    auth_handler_test_mod.addImport("rate_limiter", rate_limiter_test_mod);
    auth_handler_test_mod.addImport("lock_store", lock_store_test_mod);
    auth_handler_test_mod.addImport("invite_store", invite_store_test_mod);
    auth_handler_test_mod.addImport("user_store", generic_user_store_test_mod);
    auth_handler_test_mod.addImport("backend", backend_test_mod);
    auth_handler_test_mod.addImport("crypto_pool", crypto_pool_mod);
    auth_handler_test_mod.addImport("policy", policy_test_mod);
    auth_handler_test_mod.addImport("auth_metrics", auth_metrics_mod);

    // T121 crypto-pool tests live in the module itself
    const crypto_pool_tests = b.addTest(.{
        .name = "crypto-pool-tests",
        .root_module = crypto_pool_mod,
    });
    const run_crypto_pool_tests = b.addRunArtifact(crypto_pool_tests);

    // A1 auth-daemon counters, unit-tested in the module itself
    const auth_metrics_tests = b.addTest(.{
        .name = "auth-metrics-tests",
        .root_module = auth_metrics_mod,
    });
    const run_auth_metrics_tests = b.addRunArtifact(auth_metrics_tests);

    const auth_handler_tests = b.addTest(.{
        .name = "auth-handler-tests",
        .root_module = auth_handler_test_mod,
    });

    const run_auth_handler_tests = b.addRunArtifact(auth_handler_tests);

    // --- Generic roster store tests ---

    const generic_roster_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/roster_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    generic_roster_store_test_mod.addImport("backend", backend_test_mod);
    generic_roster_store_test_mod.addImport("store_keys", store_keys_mod);

    const generic_roster_store_tests = b.addTest(.{
        .name = "generic-roster-store-tests",
        .root_module = generic_roster_store_test_mod,
    });

    const run_generic_roster_store_tests = b.addRunArtifact(generic_roster_store_tests);

    // --- VCard store tests ---

    const vcard_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/vcard_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    vcard_store_test_mod.addImport("backend", backend_test_mod);

    const vcard_store_tests = b.addTest(.{
        .name = "vcard-store-tests",
        .root_module = vcard_store_test_mod,
    });

    const run_vcard_store_tests = b.addRunArtifact(vcard_store_tests);

    // --- Session map tests ---

    const session_map_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/session_map.zig"),
        .target = target,
        .optimize = optimize,
    });
    session_map_test_mod.addImport("net_token", net_token_mod);
    session_map_test_mod.addImport("token_kinds", token_kinds_mod);

    const session_map_tests = b.addTest(.{
        .name = "session-map-tests",
        .root_module = session_map_test_mod,
    });

    const run_session_map_tests = b.addRunArtifact(session_map_tests);

    // --- Delivery queue tests ---

    const delivery_queue_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/xworker/ring.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    delivery_queue_test_mod.addImport("net_token", net_token_mod);
    delivery_queue_test_mod.addImport("token_kinds", token_kinds_mod);

    const delivery_queue_tests = b.addTest(.{
        .name = "delivery-queue-tests",
        .root_module = delivery_queue_test_mod,
    });

    const run_delivery_queue_tests = b.addRunArtifact(delivery_queue_tests);

    // --- SM handoff store tests ---

    const sm_handoff_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/c2s/sm_handoff.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sm_handoff_test_mod.addImport("delivery_queue", delivery_queue_mod);

    const sm_handoff_tests = b.addTest(.{
        .name = "sm-handoff-tests",
        .root_module = sm_handoff_test_mod,
    });

    const run_sm_handoff_tests = b.addRunArtifact(sm_handoff_tests);

    // --- S2S stream tests ---

    const s2s_stream_test_mod = b.createModule(.{
        .root_source_file = b.path("src/s2s/stream.zig"),
        .target = target,
        .optimize = optimize,
    });
    s2s_stream_test_mod.addImport("xml", xml_mod);

    const s2s_stream_tests = b.addTest(.{
        .name = "s2s-stream-tests",
        .root_module = s2s_stream_test_mod,
    });

    const run_s2s_stream_tests = b.addRunArtifact(s2s_stream_tests);

    // --- S2S connector tests ---

    const s2s_connector_test_mod = b.createModule(.{
        .root_source_file = b.path("src/s2s/connector.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    s2s_connector_test_mod.addImport("ssl", ssl_mod);
    s2s_connector_test_mod.addImport("xml", xml_mod);
    s2s_connector_test_mod.addImport("dns", dns_mod);
    s2s_connector_test_mod.addImport("dns_async", dns_async_mod);
    s2s_connector_test_mod.addImport("xmpp", xmpp_mod);
    s2s_connector_test_mod.addImport("net", net_conn_mod);
    s2s_connector_test_mod.linkSystemLibrary("ssl", .{});
    s2s_connector_test_mod.linkSystemLibrary("crypto", .{});

    const s2s_connector_tests = b.addTest(.{
        .name = "s2s-connector-tests",
        .root_module = s2s_connector_test_mod,
    });

    const run_s2s_connector_tests = b.addRunArtifact(s2s_connector_tests);

    // --- S2S dialback tests ---

    const s2s_dialback_test_mod = b.createModule(.{
        .root_source_file = b.path("src/s2s/dialback.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    // dialback re-uses the session's XML escaping (S1); session.zig then
    // pulls in ssl/xml/connector for the test module.
    s2s_dialback_test_mod.addImport("xml", xml_mod);
    s2s_dialback_test_mod.addImport("ssl", ssl_mod);
    s2s_dialback_test_mod.addImport("dns", dns_mod);
    s2s_dialback_test_mod.addImport("dns_async", dns_async_mod);
    s2s_dialback_test_mod.addImport("xmpp", xmpp_mod);
    s2s_dialback_test_mod.addImport("net", net_conn_mod);
    s2s_dialback_test_mod.linkSystemLibrary("ssl", .{});
    s2s_dialback_test_mod.linkSystemLibrary("crypto", .{});

    const s2s_dialback_tests = b.addTest(.{
        .name = "s2s-dialback-tests",
        .root_module = s2s_dialback_test_mod,
    });

    const run_s2s_dialback_tests = b.addRunArtifact(s2s_dialback_tests);

    // --- S2S session tests ---

    const s2s_session_test_mod = b.createModule(.{
        .root_source_file = b.path("src/s2s/session.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    s2s_session_test_mod.addImport("ssl", ssl_mod);
    s2s_session_test_mod.addImport("xml", xml_mod);
    s2s_session_test_mod.addImport("dns", dns_mod);
    s2s_session_test_mod.addImport("dns_async", dns_async_mod);
    s2s_session_test_mod.addImport("xmpp", xmpp_mod);
    s2s_session_test_mod.addImport("net", net_conn_mod);
    s2s_session_test_mod.linkSystemLibrary("ssl", .{});
    s2s_session_test_mod.linkSystemLibrary("crypto", .{});

    const s2s_session_tests = b.addTest(.{
        .name = "s2s-session-tests",
        .root_module = s2s_session_test_mod,
    });

    const run_s2s_session_tests = b.addRunArtifact(s2s_session_tests);

    // --- S2S main (daemon) tests ---

    const s2s_event_loop_mod = b.createModule(.{
        .root_source_file = b.path("src/core/worker/loop.zig"),
        .target = target,
        .optimize = optimize,
    });
    s2s_event_loop_mod.addImport("net_token", net_token_mod);
    s2s_event_loop_mod.addImport("token_kinds", token_kinds_mod);

    const s2s_main_test_mod = b.createModule(.{
        .root_source_file = b.path("src/s2s/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    s2s_main_test_mod.addImport("ipc_protocol", ipc_protocol_test_mod);
    s2s_main_test_mod.addImport("ipc_server", ipc_server_test_mod);
    s2s_main_test_mod.addImport("event_loop", s2s_event_loop_mod);
    s2s_main_test_mod.addImport("xml", xml_mod);
    s2s_main_test_mod.addImport("ssl", ssl_mod);
    s2s_main_test_mod.addImport("dns", dns_mod);
    s2s_main_test_mod.addImport("wire", wire_mod);
    s2s_main_test_mod.addImport("dns_async", dns_async_mod);
    s2s_main_test_mod.addImport("xmpp", xmpp_mod);
    s2s_main_test_mod.addImport("net", net_conn_mod);
    s2s_main_test_mod.addImport("handshake_pool", handshake_pool_mod);
    s2s_main_test_mod.addImport("test_support", test_support_mod);
    s2s_main_test_mod.addImport("root_allocator", root_allocator_mod);
    s2s_main_test_mod.addImport("conf", conf_mod);
    s2s_main_test_mod.addImport("schema", schema_mod);
    s2s_main_test_mod.linkSystemLibrary("ssl", .{});
    s2s_main_test_mod.linkSystemLibrary("crypto", .{});

    const s2s_main_tests = b.addTest(.{
        .name = "s2s-main-tests",
        .root_module = s2s_main_test_mod,
    });

    const run_s2s_main_tests = b.addRunArtifact(s2s_main_tests);

    // --- Storage backend tests ---

    const backend_tests = b.addTest(.{
        .name = "storage-backend-tests",
        .root_module = backend_test_mod,
    });

    const run_backend_tests = b.addRunArtifact(backend_tests);

    // --- LMDB backend tests ---

    const lmdb_backend_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/lmdb.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    lmdb_backend_test_mod.addImport("lmdb", lmdb_dep.module("lmdb"));
    lmdb_backend_test_mod.addImport("backend", backend_test_mod);

    const lmdb_backend_tests = b.addTest(.{
        .name = "lmdb-backend-tests",
        .root_module = lmdb_backend_test_mod,
    });

    const run_lmdb_backend_tests = b.addRunArtifact(lmdb_backend_tests);

    // --- OIDC identity store tests ---

    const oidc_identity_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/oidc_identity_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    oidc_identity_store_test_mod.addImport("backend", backend_test_mod);
    oidc_identity_store_test_mod.addImport("lmdb_backend", lmdb_backend_test_mod);
    oidc_identity_store_test_mod.addImport("precis_username", precis_username_mod);
    generic_user_store_test_mod.addImport("oidc_identity_store", oidc_identity_store_test_mod);
    generic_user_store_test_mod.addImport("lmdb_backend", lmdb_backend_test_mod);
    auth_handler_test_mod.addImport("oidc_identity_store", oidc_identity_store_test_mod);

    const oidc_identity_store_tests = b.addTest(.{
        .name = "oidc-identity-store-tests",
        .root_module = oidc_identity_store_test_mod,
    });

    const run_oidc_identity_store_tests = b.addRunArtifact(oidc_identity_store_tests);

    // --- Archive store tests ---

    const archive_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/archive_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    archive_store_test_mod.addImport("backend", backend_test_mod);

    const archive_store_tests = b.addTest(.{
        .name = "archive-store-tests",
        .root_module = archive_store_test_mod,
    });

    const run_archive_store_tests = b.addRunArtifact(archive_store_tests);

    // --- MAM handler tests ---

    const mam_handler_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/mam_handler.zig"),
        .target = target,
        .optimize = optimize,
    });
    mam_handler_test_mod.addImport("backend", backend_test_mod);
    mam_handler_test_mod.addImport("archive_store", archive_store_test_mod);

    const mam_handler_tests = b.addTest(.{
        .name = "mam-handler-tests",
        .root_module = mam_handler_test_mod,
    });

    const run_mam_handler_tests = b.addRunArtifact(mam_handler_tests);

    // --- Generic offline store tests ---

    const generic_offline_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/offline_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    generic_offline_store_test_mod.addImport("backend", backend_test_mod);

    const generic_offline_store_tests = b.addTest(.{
        .name = "generic-offline-store-tests",
        .root_module = generic_offline_store_test_mod,
    });

    const run_generic_offline_store_tests = b.addRunArtifact(generic_offline_store_tests);

    // --- Last activity store tests (XEP-0012, T164) ---

    const last_activity_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/last_activity_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    last_activity_store_test_mod.addImport("backend", backend_test_mod);

    const last_activity_store_tests = b.addTest(.{
        .name = "last-activity-store-tests",
        .root_module = last_activity_store_test_mod,
    });

    const run_last_activity_store_tests = b.addRunArtifact(last_activity_store_tests);

    // --- PEP store tests ---

    const pep_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/pep_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    pep_store_test_mod.addImport("backend", backend_test_mod);
    pep_store_test_mod.addImport("store_keys", store_keys_mod);

    const pep_store_tests = b.addTest(.{
        .name = "pep-store-tests",
        .root_module = pep_store_test_mod,
    });

    const run_pep_store_tests = b.addRunArtifact(pep_store_tests);

    // --- Block store tests ---

    const block_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/block_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    block_store_test_mod.addImport("backend", backend_test_mod);
    block_store_test_mod.addImport("store_keys", store_keys_mod);

    const block_store_tests = b.addTest(.{
        .name = "block-store-tests",
        .root_module = block_store_test_mod,
    });

    const run_block_store_tests = b.addRunArtifact(block_store_tests);

    // --- Store keys tests ---

    const store_keys_tests = b.addTest(.{
        .name = "store-keys-tests",
        .root_module = store_keys_mod,
    });

    const run_store_keys_tests = b.addRunArtifact(store_keys_tests);

    // --- Room store tests ---

    const room_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/room_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    room_store_test_mod.addImport("backend", backend_test_mod);

    const room_store_tests = b.addTest(.{
        .name = "room-store-tests",
        .root_module = room_store_test_mod,
    });

    const run_room_store_tests = b.addRunArtifact(room_store_tests);

    // --- Room mailbox tests ---

    const room_mailbox_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/muc/mailbox.zig"),
        .target = target,
        .optimize = optimize,
    });
    room_mailbox_test_mod.addImport("delivery_queue", delivery_queue_test_mod);

    const room_mailbox_tests = b.addTest(.{
        .name = "room-mailbox-tests",
        .root_module = room_mailbox_test_mod,
    });

    const run_room_mailbox_tests = b.addRunArtifact(room_mailbox_tests);

    // --- Room registry tests ---

    const room_registry_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/muc/registry.zig"),
        .target = target,
        .optimize = optimize,
    });
    room_registry_test_mod.addImport("net_token", net_token_mod);
    room_registry_test_mod.addImport("token_kinds", token_kinds_mod);
    room_registry_test_mod.addImport("room_store", room_store_test_mod);
    room_registry_test_mod.addImport("room_mailbox", room_mailbox_test_mod);

    const room_registry_tests = b.addTest(.{
        .name = "room-registry-tests",
        .root_module = room_registry_test_mod,
    });

    const run_room_registry_tests = b.addRunArtifact(room_registry_tests);

    // --- Fan-out tests ---

    const fanout_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/fanout_tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    fanout_test_mod.addImport("net_token", net_token_mod);
    fanout_test_mod.addImport("token_kinds", token_kinds_mod);
    fanout_test_mod.addImport("xml", xml_mod);
    fanout_test_mod.addImport("room_registry", room_registry_test_mod);
    fanout_test_mod.addImport("room_store", room_store_test_mod);
    fanout_test_mod.addImport("delivery_queue", delivery_queue_test_mod);
    fanout_test_mod.addImport("ssl", ssl_mod);
    fanout_test_mod.addImport("net", net_conn_mod);

    const fanout_tests = b.addTest(.{
        .name = "fanout-tests",
        .root_module = fanout_test_mod,
    });

    const run_fanout_tests = b.addRunArtifact(fanout_tests);

    // --- SM state tests ---

    const sm_state_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/c2s/sm_state.zig"),
        .target = target,
        .optimize = optimize,
    });
    sm_state_test_mod.addImport("delivery_queue", delivery_queue_mod);

    const sm_state_tests = b.addTest(.{
        .name = "sm-state-tests",
        .root_module = sm_state_test_mod,
    });

    const run_sm_state_tests = b.addRunArtifact(sm_state_tests);

    // --- Message (actor model) tests ---

    const message_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/xworker/envelope.zig"),
        .target = target,
        .optimize = optimize,
    });
    message_test_mod.addImport("net_token", net_token_mod);
    message_test_mod.addImport("token_kinds", token_kinds_mod);

    const message_tests = b.addTest(.{
        .name = "message-tests",
        .root_module = message_test_mod,
    });

    const run_message_tests = b.addRunArtifact(message_tests);

    // --- Caps (XEP-0115) tests ---

    const caps_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/caps.zig"),
        .target = target,
        .optimize = optimize,
    });
    caps_test_mod.addImport("xml", xml_mod);

    const caps_tests = b.addTest(.{
        .name = "caps-tests",
        .root_module = caps_test_mod,
    });

    const run_caps_tests = b.addRunArtifact(caps_tests);

    // --- RocksDB backend tests ---

    const rocksdb_backend_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/rocksdb.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    rocksdb_backend_test_mod.addImport("backend", backend_test_mod);
    rocksdb_backend_test_mod.linkSystemLibrary("rocksdb", .{});
    rocksdb_backend_test_mod.addIncludePath(.{ .cwd_relative = "/usr/local/include" });
    rocksdb_backend_test_mod.addLibraryPath(.{ .cwd_relative = "/usr/local/lib" });

    const rocksdb_backend_tests = b.addTest(.{
        .name = "rocksdb-backend-tests",
        .root_module = rocksdb_backend_test_mod,
    });

    const run_rocksdb_backend_tests = b.addRunArtifact(rocksdb_backend_tests);

    // --- Generic offline store over the real backends (H1) ---
    //
    // The store's own tests use MemoryBackend, whose iterator honors the
    // untruncated prefix. LMDB and RocksDB clip the scan prefix to 256 bytes,
    // so the long-recipient behavior needs a root that links both.

    const generic_offline_real_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/offline_store_real_backend_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    generic_offline_real_test_mod.addImport("generic_offline_store", generic_offline_store_test_mod);
    generic_offline_real_test_mod.addImport("lmdb_backend", lmdb_backend_test_mod);
    generic_offline_real_test_mod.addImport("rocksdb_backend", rocksdb_backend_test_mod);

    const generic_offline_real_tests = b.addTest(.{
        .name = "generic-offline-store-real-tests",
        .root_module = generic_offline_real_test_mod,
    });

    const run_generic_offline_real_tests = b.addRunArtifact(generic_offline_real_tests);

    // --- SQLite backend tests ---

    const sqlite_backend_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/sqlite.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sqlite_backend_test_mod.addImport("backend", backend_test_mod);
    sqlite_backend_test_mod.addImport("invite_store", invite_store_test_mod);
    sqlite_backend_test_mod.linkSystemLibrary("sqlite3", .{});

    const sqlite_backend_tests = b.addTest(.{
        .name = "sqlite-backend-tests",
        .root_module = sqlite_backend_test_mod,
    });

    const run_sqlite_backend_tests = b.addRunArtifact(sqlite_backend_tests);

    // --- Supervisor tests ---

    const supervisor_test_mod = b.createModule(.{
        .root_source_file = b.path("src/master/supervisor.zig"),
        .target = target,
        .optimize = optimize,
    });

    const supervisor_tests = b.addTest(.{
        .name = "supervisor-tests",
        .root_module = supervisor_test_mod,
    });

    const run_supervisor_tests = b.addRunArtifact(supervisor_tests);

    // --- Legacy config parser tests ---

    const config_test_mod = b.createModule(.{
        .root_source_file = b.path("src/config/parser.zig"),
        .target = target,
        .optimize = optimize,
    });

    const config_tests = b.addTest(.{
        .name = "config-tests",
        .root_module = config_test_mod,
    });

    const run_config_tests = b.addRunArtifact(config_tests);

    // --- Config schema -> doc/CONFIGURATION.md (R8) ---
    // The doc renders from the ADR-9 schema (Sections defaults and
    // file_spec), so the one table feeds the loader, --help and the doc.

    const gen_docs_mod = b.createModule(.{
        .root_source_file = b.path("src/config/gen_docs.zig"),
        .target = target,
        .optimize = optimize,
    });
    gen_docs_mod.addImport("schema", schema_mod);
    gen_docs_mod.addImport("conf", conf_mod);

    const gen_docs = b.addExecutable(.{
        .name = "gen-config-docs",
        .root_module = gen_docs_mod,
    });

    const gen_docs_tests = b.addTest(.{
        .name = "gen-docs-tests",
        .root_module = gen_docs_mod,
    });

    const run_gen_docs_tests = b.addRunArtifact(gen_docs_tests);

    const run_docs_config = b.addRunArtifact(gen_docs);
    run_docs_config.addArg("doc/CONFIGURATION.md");
    const docs_config_step = b.step("docs-config", "Regenerate doc/CONFIGURATION.md from src/config/schema.zig");
    docs_config_step.dependOn(&run_docs_config.step);

    const run_docs_config_check = b.addRunArtifact(gen_docs);
    run_docs_config_check.addArg("--check");
    run_docs_config_check.addArg("doc/CONFIGURATION.md");
    const docs_config_check_step = b.step("docs-config-check", "Fail when doc/CONFIGURATION.md is stale vs src/config/schema.zig");
    docs_config_check_step.dependOn(&run_docs_config_check.step);

    // quality-report: readability report and gate against doc/CODING_STYLE.md
    // (function length, nesting, locals, line width, file size, the lib/xmppc
    // file gate). Alone it only reports; test/quality/readability.sh adds
    // `--base` and `--fail-on` for CI. Extra arguments go to the tool:
    // `zig build quality-report -- --all`.
    const quality_report_mod = b.createModule(.{
        .root_source_file = b.path("tools/quality_report.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
    });
    const quality_report = b.addExecutable(.{
        .name = "quality-report",
        .root_module = quality_report_mod,
    });
    const run_quality_report = b.addRunArtifact(quality_report);
    run_quality_report.setCwd(b.path("."));
    run_quality_report.has_side_effects = true;
    run_quality_report.addArgs(&.{ "src", "lib", "tools" });
    if (b.args) |args| run_quality_report.addArgs(args);
    const quality_report_step = b.step("quality-report", "Readability report and gate (doc/CODING_STYLE.md)");
    quality_report_step.dependOn(&run_quality_report.step);
    // CI runs the installed binary directly so its report is not interleaved
    // with zig build's own failure output (test/quality/readability.sh).
    const install_quality_report = b.addInstallArtifact(quality_report, .{});
    const quality_report_install_step = b.step("quality-report-install", "Install zig-out/bin/quality-report");
    quality_report_install_step.dependOn(&install_quality_report.step);

    const quality_report_tests = b.addTest(.{
        .name = "quality-report-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/quality_report.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_quality_report_tests = b.addRunArtifact(quality_report_tests);
    const test_quality_report_step = b.step("test-quality-report", "Run only the quality report tests");
    test_quality_report_step.dependOn(&run_quality_report_tests.step);

    // --- HTTP client module (for OIDC backend) ---

    const http_mod = b.createModule(.{
        .root_source_file = b.path("lib/http/client.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    http_mod.linkSystemLibrary("ssl", .{});
    http_mod.linkSystemLibrary("crypto", .{});
    http_mod.addImport("dns_async", dns_async_mod);
    http_mod.addImport("ssl", ssl_mod);
    http_mod.addImport("wire", wire_mod);

    const http_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/http/client.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    http_test_mod.linkSystemLibrary("ssl", .{});
    http_test_mod.linkSystemLibrary("crypto", .{});
    http_test_mod.addImport("dns_async", dns_async_mod);
    http_test_mod.addImport("ssl", ssl_mod);
    http_test_mod.addImport("wire", wire_mod);

    const http_tests = b.addTest(.{
        .name = "http-client-tests",
        .root_module = http_test_mod,
    });

    const run_http_tests = b.addRunArtifact(http_tests);

    // --- JWT module (for OIDC backend) ---

    const jwt_mod = b.createModule(.{
        .root_source_file = b.path("lib/jwt/jwt.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    jwt_mod.linkSystemLibrary("ssl", .{});
    jwt_mod.linkSystemLibrary("crypto", .{});

    const jwt_test_mod = b.createModule(.{
        .root_source_file = b.path("lib/jwt/jwt.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    jwt_test_mod.linkSystemLibrary("ssl", .{});
    jwt_test_mod.linkSystemLibrary("crypto", .{});

    const jwt_tests = b.addTest(.{
        .name = "jwt-tests",
        .root_module = jwt_test_mod,
    });

    const run_jwt_tests = b.addRunArtifact(jwt_tests);

    // --- OIDC store tests ---
    const oidc_store_test_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/oidc.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    oidc_store_test_mod.addImport("http", http_test_mod);
    oidc_store_test_mod.addImport("jwt", jwt_test_mod);
    oidc_store_test_mod.addImport("ssl", ssl_mod);
    oidc_store_test_mod.addImport("oidc_identity_store", oidc_identity_store_test_mod);
    oidc_store_test_mod.linkSystemLibrary("ssl", .{});
    oidc_store_test_mod.linkSystemLibrary("crypto", .{});

    const oidc_store_tests = b.addTest(.{
        .name = "oidc-store-tests",
        .root_module = oidc_store_test_mod,
    });

    const run_oidc_store_tests = b.addRunArtifact(oidc_store_tests);

    // --- Shared logging module ---
    const xmppd_log_mod = b.createModule(.{
        .root_source_file = b.path("src/log.zig"),
        .target = target,
        .optimize = optimize,
    });

    // --- Executables ---

    // xmppd-core: the connection handler worker
    const core_mod = b.createModule(.{
        .root_source_file = b.path("src/core/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    core_mod.addImport("net_token", net_token_mod);
    core_mod.addImport("token_kinds", token_kinds_mod);
    core_mod.addImport("xml", xml_mod);
    core_mod.addImport("xmpp", xmpp_mod);
    core_mod.addImport("sasl", sasl_mod);
    core_mod.addImport("precis_username", precis_username_mod);
    core_mod.addImport("ssl", ssl_mod);
    core_mod.addImport("net", net_conn_mod);
    core_mod.addImport("handshake_pool", handshake_pool_mod);
    core_mod.addImport("ipc_protocol", ipc_protocol_test_mod);
    core_mod.addImport("ipc_client", ipc_client_test_mod);
    core_mod.addImport("roster_store", roster_store_mod_for_server);
    core_mod.addImport("store_keys", store_keys_mod);
    core_mod.addImport("session_map", session_map_mod_for_server);
    core_mod.addImport("delivery_queue", delivery_queue_mod);
    core_mod.addImport("generic_offline_store", server_generic_offline_mod);
    core_mod.addImport("archive_store", server_archive_store_mod);
    core_mod.addImport("archive_queue", archive_queue_mod);
    core_mod.addImport("backend", server_backend_mod);
    core_mod.addImport("op_backend", server_op_backend_mod);
    core_mod.addImport("archive_backend", server_archive_backend_mod);
    core_mod.addImport("mam_handler", server_mam_handler_mod);
    core_mod.addImport("vcard_store", server_vcard_store_mod);
    core_mod.addImport("last_activity_store", server_last_activity_mod);
    core_mod.addImport("room_store", server_room_store_mod);
    core_mod.addImport("room_registry", server_room_registry_mod);
    core_mod.addImport("room_mailbox", server_room_mailbox_mod);
    core_mod.addImport("block_store", server_block_store_mod);
    core_mod.addImport("pep_store", server_pep_store_mod);
    core_mod.addImport("user_store", server_user_store_mod);
    core_mod.addImport("lock_store", server_lock_store_mod);
    core_mod.addImport("invite_store", server_invite_store_mod);
    core_mod.addImport("oidc_identity_store", server_oidc_identity_mod);
    core_mod.addImport("conf", conf_mod);
    core_mod.addImport("schema", schema_mod);
    core_mod.addImport("xmppd_log", xmppd_log_mod);
    core_mod.addImport("build_options", build_options_mod);
    core_mod.addImport("root_allocator", root_allocator_mod);
    core_mod.linkSystemLibrary("ssl", .{});
    core_mod.linkSystemLibrary("crypto", .{});

    const core_exe = b.addExecutable(.{
        .name = "xmppd-core",
        .root_module = core_mod,
    });
    b.installArtifact(core_exe);

    // xmppd: the master supervisor
    const master_mod = b.createModule(.{
        .root_source_file = b.path("src/master/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    master_mod.addImport("net", net_mod);
    master_mod.addImport("conf", conf_mod);
    master_mod.addImport("schema", schema_mod);
    master_mod.addImport("xmppd_log", xmppd_log_mod);
    master_mod.addImport("build_options", build_options_mod);
    master_mod.addImport("root_allocator", root_allocator_mod);

    const master_exe = b.addExecutable(.{
        .name = "xmppd",
        .root_module = master_mod,
    });
    b.installArtifact(master_exe);

    // xmppd master tests (same module instance; Zig forbids re-rooting)
    const master_tests = b.addTest(.{
        .name = "master-tests",
        .root_module = master_mod,
    });
    master_tests.root_module.link_libc = true;
    const run_master_tests = b.addRunArtifact(master_tests);

    // xmppd-core tests (same module instance; Zig forbids re-rooting)
    const core_tests = b.addTest(.{
        .name = "core-tests",
        .root_module = core_mod,
    });
    const run_core_tests = b.addRunArtifact(core_tests);

    // xmppd-auth: the authentication daemon
    const auth_ipc_protocol_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/protocol.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_ipc_protocol_mod.addImport("net_frame", net_frame_mod);

    const auth_ipc_server_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/server.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_ipc_server_mod.addImport("ipc_protocol", auth_ipc_protocol_mod);

    const auth_backend_mod = b.createModule(.{
        .root_source_file = b.path("src/store/backend.zig"),
        .target = target,
        .optimize = optimize,
    });

    const auth_op_backend_mod = createBackendMod(b, op_storage, target, optimize, auth_backend_mod, lmdb_dep);
    const auth_archive_backend_mod = if (std.mem.eql(u8, archive_storage, op_storage))
        auth_op_backend_mod
    else
        createBackendMod(b, archive_storage, target, optimize, auth_backend_mod, lmdb_dep);

    const auth_user_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/user_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_user_store_mod.addImport("sasl", sasl_mod);
    auth_user_store_mod.addImport("backend", auth_backend_mod);
    auth_user_store_mod.addImport("precis_username", precis_username_mod);

    const auth_rate_limiter_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/rate_limiter.zig"),
        .target = target,
        .optimize = optimize,
    });

    const auth_handler_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/handler.zig"),
        .target = target,
        .optimize = optimize,
    });
    const auth_lock_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/lock_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_lock_store_mod.addImport("backend", auth_backend_mod);
    auth_lock_store_mod.addImport("precis_username", precis_username_mod);

    const auth_policy_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/policy.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_policy_mod.addImport("rate_limiter", auth_rate_limiter_mod);
    auth_policy_mod.addImport("lock_store", auth_lock_store_mod);
    auth_policy_mod.addImport("backend", auth_backend_mod);
    auth_policy_mod.addImport("auth_metrics", auth_metrics_mod);

    auth_handler_mod.addImport("sasl", sasl_mod);
    auth_handler_mod.addImport("precis_username", precis_username_mod);
    auth_handler_mod.addImport("ipc_protocol", auth_ipc_protocol_mod);
    auth_handler_mod.addImport("rate_limiter", auth_rate_limiter_mod);
    auth_handler_mod.addImport("lock_store", auth_lock_store_mod);
    auth_handler_mod.addImport("crypto_pool", crypto_pool_mod);
    auth_handler_mod.addImport("policy", auth_policy_mod);
    auth_handler_mod.addImport("auth_metrics", auth_metrics_mod);

    const auth_invite_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/invite_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_invite_store_mod.addImport("backend", auth_backend_mod);
    auth_handler_mod.addImport("invite_store", auth_invite_store_mod);

    const auth_event_loop_mod = b.createModule(.{
        .root_source_file = b.path("src/core/worker/loop.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_event_loop_mod.addImport("net_token", net_token_mod);
    auth_event_loop_mod.addImport("token_kinds", token_kinds_mod);

    const auth_runner_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/runner.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_runner_mod.addImport("ipc_protocol", auth_ipc_protocol_mod);
    auth_runner_mod.addImport("ipc_server", auth_ipc_server_mod);
    auth_runner_mod.addImport("event_loop", auth_event_loop_mod);
    auth_runner_mod.addImport("handler", auth_handler_mod);
    auth_runner_mod.addImport("auth_metrics", auth_metrics_mod);

    const auth_lane_runner_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/lane_runner.zig"),
        .target = target,
        .optimize = optimize,
    });
    auth_lane_runner_mod.addImport("ipc_protocol", auth_ipc_protocol_mod);
    auth_lane_runner_mod.addImport("ipc_server", auth_ipc_server_mod);
    auth_lane_runner_mod.addImport("event_loop", auth_event_loop_mod);
    auth_lane_runner_mod.addImport("handler", auth_handler_mod);
    auth_lane_runner_mod.addImport("sasl", sasl_mod);
    auth_lane_runner_mod.addImport("crypto_pool", crypto_pool_mod);
    auth_lane_runner_mod.addImport("auth_metrics", auth_metrics_mod);

    const auth_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    auth_mod.addImport("sasl", sasl_mod);
    auth_mod.addImport("ipc_protocol", auth_ipc_protocol_mod);
    auth_mod.addImport("ipc_server", auth_ipc_server_mod);
    auth_mod.addImport("user_store", auth_user_store_mod);
    auth_mod.addImport("handler", auth_handler_mod);
    auth_mod.addImport("crypto_pool", crypto_pool_mod);
    auth_mod.addImport("rate_limiter", auth_rate_limiter_mod);
    auth_mod.addImport("lock_store", auth_lock_store_mod);
    auth_mod.addImport("invite_store", auth_invite_store_mod);
    auth_mod.addImport("op_backend", auth_op_backend_mod);
    auth_mod.addImport("event_loop", auth_event_loop_mod);
    auth_mod.addImport("conf", conf_mod);
    auth_mod.addImport("schema", schema_mod);
    auth_mod.addImport("backend", auth_backend_mod);
    auth_mod.addImport("runner", auth_runner_mod);
    auth_mod.addImport("lane_runner", auth_lane_runner_mod);
    auth_mod.addImport("auth_metrics", auth_metrics_mod);
    auth_mod.addImport("xmppd_log", xmppd_log_mod);
    auth_mod.addImport("root_allocator", root_allocator_mod);

    const auth_exe = b.addExecutable(.{
        .name = "xmppd-auth",
        .root_module = auth_mod,
    });
    b.installArtifact(auth_exe);
    const auth_main_tests = b.addTest(.{
        .name = "auth-main-tests",
        .root_module = auth_mod,
    });
    const run_auth_main_tests = b.addRunArtifact(auth_main_tests);
    // This test spawns the installed xmppd-auth binary; wait for install so
    // it never exercises a stale executable from the previous build.
    run_auth_main_tests.step.dependOn(b.getInstallStep());

    const auth_lane_runner_tests = b.addTest(.{
        .name = "auth-lane-runner-tests",
        .root_module = auth_lane_runner_mod,
    });
    const run_auth_lane_runner_tests = b.addRunArtifact(auth_lane_runner_tests);

    // xmppd-auth-oidc: the OIDC authentication daemon
    const oidc_ipc_protocol_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/protocol.zig"),
        .target = target,
        .optimize = optimize,
    });
    oidc_ipc_protocol_mod.addImport("net_frame", net_frame_mod);

    const oidc_ipc_server_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/server.zig"),
        .target = target,
        .optimize = optimize,
    });
    oidc_ipc_server_mod.addImport("ipc_protocol", oidc_ipc_protocol_mod);

    const oidc_rate_limiter_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/rate_limiter.zig"),
        .target = target,
        .optimize = optimize,
    });

    const oidc_store_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/oidc.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    oidc_store_mod.addImport("http", http_mod);
    oidc_store_mod.addImport("jwt", jwt_mod);
    oidc_store_mod.addImport("ssl", ssl_mod);
    // The identity store's production wiring: the auth backend module and
    // an lmdb.zig module for its test block (reusing the op module when it
    // is already lmdb avoids a duplicate-module clash).
    const oidc_ids_lmdb_mod = if (std.mem.eql(u8, op_storage, "lmdb"))
        auth_op_backend_mod
    else
        createBackendMod(b, "lmdb", target, optimize, auth_backend_mod, lmdb_dep);
    const oidc_ids_mod = b.createModule(.{
        .root_source_file = b.path("src/store/oidc_identity_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    oidc_ids_mod.addImport("backend", auth_backend_mod);
    oidc_ids_mod.addImport("lmdb_backend", oidc_ids_lmdb_mod);
    oidc_ids_mod.addImport("precis_username", precis_username_mod);
    auth_user_store_mod.addImport("oidc_identity_store", oidc_ids_mod);
    oidc_store_mod.addImport("oidc_identity_store", oidc_ids_mod);
    oidc_store_mod.linkSystemLibrary("ssl", .{});
    oidc_store_mod.linkSystemLibrary("crypto", .{});

    const oidc_handler_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/handler.zig"),
        .target = target,
        .optimize = optimize,
    });
    const oidc_policy_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/policy.zig"),
        .target = target,
        .optimize = optimize,
    });
    oidc_policy_mod.addImport("rate_limiter", oidc_rate_limiter_mod);
    oidc_policy_mod.addImport("lock_store", auth_lock_store_mod);
    oidc_policy_mod.addImport("backend", auth_backend_mod);
    oidc_policy_mod.addImport("auth_metrics", auth_metrics_mod);

    oidc_handler_mod.addImport("sasl", sasl_mod);
    oidc_handler_mod.addImport("precis_username", precis_username_mod);
    oidc_handler_mod.addImport("ipc_protocol", oidc_ipc_protocol_mod);
    oidc_handler_mod.addImport("rate_limiter", oidc_rate_limiter_mod);
    oidc_handler_mod.addImport("lock_store", auth_lock_store_mod);
    oidc_handler_mod.addImport("crypto_pool", crypto_pool_mod);
    oidc_handler_mod.addImport("invite_store", auth_invite_store_mod);
    oidc_handler_mod.addImport("policy", oidc_policy_mod);
    oidc_handler_mod.addImport("auth_metrics", auth_metrics_mod);

    const oidc_event_loop_mod = b.createModule(.{
        .root_source_file = b.path("src/core/worker/loop.zig"),
        .target = target,
        .optimize = optimize,
    });
    oidc_event_loop_mod.addImport("net_token", net_token_mod);
    oidc_event_loop_mod.addImport("token_kinds", token_kinds_mod);

    const oidc_runner_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/runner.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    oidc_runner_mod.addImport("ipc_protocol", oidc_ipc_protocol_mod);
    oidc_runner_mod.addImport("ipc_server", oidc_ipc_server_mod);
    oidc_runner_mod.addImport("event_loop", oidc_event_loop_mod);
    oidc_runner_mod.addImport("handler", oidc_handler_mod);
    oidc_runner_mod.addImport("auth_metrics", auth_metrics_mod);

    const oidc_main_mod = b.createModule(.{
        .root_source_file = b.path("src/auth/oidc_main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    oidc_main_mod.addImport("runner", oidc_runner_mod);
    oidc_main_mod.addImport("ipc_protocol", oidc_ipc_protocol_mod);
    oidc_main_mod.addImport("ipc_server", oidc_ipc_server_mod);
    oidc_main_mod.addImport("handler", oidc_handler_mod);
    oidc_main_mod.addImport("oidc", oidc_store_mod);
    oidc_main_mod.addImport("policy", oidc_policy_mod);
    oidc_main_mod.addImport("rate_limiter", oidc_rate_limiter_mod);
    oidc_main_mod.addImport("event_loop", oidc_event_loop_mod);
    oidc_main_mod.addImport("conf", conf_mod);
    oidc_main_mod.addImport("schema", schema_mod);
    oidc_main_mod.addImport("lock_store", auth_lock_store_mod);
    oidc_main_mod.addImport("op_backend", auth_op_backend_mod);
    oidc_main_mod.addImport("archive_backend", auth_archive_backend_mod);
    oidc_main_mod.addImport("backend", auth_backend_mod);
    oidc_main_mod.addImport("oidc_identity_store", oidc_ids_mod);
    oidc_main_mod.addImport("auth_metrics", auth_metrics_mod);
    oidc_main_mod.addImport("xmppd_log", xmppd_log_mod);
    oidc_main_mod.addImport("root_allocator", root_allocator_mod);
    oidc_main_mod.linkSystemLibrary("ssl", .{});
    oidc_main_mod.linkSystemLibrary("crypto", .{});

    const oidc_exe = b.addExecutable(.{
        .name = "xmppd-auth-oidc",
        .root_module = oidc_main_mod,
    });
    b.installArtifact(oidc_exe);

    const precis_frame_check = b.addSystemCommand(&.{ "sh", "tools/check_precis_frames.sh" });
    precis_frame_check.addArtifactArg(auth_exe);
    precis_frame_check.addArtifactArg(oidc_exe);
    precis_frame_check.addArtifactArg(core_exe);
    const precis_frame_self_test = b.addSystemCommand(&.{
        "sh",
        "tools/check_precis_frames.sh",
        "--self-test",
    });

    // The OIDC daemon's start path is only under test when the daemon source
    // is compiled by the test step.
    const oidc_main_tests = b.addTest(.{
        .name = "auth-oidc-tests",
        .root_module = oidc_main_mod,
    });
    const run_oidc_main_tests = b.addRunArtifact(oidc_main_tests);
    // Startup tests spawn the installed OIDC binary, never a stale artifact.
    run_oidc_main_tests.step.dependOn(b.getInstallStep());

    // xmppd-s2s: the S2S federation daemon
    const s2s_ipc_protocol_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/protocol.zig"),
        .target = target,
        .optimize = optimize,
    });
    s2s_ipc_protocol_mod.addImport("net_frame", net_frame_mod);

    const s2s_ipc_server_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/server.zig"),
        .target = target,
        .optimize = optimize,
    });
    s2s_ipc_server_mod.addImport("ipc_protocol", s2s_ipc_protocol_mod);

    const s2s_event_loop_exe_mod = b.createModule(.{
        .root_source_file = b.path("src/core/worker/loop.zig"),
        .target = target,
        .optimize = optimize,
    });
    s2s_event_loop_exe_mod.addImport("net_token", net_token_mod);
    s2s_event_loop_exe_mod.addImport("token_kinds", token_kinds_mod);

    const s2s_main_mod = b.createModule(.{
        .root_source_file = b.path("src/s2s/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    s2s_main_mod.addImport("ipc_protocol", s2s_ipc_protocol_mod);
    s2s_main_mod.addImport("ipc_server", s2s_ipc_server_mod);
    s2s_main_mod.addImport("event_loop", s2s_event_loop_exe_mod);
    s2s_main_mod.addImport("xml", xml_mod);
    s2s_main_mod.addImport("ssl", ssl_mod);
    s2s_main_mod.addImport("dns", dns_mod);
    s2s_main_mod.addImport("dns_async", dns_async_mod);
    s2s_main_mod.addImport("xmpp", xmpp_mod);
    s2s_main_mod.addImport("net", net_conn_mod);
    s2s_main_mod.addImport("handshake_pool", handshake_pool_mod);
    s2s_main_mod.addImport("xmppd_log", xmppd_log_mod);
    s2s_main_mod.addImport("root_allocator", root_allocator_mod);
    s2s_main_mod.addImport("conf", conf_mod);
    s2s_main_mod.addImport("schema", schema_mod);
    s2s_main_mod.linkSystemLibrary("ssl", .{});
    s2s_main_mod.linkSystemLibrary("crypto", .{});

    const s2s_exe = b.addExecutable(.{
        .name = "xmppd-s2s",
        .root_module = s2s_main_mod,
    });
    b.installArtifact(s2s_exe);

    // xmppctl: user management CLI
    const ctl_backend_mod = b.createModule(.{
        .root_source_file = b.path("src/store/backend.zig"),
        .target = target,
        .optimize = optimize,
    });

    const ctl_op_backend_mod = createBackendMod(b, op_storage, target, optimize, ctl_backend_mod, lmdb_dep);
    const ctl_archive_backend_mod = if (std.mem.eql(u8, archive_storage, op_storage))
        ctl_op_backend_mod
    else
        createBackendMod(b, archive_storage, target, optimize, ctl_backend_mod, lmdb_dep);

    const ctl_ids_lmdb_mod = if (std.mem.eql(u8, op_storage, "lmdb"))
        ctl_op_backend_mod
    else
        createBackendMod(b, "lmdb", target, optimize, ctl_backend_mod, lmdb_dep);
    const ctl_ids_mod = b.createModule(.{
        .root_source_file = b.path("src/store/oidc_identity_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    ctl_ids_mod.addImport("backend", ctl_backend_mod);
    ctl_ids_mod.addImport("lmdb_backend", ctl_ids_lmdb_mod);
    ctl_ids_mod.addImport("precis_username", precis_username_mod);
    const ctl_migrate_precis_mod = b.createModule(.{
        .root_source_file = b.path("src/ctl/migrate_precis.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ctl_migrate_precis_mod.addImport("backend", ctl_backend_mod);
    ctl_migrate_precis_mod.addImport("precis_username", precis_username_mod);

    const ctl_migrate_archive_mod = b.createModule(.{
        .root_source_file = b.path("src/ctl/migrate_archive.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ctl_migrate_archive_mod.addImport("backend", ctl_backend_mod);
    ctl_migrate_archive_mod.addImport("xml", xml_mod);

    const ctl_user_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/user_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    ctl_user_store_mod.addImport("sasl", sasl_mod);
    ctl_user_store_mod.addImport("backend", ctl_backend_mod);
    ctl_user_store_mod.addImport("precis_username", precis_username_mod);
    ctl_user_store_mod.addImport("oidc_identity_store", ctl_ids_mod);

    // The pid-file identity check xmppctl runs before it signals a daemon
    // (src/master/procinfo.zig); the module has no imports of its own.
    const procinfo_mod = b.createModule(.{
        .root_source_file = b.path("src/master/procinfo.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const ctl_mod = b.createModule(.{
        .root_source_file = b.path("src/ctl/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const ctl_lock_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/lock_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    ctl_lock_store_mod.addImport("backend", ctl_backend_mod);
    ctl_lock_store_mod.addImport("precis_username", precis_username_mod);

    ctl_mod.addImport("user_store", ctl_user_store_mod);
    const ctl_invite_store_mod = b.createModule(.{
        .root_source_file = b.path("src/store/invite_store.zig"),
        .target = target,
        .optimize = optimize,
    });
    ctl_invite_store_mod.addImport("backend", ctl_backend_mod);

    ctl_mod.addImport("lock_store", ctl_lock_store_mod);
    ctl_mod.addImport("invite_store", ctl_invite_store_mod);
    ctl_mod.addImport("op_backend", ctl_op_backend_mod);
    ctl_mod.addImport("archive_backend", ctl_archive_backend_mod);
    ctl_mod.addImport("backend", ctl_backend_mod);
    ctl_mod.addImport("oidc_identity_store", ctl_ids_mod);
    ctl_mod.addImport("migrate_precis", ctl_migrate_precis_mod);
    ctl_mod.addImport("migrate_archive", ctl_migrate_archive_mod);
    ctl_mod.addImport("precis_username", precis_username_mod);
    ctl_mod.addImport("ipc_protocol", ipc_protocol_test_mod);
    ctl_mod.addImport("xmppd_log", xmppd_log_mod);
    ctl_mod.addImport("root_allocator", root_allocator_mod);
    ctl_mod.addImport("conf", conf_mod);
    ctl_mod.addImport("schema", schema_mod);
    ctl_mod.addImport("procinfo", procinfo_mod);

    const ctl_exe = b.addExecutable(.{
        .name = "xmppctl",
        .root_module = ctl_mod,
    });
    b.installArtifact(ctl_exe);

    // xmppctl tests
    const ctl_test_mod = b.createModule(.{
        .root_source_file = b.path("src/ctl/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ctl_test_mod.addImport("user_store", ctl_user_store_mod);
    ctl_test_mod.addImport("lock_store", ctl_lock_store_mod);
    ctl_test_mod.addImport("invite_store", ctl_invite_store_mod);
    ctl_test_mod.addImport("op_backend", ctl_op_backend_mod);
    ctl_test_mod.addImport("archive_backend", ctl_archive_backend_mod);
    ctl_test_mod.addImport("backend", ctl_backend_mod);
    ctl_test_mod.addImport("oidc_identity_store", ctl_ids_mod);
    ctl_test_mod.addImport("migrate_precis", ctl_migrate_precis_mod);
    ctl_test_mod.addImport("migrate_archive", ctl_migrate_archive_mod);
    ctl_test_mod.addImport("precis_username", precis_username_mod);
    ctl_test_mod.addImport("ipc_protocol", ipc_protocol_test_mod);
    ctl_test_mod.addImport("xmppd_log", xmppd_log_mod);
    ctl_test_mod.addImport("root_allocator", root_allocator_mod);
    ctl_test_mod.addImport("conf", conf_mod);
    ctl_test_mod.addImport("schema", schema_mod);
    ctl_test_mod.addImport("procinfo", procinfo_mod);

    const ctl_tests = b.addTest(.{
        .name = "xmppctl-tests",
        .root_module = ctl_test_mod,
    });

    const run_ctl_tests = b.addRunArtifact(ctl_tests);

    const migrate_precis_test_mod = b.createModule(.{
        .root_source_file = b.path("src/ctl/migrate_precis.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    migrate_precis_test_mod.addImport("backend", backend_test_mod);
    migrate_precis_test_mod.addImport("precis_username", precis_username_mod);
    const migrate_precis_tests = b.addTest(.{
        .name = "migrate-precis-tests",
        .root_module = migrate_precis_test_mod,
    });
    const run_migrate_precis_tests = b.addRunArtifact(migrate_precis_tests);

    const migrate_archive_test_mod = b.createModule(.{
        .root_source_file = b.path("src/ctl/migrate_archive.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    migrate_archive_test_mod.addImport("backend", backend_test_mod);
    migrate_archive_test_mod.addImport("xml", xml_test_mod);
    const migrate_archive_tests = b.addTest(.{
        .name = "migrate-archive-tests",
        .root_module = migrate_archive_test_mod,
    });
    const run_migrate_archive_tests = b.addRunArtifact(migrate_archive_tests);

    // Archive store against the real LMDB/RocksDB/SQLite backends: S32
    // same-second keys and the migrate-archive rekey/rebuild.
    const archive_store_real_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/archive_store_real_backend_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    archive_store_real_test_mod.addImport("backend", backend_test_mod);
    archive_store_real_test_mod.addImport("archive_store", archive_store_test_mod);
    archive_store_real_test_mod.addImport("migrate_archive", migrate_archive_test_mod);
    archive_store_real_test_mod.addImport("lmdb_backend", lmdb_backend_test_mod);
    archive_store_real_test_mod.addImport("rocksdb_backend", rocksdb_backend_test_mod);
    archive_store_real_test_mod.addImport("sqlite_backend", sqlite_backend_test_mod);
    const archive_store_real_tests = b.addTest(.{
        .name = "archive-store-real-tests",
        .root_module = archive_store_real_test_mod,
    });
    const run_archive_store_real_tests = b.addRunArtifact(archive_store_real_tests);

    // Claim probe against the real archive backend: the Resolver suites run on
    // LMDB and doubles, so this proves the settled open, the missing-store
    // verdict and the damaged-archive verdict on RocksDB.
    const oidc_probe_real_test_mod = b.createModule(.{
        .root_source_file = b.path("src/store/oidc_probe_real_backend_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    oidc_probe_real_test_mod.addImport("backend", backend_test_mod);
    oidc_probe_real_test_mod.addImport("oidc_identity_store", oidc_identity_store_test_mod);
    oidc_probe_real_test_mod.addImport("lmdb_backend", lmdb_backend_test_mod);
    oidc_probe_real_test_mod.addImport("rocksdb_backend", rocksdb_backend_test_mod);
    const oidc_probe_real_tests = b.addTest(.{
        .name = "oidc-probe-real-backend-tests",
        .root_module = oidc_probe_real_test_mod,
    });
    const run_oidc_probe_real_tests = b.addRunArtifact(oidc_probe_real_tests);

    const migrate_precis_backend_test_mod = b.createModule(.{
        .root_source_file = b.path("src/ctl/migrate_precis_backends_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    migrate_precis_backend_test_mod.addImport("backend", backend_test_mod);
    migrate_precis_backend_test_mod.addImport("migrate_precis", migrate_precis_test_mod);
    migrate_precis_backend_test_mod.addImport("lmdb_backend", lmdb_backend_test_mod);
    migrate_precis_backend_test_mod.addImport("rocksdb_backend", rocksdb_backend_test_mod);
    migrate_precis_backend_test_mod.addImport("user_store", generic_user_store_test_mod);
    migrate_precis_backend_test_mod.addImport("roster_store", generic_roster_store_test_mod);
    migrate_precis_backend_test_mod.addImport("archive_store", archive_store_test_mod);
    migrate_precis_backend_test_mod.addImport("block_store", block_store_test_mod);
    migrate_precis_backend_test_mod.addImport("vcard_store", vcard_store_test_mod);
    migrate_precis_backend_test_mod.addImport("pep_store", pep_store_test_mod);
    migrate_precis_backend_test_mod.addImport("last_activity_store", last_activity_store_test_mod);
    migrate_precis_backend_test_mod.addImport("offline_store", generic_offline_store_test_mod);
    migrate_precis_backend_test_mod.addImport("room_store", room_store_test_mod);
    migrate_precis_backend_test_mod.addImport("lock_store", lock_store_test_mod);
    const migrate_precis_backend_tests = b.addTest(.{
        .name = "migrate-precis-backend-tests",
        .root_module = migrate_precis_backend_test_mod,
    });
    const run_migrate_precis_backend_tests = b.addRunArtifact(migrate_precis_backend_tests);

    // T87: archive write queue tests. A separate module on the same root
    // file carries the store/backend imports; archive_queue_mod itself
    // stays dependency-free for the production binaries.
    const archive_queue_test_mod = b.createModule(.{
        .root_source_file = b.path("src/core/archive_queue.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    archive_queue_test_mod.addImport("archive_store", archive_store_test_mod);
    archive_queue_test_mod.addImport("rocksdb_backend", rocksdb_backend_test_mod);
    archive_queue_test_mod.addImport("lmdb_backend", lmdb_backend_test_mod);
    const archive_queue_tests = b.addTest(.{
        .name = "archive-queue-tests",
        .root_module = archive_queue_test_mod,
    });
    const run_archive_queue_tests = b.addRunArtifact(archive_queue_tests);

    // --- Test step ---

    // Targeted steps for single-artifact runs (revert checks, debugging).
    const test_xml_step = b.step("test-xml", "Run only the XML module tests");
    test_xml_step.dependOn(&run_xml_tests.step);
    const test_ipc_protocol_step = b.step("test-ipc-protocol", "Run only the IPC protocol module tests");
    test_ipc_protocol_step.dependOn(&run_ipc_protocol_tests.step);
    const test_ipc_server_step = b.step("test-ipc-server", "Run only the IPC server module tests");
    test_ipc_server_step.dependOn(&run_ipc_server_tests.step);
    const test_server_step = b.step("test-server", "Run only the server module tests");
    test_server_step.dependOn(&run_server_tests.step);
    const test_fanout_step = b.step("test-fanout", "Run only the fanout tests");
    test_fanout_step.dependOn(&run_fanout_tests.step);
    const test_master_step = b.step("test-master", "Run only the master supervisor tests");
    test_master_step.dependOn(&run_master_tests.step);
    test_master_step.dependOn(&run_supervisor_tests.step);
    const test_core_step = b.step("test-core", "Run only the core daemon tests");
    const test_s2s_step = b.step("test-s2s", "Run only the s2s daemon tests");
    const test_auth_step = b.step("test-auth", "Run only the auth daemon startup tests");
    const test_auth_handler_step = b.step("test-auth-handler", "Run only the auth handler tests");
    const test_user_store_step = b.step("test-user-store", "Run only the generic user store tests");
    const test_invite_store_step = b.step("test-invite-store", "Run only the invite store tests");
    const test_sqlite_backend_step = b.step("test-sqlite-backend", "Run only the SQLite backend tests");
    const test_rocksdb_backend_step = b.step("test-rocksdb-backend", "Run only the RocksDB backend tests");
    test_rocksdb_backend_step.dependOn(&run_rocksdb_backend_tests.step);
    const test_lmdb_backend_step = b.step("test-lmdb-backend", "Run only the LMDB backend tests");
    test_lmdb_backend_step.dependOn(&run_lmdb_backend_tests.step);
    const test_backend_contract_step = b.step("test-backend-contract", "Run only the storage backend contract tests");
    test_backend_contract_step.dependOn(&run_backend_tests.step);
    const test_ctl_step = b.step("test-ctl", "Run only the xmppctl tests");
    test_ctl_step.dependOn(&run_ctl_tests.step);
    const test_oidc_identity_step = b.step("test-oidc-identity", "Run only the OIDC identity store tests");
    test_oidc_identity_step.dependOn(&run_oidc_identity_store_tests.step);
    const test_oidc_probe_step = b.step("test-oidc-probe", "Run only the claim probe real-backend tests");
    test_oidc_probe_step.dependOn(&run_oidc_probe_real_tests.step);
    const test_migrate_archive_step = b.step("test-migrate-archive", "Run only the migrate-archive plan and apply tests");
    test_migrate_archive_step.dependOn(&run_migrate_archive_tests.step);
    test_migrate_archive_step.dependOn(&run_archive_store_real_tests.step);
    const test_migrate_precis_step = b.step("test-migrate-precis", "Run only the migrate-precis plan and apply tests");
    test_migrate_precis_step.dependOn(&run_migrate_precis_tests.step);
    test_migrate_precis_step.dependOn(&run_migrate_precis_backend_tests.step);
    const test_auth_lanes_step = b.step("test-auth-lanes", "Run only the auth lane runner tests");
    const test_crypto_pool_step = b.step("test-crypto-pool", "Run only the auth crypto pool tests");
    const test_auth_oidc_step = b.step("test-auth-oidc", "Run only the OIDC auth daemon tests");
    const test_schema_step = b.step("test-schema", "Run only the shared configuration schema tests");
    const test_gen_docs_step = b.step("test-gen-docs", "Run only the config doc-generation tests");
    test_core_step.dependOn(&run_core_tests.step);
    test_s2s_step.dependOn(&run_s2s_main_tests.step);
    test_auth_step.dependOn(&run_auth_main_tests.step);
    test_auth_handler_step.dependOn(&run_auth_handler_tests.step);
    test_user_store_step.dependOn(&run_generic_user_store_tests.step);
    test_invite_store_step.dependOn(&run_invite_store_tests.step);
    test_sqlite_backend_step.dependOn(&run_sqlite_backend_tests.step);
    test_auth_lanes_step.dependOn(&run_auth_lane_runner_tests.step);
    test_crypto_pool_step.dependOn(&run_crypto_pool_tests.step);
    test_auth_oidc_step.dependOn(&run_oidc_store_tests.step);
    test_auth_oidc_step.dependOn(&run_oidc_main_tests.step);
    test_schema_step.dependOn(&run_schema_tests.step);
    const test_http_step = b.step("test-http", "Run only the HTTP client tests");
    test_http_step.dependOn(&run_http_tests.step);
    const test_dns_async_step = b.step("test-dns-async", "Run only the async resolver tests");
    test_dns_async_step.dependOn(&run_dns_async_tests.step);
    const test_xmppc_step = b.step("test-xmppc", "Run only the xmppc library tests");
    test_xmppc_step.dependOn(&run_xmppc_tests.step);
    const test_xmppc_socketpair_step = b.step("test-xmppc-socketpair", "Run only the xmppc socketpair rig tests");
    test_xmppc_socketpair_step.dependOn(&run_socketpair_tests.step);
    test_gen_docs_step.dependOn(&run_gen_docs_tests.step);

    const test_step = b.step("test", "Run all library tests");
    // A green test suite must also prove every install artifact compiles.
    test_step.dependOn(b.getInstallStep());
    test_step.dependOn(&run_xml_tests.step);
    test_step.dependOn(&run_conf_tests.step);
    test_step.dependOn(&run_schema_tests.step);
    test_step.dependOn(&run_net_tests.step);
    test_step.dependOn(&run_xml_writer_tests.step);
    test_step.dependOn(&run_xmpp_tests.step);
    test_step.dependOn(&run_unicode_tests.step);
    test_step.dependOn(&run_precis_tables_tests.step);
    test_step.dependOn(&run_precis_username_tests.step);
    test_step.dependOn(&run_sasl_tests.step);
    test_step.dependOn(&run_tls_tests.step);
    test_step.dependOn(&run_ssl_tests.step);
    test_step.dependOn(&run_dns_tests.step);
    test_step.dependOn(&run_wire_tests.step);
    test_step.dependOn(&run_dns_async_tests.step);
    test_step.dependOn(&run_root_allocator_tests.step);
    test_step.dependOn(&run_xmppc_tests.step);
    test_step.dependOn(&run_socketpair_tests.step);
    test_step.dependOn(&run_alloc_bound_tests.step);
    test_step.dependOn(&run_event_loop_tests.step);
    test_step.dependOn(&run_connection_tests.step);
    test_step.dependOn(&run_listener_tests.step);
    test_step.dependOn(&run_server_tests.step);
    test_step.dependOn(&run_ipc_protocol_tests.step);
    test_step.dependOn(&run_ipc_client_tests.step);
    test_step.dependOn(&run_ipc_server_tests.step);
    test_step.dependOn(&run_auth_handler_tests.step);
    test_step.dependOn(&run_quality_report_tests.step);
    // xmppd-bench: M3 microbenchmarks (T-61BC40BB). Always ReleaseFast;
    // bench numbers from a Debug build are useless.
    // The dependency modules get their own ReleaseFast instances: sharing
    // xml_mod/sasl_mod etc. would bench Debug code under a plain build.
    const bench_xml_mod = b.createModule(.{
        .root_source_file = b.path("lib/xml/reader.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    const bench_unicode_mod = b.createModule(.{
        .root_source_file = b.path("lib/unicode/normalize.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    const bench_sasl_mod = b.createModule(.{
        .root_source_file = b.path("lib/sasl/sasl.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    bench_sasl_mod.addImport("unicode", bench_unicode_mod);
    const bench_session_map_mod = b.createModule(.{
        .root_source_file = b.path("src/core/session_map.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    bench_session_map_mod.addImport("net_token", net_token_mod);
    bench_session_map_mod.addImport("token_kinds", token_kinds_mod);
    const bench_delivery_mod = b.createModule(.{
        .root_source_file = b.path("src/core/xworker/ring.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    bench_delivery_mod.addImport("net_token", net_token_mod);
    bench_delivery_mod.addImport("token_kinds", token_kinds_mod);
    const bench_net_frame_mod = b.createModule(.{
        .root_source_file = b.path("lib/net/frame.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    const bench_ipc_protocol_mod = b.createModule(.{
        .root_source_file = b.path("src/ipc/protocol.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    bench_ipc_protocol_mod.addImport("net_frame", bench_net_frame_mod);
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    bench_mod.addImport("xml", bench_xml_mod);
    bench_mod.addImport("sasl", bench_sasl_mod);
    bench_mod.addImport("session_map", bench_session_map_mod);
    bench_mod.addImport("delivery_queue", bench_delivery_mod);
    bench_mod.addImport("ipc_protocol", bench_ipc_protocol_mod);
    const bench_exe = b.addExecutable(.{
        .name = "xmppd-bench",
        .root_module = bench_mod,
    });
    const bench_install = b.addInstallArtifact(bench_exe, .{});
    const bench_step = b.step("bench", "Run the M3 microbenchmarks (ReleaseFast)");
    bench_step.dependOn(&b.addRunArtifact(bench_exe).step);
    bench_step.dependOn(&bench_install.step);

    test_step.dependOn(&run_ctl_tests.step);
    test_step.dependOn(&run_supervisor_tests.step);
    test_step.dependOn(&run_master_tests.step);
    test_step.dependOn(&run_core_tests.step);
    test_step.dependOn(&run_session_map_tests.step);
    test_step.dependOn(&run_delivery_queue_tests.step);
    test_step.dependOn(&run_sm_handoff_tests.step);
    test_step.dependOn(&run_s2s_stream_tests.step);
    test_step.dependOn(&run_s2s_connector_tests.step);
    test_step.dependOn(&run_s2s_dialback_tests.step);
    test_step.dependOn(&run_s2s_session_tests.step);
    test_step.dependOn(&run_s2s_main_tests.step);
    test_step.dependOn(&run_backend_tests.step);
    test_step.dependOn(&run_lmdb_backend_tests.step);
    test_step.dependOn(&run_oidc_identity_store_tests.step);
    test_step.dependOn(&run_rocksdb_backend_tests.step);
    test_step.dependOn(&run_sqlite_backend_tests.step);
    test_step.dependOn(&run_generic_user_store_tests.step);
    test_step.dependOn(&run_generic_roster_store_tests.step);
    test_step.dependOn(&run_vcard_store_tests.step);
    test_step.dependOn(&run_archive_store_tests.step);
    test_step.dependOn(&run_mam_handler_tests.step);
    test_step.dependOn(&run_generic_offline_store_tests.step);
    test_step.dependOn(&run_generic_offline_real_tests.step);
    test_step.dependOn(&run_last_activity_store_tests.step);
    test_step.dependOn(&run_rate_limiter_tests.step);
    test_step.dependOn(&run_policy_tests.step);
    test_step.dependOn(&run_lock_store_tests.step);
    test_step.dependOn(&run_invite_store_tests.step);
    test_step.dependOn(&run_pep_store_tests.step);
    test_step.dependOn(&run_block_store_tests.step);
    test_step.dependOn(&run_store_keys_tests.step);
    test_step.dependOn(&run_room_store_tests.step);
    test_step.dependOn(&run_room_registry_tests.step);
    test_step.dependOn(&run_fanout_tests.step);
    test_step.dependOn(&run_sm_state_tests.step);
    test_step.dependOn(&run_caps_tests.step);
    test_step.dependOn(&run_message_tests.step);
    test_step.dependOn(&run_room_mailbox_tests.step);
    test_step.dependOn(&run_config_tests.step);
    test_step.dependOn(&run_gen_docs_tests.step);
    test_step.dependOn(&run_http_tests.step);
    test_step.dependOn(&run_jwt_tests.step);
    test_step.dependOn(&run_oidc_store_tests.step);
    test_step.dependOn(&run_oidc_main_tests.step);
    test_step.dependOn(&run_crypto_pool_tests.step);
    test_step.dependOn(&run_auth_metrics_tests.step);
    test_step.dependOn(&run_archive_queue_tests.step);
    test_step.dependOn(&run_migrate_precis_tests.step);
    test_step.dependOn(&run_migrate_precis_backend_tests.step);
    test_step.dependOn(&run_migrate_archive_tests.step);
    test_step.dependOn(&run_archive_store_real_tests.step);
    test_step.dependOn(&run_oidc_probe_real_tests.step);
    test_step.dependOn(&run_auth_main_tests.step);
    test_step.dependOn(&run_auth_lane_runner_tests.step);
    test_step.dependOn(&precis_frame_check.step);
    test_step.dependOn(&precis_frame_self_test.step);
}

/// Create a storage backend module based on the given storage flag value.
/// Returns a module that exports the selected backend type via its public API.
fn createBackendMod(
    b: *std.Build,
    storage: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    backend_mod: *std.Build.Module,
    lmdb_dep: *std.Build.Dependency,
) *std.Build.Module {
    if (std.mem.eql(u8, storage, "lmdb")) {
        const mod = b.createModule(.{
            .root_source_file = b.path("src/store/lmdb.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        mod.addImport("lmdb", lmdb_dep.module("lmdb"));
        mod.addImport("backend", backend_mod);
        return mod;
    } else if (std.mem.eql(u8, storage, "rocksdb")) {
        const mod = b.createModule(.{
            .root_source_file = b.path("src/store/rocksdb.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        mod.addImport("backend", backend_mod);
        mod.linkSystemLibrary("rocksdb", .{});
        mod.addIncludePath(.{ .cwd_relative = "/usr/local/include" });
        mod.addLibraryPath(.{ .cwd_relative = "/usr/local/lib" });
        return mod;
    } else if (std.mem.eql(u8, storage, "sqlite")) {
        const mod = b.createModule(.{
            .root_source_file = b.path("src/store/sqlite.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        mod.addImport("backend", backend_mod);
        mod.linkSystemLibrary("sqlite3", .{});
        return mod;
    } else {
        std.debug.print("error: unknown storage backend value: '{s}' (valid: lmdb, rocksdb, sqlite)\n", .{storage});
        @panic("invalid storage backend value");
    }
}
