//! # IPC lane: xmppd-core connection event handlers
//!
//! Accept, readable and writable dispatch for the core IPC lanes that
//! carry stanza deliveries in and forwarding results out.

const std = @import("std");
const posix = std.posix;
const event_loop_mod = @import("event_loop");
const ChangeList = event_loop_mod.ChangeList;

const log = std.log.scoped(.@"xmppd-s2s");

const daemon_mod = @import("daemon.zig");
const IPC_CLIENT_UDATA_BASE = daemon_mod.IPC_CLIENT_UDATA_BASE;
const S2sDaemon = daemon_mod.S2sDaemon;

/// Accept a new IPC connection from xmppd-core.
pub fn handleIpcAccept(daemon: *S2sDaemon, batch: *ChangeList) void {
    const slot = daemon.ipc.accept() catch return;
    if (slot == null) return;

    const client = daemon.ipc.getClient(slot.?) orelse return;
    batch.addRead(client.fd, IPC_CLIENT_UDATA_BASE + slot.?) catch {};
    log.info("core connected via IPC slot={d}", .{slot.?});
}

/// Close an IPC client lane with full hygiene: purges its staged kevent
/// entries first (T277). A same-iteration accept may reuse the fd number,
/// and still-staged add/remove entries would attach to the new socket.
pub fn closeIpcClientLane(daemon: *S2sDaemon, batch: *ChangeList, ipc_slot: usize) void {
    const client = daemon.ipc.getClient(ipc_slot) orelse return;
    batch.purgeFd(client.fd);
    if (daemon.ipc_slot_workers[ipc_slot]) |worker_id| {
        if (daemon.worker_ipc_slots[worker_id] == ipc_slot) daemon.worker_ipc_slots[worker_id] = null;
        daemon.ipc_slot_workers[ipc_slot] = null;
    }
    daemon.ipc.closeClient(ipc_slot);
    // A closed lane frees a descriptor: a listener paused on exhaustion can
    // take connections again.
    daemon.resumeListener(batch);
}

/// Handle readable data on an IPC client connection.
pub fn handleIpcReadable(daemon: *S2sDaemon, batch: *ChangeList, ipc_slot: usize) void {
    const client = daemon.ipc.getClient(ipc_slot) orelse return;

    const rr = client.recv() catch {
        closeIpcClientLane(daemon, batch, ipc_slot);
        return;
    };
    if (rr == .eof) {
        // EOF — core disconnected
        log.info("core disconnected from IPC slot={d}", .{ipc_slot});
        closeIpcClientLane(daemon, batch, ipc_slot);
        return;
    }

    // Process all complete messages in the buffer
    while (true) {
        const msg = client.nextMessage() catch {
            log.err("IPC decode error on slot={d}", .{ipc_slot});
            closeIpcClientLane(daemon, batch, ipc_slot);
            return;
        };
        if (msg == null) break;
        daemon.handleCoreMessage(batch, ipc_slot, msg.?);
    }

    // If there's IPC response data to send, request write notification
    if (client.hasPendingSend()) {
        batch.addWriteOnce(client.fd, IPC_CLIENT_UDATA_BASE + ipc_slot) catch {};
    }
}

/// Handle writable IPC client connection (flush pending send data).
pub fn handleIpcWritable(daemon: *S2sDaemon, batch: *ChangeList, ipc_slot: usize) void {
    const client = daemon.ipc.getClient(ipc_slot) orelse return;

    _ = client.flush() catch {
        closeIpcClientLane(daemon, batch, ipc_slot);
        return;
    };

    if (client.hasPendingSend()) {
        batch.addWriteOnce(client.fd, IPC_CLIENT_UDATA_BASE + ipc_slot) catch {};
    }
}

test "S2sDaemon: IPC lane close purges staged kevent entries before closeClient (T277)" {
    // Repro of the T238-class bug: closeClient on an IPC lane queued the fd
    // at + IPC_CLIENT_UDATA_BASE in a staged changelist; the same iteration
    // could then accept a fresh core connection reusing the fd number and
    // fire these entries on it. The fix (closeIpcClientLane) calls purgeFd
    // first; this test shows the outside-observable behavior: starting
    // points are staged write events, end state is zero remaining entries
    // for the dead fd.
    const alloc = std.testing.allocator;
    var daemon = try S2sDaemon.init(alloc, "us.example");
    defer daemon.deinit();

    // Listen on a temp socket and connect an IPC client directly.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [160]u8 = undefined;
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    const path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/s2s-ipc.sock", .{&tmp.sub_path});
    try daemon.ipc.listen(path);
    defer daemon.ipc.deinit();

    const cli = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK, 0);
    defer posix.close(cli);
    var uaddr: std.c.sockaddr.un = std.mem.zeroes(std.c.sockaddr.un);
    uaddr.family = posix.AF.UNIX;
    @memcpy(uaddr.path[0..path.len], path);
    posix.connect(cli, @ptrCast(&uaddr), @sizeOf(std.c.sockaddr.un)) catch |err| {
        if (err != error.WouldBlock) return err;
    };
    std.Thread.sleep(10 * std.time.ns_per_ms);

    const slot = (try daemon.ipc.accept()) orelse return error.NoClient;
    const client = daemon.ipc.getClient(slot) orelse return error.NoClient;
    const fd = client.fd;

    // Recreate the staged-entries state the T277 report saw: EV_ADD for the
    // IPC fd in the changelist while the lane is about to die.
    var scratch: [8]posix.Kevent = undefined;
    var cl = ChangeList.init(&scratch);
    try cl.addWriteOnce(fd, IPC_CLIENT_UDATA_BASE + slot);
    // entries.length is implementation-internal; only behavior matters.

    closeIpcClientLane(&daemon, &cl, slot);

    // The accepted client must be closed (no dangling IPC lane)...
    try std.testing.expect(daemon.ipc.getClient(slot) == null);
    // ...and no staged entries must remain pointing at its fd.
    var i: usize = 0;
    while (i < cl.len) : (i += 1) {
        try std.testing.expect(cl.buf[i].ident != @as(usize, @intCast(fd)));
    }
}

// --- Test rig: drive processInboundEvent / processOutboundEvent directly ----
