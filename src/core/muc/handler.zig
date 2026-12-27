//! # MUC Handler — Multi-User Chat (XEP-0045)
//!
//! Handles MUC presence (join/part), groupchat messages (fan-out), and
//! admin IQ commands by role (kick, voice grant and revoke). Affiliation
//! changes other than the owner set at room creation are not implemented;
//! a stored outcast affiliation is enforced at join.
//!
//! ## Entry Points
//!
//! Called from worker/worker.zig's dispatchStanza/handlePresence when the target
//! domain matches the MUC service domain (conference.{host}).
//!
//! - `handleMucPresence` — join (available), part (unavailable)
//! - `handleMucGroupchat` — message fan-out to all room occupants
//! - `handleMucDiscoInfo` — disco#info for the MUC service itself
//! - `handleMucDiscoItems` — disco#items listing public rooms
//! - `handleRoomDiscoInfo` — disco#info for a specific room

const std = @import("std");
const xml = @import("xml");
const xmpp = @import("xmpp");
const room_registry = @import("room_registry");
const Room = room_registry.Room;
const Occupant = room_registry.Occupant;
const RoomRegistry = room_registry.RoomRegistry;
const room_store = @import("room_store");
const RoomConfig = room_store.RoomConfig;
const Role = room_store.Role;
const Affiliation = room_store.Affiliation;

const connection_mod = @import("../connection.zig");
const server_mod = @import("../worker/worker.zig");
const c2s_session = @import("../c2s/session.zig");
const Server = server_mod.Server;
const Session = server_mod.Session;
const ChangeList = @import("../worker/loop.zig").ChangeList;
const fanout = @import("fanout.zig");
const FanoutQueue = fanout.FanoutQueue;
const router = @import("../routing/router.zig");
const PendingFanout = fanout.PendingFanout;
const actor_message = @import("../xworker/envelope.zig");
const delivery_queue = @import("delivery_queue");
const Token = delivery_queue.Token;
const token_kinds = @import("token_kinds");
const routing_deliver = @import("../routing/deliver.zig");
const muc_actor = @import("actor.zig");

const log = std.log.scoped(.muc);

/// Cold error paths. Each helper is noinline and marked cold so the log
/// formatter's stack frame stays out of the per-message callers; the call
/// site holds only the call.
noinline fn noteDrop(comptime fmt: []const u8, args: anytype) void {
    @branchHint(.cold);
    log.warn(fmt, args);
}

/// Record one over-long-JID skip on the cold path (S4).
noinline fn noteJidOverflow(comptime fmt: []const u8, args: anytype) void {
    @branchHint(.cold);
    router.countJidOverflow();
    log.warn(fmt, args);
}

/// Record one cross-worker delivery drop on the cold path (S14).
noinline fn noteCrossWorkerDrop(comptime fmt: []const u8, args: anytype) void {
    @branchHint(.cold);
    _ = delivery_queue.cross_worker_drops.fetchAdd(1, .monotonic);
    log.warn(fmt, args);
}

/// Record a skip that counts against both counters on the cold path: the
/// JID overflow that made the stanza unbuildable and the cross-worker
/// delivery it can no longer take.
noinline fn noteJidOverflowCrossWorker(comptime fmt: []const u8, args: anytype) void {
    @branchHint(.cold);
    router.countJidOverflow();
    _ = delivery_queue.cross_worker_drops.fetchAdd(1, .monotonic);
    log.warn(fmt, args);
}

/// Hot-path info logs: noinline, but NOT cold; they fire on every normal
/// join. They keep the formatter's stack frame out of the per-stanza
/// callers; the call site holds only the call.
noinline fn logJoin(real_jid: []const u8, room_jid: []const u8, nick: []const u8) void {
    log.info("{s} joined {s} as '{s}'", .{ real_jid, room_jid, nick });
}

/// Queue a built stanza to a session. A refused send lands on the cold
/// path: it is logged, and a full write buffer flags the session for
/// overflow teardown (R1), the same classification deliverToTriple uses.
fn queueStanzaOrDrop(session: *Session, stanza: []const u8, comptime what: []const u8) void {
    if (session.stanza(stanza) == .failed_closed) {
        c2s_session.noteSendDrop(session, stanza, what);
    }
}

/// Handle a presence stanza addressed to a MUC room JID.
/// Called when to_domain matches the MUC service host.
///
/// - Available presence (no type or type='') with <x xmlns='muc'/> = JOIN
/// - type='unavailable' = PART
pub fn handleMucPresence(
    server: *Server,
    session: *Session,
    to_local: []const u8,
    to_resource: []const u8,
    type_str: []const u8,
    changes: *ChangeList,
) void {
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;

    if (to_resource.len == 0) {
        sendPresenceError(server, session, to_local, muc_host, "jid-malformed", changes);
        return;
    }

    // Build room JID for ownership check
    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, to_local, muc_host) orelse return;
    const owner = room_registry.roomOwner(room_jid, muc_actor.getWorkerCount(server));

    if (owner != server.worker_id and server.delivery_system != null) {
        // Route to owning worker via MPSC
        const real_jid = session.stream.boundFull();
        const join_token = server.sessionToken(session.conn.id);

        if (std.mem.eql(u8, type_str, "unavailable")) {
            muc_actor.enqueueRoomActorMessage(server, owner, .{ .room_part = .{
                .room_jid = room_jid,
                .real_jid = real_jid,
                .nick = to_resource,
                .worker_id = server.worker_id,
                .session_token = join_token,
            } });
        } else if (type_str.len == 0) {
            muc_actor.enqueueRoomActorMessage(server, owner, .{ .room_join = .{
                .room_jid = room_jid,
                .real_jid = real_jid,
                .nick = to_resource,
                .worker_id = server.worker_id,
                .session_token = join_token,
            } });
        }
        return;
    }

    // Local: this worker owns the room
    if (std.mem.eql(u8, type_str, "unavailable")) {
        handlePart(server, reg, session, to_local, muc_host, changes);
    } else if (type_str.len == 0) {
        handleJoin(server, reg, session, to_local, muc_host, to_resource, changes);
    }
}

/// Handle a groupchat message addressed to a room bare JID.
/// Uses pre-built stanza + bounded continuation to prevent event loop starvation.
/// Delivers to the first batch_size occupants immediately, then queues the
/// remainder for delivery in subsequent event loop ticks.
pub fn handleMucGroupchat(
    server: *Server,
    session: *Session,
    to_local: []const u8,
    inner_xml: []const u8,
    id_str: []const u8,
    changes: *ChangeList,
) void {
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;

    // Build room JID
    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, to_local, muc_host) orelse return;
    const owner = room_registry.roomOwner(room_jid, muc_actor.getWorkerCount(server));

    // One sender JID serves both the remote-owner route and the local
    // lookup; building it twice also doubled the stack buffer.
    const sender_jid = session.stream.boundFull();

    if (owner != server.worker_id and server.delivery_system != null) {
        // Route to owning worker via MPSC
        muc_actor.enqueueRoomActorMessage(server, owner, .{ .room_message = .{
            .room_jid = room_jid,
            .from_jid = sender_jid,
            .inner_xml = inner_xml,
            .stanza_id = id_str,
        } });
        return;
    }

    const room = reg.findByJid(room_jid) orelse {
        sendMessageError(server, session, to_local, muc_host, id_str, "item-not-found", changes);
        return;
    };

    // Find sender's occupant entry by full JID (globally unique, no worker awareness needed)
    const sender_idx = room.findByRealJid(sender_jid) orelse {
        sendMessageError(server, session, to_local, muc_host, id_str, "not-acceptable", changes);
        return;
    };
    const sender = room.occupants[sender_idx].?;

    // Check role: in moderated rooms, visitors cannot speak
    if (room.config.moderated and sender.role == .visitor) {
        sendMessageError(server, session, to_local, muc_host, id_str, "forbidden", changes);
        return;
    }

    // Build the from JID: room@conference.host/sender_nick. Kept raw here;
    // buildPrefix escapes the whole from_str once on emit (S1).
    var from_buf: [router.FULL_JID_MAX]u8 = undefined;
    var from_fbs = std.io.fixedBufferStream(&from_buf);
    const fw = from_fbs.writer();
    const from_str = jid: {
        fw.writeAll(room_jid) catch break :jid null;
        fw.writeByte('/') catch break :jid null;
        fw.writeAll(sender.getNick()) catch break :jid null;
        break :jid from_fbs.getWritten();
    } orelse {
        noteJidOverflow("groupchat sender JID '{s}/{s}' exceeds {d} bytes; message dropped", .{ room_jid, sender.getNick(), router.FULL_JID_MAX });
        return;
    };

    // Build pre-built stanza: prefix (before recipient JID) + suffix (after).
    // The suffix is bounded to what the fan-out queue can park, so a stanza is
    // never too long to queue after being delivered live.
    var prefix_buf: [fanout.PREFIX_CAPACITY]u8 = undefined;
    const prefix_len = fanout.buildPrefix(&prefix_buf, from_str) orelse {
        noteJidOverflow("groupchat prefix for '{s}' exceeds {d} bytes; message dropped", .{ from_str, fanout.PREFIX_CAPACITY });
        return;
    };
    var suffix_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; groupchat in '{s}' dropped", .{room_jid});
        return;
    };
    defer suffix_lease.release();
    const suffix_len = fanout.buildSuffix(suffix_lease.buf[0..fanout.SUFFIX_CAPACITY], id_str, inner_xml) orelse {
        // The inner stanza is wider than the fan-out encoding bound; the
        // sender gets a policy-violation bounce rather than silence (R5).
        noteDrop("groupchat to {s} rejected: inner stanza exceeds {d} bytes", .{ room_jid, fanout.SUFFIX_CAPACITY });
        sendMessageError(server, session, to_local, muc_host, id_str, "policy-violation", changes);
        return;
    };
    if (fanout.exceedsWriteBuffer(prefix_len, suffix_len, fanout.longestEncodedRealJid(room), connection_mod.WRITE_BUF_SIZE)) {
        // No occupant could receive it, and queueing it would trip the
        // slow-reader teardown on every session in the room (H5).
        noteDrop("groupchat to {s} rejected: {d}+{d} bytes cannot fit a recipient's write buffer", .{ room_jid, prefix_len, suffix_len });
        sendMessageError(server, session, to_local, muc_host, id_str, "resource-constraint", changes);
        return;
    }
    const prefix = prefix_buf[0..prefix_len];
    const suffix = suffix_lease.buf[0..suffix_len];

    // Cross-thread multicast: one MPSC enqueue per remote worker (not per occupant)
    routing_deliver.deliverMulticastToWorkers(server, room, prefix, suffix);

    // One delivery buffer reused for every local occupant. Leased from the
    // per-worker pool instead of taken per delivery so the fan-out loop does
    // not add a 20 KiB frame per recipient (S18).
    var deliver_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; groupchat in '{s}' not fanned out", .{room_jid});
        return;
    };
    defer deliver_lease.release();

    // Local fan-out: deliver to occupants on this worker (bounded continuation)
    const batch_size = server.fanout_queue.batch_size;
    var delivered: u8 = 0;
    var resume_slot: u8 = 0;
    var all_done = true;

    for (&room.occupants, 0..) |*slot, idx| {
        const occ = slot.* orelse continue;
        if (occ.isRemote()) continue;
        if (occ.worker_id != server.worker_id) continue;

        const target_session = server.sessionForEventToken(occ.token) orelse continue;
        fanout.deliverPrebuiltToSession(target_session, deliver_lease.buf, prefix, occ.getRealJid(), suffix, occ.token.index);

        delivered += 1;
        if (delivered >= batch_size) {
            resume_slot = @intCast(idx + 1);
            if (resume_slot < room_registry.MAX_OCCUPANTS) {
                for (&room.occupants[resume_slot..]) |remaining| {
                    if (remaining.*) |*r| {
                        if (r.worker_id == server.worker_id) {
                            all_done = false;
                            break;
                        }
                    }
                }
            }
            break;
        }
    }

    // If more local occupants remain, queue a continuation
    if (!all_done) {
        if (server.fanout_queue.alloc()) |pf| {
            @memcpy(pf.room_jid_buf[0..room_jid.len], room_jid);
            pf.room_jid_len = @intCast(room_jid.len);
            @memcpy(pf.prefix_buf[0..prefix_len], prefix);
            pf.prefix_len = @intCast(prefix_len);
            @memcpy(pf.suffix_buf[0..suffix_len], suffix);
            pf.suffix_len = @intCast(suffix_len);
            pf.next_slot = resume_slot;
            log.debug("queued fan-out continuation for {s} from slot {d}", .{ room_jid, resume_slot });
        } else {
            deliverRemainingSync(server, room, resume_slot, deliver_lease.buf, prefix, suffix, changes);
        }
    }

    // Store in archive for room history replay (T44)
    if (server.archive != null) {
        const timestamp: u64 = @intCast(std.time.timestamp());
        var sid_buf: [32]u8 = undefined;
        // The stanza id keys both archive rows, so a fixed literal would
        // keep the same-second overwrite alive for id-less groupchat.
        const stanza_id = if (id_str.len > 0) id_str else server.generateStanzaId(&sid_buf);
        // Build full stanza XML: <message from='room/nick' type='groupchat' id='...'>inner</message>
        // The fan-out above has finished, so its buffer is given back first
        // rather than held across the archive build.
        deliver_lease.release();
        var arch_lease = server.leaseByteScratch() orelse {
            noteDrop("byte-scratch exhausted; groupchat in '{s}' not archived", .{room_jid});
            return;
        };
        defer arch_lease.release();
        var arch_fbs = std.io.fixedBufferStream(arch_lease.buf);
        const aw = arch_fbs.writer();
        const arch_xml = stanza: {
            aw.writeAll("<message from='") catch break :stanza null;
            xml.escapeWrite(aw, from_str) catch break :stanza null;
            aw.writeAll("' type='groupchat'") catch break :stanza null;
            if (id_str.len > 0) {
                aw.writeAll(" id='") catch break :stanza null;
                xml.escapeWrite(aw, id_str) catch break :stanza null;
                aw.writeByte('\'') catch break :stanza null;
            }
            aw.writeByte('>') catch break :stanza null;
            aw.writeAll(inner_xml) catch break :stanza null;
            aw.writeAll("</message>") catch break :stanza null;
            break :stanza arch_fbs.getWritten();
        } orelse {
            noteJidOverflow("groupchat stanza in '{s}' exceeds {d} bytes; not archived", .{ room_jid, arch_lease.buf.len });
            return;
        };
        server.archiveStore(room_jid, from_str, stanza_id, timestamp, arch_xml);
    }
}

/// Drain one batch of a pending fan-out. Called from the server main loop.
/// Returns true if the fan-out completed (slot freed), false if more work remains.
pub fn drainPendingFanout(
    server: *Server,
    pf: *PendingFanout,
    changes: *ChangeList,
) bool {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    const reg = server.room_registry orelse {
        pf.complete();
        return true;
    };

    // Re-find the room by JID (it may have been destroyed between ticks)
    const room = reg.findByJid(pf.getRoomJid()) orelse {
        log.debug("fan-out target room gone: {s}", .{pf.getRoomJid()});
        pf.complete();
        return true;
    };

    const batch_size = server.fanout_queue.batch_size;
    const prefix = pf.getPrefix();
    const suffix = pf.getSuffix();
    var delivered: u8 = 0;

    // One delivery buffer reused across the batch (S18).
    var deliver_lease = server.leaseByteScratch() orelse {
        pf.complete();
        return true;
    };
    defer deliver_lease.release();

    // Continuation only handles local occupants — multicast was sent in initial call
    var i: usize = pf.next_slot;
    while (i < room_registry.MAX_OCCUPANTS) : (i += 1) {
        const occ = room.occupants[i] orelse continue;
        if (occ.isRemote()) continue;
        if (occ.worker_id != server.worker_id) continue;

        const target_session = server.sessionForEventToken(occ.token) orelse continue;
        fanout.deliverPrebuiltToSession(target_session, deliver_lease.buf, prefix, occ.getRealJid(), suffix, occ.token.index);

        delivered += 1;
        if (delivered >= batch_size) {
            pf.next_slot = @intCast(i + 1);
            if (pf.next_slot < room_registry.MAX_OCCUPANTS) {
                for (&room.occupants[pf.next_slot..]) |remaining| {
                    if (remaining.*) |*r| {
                        if (r.worker_id == server.worker_id) return false;
                    }
                }
            }
            pf.complete();
            return true;
        }
    }

    // Reached end of occupant array
    pf.complete();
    return true;
}

/// Synchronous fallback: deliver to remaining occupants when the fan-out queue is full.
fn deliverRemainingSync(
    server: *Server,
    room: *const Room,
    start_slot: u8,
    buf: []u8,
    prefix: []const u8,
    suffix: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    // Only local occupants — multicast was already sent in initial call
    var i: usize = start_slot;
    while (i < room_registry.MAX_OCCUPANTS) : (i += 1) {
        const occ = room.occupants[i] orelse continue;
        if (occ.isRemote()) continue;
        if (occ.worker_id != server.worker_id) continue;

        const target_session = server.sessionForEventToken(occ.token) orelse continue;
        fanout.deliverPrebuiltToSession(target_session, buf, prefix, occ.getRealJid(), suffix, occ.token.index);
    }
}

/// Handle disco#info for the MUC service domain itself.
pub fn handleMucDiscoInfo(
    server: *Server,
    session: *Session,
    iq_id: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    const muc_host = server.muc_host orelse return;
    var buf: [2048]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    // The reply embeds the requester's own bound JID: when it does not fit
    // no reply can even be addressed, so the drop is only counted (R5).
    const reply_xml = stanza: {
        w.writeAll("<iq type='result' from='") catch break :stanza null;
        xml.escapeWrite(w, muc_host) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, iq_id) catch break :stanza null;
        w.writeAll("'><query xmlns='http://jabber.org/protocol/disco#info'>") catch break :stanza null;
        w.writeAll("<identity category='conference' type='text' name='Chat Rooms'/>") catch break :stanza null;
        w.writeAll("<feature var='http://jabber.org/protocol/muc'/>") catch break :stanza null;
        w.writeAll("</query></iq>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("disco#info reply to connection {d} exceeds {d} bytes; dropped", .{ session.conn.id, buf.len });
        return;
    };

    queueStanzaOrDrop(session, reply_xml, "disco#info reply");
}

/// Handle disco#items for the MUC service domain (list public rooms).
pub fn handleMucDiscoItems(
    server: *Server,
    session: *Session,
    iq_id: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;

    var buf: [8192]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    // The header embeds the requester's own bound JID: when it does not fit
    // no reply can even be addressed, so the drop is only counted (R5).
    const header_ok = stanza: {
        w.writeAll("<iq type='result' from='") catch break :stanza false;
        xml.escapeWrite(w, muc_host) catch break :stanza false;
        w.writeAll("' to='") catch break :stanza false;
        writeSessionJid(w, session) catch break :stanza false;
        w.writeAll("' id='") catch break :stanza false;
        xml.escapeWrite(w, iq_id) catch break :stanza false;
        w.writeAll("'><query xmlns='http://jabber.org/protocol/disco#items'>") catch break :stanza false;
        break :stanza true;
    };
    if (!header_ok) {
        noteJidOverflow("disco#items reply header to connection {d} exceeds {d} bytes; dropped", .{ session.conn.id, buf.len });
        return;
    }

    // List local public rooms (owned by this worker). An item that does not
    // fit means the whole reply cannot be sent truthfully.
    var truncated = false;
    var room_ptrs: [256]*const Room = undefined;
    const count = reg.listPublicRooms(&room_ptrs);
    for (room_ptrs[0..count]) |room| {
        const item_ok = stanza: {
            w.writeAll("<item jid='") catch break :stanza false;
            xml.escapeWrite(w, room.getJid()) catch break :stanza false;
            w.writeAll("' name='") catch break :stanza false;
            const name = room.config.getName();
            if (name.len > 0) {
                xml.escapeWrite(w, name) catch break :stanza false;
            } else {
                const jid = room.getJid();
                if (std.mem.indexOfScalar(u8, jid, '@')) |at| {
                    xml.escapeWrite(w, jid[0..at]) catch break :stanza false;
                } else {
                    xml.escapeWrite(w, jid) catch break :stanza false;
                }
            }
            w.writeAll("'/>") catch break :stanza false;
            break :stanza true;
        };
        if (!item_ok) {
            truncated = true;
            break;
        }
    }

    // List directory entries (rooms from other workers, via broadcast updates)
    if (!truncated) {
        var dir_entries: [256]room_registry.DirectoryEntry = undefined;
        const dir_count = reg.listDirectory(&dir_entries);
        for (dir_entries[0..dir_count]) |entry| {
            // Skip rooms that are also in our local shard (avoid duplicates)
            if (reg.findByJid(entry.getJid()) != null) continue;
            const item_ok = stanza: {
                w.writeAll("<item jid='") catch break :stanza false;
                xml.escapeWrite(w, entry.getJid()) catch break :stanza false;
                w.writeAll("' name='") catch break :stanza false;
                const dname = entry.getName();
                if (dname.len > 0) {
                    xml.escapeWrite(w, dname) catch break :stanza false;
                } else {
                    const djid = entry.getJid();
                    if (std.mem.indexOfScalar(u8, djid, '@')) |at| {
                        xml.escapeWrite(w, djid[0..at]) catch break :stanza false;
                    } else {
                        xml.escapeWrite(w, djid) catch break :stanza false;
                    }
                }
                w.writeAll("'/>") catch break :stanza false;
                break :stanza true;
            };
            if (!item_ok) {
                truncated = true;
                break;
            }
        }
    }

    if (!truncated) {
        w.writeAll("</query></iq>") catch {
            truncated = true;
        };
    }

    if (truncated) {
        // A truncated list is a wrong answer, not a smaller one: reply with
        // a stanza error instead and count the drop (R5). The header already
        // fit, so the shorter error form fits too.
        noteJidOverflow("disco#items reply to connection {d} exceeds {d} bytes; answering resource-constraint", .{ session.conn.id, buf.len });
        fbs.pos = 0;
        const err_xml = stanza: {
            w.writeAll("<iq type='error' from='") catch break :stanza null;
            xml.escapeWrite(w, muc_host) catch break :stanza null;
            w.writeAll("' to='") catch break :stanza null;
            writeSessionJid(w, session) catch break :stanza null;
            w.writeAll("' id='") catch break :stanza null;
            xml.escapeWrite(w, iq_id) catch break :stanza null;
            w.writeAll("'><query xmlns='http://jabber.org/protocol/disco#items'/><error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :stanza null;
            break :stanza fbs.getWritten();
        } orelse {
            noteJidOverflow("disco#items error reply to connection {d} exceeds {d} bytes; dropped", .{ session.conn.id, buf.len });
            return;
        };
        queueStanzaOrDrop(session, err_xml, "disco#items error reply");
    } else {
        queueStanzaOrDrop(session, fbs.getWritten(), "disco#items reply");
    }
}

/// Handle disco#info for a specific room.
pub fn handleRoomDiscoInfo(
    server: *Server,
    session: *Session,
    room_local: []const u8,
    iq_id: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;

    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, room_local, muc_host) orelse return;
    const owner = room_registry.roomOwner(room_jid, muc_actor.getWorkerCount(server));

    if (owner != server.worker_id and server.delivery_system != null) {
        const reply_jid = session.stream.boundFull();
        // T173: capture the requester's ABA generation here, where its session
        // is live — the reply's ds.deliver() validates it.
        const reply_token = server.sessionToken(session.conn.id);
        muc_actor.enqueueRoomActorMessage(server, owner, .{ .room_disco_info = .{
            .room_jid = room_jid,
            .iq_id = iq_id,
            .reply_to_worker = server.worker_id,
            .reply_to_token = reply_token,
            .reply_to_jid = reply_jid,
        } });
        return;
    }

    var buf: [4096]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    // Same bound-JID class as handleMucDiscoInfo: an overflow means the
    // reply cannot be addressed, so the drop is only counted (R5).
    const reply_xml = stanza: {
        w.writeAll("<iq type='result' from='") catch break :stanza null;
        xml.escapeWrite(w, room_jid) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, iq_id) catch break :stanza null;
        w.writeAll("'><query xmlns='http://jabber.org/protocol/disco#info'>") catch break :stanza null;

        if (reg.findByJid(room_jid)) |room| {
            const name = room.config.getName();
            w.writeAll("<identity category='conference' type='text'") catch break :stanza null;
            if (name.len > 0) {
                w.writeAll(" name='") catch break :stanza null;
                xml.escapeWrite(w, name) catch break :stanza null;
                w.writeByte('\'') catch break :stanza null;
            }
            w.writeAll("/>") catch break :stanza null;
            w.writeAll("<feature var='http://jabber.org/protocol/muc'/>") catch break :stanza null;
            if (room.config.moderated) {
                w.writeAll("<feature var='muc_moderated'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_unmoderated'/>") catch break :stanza null;
            }
            if (room.config.anonymous) {
                w.writeAll("<feature var='muc_semianonymous'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_nonanonymous'/>") catch break :stanza null;
            }
            if (room.config.persistent) {
                w.writeAll("<feature var='muc_persistent'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_temporary'/>") catch break :stanza null;
            }
            if (room.config.members_only) {
                w.writeAll("<feature var='muc_membersonly'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_open'/>") catch break :stanza null;
            }
            if (room.config.password_protected) {
                w.writeAll("<feature var='muc_passwordprotected'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_unsecured'/>") catch break :stanza null;
            }
            w.writeAll("<feature var='urn:xmpp:mam:2'/>") catch break :stanza null;
        } else {
            // Room doesn't exist — still return valid response per XEP-0045
            w.writeAll("<identity category='conference' type='text'/>") catch break :stanza null;
            w.writeAll("<feature var='http://jabber.org/protocol/muc'/>") catch break :stanza null;
            w.writeAll("<feature var='urn:xmpp:mam:2'/>") catch break :stanza null;
        }

        w.writeAll("</query></iq>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("room disco#info reply to connection {d} for '{s}' exceeds {d} bytes; dropped", .{ session.conn.id, room_jid, buf.len });
        return;
    };

    queueStanzaOrDrop(session, reply_xml, "room disco#info reply");
}

/// Handle a MUC admin IQ that changes a role: kick, voice revoke, voice grant.
/// Processes <query xmlns='...muc#admin'><item nick='...' role='none'/></query>
/// Routes to owning worker if the room is not on this worker's shard.
pub fn handleMucAdminIq(
    server: *Server,
    session: *Session,
    room_local: []const u8,
    iq_id: []const u8,
    changes: *ChangeList,
) void {
    const muc_host = server.muc_host orelse return;

    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, room_local, muc_host) orelse return;

    // Ownership routing
    const owner = room_registry.roomOwner(room_jid, muc_actor.getWorkerCount(server));
    if (owner != server.worker_id) {
        // Route to owning worker
        const req_jid = session.stream.boundFull();

        const target_nick = session.iq_roster_item_jid;
        const new_role_str = session.iq_roster_item_sub;

        // T173: capture the requester's ABA generation here, where its session
        // is live — the reply's ds.deliver() validates it.
        const reply_token = server.sessionToken(session.conn.id);

        muc_actor.enqueueRoomActorMessage(server, owner, .{ .room_admin = .{
            .room_jid = room_jid,
            .actor_jid = req_jid,
            .target_nick = target_nick,
            .new_role = new_role_str,
            .affiliation = session.iq_muc_item_affiliation,
            .iq_id = iq_id,
            .reply_to_worker = server.worker_id,
            .reply_to_token = reply_token,
        } });
        return;
    }

    const reg = server.room_registry orelse return;
    const room = reg.findByJid(room_jid) orelse {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "item-not-found", changes);
        return;
    };

    // The requester must be a moderator, an admin or an owner.
    const req_jid = session.stream.boundFull();
    const requester_idx = room.findByRealJid(req_jid) orelse {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "not-allowed", changes);
        return;
    };
    const requester = room.occupants[requester_idx].?;

    if (requester.role != .moderator and requester.affiliation != .admin and requester.affiliation != .owner) {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "forbidden", changes);
        return;
    }

    // Any affiliation change, a ban included, is not implemented: answer the
    // request instead of applying the role the item may also carry
    // (XEP-0045 9.1). Checked after the room and the requester so a
    // non-occupant still gets not-allowed and a missing room item-not-found.
    if (session.iq_muc_item_affiliation.len > 0) {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "feature-not-implemented", changes);
        return;
    }

    // Parse the <item> from the accumulated IQ child data.
    // The iq_roster_item_* fields are reused for MUC admin item parsing.
    // nick is in iq_roster_item_jid (overloaded), role in iq_roster_item_sub
    const target_nick = session.iq_roster_item_jid;
    const new_role_str = session.iq_roster_item_sub;

    if (target_nick.len == 0 and new_role_str.len == 0) {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "bad-request", changes);
        return;
    }

    // Find the target occupant by nick
    const target_idx = room.findByNick(target_nick) orelse {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "item-not-found", changes);
        return;
    };

    // Parse the requested action
    if (std.mem.eql(u8, new_role_str, "none")) {
        // Kick — remove occupant and broadcast with status 307
        if (target_idx == requester_idx) {
            sendIqErrorFromRoom(server, session, room_jid, iq_id, "not-allowed", changes);
            return;
        }
        const removed = room.removeOccupant(target_idx) orelse return;
        broadcastOccupantLeave(server, room, &removed, muc_host, "307", changes);
        // T114: Send shadow_part to the kicked occupant's worker
        if (removed.worker_id != server.worker_id) {
            muc_actor.enqueueRoomActorMessage(server, removed.worker_id, .{ .shadow_part = .{
                .room_jid = room_jid,
                .real_jid = removed.getRealJid(),
                .nick = removed.getNick(),
                .worker_id = removed.worker_id,
                .session_token = removed.token,
            } });
        }

        // Empty transient rooms are destroyed by cleanupEmptyRooms, never
        // mid-processing (S6).
    } else if (std.mem.eql(u8, new_role_str, "visitor")) {
        // Revoke voice — set role to visitor
        if (room.occupants[target_idx]) |*occ| {
            occ.role = .visitor;
        }
    } else if (std.mem.eql(u8, new_role_str, "participant")) {
        // Grant voice
        if (room.occupants[target_idx]) |*occ| {
            occ.role = .participant;
        }
    } else {
        // Any other role, and every affiliation change (a ban included), is
        // not implemented: answer the request instead of reporting a result
        // for a change that did not happen.
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "feature-not-implemented", changes);
        return;
    }

    // Send IQ result
    var result_buf: [router.JID_STANZA_MAX]u8 = undefined;
    var result_fbs = std.io.fixedBufferStream(&result_buf);
    const rw = result_fbs.writer();
    const result_xml = stanza: {
        rw.writeAll("<iq type='result' from='") catch break :stanza null;
        xml.escapeWrite(rw, room_jid) catch break :stanza null;
        rw.writeAll("' to='") catch break :stanza null;
        writeSessionJid(rw, session) catch break :stanza null;
        rw.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(rw, iq_id) catch break :stanza null;
        rw.writeAll("'/>") catch break :stanza null;
        break :stanza result_fbs.getWritten();
    } orelse {
        noteJidOverflow("admin result for '{s}' exceeds {d} bytes; not sent", .{ room_jid, router.JID_STANZA_MAX });
        return;
    };

    queueStanzaOrDrop(session, result_xml, "admin result");
}

fn sendIqErrorFromRoom(
    server: *Server,
    session: *Session,
    room_jid: []const u8,
    iq_id: []const u8,
    condition: []const u8,
    changes: *ChangeList,
) void {
    sendIqErrorFromRoomTyped(server, session, room_jid, iq_id, condition, "cancel", changes);
}

fn sendIqErrorFromRoomTyped(
    server: *Server,
    session: *Session,
    room_jid: []const u8,
    iq_id: []const u8,
    condition: []const u8,
    err_type: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = server;
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    const err_xml = stanza: {
        w.writeAll("<iq type='error' from='") catch break :stanza null;
        xml.escapeWrite(w, room_jid) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, iq_id) catch break :stanza null;
        w.writeAll("'><error type='") catch break :stanza null;
        w.writeAll(err_type) catch break :stanza null;
        w.writeAll("'><") catch break :stanza null;
        w.writeAll(condition) catch break :stanza null;
        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("IQ error '{s}' from '{s}' exceeds {d} bytes; not sent", .{ condition, room_jid, router.JID_STANZA_MAX });
        return;
    };

    queueStanzaOrDrop(session, err_xml, "IQ error reply");
}

// ============================================================================
// Room Configuration (XEP-0045 §10.1)
// ============================================================================

/// Handle IQ get for room configuration form (owner queries current config).
pub fn handleMucOwnerGet(
    server: *Server,
    session: *Session,
    room_local: []const u8,
    iq_id: []const u8,
    changes: *ChangeList,
) void {
    const muc_host = server.muc_host orelse return;
    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, room_local, muc_host) orelse return;

    const reg = server.room_registry orelse return;
    const room = reg.findByJid(room_jid) orelse {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "item-not-found", changes);
        return;
    };

    // Verify requester is owner
    if (session.stream.bound_jid == null) return;
    const bare_jid = session.stream.boundBare();
    // F6: the affiliation store key uses the configured spelling; the bound
    // JID itself stays as-typed.
    var member_key_buf: [256]u8 = undefined;
    const member_key = preparedMemberBare(server, bare_jid, &member_key_buf);
    const aff = if (server.room_store) |store| store.getAffiliation(room_jid, member_key) catch .none else .none;
    if (aff != .owner) {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "forbidden", changes);
        return;
    }

    // Build XEP-0004 data form with current room config
    var buf: [4096]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    const form_xml = stanza: {
        w.writeAll("<iq type='result' from='") catch break :stanza null;
        xml.escapeWrite(w, room_jid) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, iq_id) catch break :stanza null;
        w.writeAll("'><query xmlns='http://jabber.org/protocol/muc#owner'>") catch break :stanza null;
        w.writeAll("<x xmlns='jabber:x:data' type='form'>") catch break :stanza null;
        w.writeAll("<title>Room Configuration</title>") catch break :stanza null;

        // FORM_TYPE (required for proper form identification)
        w.writeAll("<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roomconfig</value></field>") catch break :stanza null;

        // Room name
        w.writeAll("<field var='muc#roomconfig_roomname' type='text-single' label='Room Name'><value>") catch break :stanza null;
        xml.escapeWrite(w, room.config.getName()) catch break :stanza null;
        w.writeAll("</value></field>") catch break :stanza null;

        // Room description
        w.writeAll("<field var='muc#roomconfig_roomdesc' type='text-single' label='Description'><value>") catch break :stanza null;
        xml.escapeWrite(w, room.config.getSubject()) catch break :stanza null;
        w.writeAll("</value></field>") catch break :stanza null;

        // Boolean fields
        writeConfigBoolField(w, "muc#roomconfig_persistentroom", "Persistent", room.config.persistent) catch break :stanza null;
        writeConfigBoolField(w, "muc#roomconfig_publicroom", "Public", room.config.public_room) catch break :stanza null;
        writeConfigBoolField(w, "muc#roomconfig_membersonly", "Members Only", room.config.members_only) catch break :stanza null;
        writeConfigBoolField(w, "muc#roomconfig_moderatedroom", "Moderated", room.config.moderated) catch break :stanza null;
        writeConfigBoolField(w, "muc#roomconfig_passwordprotectedroom", "Password Protected", room.config.password_protected) catch break :stanza null;
        writeConfigBoolField(w, "muc#roomconfig_allowinvites", "Allow Invites", room.config.allow_invites) catch break :stanza null;

        // Password
        w.writeAll("<field var='muc#roomconfig_roomsecret' type='text-private' label='Password'><value>") catch break :stanza null;
        xml.escapeWrite(w, room.config.getPassword()) catch break :stanza null;
        w.writeAll("</value></field>") catch break :stanza null;

        w.writeAll("</x></query></iq>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("config form for '{s}' exceeds {d} bytes; not sent to connection {d}", .{ room_jid, buf.len, session.conn.id });
        return;
    };

    queueStanzaOrDrop(session, form_xml, "config form reply");
}

/// Handle IQ set for room configuration form submission.
pub fn handleMucOwnerSet(
    server: *Server,
    session: *Session,
    room_local: []const u8,
    iq_id: []const u8,
    changes: *ChangeList,
) void {
    const muc_host = server.muc_host orelse return;
    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, room_local, muc_host) orelse return;

    const reg = server.room_registry orelse return;
    const room = reg.findByJid(room_jid) orelse {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "item-not-found", changes);
        return;
    };

    // Verify requester is owner
    if (session.stream.bound_jid == null) return;
    const bare_jid = session.stream.boundBare();
    // F6: the affiliation store key uses the configured spelling; the bound
    // JID itself stays as-typed.
    var member_key_buf: [256]u8 = undefined;
    const member_key = preparedMemberBare(server, bare_jid, &member_key_buf);
    const aff = if (server.room_store) |store| store.getAffiliation(room_jid, member_key) catch .none else .none;

    // New rooms allow the creator (first owner) to configure even without stored affiliation
    const is_owner = aff == .owner or room.occupant_count == 1;
    if (!is_owner) {
        sendIqErrorFromRoom(server, session, room_jid, iq_id, "forbidden", changes);
        return;
    }

    // Parse form fields from accumulated stanza buffer. The form XML is in
    // session.stanza_buf. Any overflowing or malformed value, or a secret
    // wider than the field, rejects the whole form with type='modify'
    // (XEP-0045): never apply a partially parsed config (G1).
    const form_xml = session.stanza_buf[0..session.stanza_buf_len];
    var config = room.config;
    const was_persistent = config.persistent;

    applyConfigForm(&config, form_xml) catch {
        sendIqErrorFromRoomTyped(server, session, room_jid, iq_id, "not-acceptable", "modify", changes);
        return;
    };

    // Apply config to the in-memory room
    room.config = config;

    // Persist or remove from store based on persistent flag. The room stays
    // configured in memory either way; a store failure only means the config
    // will not survive a restart, so it is logged (R5).
    if (server.room_store) |store| {
        if (config.persistent) {
            store.saveRoom(room_jid, &config) catch |err| {
                noteDrop("room '{s}' config could not be persisted: {s}", .{ room_jid, @errorName(err) });
            };
            // Ensure owner affiliation is persisted
            store.setAffiliation(room_jid, member_key, .owner) catch |err| {
                noteDrop("owner affiliation for '{s}' could not be persisted: {s}", .{ room_jid, @errorName(err) });
            };
        } else if (was_persistent and !config.persistent) {
            // Room changed from persistent to transient — remove from store
            store.destroyRoom(room_jid) catch |err| {
                noteDrop("persistent room '{s}' could not be removed from store: {s}", .{ room_jid, @errorName(err) });
            };
        }
    }

    // Send result IQ
    var result_buf: [router.JID_STANZA_MAX]u8 = undefined;
    var result_fbs = std.io.fixedBufferStream(&result_buf);
    const rw = result_fbs.writer();
    const result_xml = stanza: {
        rw.writeAll("<iq type='result' from='") catch break :stanza null;
        xml.escapeWrite(rw, room_jid) catch break :stanza null;
        rw.writeAll("' to='") catch break :stanza null;
        writeSessionJid(rw, session) catch break :stanza null;
        rw.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(rw, iq_id) catch break :stanza null;
        rw.writeAll("'/>") catch break :stanza null;
        break :stanza result_fbs.getWritten();
    } orelse {
        noteJidOverflow("owner-set result for '{s}' exceeds {d} bytes; not sent", .{ room_jid, router.JID_STANZA_MAX });
        return;
    };

    queueStanzaOrDrop(session, result_xml, "owner-set result");

    // Broadcast status 104 (room config changed) to occupants
    broadcastConfigChange(server, room, muc_host, changes);
}

/// Write a boolean form field element.
fn writeConfigBoolField(w: anytype, var_name: []const u8, label: []const u8, value: bool) !void {
    try w.writeAll("<field var='");
    try xml.escapeWrite(w, var_name);
    try w.writeAll("' type='boolean' label='");
    try xml.escapeWrite(w, label);
    try w.writeAll("'><value>");
    try w.writeAll(if (value) "1" else "0");
    try w.writeAll("</value></field>");
}

/// Parse a boolean value from a form field in XML. Absent is null; anything
/// present that is not a boolean literal is an error, so a typo cannot be
/// mistaken for "leave this setting alone".
fn parseFormBool(xml_data: []const u8, field_var: []const u8) !?bool {
    var buf: [16]u8 = undefined;
    const value = (try parseFormValue(xml_data, field_var, &buf)) orelse return null;
    if (std.mem.eql(u8, value, "1") or std.mem.eql(u8, value, "true")) return true;
    if (std.mem.eql(u8, value, "0") or std.mem.eql(u8, value, "false")) return false;
    return error.FormValueInvalid;
}

/// Apply a submitted room config form to `config`. Any overflowing or
/// malformed field value, and any room secret wider than the field, is an
/// error for the whole form: the caller must reject it rather than apply a
/// partially parsed config (G1). Values are stored decoded; output escapes.
fn applyConfigForm(config: *RoomConfig, form_xml: []const u8) !void {
    config.persistent = (try parseFormBool(form_xml, "muc#roomconfig_persistentroom")) orelse config.persistent;
    config.public_room = (try parseFormBool(form_xml, "muc#roomconfig_publicroom")) orelse config.public_room;
    config.members_only = (try parseFormBool(form_xml, "muc#roomconfig_membersonly")) orelse config.members_only;
    config.moderated = (try parseFormBool(form_xml, "muc#roomconfig_moderatedroom")) orelse config.moderated;
    config.password_protected = (try parseFormBool(form_xml, "muc#roomconfig_passwordprotectedroom")) orelse config.password_protected;
    config.allow_invites = (try parseFormBool(form_xml, "muc#roomconfig_allowinvites")) orelse config.allow_invites;

    var text_buf: [512]u8 = undefined;
    if (try parseFormValue(form_xml, "muc#roomconfig_roomname", &text_buf)) |name| config.setName(name);
    if (try parseFormValue(form_xml, "muc#roomconfig_roomdesc", &text_buf)) |desc| config.setSubject(desc);
    if (try parseFormValue(form_xml, "muc#roomconfig_roomsecret", &text_buf)) |pw| try config.setPassword(pw);
}

/// Parse the <value>...</value> content for a given field var from form XML,
/// decoded into `buf` (the form buffer holds escaped XML; storing it raw
/// would double-escape on every output round trip). Returns null when the
/// field is absent. Returns error.FormValueInvalid when the value does not
/// fit or the entities are malformed, so the caller rejects the whole form
/// rather than silently skipping the field (G1).
fn parseFormValue(xml_data: []const u8, field_var: []const u8, buf: []u8) !?[]const u8 {
    // Find field_var in the XML
    const var_pos = std.mem.indexOf(u8, xml_data, field_var) orelse return null;
    // Find the next <value> after this field
    const after_var = xml_data[var_pos..];
    const value_start_tag = std.mem.indexOf(u8, after_var, "<value>") orelse return null;
    const content_start = value_start_tag + 7; // len("<value>")
    const remaining = after_var[content_start..];
    const value_end = std.mem.indexOf(u8, remaining, "</value>") orelse return null;
    var fbs = std.io.fixedBufferStream(buf);
    xml.decodeWrite(fbs.writer(), remaining[0..value_end]) catch return error.FormValueInvalid;
    return fbs.getWritten();
}

/// Broadcast status code 104 (config changed) to all room occupants.
fn broadcastConfigChange(server: *Server, room: *const Room, muc_host: []const u8, changes: *ChangeList) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = muc_host;
    for (&room.occupants) |*slot| {
        const occ = slot.* orelse continue;
        if (occ.worker_id != server.worker_id) continue;
        const target = server.sessionForEventToken(occ.token) orelse continue;
        var buf: [router.JID_STANZA_MAX]u8 = undefined;
        var fbs = std.io.fixedBufferStream(&buf);
        const w = fbs.writer();
        const notice_xml = stanza: {
            w.writeAll("<message from='") catch break :stanza null;
            xml.escapeWrite(w, room.getJid()) catch break :stanza null;
            w.writeAll("' to='") catch break :stanza null;
            writeSessionJid(w, target) catch break :stanza null;
            w.writeAll("' type='groupchat'><x xmlns='http://jabber.org/protocol/muc#user'><status code='104'/></x></message>") catch break :stanza null;
            break :stanza fbs.getWritten();
        } orelse {
            noteJidOverflow("config-change notice for '{s}' exceeds {d} bytes; not sent to session {d}", .{ room.getJid(), router.JID_STANZA_MAX, occ.token.index });
            continue;
        };
        fanout.deliverToSession(target, notice_xml, target.conn.id);
    }
}

// ============================================================================
// Join / Part
// ============================================================================

fn handleJoin(
    server: *Server,
    reg: *RoomRegistry,
    session: *Session,
    room_local: []const u8,
    muc_host: []const u8,
    nick: []const u8,
    changes: *ChangeList,
) void {
    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, room_local, muc_host) orelse return;

    // Get sender's full and bare JID
    const real_jid = session.stream.boundFull();
    const bare_jid = session.stream.boundBare();

    // Find or create room
    var room = reg.findByJid(room_jid);
    var is_new_room = false;
    if (room == null) {
        // Create new room — creator gets owner affiliation
        var config = RoomConfig{};
        config.persistent = false; // instant room, transient by default
        config.setName(room_local);
        config.created_at = @intCast(std.time.timestamp());
        room = reg.createRoom(room_jid, config) catch {
            sendPresenceError(server, session, room_local, muc_host, "resource-constraint", changes);
            return;
        };
        is_new_room = true;
        broadcastDirectoryUpdate(server, room_jid, room_local, true);
    }
    const r = room.?;

    // Check if already in room (rejoin = no-op with self-presence)
    if (r.findByRealJid(real_jid)) |self_idx| {
        sendSelfPresence(server, session, r, &r.occupants[self_idx].?, muc_host, changes);
        return;
    }

    // Nickname conflict check and same-user resource takeover
    if (r.findByNick(nick)) |existing_idx| {
        const existing = &r.occupants[existing_idx].?;
        if (!std.mem.eql(u8, existing.getBareJid(), bare_jid)) {
            // Different user trying to use the same nick → conflict
            sendPresenceError(server, session, room_local, muc_host, "conflict", changes);
            return;
        }
        // Same user, same nick, different resource: the new resource takes
        // over the occupant record.
        const local_sid: usize = session.conn.id;
        const join_token = server.sessionToken(session.conn.id);
        if (!collapseOccupant(server, r, existing_idx, real_jid, server.worker_id, join_token, changes)) {
            sendPresenceError(server, session, room_local, muc_host, "resource-constraint", changes);
            return;
        }
        // The new resource gets the full join response without the join
        // broadcast: the nick did not change, so other occupants see nothing.
        for (&r.occupants) |*slot| {
            const occ = slot.* orelse continue;
            if (occ.token.index == local_sid and occ.worker_id == server.worker_id) continue; // skip self
            sendOccupantPresence(server, session, r, &occ, muc_host, null, changes);
        }
        sendSelfPresence(server, session, r, &r.occupants[existing_idx].?, muc_host, changes);
        sendRoomHistory(server, session, r, muc_host, changes);
        sendRoomSubject(server, session, r, muc_host, changes);
        return;
    }

    // Determine affiliation and role
    var affiliation: Affiliation = .none;
    var role: Role = .participant;
    if (is_new_room) {
        affiliation = .owner;
        role = .moderator;
    } else {
        // Look up persistent affiliation from RoomStore; the store key uses
        // the configured spelling (F6) while the occupant stays as-typed.
        if (server.room_store) |store| {
            var member_key_buf: [256]u8 = undefined;
            affiliation = store.getAffiliation(room_jid, preparedMemberBare(server, bare_jid, &member_key_buf)) catch .none;
        }
        if (affiliation == .outcast) {
            sendPresenceError(server, session, room_local, muc_host, "forbidden", changes);
            return;
        }
        role = affiliation.defaultRole();
        if (r.config.moderated and role == .participant and affiliation == .none) {
            role = .visitor;
        }
    }

    // Members-only check
    if (r.config.members_only and affiliation == .none) {
        sendPresenceError(server, session, room_local, muc_host, "registration-required", changes);
        return;
    }

    // A protected room with no stored secret must not be joinable (G1):
    // fail closed rather than letting anyone in without a password.
    if (r.config.password_protected and r.config.password_len == 0) {
        sendPresenceError(server, session, room_local, muc_host, "not-authorized", changes);
        return;
    }

    // Password-protected room check (T67): require a matching <password> in the
    // join presence. stanza_buf holds escaped text, so the submitted password is
    // decoded before the comparison: the stored secret is decoded (parseFormValue),
    // and comparing the escaped form locks out any password containing &, <, >, '
    // or ".
    if (r.config.password_protected and r.config.password_len > 0) {
        const inner_xml = session.stanza_buf[0..session.stanza_buf_len];
        const expected = r.config.getPassword();
        const has_correct_password = blk: {
            // Look for <password xmlns='http://jabber.org/protocol/muc'>PASS</password>
            const pw_start = std.mem.indexOf(u8, inner_xml, "<password") orelse break :blk false;
            const gt = std.mem.indexOfScalarPos(u8, inner_xml, pw_start, '>') orelse break :blk false;
            const after = inner_xml[gt + 1 ..];
            const pw_end = std.mem.indexOf(u8, after, "</password>") orelse break :blk false;
            var submitted_buf: [RoomConfig.password_max_len]u8 = undefined;
            var fbs = std.io.fixedBufferStream(&submitted_buf);
            xml.decodeWrite(fbs.writer(), after[0..pw_end]) catch break :blk false;
            const submitted = fbs.getWritten();
            if (submitted.len != expected.len) break :blk false;
            // Constant time so the answer does not reveal a prefix match.
            var diff: u8 = 0;
            for (submitted, expected) |a, b| diff |= a ^ b;
            break :blk diff == 0;
        };
        if (!has_correct_password) {
            sendPresenceError(server, session, room_local, muc_host, "not-authorized", changes);
            return;
        }
    }

    // Add occupant — store local session ID directly (no global mapping).
    const local_sid: usize = session.conn.id;
    // Look up generation from session map for ABA-safe cross-thread delivery.
    const join_token = server.sessionToken(session.conn.id);
    _ = r.addOccupant(nick, real_jid, bare_jid, join_token, server.worker_id, role, affiliation) catch {
        sendPresenceError(server, session, room_local, muc_host, "service-unavailable", changes);
        return;
    };

    logJoin(real_jid, room_jid, nick);

    // 1. Send existing occupants' presence to the new joiner
    for (&r.occupants) |*slot| {
        const occ = slot.* orelse continue;
        if (occ.token.index == local_sid) continue; // skip self
        sendOccupantPresence(server, session, r, &occ, muc_host, null, changes);
    }

    // 2. Broadcast the new occupant's presence to ALL (including self with status 110)
    broadcastOccupantJoin(server, r, nick, real_jid, role, affiliation, muc_host, server.sessionToken(session.conn.id), changes);

    // 3. Replay room history (XEP-0045 §7.2.14, before subject)
    sendRoomHistory(server, session, r, muc_host, changes);

    // 4. Send room subject
    sendRoomSubject(server, session, r, muc_host, changes);
}

fn handlePart(
    server: *Server,
    reg: *RoomRegistry,
    session: *Session,
    room_local: []const u8,
    muc_host: []const u8,
    changes: *ChangeList,
) void {
    var room_jid_buf: [router.BARE_JID_MAX]u8 = undefined;
    const room_jid = buildRoomJid(&room_jid_buf, room_local, muc_host) orelse return;

    const room = reg.findByJid(room_jid) orelse return;
    const part_jid = session.stream.boundFull();
    const removed = room.removeByRealJid(part_jid) orelse return;

    log.info("{s} left {s}", .{ removed.getRealJid(), room_jid });

    // Broadcast unavailable presence to remaining occupants
    broadcastOccupantLeave(server, room, &removed, muc_host, null, changes);

    // Room destruction deferred to drainRoomMailboxes cleanup pass.
}

/// Remove occupant from all rooms on session disconnect (called from server.closeSession).
/// In multi-thread mode, broadcasts SessionClosed to all OTHER workers so they can
/// clean up both canonical rooms (on the owning worker) and shadow rooms (on this worker).
pub fn handleSessionClose(server: *Server, real_jid: []const u8, changes: *ChangeList) void {
    // Broadcast to all other workers so owning workers remove occupant from canonical rooms
    // and all workers remove from their shadow rooms.
    if (server.delivery_system) |ds| {
        // Parse JID components for the SessionClosed message
        const at_pos = std.mem.indexOfScalar(u8, real_jid, '@') orelse return;
        const local = real_jid[0..at_pos];
        const rest = real_jid[at_pos + 1 ..];
        const slash_pos = std.mem.indexOfScalar(u8, rest, '/');
        const domain = if (slash_pos) |sp| rest[0..sp] else rest;
        const resource = if (slash_pos) |sp| rest[sp + 1 ..] else "";

        var i: u16 = 0;
        while (i < ds.worker_count) : (i += 1) {
            if (i == server.worker_id) continue;
            muc_actor.enqueueRoomActorMessage(server, i, .{ .session_closed = .{
                .local = local,
                .domain = domain,
                .resource = resource,
                .worker_id = server.worker_id,
                .session_token = .none,
            } });
        }
    }

    handleSessionCloseLocal(server, real_jid, changes);
}

/// Remove occupant from local rooms only (no cross-thread broadcast).
/// Called when processing a session_closed message received via MPSC from the
/// originating worker. Must NOT re-broadcast to avoid infinite cascade.
pub fn handleSessionCloseLocal(server: *Server, real_jid: []const u8, changes: *ChangeList) void {
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;

    for (&reg.rooms) |*slot| {
        const room = slot.* orelse continue;
        if (!room.active) continue;

        const removed = room.removeByRealJid(real_jid) orelse continue;

        broadcastOccupantLeave(server, room, &removed, muc_host, null, changes);

        // Do NOT destroy rooms here — deferred to drainRoomMailboxes cleanup pass.
        // Immediate destruction races with pending room_part messages in the mailbox,
        // causing use-after-free when processRemotePart reads decoded payload slices
        // that point into the freed room's mailbox buffer.
    }
}

/// Destroy empty transient rooms that have no pending mailbox messages.
/// Called from drainRoomMailboxes AFTER all message processing is complete.
/// This is the ONLY place rooms are destroyed — all other paths (handlePart,
/// processRemotePart, handleSessionCloseLocal) only remove occupants.
pub fn cleanupEmptyRooms(server: *Server) void {
    const reg = server.room_registry orelse return;

    for (&reg.rooms) |*slot| {
        const room = slot.* orelse continue;
        if (!room.active) continue;
        if (room.occupant_count != 0) continue;
        if (room.config.persistent) continue;
        if (room.mailbox.hasPending()) continue;

        // Safe to destroy: no occupants, no pending messages, not persistent.
        // room.getJid() and room.config.getName() point into the room's own
        // buffers (not decoded mailbox payloads), so they remain valid until
        // allocator.destroy below.
        broadcastDirectoryUpdate(server, room.getJid(), room.config.getName(), false);
        log.info("transient room destroyed (empty): {s}", .{room.getJid()});
        room.deinit();
        reg.allocator.destroy(room);
        slot.* = null;
        reg.count -= 1;
    }
}

// ============================================================================
// Presence helpers
// ============================================================================

fn sendOccupantPresence(
    server: *Server,
    target: *Session,
    room: *const Room,
    occ: *const Occupant,
    muc_host: []const u8,
    status_code: ?[]const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = muc_host;
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    // Look up avatar hash for this occupant
    const avatar_hash = getAvatarHash(server, occ.getBareJid());
    defer if (avatar_hash) |h| server.allocator.free(h);

    // from = room@host/nick
    const stanza_xml = stanza: {
        w.writeAll("<presence from='") catch break :stanza null;
        xml.escapeWrite(w, room.getJid()) catch break :stanza null;
        w.writeByte('/') catch break :stanza null;
        xml.escapeWrite(w, occ.getNick()) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, target) catch break :stanza null;
        w.writeAll("'>") catch break :stanza null;
        writeVcardUpdate(w, avatar_hash) catch break :stanza null;
        w.writeAll("<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
        w.writeAll(occ.affiliation.toName()) catch break :stanza null;
        w.writeAll("' role='") catch break :stanza null;
        w.writeAll(occ.role.toName()) catch break :stanza null;
        w.writeAll("'/>") catch break :stanza null;
        if (status_code) |code| {
            w.writeAll("<status code='") catch break :stanza null;
            w.writeAll(code) catch break :stanza null;
            w.writeAll("'/>") catch break :stanza null;
        }
        w.writeAll("</x></presence>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("occupant presence for '{s}/{s}' exceeds {d} bytes; not sent", .{ room.getJid(), occ.getNick(), router.JID_STANZA_MAX });
        return;
    };

    fanout.deliverToSession(target, stanza_xml, target.conn.id);
}

fn sendSelfPresence(
    server: *Server,
    session: *Session,
    room: *const Room,
    occ: *const Occupant,
    muc_host: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = muc_host;
    _ = server;
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    const stanza_xml = stanza: {
        w.writeAll("<presence from='") catch break :stanza null;
        xml.escapeWrite(w, room.getJid()) catch break :stanza null;
        w.writeByte('/') catch break :stanza null;
        xml.escapeWrite(w, occ.getNick()) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
        w.writeAll(occ.affiliation.toName()) catch break :stanza null;
        w.writeAll("' role='") catch break :stanza null;
        w.writeAll(occ.role.toName()) catch break :stanza null;
        w.writeAll("'/><status code='110'/></x></presence>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("self presence for '{s}/{s}' exceeds {d} bytes; not sent", .{ room.getJid(), occ.getNick(), router.JID_STANZA_MAX });
        return;
    };

    queueStanzaOrDrop(session, stanza_xml, "self presence");
}

fn broadcastOccupantJoin(
    server: *Server,
    room: *const Room,
    nick: []const u8,
    real_jid: []const u8,
    role: Role,
    affiliation: Affiliation,
    muc_host: []const u8,
    new_token: Token,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = muc_host;

    // Look up avatar hash for the joining user
    const bare_end = std.mem.indexOfScalar(u8, real_jid, '/') orelse real_jid.len;
    const avatar_hash = getAvatarHash(server, real_jid[0..bare_end]);
    defer if (avatar_hash) |h| server.allocator.free(h);

    // Build prefix/suffix for multicast (no status 110 — self is always local)
    var prefix_buf: [fanout.PREFIX_CAPACITY]u8 = undefined;
    var prefix_fbs = std.io.fixedBufferStream(&prefix_buf);
    const pw = prefix_fbs.writer();
    const prefix = stanza: {
        pw.writeAll("<presence from='") catch break :stanza null;
        xml.escapeWrite(pw, room.getJid()) catch break :stanza null;
        pw.writeByte('/') catch break :stanza null;
        xml.escapeWrite(pw, nick) catch break :stanza null;
        pw.writeAll("' to='") catch break :stanza null;
        break :stanza prefix_fbs.getWritten();
    } orelse {
        noteJidOverflow("join prefix for '{s}/{s}' exceeds {d} bytes; broadcast skipped", .{ room.getJid(), nick, fanout.PREFIX_CAPACITY });
        return;
    };

    // Both suffixes are built before anything is sent so a build failure
    // cannot leave a half-broadcast join behind (R5). They carry only fixed
    // markup plus the affiliation/role names, so an overflow is not a JID
    // drop: it is logged on the cold path.
    var suffix_buf: [512]u8 = undefined;
    var suffix_fbs = std.io.fixedBufferStream(&suffix_buf);
    const sw = suffix_fbs.writer();
    const suffix = stanza: {
        sw.writeAll("'>") catch break :stanza null;
        writeVcardUpdate(sw, avatar_hash) catch break :stanza null;
        sw.writeAll("<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
        sw.writeAll(affiliation.toName()) catch break :stanza null;
        sw.writeAll("' role='") catch break :stanza null;
        sw.writeAll(role.toName()) catch break :stanza null;
        sw.writeAll("'/></x></presence>") catch break :stanza null;
        break :stanza suffix_fbs.getWritten();
    } orelse {
        noteDrop("join suffix for '{s}/{s}' exceeds {d} bytes; broadcast skipped", .{ room.getJid(), nick, suffix_buf.len });
        return;
    };

    // Local fan-out (includes status 110 for the joining user)
    var suffix_110_buf: [512]u8 = undefined;
    var suffix_110_fbs = std.io.fixedBufferStream(&suffix_110_buf);
    const s110w = suffix_110_fbs.writer();
    const suffix_110 = stanza: {
        s110w.writeAll("'>") catch break :stanza null;
        writeVcardUpdate(s110w, avatar_hash) catch break :stanza null;
        s110w.writeAll("<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
        s110w.writeAll(affiliation.toName()) catch break :stanza null;
        s110w.writeAll("' role='") catch break :stanza null;
        s110w.writeAll(role.toName()) catch break :stanza null;
        s110w.writeAll("'/><status code='110'/></x></presence>") catch break :stanza null;
        break :stanza suffix_110_fbs.getWritten();
    } orelse {
        noteDrop("join status-110 suffix for '{s}/{s}' exceeds {d} bytes; broadcast skipped", .{ room.getJid(), nick, suffix_110_buf.len });
        return;
    };

    // Multicast to remote workers
    routing_deliver.deliverMulticastToWorkers(server, room, prefix, suffix);

    // One delivery buffer reused for every occupant (S18).
    var deliver_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; join broadcast for '{s}/{s}' not delivered", .{ room.getJid(), nick });
        return;
    };
    defer deliver_lease.release();

    for (&room.occupants) |*slot| {
        const occ = slot.* orelse continue;
        if (occ.isRemote()) continue;
        if (occ.worker_id != server.worker_id) continue;
        const target = server.sessionForEventToken(occ.token) orelse continue;

        const use_suffix = if (occ.token.eql(new_token)) suffix_110 else suffix;
        fanout.deliverPrebuiltToSession(target, deliver_lease.buf, prefix, occ.getRealJid(), use_suffix, occ.token.index);
    }
}

fn broadcastOccupantLeave(
    server: *Server,
    room: *const Room,
    removed: *const Occupant,
    muc_host: []const u8,
    status_code: ?[]const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = muc_host;

    // Build prefix/suffix for multicast (no status 110)
    var prefix_buf: [fanout.PREFIX_CAPACITY]u8 = undefined;
    var prefix_fbs = std.io.fixedBufferStream(&prefix_buf);
    const pw = prefix_fbs.writer();
    const prefix = stanza: {
        pw.writeAll("<presence from='") catch break :stanza null;
        xml.escapeWrite(pw, room.getJid()) catch break :stanza null;
        pw.writeByte('/') catch break :stanza null;
        xml.escapeWrite(pw, removed.getNick()) catch break :stanza null;
        pw.writeAll("' to='") catch break :stanza null;
        break :stanza prefix_fbs.getWritten();
    } orelse {
        noteJidOverflow("leave prefix for '{s}/{s}' exceeds {d} bytes; broadcast skipped", .{ room.getJid(), removed.getNick(), fanout.PREFIX_CAPACITY });
        return;
    };

    // Fixed markup plus the affiliation name only, so an overflow is not a
    // JID drop: it is logged on the cold path (R5).
    var suffix_buf: [512]u8 = undefined;
    var suffix_fbs = std.io.fixedBufferStream(&suffix_buf);
    const sw = suffix_fbs.writer();
    const suffix = stanza: {
        sw.writeAll("' type='unavailable'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
        sw.writeAll(removed.affiliation.toName()) catch break :stanza null;
        sw.writeAll("' role='none'/>") catch break :stanza null;
        if (status_code) |code| {
            sw.writeAll("<status code='") catch break :stanza null;
            sw.writeAll(code) catch break :stanza null;
            sw.writeAll("'/>") catch break :stanza null;
        }
        sw.writeAll("</x></presence>") catch break :stanza null;
        break :stanza suffix_fbs.getWritten();
    } orelse {
        noteDrop("leave suffix for '{s}/{s}' exceeds {d} bytes; broadcast skipped", .{ room.getJid(), removed.getNick(), suffix_buf.len });
        return;
    };

    // Multicast to remote workers
    routing_deliver.deliverMulticastToWorkers(server, room, prefix, suffix);

    // One delivery buffer reused for the whole function: each delivery copies,
    // so the stanza built for one occupant is dead before the next is built
    // (S18). The self-delivery below uses it too, and the suffixes it reads
    // live in small stack buffers.
    var deliver_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; leave broadcast for '{s}/{s}' not delivered", .{ room.getJid(), removed.getNick() });
        return;
    };
    defer deliver_lease.release();

    // Local fan-out to remaining occupants on this worker
    for (&room.occupants) |*slot| {
        const occ = slot.* orelse continue;
        if (occ.isRemote()) continue;
        if (occ.worker_id != server.worker_id) continue;
        const target = server.sessionForEventToken(occ.token) orelse continue;

        fanout.deliverPrebuiltToSession(target, deliver_lease.buf, prefix, occ.getRealJid(), suffix, occ.token.index);
    }

    // Send unavailable presence to the removed occupant themselves (with status 110)
    // The removed occupant is always on the current worker (they initiated part/were kicked locally)
    if (!removed.isRemote() and removed.worker_id == server.worker_id) {
        const self_target = server.sessionForEventToken(removed.token) orelse return;

        // Build suffix with status 110. The broadcast above already went
        // out, so a build failure only costs the self-echo; it is logged (R5).
        var suffix_110_buf: [512]u8 = undefined;
        var suffix_110_fbs = std.io.fixedBufferStream(&suffix_110_buf);
        const s110w = suffix_110_fbs.writer();
        const suffix_110 = stanza: {
            s110w.writeAll("' type='unavailable'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
            s110w.writeAll(removed.affiliation.toName()) catch break :stanza null;
            s110w.writeAll("' role='none'/><status code='110'/>") catch break :stanza null;
            if (status_code) |code| {
                s110w.writeAll("<status code='") catch break :stanza null;
                s110w.writeAll(code) catch break :stanza null;
                s110w.writeAll("'/>") catch break :stanza null;
            }
            s110w.writeAll("</x></presence>") catch break :stanza null;
            break :stanza suffix_110_fbs.getWritten();
        } orelse {
            noteDrop("leave status-110 suffix for '{s}/{s}' exceeds {d} bytes; self-echo skipped", .{ room.getJid(), removed.getNick(), suffix_110_buf.len });
            return;
        };

        fanout.deliverPrebuiltToSession(self_target, deliver_lease.buf, prefix, removed.getRealJid(), suffix_110, removed.token.index);
    }
}

/// Same bare JID, same nick, new resource: the occupant record moves to the
/// new resource (latest resource wins). The previous resource is told it
/// left (unavailable self-presence with status 110) and its shadow copy on
/// another worker is dropped; other occupants see no change. Returns false,
/// with nothing changed, when the room index cannot grow.
fn collapseOccupant(
    server: *Server,
    r: *Room,
    idx: usize,
    new_real_jid: []const u8,
    new_worker: u16,
    new_token: Token,
    changes: *ChangeList,
) bool {
    // By-value copy: the JID buffers are inline, so `before` keeps the
    // previous resource after the record is retargeted.
    const before = r.occupants[idx].?;
    r.retargetOccupant(idx, new_real_jid, new_token, new_worker) catch return false;
    log.info("{s} took over occupant '{s}' in {s} from {s}", .{ new_real_jid, before.getNick(), r.getJid(), before.getRealJid() });

    if (before.isRemote()) return true;
    notifyReplacedResource(server, r, &before, changes);
    if (before.worker_id != server.worker_id) {
        muc_actor.enqueueRoomActorMessage(server, before.worker_id, .{ .shadow_part = .{
            .room_jid = r.getJid(),
            .real_jid = before.getRealJid(),
            .nick = before.getNick(),
            .worker_id = before.worker_id,
            .session_token = before.token,
        } });
    }
    return true;
}

/// Sized for the worst case: room JID, nick and real JID all escaped at 6x,
/// plus literal markup and the affiliation name.
const REPLACED_NOTICE_BUF_LEN = 6 * (room_registry.MAX_BARE_JID + 64 + room_registry.MAX_REAL_JID) + 256;

comptime {
    std.debug.assert(REPLACED_NOTICE_BUF_LEN <= Server.BYTE_BANK_SIZE);
}

/// Tells a resource replaced by a takeover that it is no longer in the room.
/// A local target is checked against its bound JID so a reused session slot
/// never receives it; a target on another worker goes through the
/// generation-checked unicast.
fn notifyReplacedResource(server: *Server, r: *const Room, before: *const Occupant, changes: *ChangeList) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    // Every variable byte may become a six-byte XML entity; the remaining
    // 256 bytes cover the literal markup and affiliation name. The worst
    // case is ~10 KB, so the notice is built in a leased scratch bank, not
    // on the stack.
    var lease = server.leaseByteScratch() orelse {
        noteDrop("replaced-resource notice to {s} skipped: byte scratch unavailable", .{before.getRealJid()});
        return;
    };
    defer lease.release();
    var fbs = std.io.fixedBufferStream(lease.buf);
    const w = fbs.writer();
    const stanza = stanza: {
        w.writeAll("<presence from='") catch break :stanza null;
        xml.escapeWrite(w, r.getJid()) catch break :stanza null;
        w.writeByte('/') catch break :stanza null;
        xml.escapeWrite(w, before.getNick()) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        xml.escapeWrite(w, before.getRealJid()) catch break :stanza null;
        w.writeAll("' type='unavailable'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
        w.writeAll(before.affiliation.toName()) catch break :stanza null;
        w.writeAll("' role='none'/><status code='110'/></x></presence>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("replaced-resource notice for '{s}/{s}' exceeds {d} bytes; not sent", .{ r.getJid(), before.getNick(), lease.buf.len });
        return;
    };

    if (before.worker_id != server.worker_id) {
        const ds = server.delivery_system orelse return;
        ds.deliver(server.worker_id, before.worker_id, before.token, stanza) catch |err| {
            noteCrossWorkerDrop("replaced-resource notice to worker {d} session {d} failed: {s}", .{ before.worker_id, before.token.index, @errorName(err) });
        };
        return;
    }
    const target = server.sessionForEventToken(before.token) orelse return;
    if (target.stream.bound_jid == null) return;
    const target_jid = target.stream.boundFull();
    if (!std.mem.eql(u8, target_jid, before.getRealJid())) return;
    fanout.deliverToSession(target, stanza, before.token.index);
}

/// Presence error to a joiner on another worker.
fn sendRemotePresenceError(producer_worker: u16, ds: anytype, ev: actor_message.RoomEvent, condition: []const u8) void {
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();
    const stanza_xml = stanza: {
        w.writeAll("<presence from='") catch break :stanza null;
        xml.escapeWrite(w, ev.room_jid) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        xml.escapeWrite(w, ev.real_jid) catch break :stanza null;
        w.writeAll("' type='error'><error type='cancel'><") catch break :stanza null;
        w.writeAll(condition) catch break :stanza null;
        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></presence>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflowCrossWorker("remote presence error to '{s}' exceeds {d} bytes; not sent", .{ ev.real_jid, router.JID_STANZA_MAX });
        return;
    };
    ds.deliver(producer_worker, ev.worker_id, ev.session_token, stanza_xml) catch |err| {
        noteCrossWorkerDrop("remote presence error to worker {d} session {d} failed: {s}", .{ ev.worker_id, ev.session_token.index, @errorName(err) });
    };
}

/// Replay recent room history to a joining occupant (XEP-0045 §7.2.14).
/// Queries the archive store for the last history_length messages and delivers
/// each with a XEP-0203 delay stamp.
fn sendRoomHistory(
    server: *Server,
    session: *Session,
    room: *const Room,
    muc_host: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = muc_host;
    const archive = server.archive orelse return;
    const history_max = room.config.history_length;
    if (history_max == 0) return;

    const room_jid = room.getJid();

    // Query archive for most recent messages (backward = newest first, then we reverse)
    const result = archive.query(room_jid, .{
        .max = @as(u32, history_max),
        .backward = true,
    }) catch |err| {
        noteDrop("history query for '{s}' failed: {s}; join continues without replay", .{ room_jid, @errorName(err) });
        return;
    };
    defer {
        for (result.messages) |msg| {
            server.allocator.free(msg.stanza_id);
            if (msg.stanza_xml.len > 0) server.allocator.free(@constCast(msg.stanza_xml));
        }
        server.allocator.free(result.messages);
    }

    if (result.messages.len == 0) return;

    // One buffer reused per history message: queueSendStanza copies, so a
    // message is dead before the next is built (S18).
    var hist_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; history for '{s}' not replayed", .{room_jid});
        return;
    };
    defer hist_lease.release();

    // Deliver in chronological order (reverse of backward query)
    var i: usize = result.messages.len;
    while (i > 0) {
        i -= 1;
        const msg = result.messages[i];
        if (msg.stanza_xml.len == 0) continue;

        // Format XEP-0203 delay stamp from unix timestamp
        var delay_buf: [64]u8 = undefined;
        const delay_str = formatDelayStamp(&delay_buf, msg.timestamp) orelse {
            noteDrop("history message in '{s}' has an unformattable timestamp {d}; skipped", .{ room_jid, msg.timestamp });
            continue;
        };

        // The stored stanza is: <message from='room/nick' type='groupchat' ...>body</message>
        // We need to inject to='recipient' and a <delay/> element.
        // Find the first '>' to inject 'to' attribute and append delay before </message>
        const stanza = msg.stanza_xml;
        const close_tag = "</message>";
        const close_pos = std.mem.lastIndexOf(u8, stanza, close_tag) orelse {
            noteDrop("history message in '{s}' has no </message> close tag; skipped", .{room_jid});
            continue;
        };
        const first_gt = std.mem.indexOfScalar(u8, stanza, '>') orelse {
            noteDrop("history message in '{s}' has no '>' tag end; skipped", .{room_jid});
            continue;
        };

        var fbs = std.io.fixedBufferStream(hist_lease.buf);
        const w = fbs.writer();

        // Write up to first '>', injecting to='jid'
        const hist_xml = out: {
            w.writeAll(stanza[0..first_gt]) catch break :out null;
            w.writeAll(" to='") catch break :out null;
            writeSessionJid(w, session) catch break :out null;
            w.writeByte('\'') catch break :out null;
            // Write rest of tag opening + body
            w.writeAll(stanza[first_gt..close_pos]) catch break :out null;
            // Append delay stamp
            w.writeAll("<delay xmlns='urn:xmpp:delay' from='") catch break :out null;
            xml.escapeWrite(w, room_jid) catch break :out null;
            w.writeAll("' stamp='") catch break :out null;
            w.writeAll(delay_str) catch break :out null;
            w.writeAll("'/>") catch break :out null;
            w.writeAll(close_tag) catch break :out null;
            break :out fbs.getWritten();
        } orelse {
            noteJidOverflow("history stanza for connection {d} exceeds {d} bytes; skipped", .{ session.conn.id, hist_lease.buf.len });
            continue;
        };

        if (session.stanza(hist_xml) == .failed_closed) {
            // A refused queue means the session's buffer is full; the rest
            // of the replay would fail the same way, so stop here (R5).
            c2s_session.noteSendDrop(session, hist_xml, "room history stanza");
            break;
        }
    }
}

/// Format a unix timestamp as ISO 8601 (XEP-0203): YYYY-MM-DDThh:mm:ssZ
/// Shared with the offline-delivery stamper (session_lifecycle).
pub fn formatDelayStamp(buf: []u8, timestamp: u64) ?[]const u8 {
    const ts: i64 = @intCast(timestamp);
    const es = std.time.epoch.EpochSeconds{ .secs = @intCast(ts) };
    const day = es.getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();

    var fbs = std.io.fixedBufferStream(buf);
    const w = fbs.writer();
    std.fmt.format(w, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        yd.year,
        @as(u32, @intFromEnum(md.month)),
        @as(u32, md.day_index) + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch return null;
    return fbs.getWritten();
}

fn sendRoomSubject(
    server: *Server,
    session: *Session,
    room: *const Room,
    muc_host: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = server;
    _ = muc_host;
    const subject = room.config.getSubject();

    var buf: [2048]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    // The subject embeds the recipient's bound JID: an overflow means the
    // stanza cannot be addressed, so the drop is only counted (R5).
    const subj_xml = stanza: {
        w.writeAll("<message from='") catch break :stanza null;
        xml.escapeWrite(w, room.getJid()) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("' type='groupchat'><subject>") catch break :stanza null;
        xml.escapeWrite(w, subject) catch break :stanza null;
        w.writeAll("</subject></message>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("room subject for '{s}' exceeds {d} bytes; not sent to connection {d}", .{ room.getJid(), buf.len, session.conn.id });
        return;
    };

    queueStanzaOrDrop(session, subj_xml, "room subject");
}

// ============================================================================
// Error helpers
// ============================================================================

fn sendPresenceError(
    server: *Server,
    session: *Session,
    room_local: []const u8,
    muc_host: []const u8,
    condition: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = server;
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    const stanza_xml = stanza: {
        w.writeAll("<presence from='") catch break :stanza null;
        xml.escapeWrite(w, room_local) catch break :stanza null;
        w.writeByte('@') catch break :stanza null;
        xml.escapeWrite(w, muc_host) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("' type='error'><error type='cancel'><") catch break :stanza null;
        w.writeAll(condition) catch break :stanza null;
        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></presence>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("presence error '{s}' for '{s}@{s}' exceeds {d} bytes; not sent", .{ condition, room_local, muc_host, router.JID_STANZA_MAX });
        return;
    };

    queueStanzaOrDrop(session, stanza_xml, "presence error");
}

fn sendMessageError(
    server: *Server,
    session: *Session,
    room_local: []const u8,
    muc_host: []const u8,
    id_str: []const u8,
    condition: []const u8,
    changes: *ChangeList,
) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = server;
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    const stanza_xml = stanza: {
        w.writeAll("<message from='") catch break :stanza null;
        xml.escapeWrite(w, room_local) catch break :stanza null;
        w.writeByte('@') catch break :stanza null;
        xml.escapeWrite(w, muc_host) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        writeSessionJid(w, session) catch break :stanza null;
        w.writeAll("' type='error'") catch break :stanza null;
        if (id_str.len > 0) {
            w.writeAll(" id='") catch break :stanza null;
            xml.escapeWrite(w, id_str) catch break :stanza null;
            w.writeByte('\'') catch break :stanza null;
        }
        w.writeAll("><error type='cancel'><") catch break :stanza null;
        w.writeAll(condition) catch break :stanza null;
        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></message>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("message error '{s}' for '{s}@{s}' exceeds {d} bytes; not sent", .{ condition, room_local, muc_host, router.JID_STANZA_MAX });
        return;
    };

    queueStanzaOrDrop(session, stanza_xml, "message error");
}

// ============================================================================
// Room Actor — Cross-thread message processing
// ============================================================================
//
// These functions are called on the OWNING worker via handleRoomActorMessage()
// when a MUC operation arrives from a non-owning worker through the MPSC queue.
// They process the operation locally (no locks needed) and send responses back
// to the originating session via MPSC unicast + shadow room notifications.

/// Process a remote join request on the owning worker.
/// Called when a session on another worker wants to join a room owned by this worker.
pub fn processRemoteJoin(
    server: *Server,
    ev: actor_message.RoomEvent,
    changes: *ChangeList,
) void {
    const reg = server.room_registry orelse return;
    if (server.muc_host == null) return;
    const ds = server.delivery_system orelse return;

    // Extract bare JID from real JID (everything before '/')
    const slash_pos = std.mem.indexOfScalar(u8, ev.real_jid, '/') orelse ev.real_jid.len;
    const bare_jid = ev.real_jid[0..slash_pos];

    // Find or create room (may already exist from handleRoomActorMessage pre-creation)
    var room = reg.findByJid(ev.room_jid);
    if (room == null) {
        var config = room_store.RoomConfig{};
        config.persistent = false;
        const room_local = if (std.mem.indexOfScalar(u8, ev.room_jid, '@')) |at| ev.room_jid[0..at] else ev.room_jid;
        config.setName(room_local);
        config.created_at = @intCast(std.time.timestamp());
        room = reg.createRoom(ev.room_jid, config) catch |err| {
            noteDrop("room '{s}' could not be created for remote join: {s}", .{ ev.room_jid, @errorName(err) });
            return;
        };
    }
    const r = room.?;
    // Detect new room by occupant count — the room may have been pre-created
    // by handleRoomActorMessage for its mailbox, but has no occupants yet.
    const is_new_room = (r.occupant_count == 0);

    // Check if already in room (rejoin): self-presence with the occupant's
    // current affiliation and role.
    if (r.findByRealJid(ev.real_jid)) |self_idx| {
        const occ = r.occupants[self_idx].?;
        var stanza_buf: [router.JID_STANZA_MAX]u8 = undefined;
        var fbs = std.io.fixedBufferStream(&stanza_buf);
        const w = fbs.writer();
        const rejoin_xml = stanza: {
            w.writeAll("<presence from='") catch break :stanza null;
            xml.escapeWrite(w, ev.room_jid) catch break :stanza null;
            w.writeByte('/') catch break :stanza null;
            xml.escapeWrite(w, occ.getNick()) catch break :stanza null;
            w.writeAll("' to='") catch break :stanza null;
            xml.escapeWrite(w, ev.real_jid) catch break :stanza null;
            w.writeAll("'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
            w.writeAll(occ.affiliation.toName()) catch break :stanza null;
            w.writeAll("' role='") catch break :stanza null;
            w.writeAll(occ.role.toName()) catch break :stanza null;
            w.writeAll("'/><status code='110'/></x></presence>") catch break :stanza null;
            break :stanza fbs.getWritten();
        } orelse {
            noteJidOverflowCrossWorker("rejoin presence for '{s}' exceeds {d} bytes; not sent", .{ ev.real_jid, router.JID_STANZA_MAX });
            return;
        };
        ds.deliver(server.worker_id, ev.worker_id, ev.session_token, rejoin_xml) catch |err| {
            noteCrossWorkerDrop("rejoin presence to worker {d} session {d} failed: {s}", .{ ev.worker_id, ev.session_token.index, @errorName(err) });
        };
        return;
    }

    // Nickname conflict check
    if (r.findByNick(ev.nick)) |existing_idx| {
        const existing = r.occupants[existing_idx].?;
        if (std.mem.eql(u8, existing.getBareJid(), bare_jid)) {
            // Same user, same nick, new resource on another worker: the new
            // resource takes over the occupant record.
            if (!collapseOccupant(server, r, existing_idx, ev.real_jid, ev.worker_id, ev.session_token, changes)) {
                sendRemotePresenceError(server.worker_id, ds, ev, "resource-constraint");
                return;
            }
            finishRemoteJoin(server, r, ev, existing.role, existing.affiliation, false, changes);
            return;
        } else {
            // Send conflict error back via MPSC
            sendRemotePresenceError(server.worker_id, ds, ev, "conflict");
            return;
        }
    }

    // Determine affiliation and role
    var affiliation: Affiliation = .none;
    var role: Role = .participant;
    if (is_new_room) {
        affiliation = .owner;
        role = .moderator;
        const room_local = if (std.mem.indexOfScalar(u8, ev.room_jid, '@')) |at| ev.room_jid[0..at] else ev.room_jid;
        broadcastDirectoryUpdate(server, ev.room_jid, room_local, true);
    } else {
        // F6: the affiliation store key uses the configured spelling; the
        // occupant's real JID stays as-typed.
        if (server.room_store) |store| {
            var member_key_buf: [256]u8 = undefined;
            affiliation = store.getAffiliation(ev.room_jid, preparedMemberBare(server, bare_jid, &member_key_buf)) catch .none;
        }
        if (affiliation == .outcast) {
            sendRemotePresenceError(server.worker_id, ds, ev, "forbidden");
            return;
        }
        role = affiliation.defaultRole();
        if (r.config.moderated and role == .participant and affiliation == .none) {
            role = .visitor;
        }
    }

    // Members-only check
    if (r.config.members_only and affiliation == .none) {
        sendRemotePresenceError(server.worker_id, ds, ev, "registration-required");
        return;
    }

    // Add occupant to canonical room on owning worker
    _ = r.addOccupant(ev.nick, ev.real_jid, bare_jid, ev.session_token, ev.worker_id, role, affiliation) catch {
        sendRemotePresenceError(server.worker_id, ds, ev, "service-unavailable");
        return;
    };

    log.info("{s} joined {s} as '{s}' (remote, worker {d})", .{ ev.real_jid, ev.room_jid, ev.nick, ev.worker_id });
    finishRemoteJoin(server, r, ev, role, affiliation, true, changes);
}

/// Join response for an occupant on another worker, sent over MPSC unicast:
/// shadow entry on the joiner's worker, the other occupants' presence,
/// self-presence (status 110), history and subject. `broadcast` announces
/// the occupant to the room; a resource takeover keeps the nick, so it does
/// not.
fn finishRemoteJoin(
    server: *Server,
    r: *Room,
    ev: actor_message.RoomEvent,
    role: Role,
    affiliation: Affiliation,
    broadcast: bool,
    changes: *ChangeList,
) void {
    const ds = server.delivery_system orelse return;
    const muc_host = server.muc_host orelse return;

    // Send shadow_join to the remote worker so multicast fan-out works
    muc_actor.enqueueRoomActorMessage(server, ev.worker_id, .{ .shadow_join = .{
        .room_jid = ev.room_jid,
        .real_jid = ev.real_jid,
        .nick = ev.nick,
        .worker_id = ev.worker_id,
        .session_token = ev.session_token,
    } });

    // Send existing occupants' presence to the joiner (via MPSC unicast)
    for (&r.occupants) |*slot| {
        const occ = slot.* orelse continue;
        if (std.mem.eql(u8, occ.getRealJid(), ev.real_jid)) continue; // skip self
        var occ_buf: [router.JID_STANZA_MAX]u8 = undefined;
        var occ_fbs = std.io.fixedBufferStream(&occ_buf);
        const ow = occ_fbs.writer();
        const occ_xml = stanza: {
            ow.writeAll("<presence from='") catch break :stanza null;
            xml.escapeWrite(ow, r.getJid()) catch break :stanza null;
            ow.writeByte('/') catch break :stanza null;
            xml.escapeWrite(ow, occ.getNick()) catch break :stanza null;
            ow.writeAll("' to='") catch break :stanza null;
            xml.escapeWrite(ow, ev.real_jid) catch break :stanza null;
            ow.writeAll("'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
            ow.writeAll(occ.affiliation.toName()) catch break :stanza null;
            ow.writeAll("' role='") catch break :stanza null;
            ow.writeAll(occ.role.toName()) catch break :stanza null;
            ow.writeAll("'/></x></presence>") catch break :stanza null;
            break :stanza occ_fbs.getWritten();
        } orelse {
            noteJidOverflowCrossWorker("occupant presence '{s}/{s}' for joiner '{s}' exceeds {d} bytes; skipped", .{ r.getJid(), occ.getNick(), ev.real_jid, router.JID_STANZA_MAX });
            continue;
        };
        ds.deliver(server.worker_id, ev.worker_id, ev.session_token, occ_xml) catch |err| {
            noteCrossWorkerDrop("occupant presence '{s}/{s}' to worker {d} session {d} failed: {s}", .{ r.getJid(), occ.getNick(), ev.worker_id, ev.session_token.index, @errorName(err) });
            continue;
        };
    }

    // Broadcast new occupant's presence to ALL occupants (multicast + local)
    if (broadcast) {
        broadcastOccupantJoin(server, r, ev.nick, ev.real_jid, role, affiliation, muc_host, ev.session_token, changes);
    }

    // Send self-presence with status 110 to the joiner
    {
        var self_buf: [router.JID_STANZA_MAX]u8 = undefined;
        var self_fbs = std.io.fixedBufferStream(&self_buf);
        const sw = self_fbs.writer();
        const self_xml = stanza: {
            sw.writeAll("<presence from='") catch break :stanza null;
            xml.escapeWrite(sw, r.getJid()) catch break :stanza null;
            sw.writeByte('/') catch break :stanza null;
            xml.escapeWrite(sw, ev.nick) catch break :stanza null;
            sw.writeAll("' to='") catch break :stanza null;
            xml.escapeWrite(sw, ev.real_jid) catch break :stanza null;
            sw.writeAll("'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='") catch break :stanza null;
            sw.writeAll(affiliation.toName()) catch break :stanza null;
            sw.writeAll("' role='") catch break :stanza null;
            sw.writeAll(role.toName()) catch break :stanza null;
            sw.writeAll("'/><status code='110'/></x></presence>") catch break :stanza null;
            break :stanza self_fbs.getWritten();
        } orelse {
            noteJidOverflowCrossWorker("self presence '{s}/{s}' for joiner '{s}' exceeds {d} bytes; not sent", .{ r.getJid(), ev.nick, ev.real_jid, router.JID_STANZA_MAX });
            return;
        };
        ds.deliver(server.worker_id, ev.worker_id, ev.session_token, self_xml) catch |err| {
            noteCrossWorkerDrop("self presence to worker {d} session {d} failed: {s}", .{ ev.worker_id, ev.session_token.index, @errorName(err) });
        };
    }

    // Room history + subject sent via MPSC unicast
    sendRoomHistoryRemote(server, ev.real_jid, ev.worker_id, ev.session_token, r);
    {
        const subject = r.config.getSubject();
        var subj_buf: [2048]u8 = undefined;
        var subj_fbs = std.io.fixedBufferStream(&subj_buf);
        const sjw = subj_fbs.writer();
        const subj_xml = stanza: {
            sjw.writeAll("<message from='") catch break :stanza null;
            xml.escapeWrite(sjw, r.getJid()) catch break :stanza null;
            sjw.writeAll("' to='") catch break :stanza null;
            xml.escapeWrite(sjw, ev.real_jid) catch break :stanza null;
            sjw.writeAll("' type='groupchat'><subject>") catch break :stanza null;
            xml.escapeWrite(sjw, subject) catch break :stanza null;
            sjw.writeAll("</subject></message>") catch break :stanza null;
            break :stanza subj_fbs.getWritten();
        } orelse {
            noteJidOverflowCrossWorker("room subject for '{s}' exceeds {d} bytes; not sent", .{ ev.real_jid, subj_buf.len });
            return;
        };
        ds.deliver(server.worker_id, ev.worker_id, ev.session_token, subj_xml) catch |err| {
            noteCrossWorkerDrop("room subject to worker {d} session {d} failed: {s}", .{ ev.worker_id, ev.session_token.index, @errorName(err) });
        };
    }
}

/// Process a remote part request on the owning worker.
pub fn processRemotePart(
    server: *Server,
    ev: actor_message.RoomEvent,
    changes: *ChangeList,
) void {
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;

    const room = reg.findByJid(ev.room_jid) orelse return;
    const removed = room.removeByRealJid(ev.real_jid) orelse return;

    log.info("{s} left {s} (remote, worker {d})", .{ ev.real_jid, ev.room_jid, ev.worker_id });

    // Send shadow_part to the remote worker
    muc_actor.enqueueRoomActorMessage(server, ev.worker_id, .{ .shadow_part = .{
        .room_jid = ev.room_jid,
        .real_jid = ev.real_jid,
        .nick = ev.nick,
        .worker_id = ev.worker_id,
        .session_token = ev.session_token,
    } });

    broadcastOccupantLeave(server, room, &removed, muc_host, null, changes);

    // Do NOT destroy rooms here — deferred to drainRoomMailboxes cleanup pass.
    // ev.room_jid points into the room's mailbox buffer (the decoded payload);
    // calling destroyRoom here would free that memory while we still hold the slice.
}

/// Process a remote groupchat message on the owning worker.
pub fn processRemoteGroupchat(
    server: *Server,
    ev: actor_message.RoomMessageEvent,
    changes: *ChangeList,
) void {
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;
    _ = muc_host;

    const room = reg.findByJid(ev.room_jid) orelse return;

    // Find sender's occupant entry
    const sender_idx = room.findByRealJid(ev.from_jid) orelse return;
    const sender = room.occupants[sender_idx].?;

    // Check role: in moderated rooms, visitors cannot speak
    if (room.config.moderated and sender.role == .visitor) return;

    // Build the from JID: room@conference.host/sender_nick
    var from_buf: [router.FULL_JID_MAX]u8 = undefined;
    var from_fbs = std.io.fixedBufferStream(&from_buf);
    const fw = from_fbs.writer();
    const from_str = jid: {
        fw.writeAll(ev.room_jid) catch break :jid null;
        fw.writeByte('/') catch break :jid null;
        fw.writeAll(sender.getNick()) catch break :jid null;
        break :jid from_fbs.getWritten();
    } orelse {
        noteJidOverflow("remote groupchat sender JID '{s}/{s}' exceeds {d} bytes; message dropped", .{ ev.room_jid, sender.getNick(), router.FULL_JID_MAX });
        return;
    };

    var prefix_buf: [fanout.PREFIX_CAPACITY]u8 = undefined;
    const prefix_len = fanout.buildPrefix(&prefix_buf, from_str) orelse {
        noteJidOverflow("remote groupchat prefix for '{s}' exceeds {d} bytes; message dropped", .{ from_str, fanout.PREFIX_CAPACITY });
        return;
    };
    var suffix_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; remote groupchat in '{s}' dropped", .{ev.room_jid});
        return;
    };
    defer suffix_lease.release();
    const suffix_len = fanout.buildSuffix(suffix_lease.buf[0..fanout.SUFFIX_CAPACITY], ev.stanza_id, ev.inner_xml) orelse {
        // The inner stanza is wider than the fan-out encoding bound; the
        // sender is remote, so the drop is logged here (R5).
        noteDrop("remote groupchat to {s} rejected: inner stanza exceeds {d} bytes", .{ ev.room_jid, fanout.SUFFIX_CAPACITY });
        return;
    };
    if (fanout.exceedsWriteBuffer(prefix_len, suffix_len, fanout.longestEncodedRealJid(room), connection_mod.WRITE_BUF_SIZE)) {
        noteDrop("groupchat to {s} rejected: {d}+{d} bytes cannot fit a recipient's write buffer", .{ ev.room_jid, prefix_len, suffix_len });
        bounceRoomMailboxFull(server, .{ .room_message = ev }, ev.room_jid, changes);
        return;
    }
    const prefix = prefix_buf[0..prefix_len];
    const suffix = suffix_lease.buf[0..suffix_len];

    // Cross-thread multicast
    routing_deliver.deliverMulticastToWorkers(server, room, prefix, suffix);

    // One delivery buffer reused for every local occupant (S18), as in
    // handleMucGroupchat.
    var deliver_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; remote groupchat in '{s}' not fanned out", .{ev.room_jid});
        return;
    };
    defer deliver_lease.release();

    // Local fan-out (same bounded continuation as handleMucGroupchat)
    const batch_size = server.fanout_queue.batch_size;
    var delivered: u8 = 0;
    var resume_slot: u8 = 0;
    var all_done = true;

    for (&room.occupants, 0..) |*slot, idx| {
        const occ = slot.* orelse continue;
        if (occ.isRemote()) continue;
        if (occ.worker_id != server.worker_id) continue;

        const target_session = server.sessionForEventToken(occ.token) orelse continue;
        fanout.deliverPrebuiltToSession(target_session, deliver_lease.buf, prefix, occ.getRealJid(), suffix, occ.token.index);

        delivered += 1;
        if (delivered >= batch_size) {
            resume_slot = @intCast(idx + 1);
            if (resume_slot < room_registry.MAX_OCCUPANTS) {
                for (&room.occupants[resume_slot..]) |remaining| {
                    if (remaining.*) |*r| {
                        if (r.worker_id == server.worker_id) {
                            all_done = false;
                            break;
                        }
                    }
                }
            }
            break;
        }
    }

    if (!all_done) {
        if (server.fanout_queue.alloc()) |pf| {
            @memcpy(pf.room_jid_buf[0..ev.room_jid.len], ev.room_jid);
            pf.room_jid_len = @intCast(ev.room_jid.len);
            @memcpy(pf.prefix_buf[0..prefix_len], prefix);
            pf.prefix_len = @intCast(prefix_len);
            @memcpy(pf.suffix_buf[0..suffix_len], suffix);
            pf.suffix_len = @intCast(suffix_len);
            pf.next_slot = resume_slot;
        } else {
            deliverRemainingSync(server, room, resume_slot, deliver_lease.buf, prefix, suffix, changes);
        }
    }

    // Archive
    if (server.archive != null) {
        const timestamp: u64 = @intCast(std.time.timestamp());
        var sid_buf: [32]u8 = undefined;
        // The stanza id keys both archive rows, so a fixed literal would
        // keep the same-second overwrite alive for id-less groupchat.
        const stanza_id = if (ev.stanza_id.len > 0) ev.stanza_id else server.generateStanzaId(&sid_buf);
        // The fan-out above has finished and the stanza is rebuilt from
        // ev.inner_xml, so both of its buffers are given back first.
        deliver_lease.release();
        suffix_lease.release();
        var arch_lease = server.leaseByteScratch() orelse {
            noteDrop("byte-scratch exhausted; remote groupchat in '{s}' not archived", .{ev.room_jid});
            return;
        };
        defer arch_lease.release();
        var arch_fbs = std.io.fixedBufferStream(arch_lease.buf);
        const aw = arch_fbs.writer();
        const arch_xml = stanza: {
            aw.writeAll("<message from='") catch break :stanza null;
            xml.escapeWrite(aw, from_str) catch break :stanza null;
            aw.writeAll("' type='groupchat'") catch break :stanza null;
            if (ev.stanza_id.len > 0) {
                aw.writeAll(" id='") catch break :stanza null;
                xml.escapeWrite(aw, ev.stanza_id) catch break :stanza null;
                aw.writeByte('\'') catch break :stanza null;
            }
            aw.writeByte('>') catch break :stanza null;
            aw.writeAll(ev.inner_xml) catch break :stanza null;
            aw.writeAll("</message>") catch break :stanza null;
            break :stanza arch_fbs.getWritten();
        } orelse {
            noteJidOverflow("remote groupchat stanza in '{s}' exceeds {d} bytes; not archived", .{ ev.room_jid, arch_lease.buf.len });
            return;
        };
        server.archiveStore(ev.room_jid, from_str, stanza_id, timestamp, arch_xml);
    }
}

/// Process a remote disco#info request on the owning worker.
/// Builds the IQ result and sends it back to the requesting session via MPSC unicast.
pub fn processRemoteDiscoInfo(
    server: *Server,
    ev: actor_message.DiscoRequest,
    changes: *ChangeList,
) void {
    _ = changes;
    const reg = server.room_registry orelse return;
    const ds = server.delivery_system orelse return;

    var buf: [4096]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();

    // The reply embeds the requester's remote JID: when it does not fit the
    // reply cannot be addressed or delivered, which counts against both
    // counters (R5).
    const reply_xml = stanza: {
        w.writeAll("<iq type='result' from='") catch break :stanza null;
        xml.escapeWrite(w, ev.room_jid) catch break :stanza null;
        w.writeAll("' to='") catch break :stanza null;
        xml.escapeWrite(w, ev.reply_to_jid) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, ev.iq_id) catch break :stanza null;
        w.writeAll("'><query xmlns='http://jabber.org/protocol/disco#info'>") catch break :stanza null;

        if (reg.findByJid(ev.room_jid)) |room| {
            const name = room.config.getName();
            w.writeAll("<identity category='conference' type='text'") catch break :stanza null;
            if (name.len > 0) {
                w.writeAll(" name='") catch break :stanza null;
                xml.escapeWrite(w, name) catch break :stanza null;
                w.writeByte('\'') catch break :stanza null;
            }
            w.writeAll("/>") catch break :stanza null;
            w.writeAll("<feature var='http://jabber.org/protocol/muc'/>") catch break :stanza null;
            if (room.config.moderated) {
                w.writeAll("<feature var='muc_moderated'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_unmoderated'/>") catch break :stanza null;
            }
            if (room.config.anonymous) {
                w.writeAll("<feature var='muc_semianonymous'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_nonanonymous'/>") catch break :stanza null;
            }
            if (room.config.persistent) {
                w.writeAll("<feature var='muc_persistent'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_temporary'/>") catch break :stanza null;
            }
            if (room.config.members_only) {
                w.writeAll("<feature var='muc_membersonly'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_open'/>") catch break :stanza null;
            }
            if (room.config.password_protected) {
                w.writeAll("<feature var='muc_passwordprotected'/>") catch break :stanza null;
            } else {
                w.writeAll("<feature var='muc_unsecured'/>") catch break :stanza null;
            }
            w.writeAll("<feature var='urn:xmpp:mam:2'/>") catch break :stanza null;
        } else {
            w.writeAll("<identity category='conference' type='text'/>") catch break :stanza null;
            w.writeAll("<feature var='http://jabber.org/protocol/muc'/>") catch break :stanza null;
            w.writeAll("<feature var='urn:xmpp:mam:2'/>") catch break :stanza null;
        }

        w.writeAll("</query></iq>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflowCrossWorker("remote disco#info reply to '{s}' exceeds {d} bytes; dropped", .{ ev.reply_to_jid, buf.len });
        return;
    };
    ds.deliver(server.worker_id, ev.reply_to_worker, ev.reply_to_token, reply_xml) catch |err| {
        noteCrossWorkerDrop("remote disco#info reply to worker {d} session {d} failed: {s}", .{ ev.reply_to_worker, ev.reply_to_token.index, @errorName(err) });
    };
}

/// Process a remote disco#items request.
/// With the broadcast room directory model, disco#items is handled entirely
/// locally by handleMucDiscoItems (which reads both local rooms + directory).
/// This function should not be called in normal operation — it exists only
/// as a safety net for messages already in flight during deployment transitions.
pub fn processRemoteDiscoItems(
    server: *Server,
    ev: actor_message.DiscoRequest,
    changes: *ChangeList,
) void {
    _ = changes;
    _ = server;
    _ = ev;
    log.debug("processRemoteDiscoItems called (should not happen with directory model)", .{});
}

/// Handle shadow_join: add a local occupant to the shadow room on this worker.
/// Called when the owning worker notifies us that one of our sessions joined a
/// room — or, on T177 occupant moves, that a local occupant's delivery triple
/// changed (worker is ours; session slot and generation churn with each SM
/// resume even on same-worker moves).
pub fn handleShadowJoin(server: *Server, ev: actor_message.RoomEvent) void {
    const reg = server.room_registry orelse return;

    // Find or create shadow room
    var room = reg.findByJid(ev.room_jid);
    if (room == null) {
        room = reg.createRoom(ev.room_jid, .{ .persistent = false }) catch |err| {
            noteDrop("shadow room '{s}' could not be created: {s}", .{ ev.room_jid, @errorName(err) });
            return;
        };
    }
    const r = room.?;

    // Idempotent / refresh: if already present, update the delivery triple
    // (T177 move refresh) without touching identity fields.
    if (r.findByRealJid(ev.real_jid)) |idx| {
        const occ = &r.occupants[idx].?;
        occ.worker_id = ev.worker_id;
        occ.token = ev.session_token;
        return;
    }

    // Extract bare JID
    const slash_pos = std.mem.indexOfScalar(u8, ev.real_jid, '/') orelse ev.real_jid.len;
    const bare_jid = ev.real_jid[0..slash_pos];

    // Add occupant to shadow. The shadow copy is best-effort fan-out state,
    // so a failure is only logged (R5); the canonical room keeps working.
    _ = r.addOccupant(ev.nick, ev.real_jid, bare_jid, ev.session_token, ev.worker_id, .participant, .none) catch |err| {
        noteDrop("shadow occupant '{s}' in '{s}' not added: {s}", .{ ev.real_jid, ev.room_jid, @errorName(err) });
    };
}

/// Handle shadow_part: remove a local occupant from the shadow room on this worker.
pub fn handleShadowPart(server: *Server, ev: actor_message.RoomEvent) void {
    const reg = server.room_registry orelse return;

    const room = reg.findByJid(ev.room_jid) orelse return;
    _ = room.removeByRealJid(ev.real_jid);

    // Destroy shadow room if empty (no more local occupants)
    if (room.occupant_count == 0) {
        _ = reg.destroyRoom(ev.room_jid);
    }
}

/// T177 MUC occupant migration, owner side. An SM-resumed session moved to a
/// new worker: update the canonical occupant record's delivery triple in
/// place (identity — nick/role/affiliation — is untouched), then sync shadow
/// copies: drop the occupant on the old worker's shadow, mirror it onto the
/// new worker's shadow. This is a MOVE, not a join/part: there is no
/// presence fan-out to other occupants and no new-member handling.
///
/// Dispatched immediately (not via the room mailbox): the move only mutates
/// the delivery triple, so ordering against queued join/part/message traffic
/// is irrelevant — a part queued either side of the move still ends with the
/// occupant removed, and groupchat queued after the resumed client's next
/// stanza is guaranteed to arrive after the move (same B→owner MPSC FIFO).
pub fn handleOccupantMove(server: *Server, ev: actor_message.RoomOccupantMove) void {
    const reg = server.room_registry orelse return;

    const room = reg.findByJid(ev.room_jid) orelse {
        // Canonical room gone — sweep any stale shadow on the old worker.
        shadowCleanOldWorker(server, ev);
        return;
    };

    const old_worker = room.updateOccupantMove(
        ev.real_jid,
        ev.new_worker_id,
        ev.new_token,
    ) orelse {
        // Occupant ended concurrently with the resume (kick/ban, expiry) —
        // do not resurrect it; still sweep the old worker's stale shadow.
        shadowCleanOldWorker(server, ev);
        return;
    };

    log.info("occupant {s} in {s} moved: worker {d} -> {d} (session {d}, gen {d})", .{
        ev.real_jid, ev.room_jid, old_worker, ev.new_worker_id, ev.new_token.index, ev.new_token.gen,
    });

    // Cross-worker move: the old worker's shadow copy is stale — remove it.
    if (old_worker != ev.new_worker_id and old_worker != server.worker_id) {
        muc_actor.enqueueRoomActorMessage(server, old_worker, .{ .shadow_part = .{
            .room_jid = ev.room_jid,
            .real_jid = ev.real_jid,
            .nick = "",
            .worker_id = old_worker,
            .session_token = .none,
        } });
    }

    // Mirror the canonical nick + new delivery triple into the new worker's
    // shadow so multicast fan-out can reach the resumed session. This also
    // covers the same-worker case: a resume changes the session slot and
    // generation even when the worker does not move, and handleShadowJoin
    // refreshes an existing entry's triple.
    if (ev.new_worker_id != server.worker_id) {
        const idx = room.findByRealJid(ev.real_jid).?;
        const occ = room.occupants[idx].?;
        muc_actor.enqueueRoomActorMessage(server, ev.new_worker_id, .{ .shadow_join = .{
            .room_jid = room.getJid(),
            .real_jid = ev.real_jid,
            .nick = occ.getNick(),
            .worker_id = ev.new_worker_id,
            .session_token = ev.new_token,
        } });
    }
}

/// Remove the pre-move shadow entry on the old worker when the canonical
/// room/occupant no longer exists to update in place.
fn shadowCleanOldWorker(server: *Server, ev: actor_message.RoomOccupantMove) void {
    if (ev.old_worker_id == server.worker_id) return; // canonical lives here; nothing to sweep
    muc_actor.enqueueRoomActorMessage(server, ev.old_worker_id, .{ .shadow_part = .{
        .room_jid = ev.room_jid,
        .real_jid = ev.real_jid,
        .nick = "",
        .worker_id = ev.old_worker_id,
        .session_token = .none,
    } });
}

/// Send room history to a remote joiner via MPSC unicast.
// noinline: its 4 KiB history buffer must not inflate finishRemoteJoin's
// frame; the single call site gains nothing from inlining.
noinline fn sendRoomHistoryRemote(
    server: *Server,
    real_jid: []const u8,
    target_worker: u16,
    target: Token,
    room: *const Room,
) void {
    const archive = server.archive orelse return;
    const ds = server.delivery_system orelse return;
    const history_max = room.config.history_length;
    if (history_max == 0) return;

    const room_jid = room.getJid();
    const result = archive.query(room_jid, .{
        .max = @as(u32, history_max),
        .backward = true,
    }) catch |err| {
        noteDrop("history query for '{s}' failed: {s}; remote join continues without replay", .{ room_jid, @errorName(err) });
        return;
    };
    defer {
        for (result.messages) |msg| {
            server.allocator.free(msg.stanza_id);
            if (msg.stanza_xml.len > 0) server.allocator.free(@constCast(msg.stanza_xml));
        }
        server.allocator.free(result.messages);
    }

    if (result.messages.len == 0) return;

    var hist_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; history replay for '{s}' skipped", .{room_jid});
        return;
    };
    defer hist_lease.release();

    var i: usize = result.messages.len;
    while (i > 0) {
        i -= 1;
        const msg = result.messages[i];
        if (msg.stanza_xml.len == 0) continue;

        var delay_buf: [64]u8 = undefined;
        const delay_str = formatDelayStamp(&delay_buf, msg.timestamp) orelse {
            noteDrop("history message in '{s}' has an unformattable timestamp {d}; skipped", .{ room_jid, msg.timestamp });
            continue;
        };

        const stanza = msg.stanza_xml;
        const close_tag = "</message>";
        const close_pos = std.mem.lastIndexOf(u8, stanza, close_tag) orelse {
            noteDrop("history message in '{s}' has no </message> close tag; skipped", .{room_jid});
            continue;
        };
        const first_gt = std.mem.indexOfScalar(u8, stanza, '>') orelse {
            noteDrop("history message in '{s}' has no '>' tag end; skipped", .{room_jid});
            continue;
        };

        var fbs = std.io.fixedBufferStream(hist_lease.buf);
        const w = fbs.writer();

        const hist_xml = out: {
            w.writeAll(stanza[0..first_gt]) catch break :out null;
            w.writeAll(" to='") catch break :out null;
            xml.escapeWrite(w, real_jid) catch break :out null;
            w.writeByte('\'') catch break :out null;
            w.writeAll(stanza[first_gt..close_pos]) catch break :out null;
            w.writeAll("<delay xmlns='urn:xmpp:delay' from='") catch break :out null;
            xml.escapeWrite(w, room_jid) catch break :out null;
            w.writeAll("' stamp='") catch break :out null;
            w.writeAll(delay_str) catch break :out null;
            w.writeAll("'/>") catch break :out null;
            w.writeAll(close_tag) catch break :out null;
            break :out fbs.getWritten();
        } orelse {
            noteJidOverflowCrossWorker("history stanza for '{s}' exceeds {d} bytes; skipped", .{ real_jid, hist_lease.buf.len });
            continue;
        };

        ds.deliver(server.worker_id, target_worker, target, hist_xml) catch |err| {
            noteCrossWorkerDrop("history stanza to worker {d} session {d} failed: {s}", .{ target_worker, target.index, @errorName(err) });
            continue;
        };
    }
}

// ============================================================================
// Utility
// ============================================================================

/// JID helpers below return null when the parts do not fit the caller's
/// buffer; the skip is counted and logged here so no call site drops a JID
/// silently (S4).
fn buildRoomJid(buf: []u8, local: []const u8, host: []const u8) ?[]const u8 {
    var fbs = std.io.fixedBufferStream(buf);
    const w = fbs.writer();
    const ok = built: {
        for (local) |c| {
            w.writeByte(std.ascii.toLower(c)) catch break :built false;
        }
        w.writeByte('@') catch break :built false;
        w.writeAll(host) catch break :built false;
        break :built true;
    };
    if (!ok) {
        noteJidOverflow("room JID for '{s}@{s}' exceeds {d} bytes; dropped", .{ local, host, buf.len });
        return null;
    }
    return fbs.getWritten();
}

/// F6: the affiliation store key must use the configured spelling while the
/// bound/occupant identity stays as-typed. Prepare the member bare JID for
/// the store lookup only; remote-domain members pass through unchanged.
/// A member JID this late cannot practically fail preparation; on error the
/// raw form is used so the lookup degenerates to a miss, not a wrong key.
/// The input is the bound bare string, already the prepared bound identity,
/// so re-preparing is idempotent and cannot grow; 256 B is enough for any
/// JID that fit the bound buffer.
fn preparedMemberBare(server: *Server, bare_jid: []const u8, buf: *[256]u8) []const u8 {
    return xmpp.prepareLocalDomainJid(bare_jid, server.server_host, buf) catch bare_jid;
}

fn writeSessionJid(w: anytype, session: *const Session) !void {
    if (session.stream.bound_jid == null) return;
    try xml.escapeWrite(w, session.stream.boundFull());
}

fn writeOccupantRealJid(w: anytype, occ: *const Occupant) !void {
    try xml.escapeWrite(w, occ.getRealJid());
}

/// Look up a user's XEP-0084 avatar hash from PEP metadata node.
/// Returns the SHA-1 hash string (hex) or null if no avatar published.
fn getAvatarHash(server: *Server, bare_jid: []const u8) ?[]const u8 {
    const pep = server.pep_store orelse return null;
    const maybe_metadata = pep.getItem(
        server.allocator,
        bare_jid,
        "urn:xmpp:avatar:metadata",
        "current",
    ) catch return null;
    const metadata = maybe_metadata orelse return null;
    defer server.allocator.free(metadata);

    // Extract id='...' from <info id='HASH' .../>
    const id_attr = "id='";
    const id_start = std.mem.indexOf(u8, metadata, id_attr) orelse return null;
    const hash_start = id_start + id_attr.len;
    if (hash_start >= metadata.len) return null;
    const remaining = metadata[hash_start..];
    const hash_end = std.mem.indexOfScalar(u8, remaining, '\'') orelse return null;
    if (hash_end == 0 or hash_end > 64) return null;

    // Copy to a server-allocator-owned slice (caller-free'd per stanza)
    return server.allocator.dupe(u8, remaining[0..hash_end]) catch return null;
}

/// Write XEP-0153 vcard-temp:x:update element with avatar photo hash.
/// The hash comes from client-published metadata; anything that is not a
/// hex digest is refused so it cannot carry markup into presence (S1).
fn writeVcardUpdate(w: anytype, avatar_hash: ?[]const u8) !void {
    const hash = avatar_hash orelse return;
    if (hash.len == 0 or hash.len > 64) return;
    for (hash) |c| {
        const is_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
        if (!is_hex) return;
    }
    try w.writeAll("<x xmlns='vcard-temp:x:update'><photo>");
    try w.writeAll(hash);
    try w.writeAll("</photo></x>");
}

// ============================================================================
// Room directory + admin routing (Step 3 completion)
// ============================================================================

/// Handle a room directory update broadcast from another worker.
/// Updates the local room directory projection for disco#items.
pub fn handleRoomDirectoryUpdate(server: *Server, ev: actor_message.RoomDirectoryUpdate) void {
    const reg = server.room_registry orelse return;
    if (ev.active) {
        // Room created on another worker — add to local directory
        reg.updateDirectory(ev.room_jid, ev.room_name, true);
    } else {
        // Room destroyed on another worker — remove from local directory
        reg.updateDirectory(ev.room_jid, ev.room_name, false);
    }
}

/// S16: a room-mailbox overflow drop must not be silent. Sends an explicit
/// resource-constraint error to the originator of the dropped actor message,
/// cross-worker when the sender lives on another worker. Best-effort: if the
/// sender's session no longer exists the drop is already logged and counted
/// by the caller.
pub fn bounceRoomMailboxFull(server: *Server, msg: actor_message.Message, room_jid: []const u8, changes: *ChangeList) void {
    switch (msg) {
        .room_message => |ev| {
            // ev.from_jid is the sender's real full JID. Bounce straight to
            // it: resolving through the occupant list could match a nick
            // equal to the sender's resource and would both bounce the
            // wrong user and leak the real JID (S16).
            const jid = xmpp.Jid.parse(ev.from_jid) catch return;
            const sm = server.session_map orelse return;
            const entry = sm.findByFullJid(jid.local, jid.domain, jid.resource) orelse return;
            var buf: [router.JID_STANZA_MAX]u8 = undefined;
            var fbs = std.io.fixedBufferStream(&buf);
            const w = fbs.writer();
            const bounce_xml = stanza: {
                w.writeAll("<message from='") catch break :stanza null;
                xml.escapeWrite(w, room_jid) catch break :stanza null;
                w.writeAll("' to='") catch break :stanza null;
                xml.escapeWrite(w, ev.from_jid) catch break :stanza null;
                w.writeAll("' type='error'") catch break :stanza null;
                if (ev.stanza_id.len > 0) {
                    w.writeAll(" id='") catch break :stanza null;
                    xml.escapeWrite(w, ev.stanza_id) catch break :stanza null;
                    w.writeByte('\'') catch break :stanza null;
                }
                w.writeAll("><error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></message>") catch break :stanza null;
                break :stanza fbs.getWritten();
            } orelse {
                noteJidOverflow("mailbox-full bounce for '{s}' exceeds {d} bytes; not sent", .{ ev.from_jid, router.JID_STANZA_MAX });
                return;
            };
            deliverToTriple(server, bounce_xml, entry.worker_id, entry.token, changes);
        },
        .room_join, .room_part => |ev| {
            var buf: [router.JID_STANZA_MAX]u8 = undefined;
            var fbs = std.io.fixedBufferStream(&buf);
            const w = fbs.writer();
            const bounce_xml = stanza: {
                w.writeAll("<presence from='") catch break :stanza null;
                xml.escapeWrite(w, room_jid) catch break :stanza null;
                w.writeAll("' to='") catch break :stanza null;
                xml.escapeWrite(w, ev.real_jid) catch break :stanza null;
                w.writeAll("' type='error'><error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></presence>") catch break :stanza null;
                break :stanza fbs.getWritten();
            } orelse {
                noteJidOverflow("mailbox-full bounce for '{s}' exceeds {d} bytes; not sent", .{ ev.real_jid, router.JID_STANZA_MAX });
                return;
            };
            deliverToTriple(server, bounce_xml, ev.worker_id, ev.session_token, changes);
        },
        .room_disco_info, .room_disco_items => |ev| {
            sendIqWaitError(server, room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, changes);
        },
        .room_admin => |ev| {
            sendIqWaitError(server, room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, changes);
        },
        .room_mam_query => |ev| {
            sendIqWaitError(server, room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, changes);
        },
        else => {},
    }
}

fn sendIqWaitError(server: *Server, room_jid: []const u8, iq_id: []const u8, worker: u16, target: Token, changes: *ChangeList) void {
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();
    const err_xml = stanza: {
        w.writeAll("<iq type='error' from='") catch break :stanza null;
        xml.escapeWrite(w, room_jid) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, iq_id) catch break :stanza null;
        w.writeAll("'><error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("IQ wait-error from '{s}' exceeds {d} bytes; not sent", .{ room_jid, router.JID_STANZA_MAX });
        return;
    };
    deliverToTriple(server, err_xml, worker, target, changes);
}

/// Deliver a small stanza to a (worker, Token) pair, locally when the
/// session lives on this worker or via the MPSC otherwise.
fn deliverToTriple(server: *Server, stanza: []const u8, worker: u16, target: Token, changes: *ChangeList) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    if (worker == server.worker_id) {
        // The token may be stale: a reused session slot must never get a
        // stanza meant for its previous holder.
        const session = server.sessionForEventToken(target) orelse return;
        if (session.stanza(stanza) == .failed_closed) {
            c2s_session.noteSendDrop(session, stanza, "local MUC delivery");
            return;
        }
    } else {
        const ds = server.delivery_system orelse return;
        ds.deliver(server.worker_id, worker, target, stanza) catch |err| {
            noteCrossWorkerDrop("MUC delivery to worker {d} session {d} failed: {s}", .{ worker, target.index, @errorName(err) });
        };
    }
}

/// Process a remote admin action (kick/ban/voice) on the owning worker.
pub fn processRemoteAdminAction(
    server: *Server,
    ev: actor_message.AdminAction,
    changes: *ChangeList,
) void {
    const reg = server.room_registry orelse return;
    const muc_host = server.muc_host orelse return;
    const room = reg.findByJid(ev.room_jid) orelse {
        // Room doesn't exist — send error back
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "item-not-found");
        return;
    };

    // Verify requester is in the room
    const requester_idx = room.findByRealJid(ev.actor_jid) orelse {
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "not-allowed");
        return;
    };
    const requester = room.occupants[requester_idx].?;

    // Moderator for kick, admin/owner for ban
    if (requester.role != .moderator and requester.affiliation != .admin and requester.affiliation != .owner) {
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "forbidden");
        return;
    }

    // No affiliation change is implemented: refuse the whole item, role
    // included, rather than apply half of it (XEP-0045 9.1).
    if (ev.affiliation.len > 0) {
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "feature-not-implemented");
        return;
    }

    // Find target by nick
    const target_idx = room.findByNick(ev.target_nick) orelse {
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "item-not-found");
        return;
    };

    if (std.mem.eql(u8, ev.new_role, "none")) {
        // Kick
        if (target_idx == requester_idx) {
            sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "not-allowed");
            return;
        }
        const removed = room.removeOccupant(target_idx) orelse return;
        broadcastOccupantLeave(server, room, &removed, muc_host, "307", changes);
        // T114: Send shadow_part to the kicked occupant's worker so it removes the
        // stale shadow entry. Without this, the shadow room retains a ghost occupant.
        if (removed.worker_id != server.worker_id) {
            muc_actor.enqueueRoomActorMessage(server, removed.worker_id, .{ .shadow_part = .{
                .room_jid = ev.room_jid,
                .real_jid = removed.getRealJid(),
                .nick = removed.getNick(),
                .worker_id = removed.worker_id,
                .session_token = removed.token,
            } });
        }
        // Do NOT destroy the room here: ev.room_jid/ev.iq_id borrow this
        // room's mailbox payload and are read again below (S6). Destruction
        // is deferred to cleanupEmptyRooms.
    } else if (std.mem.eql(u8, ev.new_role, "visitor")) {
        if (room.occupants[target_idx]) |*occ| {
            occ.role = .visitor;
        }
    } else if (std.mem.eql(u8, ev.new_role, "participant")) {
        if (room.occupants[target_idx]) |*occ| {
            occ.role = .participant;
        }
    } else {
        // Any other role, and every affiliation change (a ban included), is
        // not implemented: answer the request instead of reporting a result
        // for a change that did not happen.
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "feature-not-implemented");
        return;
    }

    // Send IQ result back to requester
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();
    const result_xml = stanza: {
        w.writeAll("<iq type='result' from='") catch break :stanza null;
        xml.escapeWrite(w, ev.room_jid) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, ev.iq_id) catch break :stanza null;
        w.writeAll("'/>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflowCrossWorker("admin result for '{s}' exceeds {d} bytes; not sent", .{ ev.room_jid, router.JID_STANZA_MAX });
        return;
    };

    const ds = server.delivery_system orelse return;
    ds.deliver(server.worker_id, ev.reply_to_worker, ev.reply_to_token, result_xml) catch |err| {
        noteCrossWorkerDrop("admin result to worker {d} session {d} failed: {s}", .{ ev.reply_to_worker, ev.reply_to_token.index, @errorName(err) });
    };
}

/// Process a remote MUC MAM query on the owning worker (T112).
/// Queries the local archive (authoritative for this room) and sends each
/// result message + final fin IQ back to the querying session via MPSC unicast.
pub fn processRemoteMamQuery(
    server: *Server,
    ev: actor_message.MamQuery,
    changes: *ChangeList,
) void {
    _ = changes;
    const reg = server.room_registry orelse return;
    if (reg.findByJid(ev.room_jid) == null) {
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "item-not-found");
        return;
    }

    const ds = server.delivery_system orelse return;
    const archive = server.archive orelse {
        // No archive configured — same answer the local path gives
        // (routing must be invisible to the client).
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "item-not-found");
        return;
    };

    // Parse timestamps from ISO text
    const mam_handler = @import("mam_handler");
    const parseTs = @import("../iq/dispatch.zig").parseTimestamp;
    const start_ts = if (ev.start.len > 0) parseTs(ev.start) else null;
    const end_ts = if (ev.end_field.len > 0) parseTs(ev.end_field) else null;

    // RSM params travel with the query (T112); same defaults and clamp as the
    // local path.
    const max: u32 = mam_handler.parseMax(ev.max);

    const query = mam_handler.MamQuery{
        .iq_id = ev.iq_id,
        .owner = ev.room_jid,
        .query_id = ev.query_id,
        .with = if (ev.with.len > 0) ev.with else null,
        .start = start_ts,
        .end = end_ts,
        .after_id = if (ev.after_id.len > 0) ev.after_id else null,
        .before_id = if (ev.before_id.len > 0) ev.before_id else null,
        .max = max,
    };

    const ArchBackend = @import("archive_backend").Backend;
    var response = mam_handler.handleMamQuery(ArchBackend, archive, query, server.allocator) catch {
        sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "internal-server-error");
        return;
    };
    defer response.deinit();

    // Send each result message via MPSC unicast
    for (response.messages) |msg| {
        ds.deliver(server.worker_id, ev.reply_to_worker, ev.reply_to_token, msg.xml) catch |err| {
            noteCrossWorkerDrop("MAM result to worker {d} session {d} failed: {s}", .{ ev.reply_to_worker, ev.reply_to_token.index, @errorName(err) });
            continue;
        };
    }

    // Send the fin IQ
    ds.deliver(server.worker_id, ev.reply_to_worker, ev.reply_to_token, response.fin_iq) catch |err| {
        noteCrossWorkerDrop("MAM fin to worker {d} session {d} failed: {s}", .{ ev.reply_to_worker, ev.reply_to_token.index, @errorName(err) });
    };
}

/// Broadcast a room directory update to all other workers.
/// Called when a canonical (non-shadow) public room is created or destroyed.
fn broadcastDirectoryUpdate(server: *Server, room_jid: []const u8, room_name: []const u8, active: bool) void {
    const ds = server.delivery_system orelse return;
    const wc = muc_actor.getWorkerCount(server);
    if (wc <= 1) return;

    var enc_lease = server.leaseByteScratch() orelse {
        noteDrop("byte-scratch exhausted; directory update for '{s}' not broadcast", .{room_jid});
        return;
    };
    defer enc_lease.release();
    const msg = actor_message.Message{ .room_directory_update = .{
        .room_jid = room_jid,
        .room_name = room_name,
        .active = active,
    } };
    const len = actor_message.encode(enc_lease.buf, msg) orelse {
        noteJidOverflow("directory update for '{s}' exceeds {d} bytes; not broadcast", .{ room_jid, enc_lease.buf.len });
        return;
    };

    var w: u16 = 0;
    while (w < wc) : (w += 1) {
        if (w == server.worker_id) continue;
        ds.deliverActor(server.worker_id, w, delivery_queue.ROOM_ACTOR_TARGET, enc_lease.buf[0..len], 0, 0, .room_actor) catch |err| {
            noteCrossWorkerDrop("directory update for '{s}' to worker {d} failed: {s}", .{ room_jid, w, @errorName(err) });
        };
    }
}

/// Class fallback for an actor message that never reached its target
/// ring (retry list exhausted): requests carrying a reply target get an
/// IQ error; the rest are already counted at the retry layer.
pub fn noteActorRetryExhausted(server: *Server, e: *const delivery_queue.ActorRetry) void {
    const msg = actor_message.decode(e.blob.bytes()) orelse return;
    switch (msg) {
        .room_disco_info, .room_disco_items => |ev| sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "internal-server-error"),
        .room_admin => |ev| sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "internal-server-error"),
        .room_mam_query => |ev| sendIqErrorToRemote(server, ev.room_jid, ev.iq_id, ev.reply_to_worker, ev.reply_to_token, "internal-server-error"),
        else => {},
    }
}

/// Send an IQ error back to a remote worker via MPSC unicast.
/// target_generation is the ABA generation captured on the originating worker
/// (T173) — the drain side drops deliveries whose generation doesn't match.
fn sendIqErrorToRemote(server: *Server, room_jid: []const u8, iq_id: []const u8, target_worker: u16, target: Token, error_type: []const u8) void {
    const ds = server.delivery_system orelse return;
    var buf: [router.JID_STANZA_MAX]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();
    const err_xml = stanza: {
        w.writeAll("<iq type='error' from='") catch break :stanza null;
        xml.escapeWrite(w, room_jid) catch break :stanza null;
        w.writeAll("' id='") catch break :stanza null;
        xml.escapeWrite(w, iq_id) catch break :stanza null;
        w.writeAll("'><error type='cancel'><") catch break :stanza null;
        w.writeAll(error_type) catch break :stanza null;
        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflowCrossWorker("IQ error '{s}' for '{s}' exceeds {d} bytes; not sent", .{ error_type, room_jid, router.JID_STANZA_MAX });
        return;
    };
    ds.deliver(server.worker_id, target_worker, target, err_xml) catch |err| {
        noteCrossWorkerDrop("IQ error '{s}' to worker {d} session {d} failed: {s}", .{ error_type, target_worker, target.index, @errorName(err) });
    };
}

/// Scratch for pendingOutboxCopy peeks in tests.
var outbox_peek_buf: [connection_mod.WRITE_BUF_SIZE]u8 = undefined;

/// Session-kind token for event fields and occupant records in tests.
fn st(index: u32, gen: u24) Token {
    return .{ .index = index, .gen = gen, .kind = token_kinds.session };
}

test "S6: self-kick is rejected and the room survives actor processing" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";

    const room = try reg.createRoom("room@conference.localhost", .{ .persistent = false });
    _ = try room.addOccupant("solo", "solo@localhost/x", "solo@localhost", st(0, 1), 0, .moderator, .owner);

    var scratch: [16]std.posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // The only occupant kicks themselves: rejected, nothing removed.
    processRemoteAdminAction(&server, .{
        .room_jid = "room@conference.localhost",
        .actor_jid = "solo@localhost/x",
        .target_nick = "solo",
        .new_role = "none",
        .iq_id = "kick1",
        .reply_to_worker = 0,
        .reply_to_token = st(0, 1),
    }, &changes);
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);
    try std.testing.expect(reg.findByJid("room@conference.localhost") != null);

    // A kick of another occupant must not destroy the room mid-processing
    // either: cleanupEmptyRooms is the only destroy site.
    _ = try room.addOccupant("vic", "vic@localhost/y", "vic@localhost", st(1, 1), 0, .participant, .none);
    processRemoteAdminAction(&server, .{
        .room_jid = "room@conference.localhost",
        .actor_jid = "solo@localhost/x",
        .target_nick = "vic",
        .new_role = "none",
        .iq_id = "kick2",
        .reply_to_worker = 0,
        .reply_to_token = st(0, 1),
    }, &changes);
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);
    try std.testing.expect(reg.findByJid("room@conference.localhost") != null);

    // Once the last occupant is gone, the deferred cleanup pass destroys it.
    _ = room.removeByRealJid("solo@localhost/x");
    cleanupEmptyRooms(&server);
    try std.testing.expect(reg.findByJid("room@conference.localhost") == null);
}

test "S1: room secret with XML specials is accepted on join" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";

    // The secret is stored decoded, the way parseFormValue stores a submitted
    // room config form.
    var config = RoomConfig{ .persistent = false };
    try config.setPassword("A&B");
    const room = try reg.createRoom("secret@conference.localhost", config);

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const alice = try allocator.create(Session);
    alice.init(fds[0], 0, server.server_host, false, allocator);
    alice.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "desk" });
    server.sessions[0] = alice; // owned by server.deinit from here on

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // stanza_buf holds the escaped form of what the client sent, which is what
    // the join check reads.
    const join = "<x xmlns='http://jabber.org/protocol/muc'>" ++
        "<password>A&amp;B</password></x>";
    @memcpy(alice.stanza_buf[0..join.len], join);
    alice.stanza_buf_len = join.len;

    handleMucPresence(&server, alice, "secret", "alice", "", &changes);
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);
    try std.testing.expect(room.findByRealJid("alice@localhost/desk") != null);
}

test "S1: a wrong room secret of the same decoded length is still refused" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";

    var config = RoomConfig{ .persistent = false };
    try config.setPassword("A&B");
    const room = try reg.createRoom("secret@conference.localhost", config);

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const bob = try allocator.create(Session);
    bob.init(fds[0], 1, server.server_host, false, allocator);
    bob.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[1] = bob;

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // "X&Y" decodes to the same 3 bytes as the secret but is not it, so the
    // comparison has to look at content and not just length.
    const join = "<x xmlns='http://jabber.org/protocol/muc'>" ++
        "<password>X&amp;Y</password></x>";
    @memcpy(bob.stanza_buf[0..join.len], join);
    bob.stanza_buf_len = join.len;

    handleMucPresence(&server, bob, "secret", "bob", "", &changes);
    try std.testing.expectEqual(@as(usize, 0), room.occupant_count);
    const out = bob.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "not-authorized") != null);
}

test "S1: vcard update photo requires a hex hash" {
    var buf: [256]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writeVcardUpdate(fbs.writer(), "0123456789abcdef0123456789abcdef01234567");
    try std.testing.expect(std.mem.indexOf(u8, fbs.getWritten(), "<photo>0123456789abcdef") != null);

    fbs.reset();
    try writeVcardUpdate(fbs.writer(), "x'</photo><message from='admin@localhost'/>");
    try std.testing.expectEqual(@as(usize, 0), fbs.getWritten().len);
}

test "S1: room config form values are stored decoded, escaped once on output" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";

    const room = try reg.createRoom("room@conference.localhost", .{ .persistent = false });

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(path);
    var db = try server_mod.OpBackendType.open(path, .{});
    defer db.close();
    var store = room_store.RoomStore(server_mod.OpBackendType).init(&db, allocator);
    server.room_store = &store;
    try store.setAffiliation("room@conference.localhost", "owner@localhost", .owner);

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 0, server.server_host, false, allocator);
    session.stream.setBoundJid(.{ .local = "owner", .domain = "localhost", .resource = "desk" });
    server.sessions[0] = session; // owned by server.deinit from here on
    _ = try room.addOccupant("owner", "owner@localhost/desk", "owner@localhost", st(0, 1), 0, .moderator, .owner);

    // stanza_buf holds the re-serialized (escaped) form submission.
    const form = "<query xmlns='http://jabber.org/protocol/muc#owner'>" ++
        "<x xmlns='jabber:x:data' type='submit'>" ++
        "<field var='muc#roomconfig_roomname'><value>A&amp;B &lt;C&gt;</value></field>" ++
        "</x></query>";
    @memcpy(session.stanza_buf[0..form.len], form);
    session.stanza_buf_len = form.len;

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);
    handleMucOwnerSet(&server, session, "room", "cfg1", &changes);

    // Stored decoded; with the raw-slice parse this is the escaped form.
    try std.testing.expectEqualStrings("A&B <C>", room.config.getName());

    // The config form response escapes exactly once: no &amp;amp; growth.
    handleMucOwnerGet(&server, session, "room", "cfg2", &changes);
    const out = session.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "A&amp;B &lt;C&gt;") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "&amp;amp;") == null);
}

test "G1: applyConfigForm rejects an overflowing or over-wide secret" {
    var config = RoomConfig{};
    const overflow_form = "<field var='muc#roomconfig_roomsecret'><value>" ++ ("x" ** 600) ++ "</value></field>";
    try std.testing.expectError(error.FormValueInvalid, applyConfigForm(&config, overflow_form));
    const wide_form = "<field var='muc#roomconfig_roomsecret'><value>" ++ ("x" ** 65) ++ "</value></field>";
    try std.testing.expectError(error.PasswordTooLong, applyConfigForm(&config, wide_form));
    // A valid secret is applied and stored decoded.
    const ok_form = "<field var='muc#roomconfig_roomsecret'><value>s&amp;cr</value></field>";
    try applyConfigForm(&config, ok_form);
    try std.testing.expectEqualStrings("s&cr", config.getPassword());
}

test "G1: an invalid boolean literal rejects the whole config form" {
    var config = RoomConfig{};
    config.persistent = false;
    // A typo must not read as "field absent", which would silently keep the
    // previous value and report the form as accepted.
    const bad = "<field var='muc#roomconfig_persistentroom'><value>yes</value></field>";
    try std.testing.expectError(error.FormValueInvalid, applyConfigForm(&config, bad));
    try std.testing.expect(!config.persistent);

    // Absent still means "leave alone".
    try applyConfigForm(&config, "<field var='muc#roomconfig_roomname'><value>r</value></field>");
    try std.testing.expect(!config.persistent);

    const good = "<field var='muc#roomconfig_persistentroom'><value>1</value></field>";
    try applyConfigForm(&config, good);
    try std.testing.expect(config.persistent);
}

test "G1: an overflowing room secret rejects the whole config form" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";

    const room = try reg.createRoom("room@conference.localhost", .{ .persistent = false });

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 0, server.server_host, false, allocator);
    session.stream.setBoundJid(.{ .local = "owner", .domain = "localhost", .resource = "desk" });
    server.sessions[0] = session;
    _ = try room.addOccupant("owner", "owner@localhost/desk", "owner@localhost", st(0, 1), 0, .moderator, .owner);

    // passwordprotectedroom=1 with a secret too wide for the form buffer:
    // the whole form must be rejected, not applied with an empty secret.
    const form = "<query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>" ++
        "<field var='muc#roomconfig_passwordprotectedroom'><value>1</value></field>" ++
        "<field var='muc#roomconfig_roomsecret'><value>" ++ ("x" ** 600) ++ "</value></field>" ++
        "</x></query>";
    @memcpy(session.stanza_buf[0..form.len], form);
    session.stanza_buf_len = form.len;

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);
    handleMucOwnerSet(&server, session, "room", "cfg1", &changes);

    const out = session.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "not-acceptable") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "type='modify'") != null);
    // The rejected form is not applied: no protected room with an empty secret.
    try std.testing.expect(!room.config.password_protected);
    try std.testing.expectEqual(@as(u8, 0), room.config.password_len);
}

test "G1: a protected room with no stored secret refuses the join" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";

    // Protected but with no stored secret: this state must not be joinable.
    const room = try reg.createRoom("room@conference.localhost", .{ .persistent = false, .password_protected = true });

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const bob = try allocator.create(Session);
    bob.init(fds[0], 0, server.server_host, false, allocator);
    bob.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[0] = bob;

    // A MUC join with no password element.
    const join = "<x xmlns='http://jabber.org/protocol/muc'/>";
    @memcpy(bob.stanza_buf[0..join.len], join);
    bob.stanza_buf_len = join.len;

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);
    handleMucPresence(&server, bob, "room", "bob", "", &changes);

    try std.testing.expectEqual(@as(usize, 0), room.occupant_count);
    const out = bob.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "not-authorized") != null);
}

test "S16: mailbox-full bounce targets the sender and fails closed on overflow" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    const sm_mod = @import("session_map");

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var sm = try sm_mod.SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    try server.configureSessionMap(&sm);
    server.worker_id = 0;

    // bob sent the message from his real full JID; carol is another
    // occupant whose room nick equals bob's resource.
    var bob_fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &bob_fds));
    defer posix.close(bob_fds[1]);
    const bob = try allocator.create(Session);
    bob.init(bob_fds[0], 0, server.server_host, false, allocator);
    server.sessions[0] = bob;
    _ = try sm.bind(0, server.sessionToken(0), "bob", "localhost", "phone");

    var carol_fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &carol_fds));
    defer posix.close(carol_fds[1]);
    const carol = try allocator.create(Session);
    carol.init(carol_fds[0], 1, server.server_host, false, allocator);
    server.sessions[1] = carol;
    _ = try sm.bind(0, server.sessionToken(1), "carol", "localhost", "tablet");

    const msg = actor_message.Message{ .room_message = .{
        .room_jid = "room@conference.localhost",
        .from_jid = "bob@localhost/phone",
        .inner_xml = "<body>hi</body>",
        .stanza_id = "m42",
    } };

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    bounceRoomMailboxFull(&server, msg, "room@conference.localhost", &changes);

    // bob gets the error bounce, addressed from the room to his real JID.
    _ = try bob.conn.flushSend();
    var buf: [1024]u8 = undefined;
    const bn = posix.read(bob_fds[1], &buf) catch 0;
    const bounce = buf[0..bn];
    try std.testing.expect(std.mem.indexOf(u8, bounce, "from='room@conference.localhost'") != null);
    try std.testing.expect(std.mem.indexOf(u8, bounce, "to='bob@localhost/phone'") != null);
    try std.testing.expect(std.mem.indexOf(u8, bounce, "id='m42'") != null);
    try std.testing.expect(std.mem.indexOf(u8, bounce, "resource-constraint") != null);

    // carol gets nothing and learns nothing about bob's real JID.
    _ = carol.conn.flushSend() catch {};
    var cbuf: [1024]u8 = undefined;
    const cn = posix.read(carol_fds[1], &cbuf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), cn);

    try std.testing.expect(bob.conn.ensureWriteBuf());
    bob.conn.outbox.used = connection_mod.WRITE_BUF_SIZE;
    bob.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;
    bounceRoomMailboxFull(&server, msg, "room@conference.localhost", &changes);
    try std.testing.expect(bob.sm_overflow);
}

test "S16: a full room mailbox follows the policy: sender error and counter" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    const reg_mod = @import("room_registry");
    const mb_mod = @import("room_mailbox");
    const sm_mod = @import("session_map");

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var sm = try sm_mod.SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    try server.configureSessionMap(&sm);
    // Registry tears down first: its mailbox items release blobs into the
    // delivery system's budgets.
    var delivery_sys = try delivery_queue.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();
    server.delivery_system = &delivery_sys;
    var registry = reg_mod.RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    server.worker_id = 0;

    var bob_fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &bob_fds));
    defer posix.close(bob_fds[1]);
    const bob = try allocator.create(Session);
    bob.init(bob_fds[0], 0, server.server_host, false, allocator);
    server.sessions[0] = bob;
    _ = try sm.bind(0, server.sessionToken(0), "bob", "localhost", "phone");

    const msg = actor_message.Message{ .room_message = .{
        .room_jid = "room@conference.localhost",
        .from_jid = "bob@localhost/phone",
        .inner_xml = "<body>hi</body>",
        .stanza_id = "m42",
    } };
    var enc_buf: [actor_message.MAX_ENCODED_SIZE]u8 = undefined;
    const enc_len = actor_message.encode(&enc_buf, msg) orelse unreachable;
    const blob = try delivery_sys.produceBlob(0, enc_buf[0..enc_len]);
    defer blob.release();

    // Fill the mailbox to its item cap; the next push must take the
    // S16 policy rather than growing memory.
    const room = try registry.createRoom("room@conference.localhost", .{});
    var i: u16 = 0;
    while (i < mb_mod.MAX_ITEMS) : (i += 1) {
        try room.mailbox.enqueue(&registry.item_pool, blob);
        registry.markPending(room);
    }

    const drops_before = mb_mod.mailbox_drops.load(.monotonic);
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    muc_actor.handleRoomActorMessage(&server, blob, &changes);

    try std.testing.expectEqual(drops_before + 1, mb_mod.mailbox_drops.load(.monotonic));
    _ = try bob.conn.flushSend();
    var buf: [1024]u8 = undefined;
    const bn = posix.read(bob_fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..bn], "resource-constraint") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..bn], "id='m42'") != null);
}

test "T256: remote-join twin collapses onto the existing occupant" {
    const allocator = std.testing.allocator;
    const reg_mod = @import("room_registry");
    const dq_mod = @import("delivery_queue");

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var registry = reg_mod.RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    server.muc_host = "conference.localhost";
    var delivery_sys = try dq_mod.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();
    server.delivery_system = &delivery_sys;
    server.worker_id = 0;

    var change_buf: [16]std.posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // alice's first resource joins from worker 1.
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "alice@localhost/phone",
        .nick = "ally",
        .worker_id = 1,
        .session_token = st(7, 1),
    }, &changes);

    const room = registry.findByJid("room@conference.localhost").?;
    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);

    // Her second resource joins with the same nick: takeover, no twin.
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "alice@localhost/laptop",
        .nick = "ally",
        .worker_id = 1,
        .session_token = st(9, 2),
    }, &changes);

    try std.testing.expectEqual(@as(usize, 1), room.occupant_count);
    const idx = room.findByNick("ally").?;
    const occ = room.occupants[idx].?;
    try std.testing.expectEqualStrings("alice@localhost/laptop", occ.getRealJid());
    try std.testing.expectEqual(@as(u32, 9), occ.token.index);
    try std.testing.expectEqual(idx, room.findByRealJid("alice@localhost/laptop").?);
    // The old resource is gone from the index.
    try std.testing.expect(room.findByRealJid("alice@localhost/phone") == null);

    // Removing the collapsed occupant leaves no stale nick mapping.
    _ = room.removeOccupant(idx);
    try std.testing.expect(room.findByNick("ally") == null);
}

/// Collects cross-worker deliveries so a test can inspect stanza bytes.
/// Payloads point into reusable queue slots, so they are copied.
const StanzaCollector = struct {
    allocator: std.mem.Allocator,
    stanzas: std.ArrayList([]const u8) = .empty,

    fn deinit(self: *StanzaCollector) void {
        for (self.stanzas.items) |s| self.allocator.free(s);
        self.stanzas.deinit(self.allocator);
    }

    fn onDelivery(ctx: *StanzaCollector, target: Token, payload: []const u8) void {
        _ = target;
        const copy = ctx.allocator.dupe(u8, payload) catch @panic("oom");
        ctx.stanzas.append(ctx.allocator, copy) catch @panic("oom");
    }
};

test "S1: takeover notice escapes the replaced resource's nick and JID" {
    const allocator = std.testing.allocator;
    const reg_mod = @import("room_registry");
    const dq_mod = @import("delivery_queue");

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var registry = reg_mod.RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    server.muc_host = "conference.localhost";
    var delivery_sys = try dq_mod.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();
    server.delivery_system = &delivery_sys;
    server.worker_id = 0;

    var change_buf: [16]std.posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // The nick carries a quote, so an unescaped write would close the from
    // attribute and let the attacker inject attributes or elements.
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "eve@localhost/phone",
        .nick = "e'><evil a='",
        .worker_id = 1,
        .session_token = st(7, 1),
    }, &changes);

    var collector = StanzaCollector{ .allocator = allocator };
    defer collector.deinit();

    // Second resource on the same bare JID takes the nick over; the replaced
    // resource on worker 1 is told it left.
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "eve@localhost/laptop",
        .nick = "e'><evil a='",
        .worker_id = 1,
        .session_token = st(9, 2),
    }, &changes);

    _ = delivery_sys.getQueue(1).drain(&collector, StanzaCollector.onDelivery);

    var notice: ?[]const u8 = null;
    for (collector.stanzas.items) |payload| {
        if (std.mem.indexOf(u8, payload, "type='unavailable'") != null) notice = payload;
    }
    const stanza = notice orelse return error.TestUnexpectedResult;

    // The quote is escaped, so the from attribute stays a single attribute.
    try std.testing.expect(std.mem.indexOf(u8, stanza, "&apos;") != null);
    try std.testing.expect(std.mem.indexOf(u8, stanza, "'><evil") == null);
    try std.testing.expect(std.mem.indexOf(u8, stanza, "<evil") == null);
}

test "S1: remote presence error escapes the room and target JIDs" {
    const allocator = std.testing.allocator;
    const dq_mod = @import("delivery_queue");

    var delivery_sys = try dq_mod.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();

    sendRemotePresenceError(0, &delivery_sys, .{
        .room_jid = "r'@conference.localhost",
        .real_jid = "eve@localhost/x'y",
        .nick = "eve",
        .worker_id = 1,
        .session_token = st(5, 1),
    }, "resource-constraint");

    var collector = StanzaCollector{ .allocator = allocator };
    defer collector.deinit();
    _ = delivery_sys.getQueue(1).drain(&collector, StanzaCollector.onDelivery);

    try std.testing.expectEqual(@as(usize, 1), collector.stanzas.items.len);
    const stanza = collector.stanzas.items[0];

    try std.testing.expect(std.mem.indexOf(u8, stanza, "&apos;") != null);
    // Neither raw quote reaches the wire, so both attributes stay closed.
    try std.testing.expect(std.mem.indexOf(u8, stanza, "from='r'@") == null);
    try std.testing.expect(std.mem.indexOf(u8, stanza, "to='eve@localhost/x'y'") == null);
    try std.testing.expect(std.mem.indexOf(u8, stanza, "resource-constraint") != null);
}

test "T413: replaced-resource delivery drops are counted" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var registry = RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    server.muc_host = "conference.localhost";
    var delivery_sys = try delivery_queue.DeliverySystem.init(allocator, 3);
    defer delivery_sys.deinit();
    server.delivery_system = &delivery_sys;
    server.worker_id = 0;

    var change_buf: [16]std.posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "eve@localhost/phone",
        .nick = "eve",
        .worker_id = 1,
        .session_token = st(7, 1),
    }, &changes);

    var initial = StanzaCollector{ .allocator = allocator };
    defer initial.deinit();
    const queue = delivery_sys.getQueue(1);
    _ = queue.drain(&initial, StanzaCollector.onDelivery);
    var fill_budget = delivery_queue.BlobBudget{ .allocator = allocator, .limit = delivery_queue.BlobBudget.DEFAULT_LIMIT };
    for (0..delivery_queue.QUEUE_SLOTS) |_| {
        const fb = try fill_budget.produce("fill");
        try queue.enqueue(Token.init(1, 1, token_kinds.session), fb);
        fb.release();
    }

    // The takeover joins from worker 2 so only the replaced-resource notice
    // aimed at the full worker-1 queue is counted; the joiner's own replies
    // (self-presence, subject) are counted drops too and must not land here.
    const drops_before = delivery_queue.cross_worker_drops.load(.monotonic);
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "eve@localhost/laptop",
        .nick = "eve",
        .worker_id = 2,
        .session_token = st(9, 2),
    }, &changes);
    try std.testing.expectEqual(drops_before + 1, delivery_queue.cross_worker_drops.load(.monotonic));
}

test "T413: remote presence error delivery drops are counted" {
    const allocator = std.testing.allocator;
    var delivery_sys = try delivery_queue.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();
    const queue = delivery_sys.getQueue(1);
    var fill_budget = delivery_queue.BlobBudget{ .allocator = allocator, .limit = delivery_queue.BlobBudget.DEFAULT_LIMIT };
    for (0..delivery_queue.QUEUE_SLOTS) |_| {
        const fb = try fill_budget.produce("fill");
        try queue.enqueue(Token.init(1, 1, token_kinds.session), fb);
        fb.release();
    }

    const drops_before = delivery_queue.cross_worker_drops.load(.monotonic);
    sendRemotePresenceError(0, &delivery_sys, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "eve@localhost/phone",
        .nick = "eve",
        .worker_id = 1,
        .session_token = st(7, 1),
    }, "resource-constraint");
    try std.testing.expectEqual(drops_before + 1, delivery_queue.cross_worker_drops.load(.monotonic));
}

test "S16: local replaced-resource notice overflow fails the session" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var registry = RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;

    const room = try registry.createRoom("room@conference.localhost", .{});
    _ = try room.addOccupant("eve", "eve@localhost/phone", "eve@localhost", st(0, 1), 0, .moderator, .owner);
    const before = room.occupants[0].?;

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const target = try allocator.create(Session);
    target.init(fds[0], 0, server.server_host, false, allocator);
    target.stream.setBoundJid(.{ .local = "eve", .domain = "localhost", .resource = "phone" });
    server.sessions[0] = target;

    try std.testing.expect(target.conn.ensureWriteBuf());
    target.conn.outbox.used = connection_mod.WRITE_BUF_SIZE;
    target.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    notifyReplacedResource(&server, room, &before, &changes);

    try std.testing.expect(target.sm_overflow);
}

test "S16: a maximum-length escape-heavy replaced-resource notice is built in a leased bank and delivered whole" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var registry = RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;

    // Worst case for the notice: a 512-byte room JID, 64-byte nick and
    // 1024-byte real JID built from apostrophes. Every byte escapes
    // to a six-character entity, which is what sized the old stack buffer.
    const room = try registry.createRoom("'" ** 512, .{});
    const real_jid = "'" ** 511 ++ "@" ++ "'" ** 500 ++ "/" ++ "'" ** 11;
    _ = try room.addOccupant("'" ** 64, real_jid, "'" ** 512, st(0, 1), 0, .participant, .member);
    const before = room.occupants[0].?;

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const target = try allocator.create(Session);
    target.init(fds[0], 0, server.server_host, false, allocator);
    // The local check compares raw (unescaped) bytes, so the bound parts
    // must concatenate to the same 1024-byte real JID: 511+1+500+1+11.
    target.stream.setBoundJid(.{ .local = "'" ** 511, .domain = "'" ** 500, .resource = "'" ** 11 });
    server.sessions[0] = target;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    notifyReplacedResource(&server, room, &before, &changes);

    // The notice came out of a scratch bank, not a stack buffer; the lease
    // is released once the stanza is queued.
    try std.testing.expect(server.byte_scratch.len > 0);
    for (server.byte_scratch_in_use) |in_use| try std.testing.expect(!in_use);

    const queued = target.conn.pendingOutboxCopy(&outbox_peek_buf);
    const expected = "<presence from='" ++ ("&apos;" ** 512) ++ "/" ++ ("&apos;" ** 64) ++
        "' to='" ++ ("&apos;" ** 511) ++ "@" ++ ("&apos;" ** 500) ++ "/" ++ ("&apos;" ** 11) ++
        "' type='unavailable'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='none'/><status code='110'/></x></presence>";
    try std.testing.expectEqualStrings(expected, queued);
    try std.testing.expect(!target.sm_overflow);
}

test "S16: local delivery refuses a stale session generation" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    const sm_mod = @import("session_map");
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var sm = try sm_mod.SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    try server.configureSessionMap(&sm);
    server.worker_id = 0;

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 0, server.server_host, false, allocator);
    server.sessions[0] = session;
    try sm.bind(0, server.sessionToken(0), "bob", "localhost", "phone");

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const stanza = "<message from='room@conference.localhost' to='bob@localhost/phone' type='error'/>";
    const fresh = server.sessionToken(0);
    const stale = Token.init(0, fresh.gen + 1, token_kinds.session);
    deliverToTriple(&server, stanza, 0, stale, &changes);

    _ = try session.conn.flushSend();
    var buf: [1024]u8 = undefined;
    var n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), n);
    try std.testing.expect(!session.sm_overflow);

    deliverToTriple(&server, stanza, 0, fresh, &changes);
    _ = try session.conn.flushSend();
    n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expectEqualStrings(stanza, buf[0..n]);
}

// H5 keeps the slow-reader teardown for a buffer that is genuinely full, so
// the loss still happens for an occupant whose queue is full. The loss must
// not wedge the fan-out: every other occupant still receives the next message.
test "H5: the first fan-out after a genuine buffer-full loss still reaches the room" {
    const posix = std.posix;
    const allocator = std.testing.allocator;

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;

    const room = try reg.createRoom("arena@conference.localhost", .{ .persistent = false });

    const names = [_][]const u8{ "alice", "bob", "carol" };
    var peer_fds: [3]posix.fd_t = undefined;
    for (names, 0..) |name, idx| {
        var pair: [2]posix.fd_t = undefined;
        try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &pair));
        peer_fds[idx] = pair[1];
        const session = try allocator.create(Session);
        session.init(pair[0], idx, server.server_host, false, allocator);
        session.stream.state = .active;
        session.stream.authenticated = true;
        session.stream.setBoundJid(.{ .local = name, .domain = "localhost", .resource = "desk" });
        server.sessions[idx] = session;
        var jid_buf: [128]u8 = undefined;
        const real_jid = try std.fmt.bufPrint(&jid_buf, "{s}@localhost/desk", .{name});
        _ = try room.addOccupant(name, real_jid, name, st(@intCast(idx), 1), 0, .participant, .member);
    }
    defer for (peer_fds) |fd| posix.close(fd);

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // bob's connection is nearly full, so a small stanza no longer fits. This
    // is the genuinely-full case the teardown is for, not the H5 size case.
    server.sessions[1].?.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;
    server.sessions[1].?.conn.outbox.used = connection_mod.WRITE_BUF_SIZE - 64;

    const body = "<body>one</body>";
    handleMucGroupchat(&server, server.sessions[0].?, "arena", body, "m1", &changes);

    // bob is marked for teardown; alice and carol are not.
    try std.testing.expect(server.sessions[1].?.sm_overflow);
    try std.testing.expect(!server.sessions[0].?.sm_overflow);
    try std.testing.expect(!server.sessions[2].?.sm_overflow);

    // The next fan-out still reaches everyone whose buffer has room.
    for (0..3) |idx| {
        _ = server.sessions[idx].?.conn.flushSend() catch {};
    }
    var sink: [8192]u8 = undefined;
    while ((posix.read(peer_fds[1], &sink) catch 0) > 0) {}
    server.sessions[1].?.conn.outbox.used = 0;
    const body2 = "<body>two</body>";
    handleMucGroupchat(&server, server.sessions[0].?, "arena", body2, "m2", &changes);
    for (0..3) |idx| {
        _ = server.sessions[idx].?.conn.flushSend() catch {};
    }
    var buf: [4096]u8 = undefined;
    for ([_]usize{ 0, 2 }) |idx| {
        const n = posix.read(peer_fds[idx], &buf) catch 0;
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<body>two</body>") != null);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "id='m2'") != null);
    }
}

// A rejected oversized groupchat is a loss the sender is told about; it must
// not leave the room's
// fan-out queue or any occupant session in a state where the next groupchat
// fails to reach everyone.
test "H5: the first fan-out after a rejected oversized groupchat reaches every occupant" {
    const posix = std.posix;
    const allocator = std.testing.allocator;

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;

    const room = try reg.createRoom("hall@conference.localhost", .{ .persistent = false });

    const names = [_][]const u8{ "alice", "bob", "carol" };
    const resources = [_][]const u8{ "desk", "phone", "tablet" };
    var pair_fds: [3][2]posix.fd_t = undefined;
    for (&pair_fds) |*pair| {
        try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, pair));
    }
    defer for (pair_fds) |pair| posix.close(pair[1]);
    for (names, resources, pair_fds, 0..) |name, res, pair, idx| {
        const session = try allocator.create(Session);
        session.init(pair[0], idx, server.server_host, false, allocator);
        session.stream.state = .active;
        session.stream.authenticated = true;
        session.stream.setBoundJid(.{ .local = name, .domain = "localhost", .resource = res });
        server.sessions[idx] = session;
        var jid_buf: [256]u8 = undefined;
        const real_jid = try std.fmt.bufPrint(&jid_buf, "{s}@localhost/{s}", .{ name, res });
        _ = try room.addOccupant(name, real_jid, name, st(@intCast(idx), 1), 0, .participant, .member);
    }

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    const oversized = try allocator.alloc(u8, connection_mod.WRITE_BUF_SIZE + 1);
    defer allocator.free(oversized);
    @memset(oversized, 'x');
    handleMucGroupchat(&server, server.sessions[0].?, "hall", oversized, "big1", &changes);
    try std.testing.expect(!server.fanout_queue.hasPending());

    // The next groupchat is delivered to all three occupants.
    const body = "<body>after</body>";
    handleMucGroupchat(&server, server.sessions[0].?, "hall", body, "ok1", &changes);
    try std.testing.expect(!server.fanout_queue.hasPending());

    for (pair_fds, 0..) |pair, idx| {
        const session = server.sessions[idx].?;
        _ = session.conn.flushSend() catch {};
        var buf: [2048]u8 = undefined;
        const n = posix.read(pair[1], &buf) catch 0;
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<body>after</body>") != null);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "id='ok1'") != null);
        try std.testing.expect(!session.sm_overflow);
    }
}

// H5: a groupchat body larger than a connection's write buffer is rejected at
// ingress with an error to the sender. Delivered, it would reach every
// occupant as WriteBufferFull and mark each session for the slow-reader
// teardown, disconnecting the whole room.
test "H5: an oversized groupchat body is rejected with a bounce, not a room teardown" {
    const posix = std.posix;
    const allocator = std.testing.allocator;

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;

    const room = try reg.createRoom("lobby@conference.localhost", .{ .persistent = false });

    var alice_fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &alice_fds));
    defer posix.close(alice_fds[1]);
    const alice = try allocator.create(Session);
    alice.init(alice_fds[0], 0, server.server_host, false, allocator);
    alice.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "desk" });
    alice.stream.state = .active;
    alice.stream.authenticated = true;
    server.sessions[0] = alice;

    var bob_fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &bob_fds));
    defer posix.close(bob_fds[1]);
    const bob = try allocator.create(Session);
    bob.init(bob_fds[0], 1, server.server_host, false, allocator);
    bob.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "phone" });
    bob.stream.state = .active;
    bob.stream.authenticated = true;
    server.sessions[1] = bob;

    _ = try room.addOccupant("alice", "alice@localhost/desk", "alice@localhost", st(0, 1), 0, .participant, .member);
    _ = try room.addOccupant("bob", "bob@localhost/phone", "bob@localhost", st(1, 1), 0, .participant, .member);

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // A body one byte past what any recipient's write buffer can hold, which
    // is the size the review probe used (16,320 bytes).
    const inner_len = connection_mod.WRITE_BUF_SIZE + 1;
    const inner = try allocator.alloc(u8, inner_len);
    defer allocator.free(inner);
    @memset(inner, 'x');
    @memcpy(inner[0..6], "<body>");
    @memcpy(inner[inner_len - 7 ..], "</body>");

    handleMucGroupchat(&server, alice, "lobby", inner, "big1", &changes);

    // The sender is told, and neither session is marked for teardown.
    try std.testing.expect(!alice.sm_overflow);
    try std.testing.expect(!bob.sm_overflow);
    const reply = alice.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, reply, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "id='big1'") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "resource-constraint") != null);

    // Nothing was fanned out to bob.
    _ = bob.conn.flushSend() catch {};
    var buf: [256]u8 = undefined;
    const n = posix.read(bob_fds[1], &buf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), n);
}

// S32: an id-less groupchat must not archive under a fixed stanza id. The
// stanza id keys both archive rows, so the old "muc" literal collapsed two
// same-second messages onto one primary key and one by_contact row.
test "S32: id-less groupchat messages archive under minted stanza ids" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    const ArchBackend = @import("archive_backend").Backend;
    const ArchiveStore = @import("archive_store").ArchiveStore(ArchBackend);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("archive");
    const arch_path = try tmp.dir.realpathAlloc(allocator, "archive");
    defer allocator.free(arch_path);
    var arch_db = try ArchBackend.open(arch_path, .{});
    defer arch_db.close();
    var arch_store = ArchiveStore.init(&arch_db, allocator);

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;
    server.archive = &arch_store;

    const room = try reg.createRoom("arena@conference.localhost", .{ .persistent = false });
    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const alice = try allocator.create(Session);
    alice.init(fds[0], 0, server.server_host, false, allocator);
    alice.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "desk" });
    alice.stream.state = .active;
    alice.stream.authenticated = true;
    server.sessions[0] = alice;
    _ = try room.addOccupant("alice", "alice@localhost/desk", "alice@localhost", st(0, 1), 0, .participant, .member);

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    handleMucGroupchat(&server, alice, "arena", "<body>one</body>", "", &changes);
    handleMucGroupchat(&server, alice, "arena", "<body>two</body>", "", &changes);

    const result = try arch_store.query("arena@conference.localhost", .{});
    defer {
        for (result.messages) |msg| {
            allocator.free(msg.stanza_id);
            if (msg.stanza_xml.len > 0) allocator.free(@constCast(msg.stanza_xml));
        }
        allocator.free(result.messages);
    }
    try std.testing.expectEqual(@as(usize, 2), result.messages.len);
    for (result.messages) |msg| {
        try std.testing.expect(!std.mem.eql(u8, msg.stanza_id, "muc"));
    }
    try std.testing.expect(!std.mem.eql(u8, result.messages[0].stanza_id, result.messages[1].stanza_id));
}

// H5 sizing must use the escaped recipient JID, not its raw length. A real
// JID with characters that expand when escaped makes the emitted stanza wider
// than its stored form, so sizing on the raw length accepts a stanza that then
// fails `queueSend` for that occupant and tears down the whole room. The
// existing H5 tests use plain JIDs, where both lengths agree, so they cannot
// tell the two apart.
test "H5: ingress sizing accounts for an occupant JID that escapes wider" {
    const posix = std.posix;
    const allocator = std.testing.allocator;

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;

    const room = try reg.createRoom("quotaroom@conference.localhost", .{ .persistent = false });

    var alice_fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &alice_fds));
    defer posix.close(alice_fds[1]);
    const alice = try allocator.create(Session);
    alice.init(alice_fds[0], 0, server.server_host, false, allocator);
    alice.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "desk" });
    alice.stream.state = .active;
    alice.stream.authenticated = true;
    server.sessions[0] = alice;
    _ = try room.addOccupant("alice", "alice@localhost/desk", "alice@localhost", st(0, 1), 0, .participant, .member);

    // Two characters that each grow from 1 to 4 bytes under escaping, so the
    // emitted recipient JID is 6 bytes wider than the one the room stores.
    var wide_buf: [256]u8 = undefined;
    var wide_fbs = std.io.fixedBufferStream(&wide_buf);
    const wide_w = wide_fbs.writer();
    wide_w.writeByte('<') catch unreachable;
    wide_w.writeAll(&([_]u8{'a'} ** 120)) catch unreachable;
    wide_w.writeAll("@localhost/") catch unreachable;
    wide_w.writeByte('<') catch unreachable;
    wide_w.writeAll(&([_]u8{'b'} ** 120)) catch unreachable;
    const wide = wide_fbs.getWritten();
    _ = try room.addOccupant("wide", wide, "wide@localhost", st(1, 1), 0, .participant, .member);

    try std.testing.expectEqual(wide.len + 6, fanout.escapedLen(wide));

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // Measure the framing rather than hard-coding it, so a change to either
    // builder shows up here as a sizing mismatch instead of a silent gap.
    var prefix_buf: [fanout.PREFIX_CAPACITY]u8 = undefined;
    const from_str = "quotaroom@conference.localhost/alice";
    const prefix_len = fanout.buildPrefix(&prefix_buf, from_str) orelse unreachable;
    var suffix_buf: [fanout.SUFFIX_CAPACITY]u8 = undefined;
    const probe_inner = "<body></body>";
    const probe_suffix_len = fanout.buildSuffix(&suffix_buf, "h5gap", probe_inner) orelse unreachable;
    // Suffix framing around the inner XML is constant for a fixed id.
    const suffix_overhead = probe_suffix_len - probe_inner.len;

    // Largest body whose raw framing still fits, so only the escaped width can
    // push it over the limit.
    const body_overhead = "<body>".len + "</body>".len;
    const body_len = connection_mod.WRITE_BUF_SIZE - prefix_len - suffix_overhead - wide.len - body_overhead;
    const raw_total = prefix_len + wide.len + suffix_overhead + body_overhead + body_len;
    const escaped_total = prefix_len + fanout.escapedLen(wide) + suffix_overhead + body_overhead + body_len;
    try std.testing.expectEqual(connection_mod.WRITE_BUF_SIZE, raw_total);
    try std.testing.expect(escaped_total > connection_mod.WRITE_BUF_SIZE);
    try std.testing.expect(!fanout.exceedsWriteBuffer(prefix_len, suffix_overhead + body_overhead + body_len, wide.len, connection_mod.WRITE_BUF_SIZE));
    try std.testing.expect(fanout.exceedsWriteBuffer(prefix_len, suffix_overhead + body_overhead + body_len, fanout.escapedLen(wide), connection_mod.WRITE_BUF_SIZE));

    const inner = try allocator.alloc(u8, body_overhead + body_len);
    defer allocator.free(inner);
    @memset(inner, 'x');
    @memcpy(inner[0..6], "<body>");
    @memcpy(inner[inner.len - 7 ..], "</body>");

    handleMucGroupchat(&server, alice, "quotaroom", inner, "h5gap", &changes);

    // Rejected at ingress: the sender is told and no session is torn down.
    try std.testing.expect(!alice.sm_overflow);
    const reply = alice.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, reply, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "resource-constraint") != null);
}

test "S4: an over-long remote presence error JID is counted, never silent" {
    const allocator = std.testing.allocator;
    var delivery_sys = try delivery_queue.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();

    const drops_before = router.jid_overflow_drops.load(.monotonic);
    const xw_before = delivery_queue.cross_worker_drops.load(.monotonic);

    // A target JID wider than the stanza bound: the error cannot be built,
    // so the skip must land on the counters instead of vanishing (M2).
    sendRemotePresenceError(0, &delivery_sys, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "a" ** (router.JID_STANZA_MAX + 64),
        .nick = "eve",
        .worker_id = 1,
        .session_token = st(7, 1),
    }, "resource-constraint");

    try std.testing.expectEqual(drops_before + 1, router.jid_overflow_drops.load(.monotonic));
    try std.testing.expectEqual(xw_before + 1, delivery_queue.cross_worker_drops.load(.monotonic));

    var collector = StanzaCollector{ .allocator = allocator };
    defer collector.deinit();
    _ = delivery_sys.getQueue(1).drain(&collector, StanzaCollector.onDelivery);
    try std.testing.expectEqual(@as(usize, 0), collector.stanzas.items.len);
}

test "R5: an over-long remote disco#info requester JID is counted, never silent" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var registry = RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    var delivery_sys = try delivery_queue.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();
    server.delivery_system = &delivery_sys;

    const drops_before = router.jid_overflow_drops.load(.monotonic);
    const xw_before = delivery_queue.cross_worker_drops.load(.monotonic);

    // A requester JID wider than the reply buffer: the reply cannot be
    // built or delivered, so the skip must land on both counters instead of
    // vanishing (R5).
    var change_buf: [16]std.posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    processRemoteDiscoInfo(&server, .{
        .room_jid = "room@conference.localhost",
        .iq_id = "d1",
        .reply_to_worker = 1,
        .reply_to_token = st(7, 1),
        .reply_to_jid = "a" ** (4096 + 64),
    }, &changes);

    try std.testing.expectEqual(drops_before + 1, router.jid_overflow_drops.load(.monotonic));
    try std.testing.expectEqual(xw_before + 1, delivery_queue.cross_worker_drops.load(.monotonic));

    var collector = StanzaCollector{ .allocator = allocator };
    defer collector.deinit();
    _ = delivery_sys.getQueue(1).drain(&collector, StanzaCollector.onDelivery);
    try std.testing.expectEqual(@as(usize, 0), collector.stanzas.items.len);
}

test "S4: a near-maximum remote join conflict error is delivered whole" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var registry = RoomRegistry.init(allocator);
    defer registry.deinit();
    server.room_registry = &registry;
    server.muc_host = "conference.localhost";
    var delivery_sys = try delivery_queue.DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();
    server.delivery_system = &delivery_sys;
    server.worker_id = 0;

    var change_buf: [16]std.posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "eve@localhost/phone",
        .nick = "ally",
        .worker_id = 1,
        .session_token = st(7, 1),
    }, &changes);

    var initial = StanzaCollector{ .allocator = allocator };
    defer initial.deinit();
    _ = delivery_sys.getQueue(1).drain(&initial, StanzaCollector.onDelivery);

    // A different bare JID takes the same nick: a conflict error goes back
    // to the joiner. Its apostrophe-heavy real JID escapes six-fold, so the
    // stanza is wider than the pre-S4 error buffer (1024 bytes) and would
    // have been dropped truncated (M1).
    const real_jid = "m" ++ ("'" ** 200) ++ "@localhost/pc";
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = real_jid,
        .nick = "ally",
        .worker_id = 1,
        .session_token = st(9, 2),
    }, &changes);

    var collector = StanzaCollector{ .allocator = allocator };
    defer collector.deinit();
    _ = delivery_sys.getQueue(1).drain(&collector, StanzaCollector.onDelivery);

    const expected = "<presence from='room@conference.localhost' to='m" ++ ("&apos;" ** 200) ++
        "@localhost/pc' type='error'><error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></presence>";
    var err: ?[]const u8 = null;
    for (collector.stanzas.items) |payload| {
        if (std.mem.indexOf(u8, payload, "<conflict ") != null) err = payload;
    }
    try std.testing.expectEqualStrings(expected, err orelse return error.TestUnexpectedResult);
}

test "F6: MUC affiliation store keys use the folded local spelling" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    const dq_mod = @import("delivery_queue");

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";
    server.worker_id = 0;
    var delivery_sys = try dq_mod.DeliverySystem.init(allocator, 1);
    defer delivery_sys.deinit();
    server.delivery_system = &delivery_sys;

    const room = try reg.createRoom("room@conference.localhost", .{ .persistent = false });

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(path);
    var db = try server_mod.OpBackendType.open(path, .{});
    defer db.close();
    var store = room_store.RoomStore(server_mod.OpBackendType).init(&db, allocator);
    server.room_store = &store;

    var scratch: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // A folded owner affiliation already on disk (as persisted by a prior
    // prepared write) must be read back by a bound JID typed in another
    // case: with two occupants the owner check cannot fall back to the
    // new-room creator rule.
    try store.setAffiliation("room@conference.localhost", "naplestb@localhost", .owner);
    _ = try room.addOccupant("naples", "NaplesTB@localhost/desk", "NaplesTB@localhost", st(0, 1), 0, .moderator, .owner);
    _ = try room.addOccupant("other", "other@localhost/x", "other@localhost", st(1, 1), 0, .participant, .none);

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    const owner = try allocator.create(Session);
    owner.init(fds[0], 0, server.server_host, false, allocator);
    owner.stream.setBoundJid(.{ .local = "NaplesTB", .domain = "localhost", .resource = "desk" });
    server.sessions[0] = owner;

    const form = "<query xmlns='http://jabber.org/protocol/muc#owner'>" ++
        "<x xmlns='jabber:x:data' type='submit'>" ++
        "<field var='muc#roomconfig_persistentroom'><value>1</value></field>" ++
        "</x></query>";
    @memcpy(owner.stanza_buf[0..form.len], form);
    owner.stanza_buf_len = form.len;
    handleMucOwnerSet(&server, owner, "room", "cfg1", &changes);

    // Read-side: the bound 'NaplesTB@localhost' is the stored owner.
    const set_out = owner.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, set_out, "type='result'") != null);
    try std.testing.expect(std.mem.indexOf(u8, set_out, "forbidden") == null);
    // Write-side: the re-persisted affiliation lands under the folded key.
    try std.testing.expectEqual(Affiliation.owner, try store.getAffiliation("room@conference.localhost", "naplestb@localhost"));
    try std.testing.expectEqual(Affiliation.none, try store.getAffiliation("room@conference.localhost", "NaplesTB@localhost"));

    handleMucOwnerGet(&server, owner, "room", "cfg2", &changes);
    const out = owner.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "forbidden") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "muc#roomconfig") != null);

    // Local join path: an outcast stored folded still bars an as-typed JID.
    try store.setAffiliation("room@conference.localhost", "carolx@localhost", .outcast);
    var cfds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &cfds));
    defer posix.close(cfds[1]);
    const carol = try allocator.create(Session);
    carol.init(cfds[0], 1, server.server_host, false, allocator);
    carol.stream.setBoundJid(.{ .local = "CarolX", .domain = "localhost", .resource = "wind" });
    server.sessions[1] = carol;
    const join = "<x xmlns='http://jabber.org/protocol/muc'/>";
    @memcpy(carol.stanza_buf[0..join.len], join);
    carol.stanza_buf_len = join.len;
    const occupants_before = room.occupant_count;
    handleMucPresence(&server, carol, "room", "carolx", "", &changes);
    try std.testing.expectEqual(occupants_before, room.occupant_count);
    const cout = carol.conn.pendingOutboxCopy(&outbox_peek_buf);
    try std.testing.expect(std.mem.indexOf(u8, cout, "forbidden") != null);

    // Remote join path: the same folded lookup applies to a member
    // arriving over the MPSC room actor.
    try store.setAffiliation("room@conference.localhost", "davex@localhost", .outcast);
    processRemoteJoin(&server, .{
        .room_jid = "room@conference.localhost",
        .real_jid = "DaveX@localhost/wind",
        .nick = "davex",
        .worker_id = 1,
        .session_token = st(7, 1),
    }, &changes);
    try std.testing.expectEqual(occupants_before, room.occupant_count);
}

test "R-385: an oversized queued iq result keeps the session and answers resource-constraint" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    var session: Session = undefined;
    session.init(fds[0], 0, server.server_host, false, allocator);
    defer session.deinit();
    session.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    session.iq_to = "conference.localhost";
    // A reply longer than the outbound bound: the append refuses it even
    // with the outbox empty, so this is oversize, not a slow reader.
    session.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;

    const stanza = try allocator.alloc(u8, connection_mod.WRITE_BUF_SIZE + 32);
    defer allocator.free(stanza);
    const head = "<iq type='result' from='conference.localhost' to='alice@localhost/mobile' id='big1'><query>";
    @memcpy(stanza[0..head.len], head);
    @memset(stanza[head.len .. stanza.len - 5], 'x');
    @memcpy(stanza[stanza.len - 5 ..], "</iq>");

    const drops_before = delivery_queue.oversize_queue_drops.load(.monotonic);
    queueStanzaOrDrop(&session, stanza, "oversize iq result");

    try std.testing.expect(!session.sm_overflow);
    try std.testing.expectEqual(drops_before + 1, delivery_queue.oversize_queue_drops.load(.monotonic));

    _ = session.conn.flushSend() catch {};
    var wire: [4096]u8 = undefined;
    const n = posix.read(fds[1], &wire) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "id='big1'") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "resource-constraint") != null);
}

test "R-385: a full buffer on a deliverable stanza still flags overflow teardown" {
    const posix = std.posix;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);
    var session: Session = undefined;
    session.init(fds[0], 0, server.server_host, false, allocator);
    defer session.deinit();

    try std.testing.expect(session.conn.ensureWriteBuf());
    @memset(session.conn.write_buf.?[0..], 'x');
    session.conn.outbox.head = 0;
    session.conn.outbox.used = connection_mod.WRITE_BUF_SIZE;
    session.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;

    const drops_before = delivery_queue.oversize_queue_drops.load(.monotonic);
    queueStanzaOrDrop(&session, "<iq type='result' id='q1'/>", "small iq result");

    try std.testing.expect(session.sm_overflow);
    try std.testing.expectEqual(drops_before, delivery_queue.oversize_queue_drops.load(.monotonic));
}

test "MUC admin: an affiliation change answers feature-not-implemented" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();
    var reg = RoomRegistry.init(std.testing.allocator);
    defer reg.deinit();
    server.room_registry = &reg;
    server.muc_host = "conference.localhost";

    const room = try reg.createRoom("room@conference.localhost", .{ .persistent = false });
    _ = try room.addOccupant("mod", "mod@localhost/x", "mod@localhost", st(0, 1), 0, .moderator, .owner);
    _ = try room.addOccupant("vic", "vic@localhost/y", "vic@localhost", st(1, 1), 0, .participant, .none);

    const allocator = std.testing.allocator;
    const session = try allocator.create(Session);
    defer allocator.destroy(session);
    session.init(-1, 0, server.server_host, false, allocator);
    defer session.deinit();
    session.stream.setBoundJid(.{ .local = "mod", .domain = "localhost", .resource = "x" });

    var scratch: [16]std.posix.Kevent = undefined;
    var changes = ChangeList.init(&scratch);

    // The canonical XEP-0045 9.1 ban: an <item> with an affiliation and no
    // nick. It used to be answered bad-request (the attribute was never
    // parsed); it must be answered feature-not-implemented, with no state
    // change.
    session.iq_roster_item_jid = "";
    session.iq_roster_item_sub = "";
    session.iq_muc_item_affiliation = "outcast";
    handleMucAdminIq(&server, session, "room", "ban1", &changes);

    try std.testing.expectEqual(@as(usize, 2), room.occupant_count);
    const ob = &session.conn.outbox;
    try std.testing.expect(std.mem.indexOf(u8, ob.ring[ob.head..][0..ob.used], "feature-not-implemented") != null);

    // An item that carries both a role and an affiliation is refused too:
    // the role must not be applied while the affiliation is dropped. The
    // target is another occupant, so a role-only path would have kicked it.
    session.iq_roster_item_jid = "vic";
    session.iq_roster_item_sub = "none";
    session.iq_muc_item_affiliation = "outcast";
    handleMucAdminIq(&server, session, "room", "ban2", &changes);
    try std.testing.expectEqual(@as(usize, 2), room.occupant_count);
    try std.testing.expect(room.findByNick("vic") != null);
    const ob2 = &session.conn.outbox;
    try std.testing.expect(std.mem.indexOf(u8, ob2.ring[ob2.head..][0..ob2.used], "feature-not-implemented") != null);
}
