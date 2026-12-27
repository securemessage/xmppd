//! # Fan-out — Bounded continuation for O(N) delivery
//!
//! Prevents event loop starvation during MUC groupchat fan-out.
//! Delivers to BATCH_SIZE recipients per event loop tick, then yields.
//! Remaining recipients are delivered in subsequent ticks via the
//! pending fan-out queue on the Server struct.
//!
//! ## Pre-built Stanza Optimization
//!
//! For MUC groupchat messages, the only per-recipient difference is the
//! `to` attribute value (XEP-0045 §7.4). The stanza is split into a
//! prefix (everything up to `to='`) and suffix (everything after the
//! recipient JID). Per-occupant delivery becomes three memcpy operations
//! instead of N iterative writeAll calls.
//!
//! ## Escape Hatch
//!
//! If a future XEP requires per-recipient content beyond the `to` attribute,
//! the pre-built path can be bypassed by not queuing a PendingFanout and
//! falling back to per-occupant stanza construction.

const std = @import("std");
const builtin = @import("builtin");
const xml = @import("xml");
const room_registry = @import("room_registry");
const delivery_queue_mod = @import("delivery_queue");
const connection_mod = @import("../connection.zig");
const address = @import("../routing/address.zig");
const Room = room_registry.Room;
const Occupant = room_registry.Occupant;
const RoomRegistry = room_registry.RoomRegistry;
const ChangeList = @import("../worker/loop.zig").ChangeList;

const log = std.log.scoped(.fanout);

/// Number of occupants delivered per event loop tick before yielding.
pub const DEFAULT_BATCH_SIZE: u8 = 32;

/// Maximum concurrent pending fan-out operations.
pub const MAX_PENDING: usize = 4;

/// Test-only count of multicast payload encodes. The remote fan-out must
/// serialize exactly once per batch regardless of target count (ADR-3).
pub var encode_count: if (builtin.is_test) std.atomic.Value(u32) else void =
    if (builtin.is_test) .init(0) else {};

/// Capacity of a queued pre-built stanza prefix. The prefix is
/// "<message|presence from='" plus an occupant JID (a maximum-length room
/// bare JID, '/', and a nick) plus "' to='", so it must hold a full JID in
/// the worst case rather than truncate the stanza mid-attribute.
pub const PREFIX_CAPACITY: usize = address.FULL_JID_MAX;
pub const SUFFIX_CAPACITY: usize = 16500;

/// A pending fan-out operation that delivers a pre-built stanza to room
/// occupants across multiple event loop ticks (bounded continuation).
pub const PendingFanout = struct {
    active: bool = false,

    /// Index into room.occupants to resume scanning from on the next tick.
    next_slot: u8 = 0,

    /// Room JID for safe re-lookup (room may have been destroyed between ticks).
    room_jid_buf: [address.BARE_JID_MAX]u8 = undefined,
    room_jid_len: u16 = 0,

    /// Pre-built stanza prefix: everything up to and including " to='"
    /// Example: "<message from='room@conf/nick' to='"
    prefix_buf: [PREFIX_CAPACITY]u8 = undefined,
    prefix_len: u16 = 0,

    /// Pre-built stanza suffix: everything after the recipient JID value
    /// Example: "' type='groupchat' id='abc'><body>hello</body></message>"
    suffix_buf: [SUFFIX_CAPACITY]u8 = undefined,
    suffix_len: u16 = 0,

    pub fn getRoomJid(self: *const PendingFanout) []const u8 {
        return self.room_jid_buf[0..self.room_jid_len];
    }

    // The queue's room JID copy assumes this buffer holds any JID the room
    // registry can store.
    comptime {
        std.debug.assert(@sizeOf(@FieldType(@This(), "room_jid_buf")) >= @sizeOf(@FieldType(Room, "jid_buf")));
    }

    pub fn getPrefix(self: *const PendingFanout) []const u8 {
        return self.prefix_buf[0..self.prefix_len];
    }

    pub fn getSuffix(self: *const PendingFanout) []const u8 {
        return self.suffix_buf[0..self.suffix_len];
    }

    /// Mark this slot as complete and available for reuse.
    pub fn complete(self: *PendingFanout) void {
        self.active = false;
    }
};

/// Fixed-size queue of pending fan-out operations.
pub const FanoutQueue = struct {
    slots: [MAX_PENDING]PendingFanout = [_]PendingFanout{.{}} ** MAX_PENDING,
    batch_size: u8 = DEFAULT_BATCH_SIZE,

    /// Allocate a free slot for a new pending fan-out.
    /// Returns null if all slots are in use (fan-out back-pressure).
    pub fn alloc(self: *FanoutQueue) ?*PendingFanout {
        for (&self.slots) |*slot| {
            if (!slot.active) {
                slot.* = .{ .active = true };
                return slot;
            }
        }
        log.warn("fan-out queue full ({d} pending), delivering synchronously", .{MAX_PENDING});
        return null;
    }

    /// Returns true if there are active pending fan-outs to drain.
    pub fn hasPending(self: *const FanoutQueue) bool {
        for (&self.slots) |*slot| {
            if (slot.active) return true;
        }
        return false;
    }
};

/// Build a pre-built stanza prefix for a MUC groupchat message.
/// Returns the number of bytes written, or null on overflow.
///
/// Output: `<message from='room@conf/nick' to='`
pub fn buildPrefix(
    buf: []u8,
    from_str: []const u8,
) ?usize {
    var fbs = std.io.fixedBufferStream(buf);
    const w = fbs.writer();
    w.writeAll("<message from='") catch return null;
    xml.escapeWrite(w, from_str) catch return null;
    w.writeAll("' to='") catch return null;
    return fbs.pos;
}

/// Build a pre-built stanza suffix for a MUC groupchat message.
/// Returns the number of bytes written, or null on overflow.
///
/// Output: `' type='groupchat' id='abc'><body>hello</body></message>`
///     or: `' type='groupchat' id='abc'/>`  (no inner XML)
pub fn buildSuffix(
    buf: []u8,
    id_str: []const u8,
    inner_xml: []const u8,
) ?usize {
    var fbs = std.io.fixedBufferStream(buf);
    const w = fbs.writer();
    w.writeAll("' type='groupchat'") catch return null;
    if (id_str.len > 0) {
        w.writeAll(" id='") catch return null;
        xml.escapeWrite(w, id_str) catch return null;
        w.writeByte('\'') catch return null;
    }
    if (inner_xml.len == 0) {
        w.writeAll("/>") catch return null;
    } else {
        w.writeByte('>') catch return null;
        w.writeAll(inner_xml) catch return null;
        w.writeAll("</message>") catch return null;
    }
    return fbs.pos;
}

/// Build a complete stanza from pre-built prefix + recipient JID + suffix into a buffer.
/// Returns the total length, or null if the buffer would overflow.
/// Used for cross-thread MPSC delivery where we need the full stanza as contiguous bytes.
/// The recipient JID lands inside the prefix's `to='...'` attribute, so it is
/// XML-escaped here (S1); prefix and suffix are already serialized XML.
pub fn buildComplete(
    buf: []u8,
    prefix: []const u8,
    recipient_jid: []const u8,
    suffix: []const u8,
) ?usize {
    var fbs = std.io.fixedBufferStream(buf);
    const w = fbs.writer();
    w.writeAll(prefix) catch return null;
    xml.escapeWrite(w, recipient_jid) catch return null;
    w.writeAll(suffix) catch return null;
    return fbs.pos;
}

/// Bytes `xml.escapeWrite` emits for `value`. The five escaped characters
/// expand, everything else is copied verbatim.
pub fn escapedLen(value: []const u8) usize {
    var total: usize = 0;
    for (value) |c| {
        total += switch (c) {
            '&' => "&amp;".len,
            '<', '>' => "&lt;".len,
            '\'' => "&apos;".len,
            '"' => "&quot;".len,
            else => 1,
        };
    }
    return total;
}

/// Longest escaped real JID of any occupant, which is the widest stanza the
/// room's fan-out has to build. Sizing on the actual occupants keeps the
/// rejection from firing on a stanza some recipient could still receive.
pub fn longestEncodedRealJid(room: *const Room) usize {
    var longest: usize = 0;
    for (&room.occupants) |*slot| {
        const occ = if (slot.*) |*o| o else continue;
        longest = @max(longest, escapedLen(occ.getRealJid()));
    }
    return longest;
}

/// True when a groupchat stanza cannot be queued whole for a recipient whose
/// escaped JID is `encoded_recipient_len` bytes. Such a stanza fails
/// `queueSend` with `WriteBufferFull` for that occupant, and the failure path
/// marks the session for the slow-reader teardown: the whole room disconnects,
/// the sender included, for a message nobody could receive (H5). Callers
/// reject it at MUC ingress instead.
pub fn exceedsWriteBuffer(prefix_len: usize, suffix_len: usize, encoded_recipient_len: usize, limit: usize) bool {
    return prefix_len + encoded_recipient_len + suffix_len > limit;
}

// ============================================================================
// Session delivery (T153)
// ============================================================================

/// Deliver a fully-serialized stanza to a local session.
///
/// A detached session (SM resume pending) has no live connection —
/// `detachSession()` already closed its fd. Writing to it would arm kqueue on a
/// descriptor number the OS may have recycled for an unrelated connection,
/// misrouting future events onto this session slot (T153). Such stanzas are
/// tracked for replay on resume instead of being delivered live.
///
/// Every live or detached delivery updates XEP-0198 tracking so the server and
/// client acknowledgment windows stay aligned with the replay queue.
///
/// `session` is a `*Session`, taken as `anytype` because `Session` lives in
/// worker/worker.zig, which imports this module. A queued append self-links the
/// conn for the worker's end-of-iteration flush, so there is no write
/// interest to arm here (ADR-2).
pub fn deliverToSession(
    session: anytype,
    data: []const u8,
    session_id: usize,
) void {
    if (session.stanza(data) == .failed_closed) {
        // A dead conn needs no classification. On a live conn a full
        // outbox is two cases
        // (noteQueueOverflow): a stanza that can never fit is an oversize
        // drop, not a slow reader.
        if (session.conn.isClosed()) return;
        if (data.len <= session.conn.outbox.spill_limit) {
            session.markOverflow();
            log.warn("local delivery to session {d} failed: WriteBufferFull; marking the session for overflow teardown", .{session_id});
        } else {
            _ = delivery_queue_mod.oversize_queue_drops.fetchAdd(1, .monotonic);
            log.warn("local delivery to session {d} of {d} bytes exceeds the {d}-byte send buffer; dropped, session kept", .{ session_id, data.len, session.conn.outbox.spill_limit });
        }
        return;
    }
}

/// Pre-built variant of `deliverToSession`: assembles `prefix + recipient_jid +
/// suffix` into `buf`, then delivers the assembled stanza.
///
/// `buf` is caller-supplied so a fan-out loop can lease one scratch bank and
/// reuse it for every recipient without a per-delivery stack buffer (S18).
pub fn deliverPrebuiltToSession(
    session: anytype,
    buf: []u8,
    prefix: []const u8,
    recipient_jid: []const u8,
    suffix: []const u8,
    session_id: usize,
) void {
    const total = buildComplete(buf, prefix, recipient_jid, suffix) orelse return;
    deliverToSession(session, buf[0..total], session_id);
}

// ============================================================================
// Multicast payload encoding/decoding
// ============================================================================

/// Encode a multicast payload: [2B room_jid_len][room_jid][2B prefix_len][prefix][suffix]
/// Returns the total encoded length, or null if the buffer would overflow.
pub fn encodeMulticastPayload(
    buf: []u8,
    room_jid: []const u8,
    prefix: []const u8,
    suffix: []const u8,
) ?usize {
    if (builtin.is_test) _ = encode_count.fetchAdd(1, .monotonic);
    const header_size = 2 + room_jid.len + 2 + prefix.len + suffix.len;
    if (header_size > buf.len) return null;

    var pos: usize = 0;

    // Room JID length (big-endian u16)
    const jid_len: u16 = @intCast(room_jid.len);
    buf[pos] = @intCast(jid_len >> 8);
    buf[pos + 1] = @intCast(jid_len & 0xFF);
    pos += 2;

    // Room JID
    @memcpy(buf[pos .. pos + room_jid.len], room_jid);
    pos += room_jid.len;

    // Prefix length (big-endian u16)
    const pfx_len: u16 = @intCast(prefix.len);
    buf[pos] = @intCast(pfx_len >> 8);
    buf[pos + 1] = @intCast(pfx_len & 0xFF);
    pos += 2;

    // Prefix
    @memcpy(buf[pos .. pos + prefix.len], prefix);
    pos += prefix.len;

    // Suffix (remaining bytes)
    @memcpy(buf[pos .. pos + suffix.len], suffix);
    pos += suffix.len;

    return pos;
}

/// Decoded multicast payload fields (slices into the original payload buffer).
pub const MulticastPayload = struct {
    room_jid: []const u8,
    prefix: []const u8,
    suffix: []const u8,
};

/// Decode a multicast payload. Returns null if the payload is too short or malformed.
pub fn decodeMulticastPayload(payload: []const u8) ?MulticastPayload {
    if (payload.len < 4) return null; // minimum: 2B jid_len + 2B prefix_len

    var pos: usize = 0;

    // Room JID length
    const jid_len: usize = (@as(usize, payload[pos]) << 8) | @as(usize, payload[pos + 1]);
    pos += 2;
    if (pos + jid_len + 2 > payload.len) return null;
    const room_jid = payload[pos .. pos + jid_len];
    pos += jid_len;

    // Prefix length
    const pfx_len: usize = (@as(usize, payload[pos]) << 8) | @as(usize, payload[pos + 1]);
    pos += 2;
    if (pos + pfx_len > payload.len) return null;
    const prefix = payload[pos .. pos + pfx_len];
    pos += pfx_len;

    // Suffix = remainder
    const suffix = payload[pos..];

    return .{ .room_jid = room_jid, .prefix = prefix, .suffix = suffix };
}

// ============================================================================
// Tests
// ============================================================================

test "buildPrefix produces correct output" {
    var buf: [512]u8 = undefined;
    const len = buildPrefix(&buf, "room@conference.example.com/alice").?;
    const result = buf[0..len];
    try std.testing.expectEqualStrings("<message from='room@conference.example.com/alice' to='", result);
}

test "buildPrefix escapes decoded entities in from JID (S1)" {
    // The scanner decodes entities on read; a nick of "a&apos;b" arrives here
    // as "a'b" and must be re-encoded or it breaks out of the attribute.
    var buf: [512]u8 = undefined;
    const len = buildPrefix(&buf, "room@conference.example.com/a'b<c\"d").?;
    const result = buf[0..len];
    try std.testing.expectEqualStrings("<message from='room@conference.example.com/a&apos;b&lt;c&quot;d' to='", result);
}

test "buildSuffix escapes decoded entities in id (S1)" {
    var buf: [16500]u8 = undefined;
    const len = buildSuffix(&buf, "x'><message from='evil", "<body>hi</body>").?;
    const result = buf[0..len];
    try std.testing.expectEqualStrings("' type='groupchat' id='x&apos;&gt;&lt;message from=&apos;evil'><body>hi</body></message>", result);
}

test "buildComplete escapes decoded entities in recipient JID (S1)" {
    var buf: [1024]u8 = undefined;
    const total = buildComplete(&buf, "<message from='r@c/a' to='", "u'1@d/res'2", "' type='groupchat'/>").?;
    try std.testing.expectEqualStrings("<message from='r@c/a' to='u&apos;1@d/res&apos;2' type='groupchat'/>", buf[0..total]);
}

test "buildSuffix with body" {
    var buf: [16500]u8 = undefined;
    const len = buildSuffix(&buf, "msg-1", "<body>hello</body>").?;
    const result = buf[0..len];
    try std.testing.expectEqualStrings("' type='groupchat' id='msg-1'><body>hello</body></message>", result);
}

test "buildSuffix empty body" {
    var buf: [16500]u8 = undefined;
    const len = buildSuffix(&buf, "msg-2", "").?;
    const result = buf[0..len];
    try std.testing.expectEqualStrings("' type='groupchat' id='msg-2'/>", result);
}

test "buildSuffix no id" {
    var buf: [16500]u8 = undefined;
    const len = buildSuffix(&buf, "", "<body>test</body>").?;
    const result = buf[0..len];
    try std.testing.expectEqualStrings("' type='groupchat'><body>test</body></message>", result);
}

test "FanoutQueue alloc and complete" {
    var q = FanoutQueue{};
    try std.testing.expect(!q.hasPending());

    const slot1 = q.alloc().?;
    try std.testing.expect(q.hasPending());

    const slot2 = q.alloc().?;
    _ = q.alloc().?;
    _ = q.alloc().?;

    // Queue is full (MAX_PENDING = 4)
    try std.testing.expect(q.alloc() == null);

    slot1.complete();
    try std.testing.expect(q.hasPending()); // slot2 still active

    slot2.complete();
    // Still pending (slots 3 and 4)
}

test "longestEncodedRealJid sizes escaped real JIDs across sparse occupants" {
    const allocator = std.testing.allocator;
    const room = try allocator.create(Room);
    defer allocator.destroy(room);
    room.initInPlace(allocator);
    defer room.deinit();

    // Goal: an empty room needs zero recipient bytes and null slots are skipped.
    try std.testing.expectEqual(@as(usize, 0), longestEncodedRealJid(room));

    // Method: populate sparse slots with JIDs containing each of the five XML
    // escaped characters, then verify the maximum escaped byte length.
    var short_occ = Occupant{};
    short_occ.setRealJid("u&a@example.com/r");
    room.occupants[3] = short_occ;

    var widest_occ = Occupant{};
    widest_occ.setRealJid("o'p<q>r\"s@example.com/r");
    room.occupants[127] = widest_occ;

    var mid_occ = Occupant{};
    mid_occ.setRealJid("u@e.co");
    room.occupants[64] = mid_occ;

    const widest_escaped = "o&apos;p&lt;q&gt;r&quot;s@example.com/r";
    const short_escaped = "u&amp;a@example.com/r";
    try std.testing.expectEqual(widest_escaped.len, longestEncodedRealJid(room));

    // Removing the widest occupant must fall back to the next longest slot.
    room.occupants[127] = null;
    try std.testing.expectEqual(short_escaped.len, longestEncodedRealJid(room));

    room.occupants[3] = null;
    room.occupants[64] = null;
    try std.testing.expectEqual(@as(usize, 0), longestEncodedRealJid(room));
}

test "PendingFanout stores room JID" {
    var pf = PendingFanout{ .active = true };
    const jid = "test@conference.example.com";
    @memcpy(pf.room_jid_buf[0..jid.len], jid);
    pf.room_jid_len = @intCast(jid.len);
    try std.testing.expectEqualStrings(jid, pf.getRoomJid());
}

test "encodeMulticastPayload round-trip" {
    const room_jid = "dev@conference.example.com";
    const prefix = "<message from='dev@conference.example.com/alice' to='";
    const suffix = "' type='groupchat' id='m1'><body>hello</body></message>";

    var buf: [4080]u8 = undefined;
    const len = encodeMulticastPayload(&buf, room_jid, prefix, suffix).?;
    const decoded = decodeMulticastPayload(buf[0..len]).?;

    try std.testing.expectEqualStrings(room_jid, decoded.room_jid);
    try std.testing.expectEqualStrings(prefix, decoded.prefix);
    try std.testing.expectEqualStrings(suffix, decoded.suffix);
}

test "decodeMulticastPayload rejects short payload" {
    const short = [_]u8{ 0, 0, 0 }; // only 3 bytes, need at least 4
    try std.testing.expect(decodeMulticastPayload(&short) == null);
}

test "encodeMulticastPayload rejects overflow" {
    var tiny: [8]u8 = undefined;
    try std.testing.expect(encodeMulticastPayload(&tiny, "room@conf", "prefix", "suffix") == null);
}

// ============================================================================
// Session delivery tests (T153)
// ============================================================================

const MockConn = struct {
    fd: std.posix.fd_t = 7,
    closed: bool = false,
    fail_full: bool = false,
    sent: [1024]u8 = undefined,
    sent_len: usize = 0,
    /// Mirrors Connection.append's self-link on the worker dirty list.
    on_dirty: bool = false,
    outbox: struct { spill_limit: usize } = .{ .spill_limit = connection_mod.MAX_OUTBOUND_BYTES },

    pub fn queueSend(self: *MockConn, data: []const u8) !void {
        if (self.closed) return error.ConnectionClosed;
        if (self.fail_full) return error.WriteBufferFull;
        @memcpy(self.sent[self.sent_len .. self.sent_len + data.len], data);
        self.sent_len += data.len;
        self.on_dirty = true;
    }

    pub fn hasPendingWrite(self: *const MockConn) bool {
        return self.sent_len > 0;
    }

    pub fn isClosed(self: *const MockConn) bool {
        return self.closed;
    }
};

const MockSession = struct {
    sm_detached: bool = false,
    sm_overflow: bool = false,
    conn: MockConn = .{},
    tracked: [20480]u8 = undefined,
    tracked_len: usize = 0,
    track_calls: usize = 0,

    pub fn smTrackOutbound(self: *MockSession, data: []const u8) void {
        @memcpy(self.tracked[self.tracked_len .. self.tracked_len + data.len], data);
        self.tracked_len += data.len;
        self.track_calls += 1;
    }

    /// Mirrors Session.markOverflow: sets the flag once; a mock has no
    /// worker list, and the guard keeps repeated marks from doubling the
    /// pending state the same way the real link is idempotent.
    pub fn markOverflow(self: *MockSession) void {
        if (self.sm_overflow) return;
        self.sm_overflow = true;
    }

    /// Mirrors Session.stanza: detached sessions are tracked for resume,
    /// live sessions track unless the stanza can never fit the outbox
    /// (the oversize drop class).
    pub fn stanza(self: *MockSession, data: []const u8) enum { queued, tracked_detached, spilled, failed_closed } {
        if (self.sm_detached) {
            self.smTrackOutbound(data);
            return .tracked_detached;
        }
        self.conn.queueSend(data) catch {
            if (data.len <= self.conn.outbox.spill_limit) self.smTrackOutbound(data);
            return .failed_closed;
        };
        self.smTrackOutbound(data);
        return .queued;
    }
};

test "deliverToSession: live session sends, tracks, and links the conn dirty" {
    var session = MockSession{};

    deliverToSession(&session, "<message/>", 3);

    try std.testing.expectEqualStrings("<message/>", session.conn.sent[0..session.conn.sent_len]);
    try std.testing.expectEqual(@as(usize, 1), session.track_calls);
    try std.testing.expect(session.conn.on_dirty);
}

test "deliverToSession: detached session tracks for replay, never touches the fd (T153)" {
    var session = MockSession{ .sm_detached = true };
    // detachSession() already closed the connection; fd is a sentinel (T155).
    session.conn.closed = true;
    session.conn.fd = -1;

    deliverToSession(&session, "<message/>", 3);

    // Tracked for resume replay...
    try std.testing.expectEqualStrings("<message/>", session.tracked[0..session.tracked_len]);
    try std.testing.expectEqual(@as(usize, 1), session.track_calls);
    // ...and nothing was written or linked for the flush walk.
    try std.testing.expectEqual(@as(usize, 0), session.conn.sent_len);
    try std.testing.expect(!session.conn.on_dirty);
}

test "deliverPrebuiltToSession: assembles prefix + JID + suffix" {
    var session = MockSession{};
    var buf: [2048]u8 = undefined;

    deliverPrebuiltToSession(&session, &buf, "<message to='", "bob@example.com", "'/>", 1);

    try std.testing.expectEqualStrings(
        "<message to='bob@example.com'/>",
        session.conn.sent[0..session.conn.sent_len],
    );
    try std.testing.expectEqual(@as(usize, 1), session.track_calls);
}

test "deliverPrebuiltToSession: detached occupant is not delivered live" {
    var session = MockSession{ .sm_detached = true };
    session.conn.closed = true;
    session.conn.fd = -1;
    var buf: [2048]u8 = undefined;

    deliverPrebuiltToSession(&session, &buf, "<message to='", "bob@example.com", "'/>", 1);

    try std.testing.expectEqual(@as(usize, 0), session.conn.sent_len);
    try std.testing.expect(!session.conn.on_dirty);
    try std.testing.expectEqualStrings(
        "<message to='bob@example.com'/>",
        session.tracked[0..session.tracked_len],
    );
}

test "deliverToSession: oversized stanza keeps the session, full buffer flags it" {
    var session = MockSession{};
    session.conn.fail_full = true;
    // Small bound so the oversized case does not need a 1 MiB stanza.
    session.conn.outbox.spill_limit = 64;

    const drops_before = delivery_queue_mod.oversize_queue_drops.load(.monotonic);

    // A stanza longer than the whole outbound bound is an oversize drop,
    // not a slow reader: the session stays up and the drop is counted.
    const big = "x" ** 65;
    deliverToSession(&session, big, 3);
    try std.testing.expect(!session.sm_overflow);
    try std.testing.expectEqual(drops_before + 1, delivery_queue_mod.oversize_queue_drops.load(.monotonic));

    // A deliverable stanza refused by a full buffer is the slow-reader case.
    deliverToSession(&session, "<presence/>", 3);
    try std.testing.expect(session.sm_overflow);
    try std.testing.expectEqual(drops_before + 1, delivery_queue_mod.oversize_queue_drops.load(.monotonic));
}
