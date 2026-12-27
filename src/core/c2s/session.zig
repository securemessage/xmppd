//! # c2s session: client connection state machine
//!
//! The per-connection Session and the c2s read/write path: stream open,
//! pre-bind policy, SASL, stanza accumulation and dispatch, backpressure,
//! STARTTLS and stream errors. Functions take the worker as `self: *Server`;
//! Session methods stay on the struct.

const std = @import("std");
const posix = std.posix;
const xml = @import("xml");
const xmpp = @import("xmpp");
const sasl = @import("sasl");
const precis = @import("precis_username");
const EventLoop = @import("../worker/loop.zig").EventLoop;
const ChangeList = @import("../worker/loop.zig").ChangeList;
const Connection = @import("../connection.zig").Connection;
pub const connection_mod = @import("../connection.zig");
const Listener = @import("../listener.zig").Listener;
const Event = @import("../worker/loop.zig").Event;

const ssl = @import("ssl");
const net = @import("net");
const handshake = @import("handshake.zig");
const IpcClient = @import("ipc_client").IpcClient;
const ipc_protocol = @import("ipc_protocol");
const backend_mod = @import("backend");
const OpBackendMod = @import("op_backend");
pub const OpBackendType = OpBackendMod.Backend;
const generic_roster = @import("roster_store");
const GenericRosterStore = generic_roster.RosterStore(OpBackendType);
const Subscription = generic_roster.Subscription;
const session_map_mod = @import("session_map");
const SessionMap = session_map_mod.SessionMap;
const SessionEntry = session_map_mod.SessionEntry;

const delivery_queue_mod = @import("delivery_queue");
const DeliverySystem = delivery_queue_mod.DeliverySystem;
const offline_store_mod = @import("generic_offline_store");
const GenericOfflineStore = offline_store_mod.GenericOfflineStore;
const OfflinePointer = offline_store_mod.OfflinePointer;
const archive_store_mod = @import("archive_store");
const ArchiveBackendMod = @import("archive_backend");
const ArchiveBackendType = ArchiveBackendMod.Backend;
const archive_queue_mod = @import("archive_queue");
const vcard_store_mod = @import("vcard_store");
const GenericVCardStore = vcard_store_mod.VCardStore(OpBackendType);
const iq_handler = @import("../iq/dispatch.zig");
const muc_handler = @import("../muc/handler.zig");
const presence_handler = @import("../presence/handler.zig");
pub const sub_cache_mod = @import("../subscription_cache.zig");
pub const caps_mod = @import("../caps.zig");
const router = @import("../routing/router.zig");
const session_lifecycle = @import("lifecycle.zig");
const stanza_writer = @import("../stanza/writer.zig");
const stanza_facts = @import("../stanza/facts.zig");
const room_registry_mod = @import("room_registry");
const room_mailbox_mod = @import("room_mailbox");
const RoomRegistry = room_registry_mod.RoomRegistry;
const room_store_mod = @import("room_store");
const GenericRoomStore = room_store_mod.RoomStore(OpBackendType);
const fanout_mod = @import("../muc/fanout.zig");
const FanoutQueue = fanout_mod.FanoutQueue;
const actor_message = @import("../xworker/envelope.zig");
pub const sm_state = @import("sm_state.zig");
const sm_handoff = @import("sm_handoff.zig");
const block_store_mod = @import("block_store");
const metrics = @import("../worker/metrics.zig");
const scram_exchange_mod = @import("../worker/scram_exchange.zig");
const GenericBlockStore = block_store_mod.BlockStore(OpBackendType);
const pep_store_mod = @import("pep_store");
const GenericPepStore = pep_store_mod.PepStore(OpBackendType);

const server_mod = @import("../worker/worker.zig");
const Server = server_mod.Server;
const c2s_sm = @import("sm.zig");

const log = std.log.scoped(.xmppd);
pub const discard_timer_base: usize = std.math.maxInt(usize) / 2;

/// Cold error paths. The helper is noinline and marked cold so the log
/// formatter's stack frame stays out of the per-message callers; the call
/// site holds only the call.
pub noinline fn noteDrop(comptime fmt: []const u8, args: anytype) void {
    @branchHint(.cold);
    log.warn(fmt, args);
}

/// Record one over-long-JID skip on the cold path (S4).
pub noinline fn noteJidOverflow(comptime fmt: []const u8, args: anytype) void {
    @branchHint(.cold);
    router.countJidOverflow();
    log.warn(fmt, args);
}

/// Queue a built stanza to a session. A refused send lands on the cold
/// path: it is logged, and a full write buffer flags the session for
/// overflow teardown (R1), the same classification dispatchStanza uses.
pub fn queueStanzaOrDrop(session: *Session, stanza: []const u8, comptime what: []const u8) void {
    if (session.stanza(stanza) == .failed_closed) noteSendDrop(session, stanza, what);
}

/// The SendResult twin of noteQueueDrop for converted call sites:
/// failed_closed on a live conn is classified by noteQueueOverflow
/// (oversize drop vs slow-reader teardown), on a dead conn it is the
/// old ConnectionClosed path.
pub noinline fn noteSendDrop(session: *Session, stanza: []const u8, comptime what: []const u8) void {
    @branchHint(.cold);
    if (!session.conn.isClosed()) {
        if (noteQueueOverflow(session, stanza)) {
            log.warn("connection {d}: {s} of {d} bytes exceeds the {d}-byte send buffer; dropped, session kept", .{ session.conn.id, what, stanza.len, session.conn.outbox.spill_limit });
            return;
        }
        log.warn("connection {d}: {s} could not be queued (WriteBufferFull)", .{ session.conn.id, what });
        return;
    }
    log.warn("connection {d}: {s} could not be queued (ConnectionClosed)", .{ session.conn.id, what });
}

/// Classify and log one refused queueSendStanza on the cold path (R5).
/// WriteBufferFull is two different refusals, split by noteQueueOverflow:
/// a stanza longer than the whole buffer is dropped as oversize and the
/// session lives; a deliverable stanza that cannot fit means a slow reader
/// and flags overflow teardown (R1).
pub noinline fn noteQueueDrop(session: *Session, stanza: []const u8, err: anyerror, comptime what: []const u8) void {
    @branchHint(.cold);
    if (err == error.WriteBufferFull and noteQueueOverflow(session, stanza)) {
        log.warn("connection {d}: {s} of {d} bytes exceeds the {d}-byte send buffer; dropped, session kept", .{ session.conn.id, what, stanza.len, session.conn.outbox.spill_limit });
        return;
    }
    log.warn("connection {d}: {s} could not be queued ({s})", .{ session.conn.id, what, @errorName(err) });
}

/// Split a WriteBufferFull refusal in two. A stanza longer than the whole
/// write buffer can never be queued: it is counted as oversize, the session
/// stays up, and an iq result is replaced by a resource-constraint error
/// under the same id. A stanza that would fit an empty buffer means a slow
/// reader: flag the session for the XEP-0198 overflow teardown. Returns
/// true only for the oversize case.
pub fn noteQueueOverflow(session: *Session, stanza: []const u8) bool {
    if (stanza.len <= session.conn.outbox.spill_limit) {
        session.markOverflow();
        return false;
    }
    _ = delivery_queue_mod.oversize_queue_drops.fetchAdd(1, .monotonic);
    answerOversizeIq(session, stanza);
    return true;
}

/// Answer a dropped iq result with a resource-constraint error under the
/// same id so the requester is not left waiting. Only 'result' qualifies:
/// an 'error' must never be answered (RFC 6120 section 8.3) and a 'get' or
/// 'set' this side originated has no requester behind the id. The id is
/// copied out before the build because the dropped stanza may sit in
/// write_scratch, which the error reuses. When even the error cannot be
/// queued the buffer is genuinely full, which is the slow-reader case.
pub noinline fn answerOversizeIq(session: *Session, stanza: []const u8) void {
    const id = iqResultId(stanza) orelse return;
    if (id.len > 256) {
        noteDrop("connection {d}: iq result id of {d} bytes; no error reply sent", .{ session.conn.id, id.len });
        return;
    }
    var id_buf: [256]u8 = undefined;
    @memcpy(id_buf[0..id.len], id);
    var fbs = std.io.fixedBufferStream(&session.write_scratch);
    const w = fbs.writer();
    const reply = out: {
        // Same 'from' and 'to' rule as iq_handler.writeIqHeader.
        w.writeAll("<iq type='error' from='") catch break :out null;
        xml.escapeWrite(w, if (session.iq_to.len > 0) session.iq_to else session.stream.server_host) catch break :out null;
        w.writeByte('\'') catch break :out null;
        if (session.stream.bound_jid != null) {
            w.writeAll(" to='") catch break :out null;
            xml.escapeWrite(w, session.stream.boundFull()) catch break :out null;
            w.writeByte('\'') catch break :out null;
        }
        w.writeAll(" id='") catch break :out null;
        xml.escapeWrite(w, id_buf[0..id.len]) catch break :out null;
        w.writeAll("'><error type='cancel'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :out null;
        break :out fbs.getWritten();
    } orelse {
        noteJidOverflow("iq error reply to connection {d} exceeds {d} bytes; dropped", .{ session.conn.id, session.write_scratch.len });
        return;
    };
    if (session.stanza(reply) == .failed_closed) {
        const closed = session.conn.isClosed();
        if (!closed) session.markOverflow();
        noteDrop("connection {d}: iq error reply could not be queued ({s})", .{ session.conn.id, if (closed) "ConnectionClosed" else "WriteBufferFull" });
    }
}

/// Id of an `<iq type='result' ...>` opening tag, or null. The scan stops
/// at the first '>', which cannot appear inside an escaped attribute.
pub fn iqResultId(stanza: []const u8) ?[]const u8 {
    const head_end = std.mem.indexOfScalar(u8, stanza, '>') orelse return null;
    const head = stanza[0..head_end];
    if (head.len <= 3 or !std.mem.eql(u8, head[0..3], "<iq") or head[3] != ' ') return null;
    const iq_type = headAttr(head, "type") orelse return null;
    if (!std.mem.eql(u8, iq_type, "result")) return null;
    return headAttr(head, "id");
}

/// Value of one ` name='v'` or ` name="v"` attribute inside a tag head.
pub fn headAttr(head: []const u8, name: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i + name.len + 3 <= head.len) : (i += 1) {
        if (head[i] != ' ') continue;
        if (!std.mem.eql(u8, head[i + 1 .. i + 1 + name.len], name)) continue;
        const quote = i + name.len + 2;
        if (head[i + 1 + name.len] != '=' or (head[quote] != '\'' and head[quote] != '"')) continue;
        const end = std.mem.indexOfScalarPos(u8, head, quote + 1, head[quote]) orelse return null;
        return head[quote + 1 .. end];
    }
    return null;
}

/// True when a session's fd is gone but the session still exists: it was
/// detached for SM resume, or closed, after kevent returned this batch.
/// Such an event is stale; acting on it would drive flushSend/recv against
/// fd -1 and could destroy a resumable session (S28).
pub fn isStaleSessionEvent(session: *Session) bool {
    return session.sm_detached or session.conn.isClosed();
}

/// Per-thread scratch for the pre-bind account compare's localpart
/// preparation; the prepared name is copied into acc_buf before use.
pub threadlocal var prebind_precis_scratch: precis.Scratch = undefined;

/// Maximum XML element nesting depth allowed.
/// XMPP stanzas are shallow (stream=1, stanza=2, children=3-5 typically).
/// Anything deeper than this is either malformed or an attack (deep nesting DoS).
/// Connection is terminated with a stream error if exceeded.
pub const MAX_ELEMENT_DEPTH = 50;

comptime {
    // The reader's namespace stacks must outlast any depth we accept (S12).
    std.debug.assert(MAX_ELEMENT_DEPTH <= xml.max_ns_depth);
}

/// Auth IPC exchange state per connection.
pub const AuthState = enum {
    /// No auth exchange in progress.
    none,
    /// Sent AuthRequest (PLAIN/OAUTHBEARER) or ScramVerify to the auth
    /// daemon, awaiting AuthSuccess/AuthFailure.
    awaiting_result,
    /// Sent ScramParamsRequest on a params-cache miss (ADR-6), awaiting
    /// ScramParams.
    awaiting_params,
    /// Sent the core-built server-first <challenge>, awaiting <response>.
    awaiting_client_final,
};

/// Which SASL element's text content we're currently accumulating.
pub const SaslCollecting = enum {
    none,
    auth,
    response,
};

/// Which type of stanza is currently being accumulated for forwarding.
pub const StanzaKind = enum {
    none,
    message,
    presence,
    iq,
};

/// Which MAM query text field we're currently collecting.
pub const MamCollecting = enum {
    none,
    /// Collecting text inside <value> element of a <field> in the data form.
    field_value,
    /// Collecting text inside <max> element (RSM page size).
    rsm_max,
    /// Collecting text inside <after> element (RSM after cursor).
    rsm_after,
    /// Collecting text inside <before> element (RSM before cursor).
    rsm_before,
};

/// Intrusive per-worker overflow-pending list over `*Session` (FIFO, O(1)
/// link/unlink/pop), the reap sibling of connection.zig's DirtyList.
/// Session.markOverflow links a session whose outbound delivery overflowed,
/// and the batch-end reapOutboundOverflow pops each link once. Link is
/// idempotent, so repeated marks queue one node and one reap, and
/// Session.deinit can detach from any chain position.
pub const OverflowList = struct {
    head: ?*Session = null,
    tail: ?*Session = null,
    /// Linked-session count; a reap walk bounded by the count at its start
    /// leaves mid-walk marks for the next batch instead of popping twice.
    count: usize = 0,

    /// Append `s` if it is not linked already (idempotent).
    pub fn link(l: *OverflowList, s: *Session) void {
        if (s.on_overflow) return;
        s.on_overflow = true;
        s.overflow_prev = l.tail;
        s.overflow_next = null;
        if (l.tail) |t| t.overflow_next = s else l.head = s;
        l.tail = s;
        l.count += 1;
    }

    /// Detach `s` without disturbing the order of the rest.
    pub fn unlink(l: *OverflowList, s: *Session) void {
        if (!s.on_overflow) return;
        if (s.overflow_prev) |p| p.overflow_next = s.overflow_next else l.head = s.overflow_next;
        if (s.overflow_next) |n| n.overflow_prev = s.overflow_prev else l.tail = s.overflow_prev;
        s.overflow_next = null;
        s.overflow_prev = null;
        s.on_overflow = false;
        l.count -= 1;
    }

    /// Remove and return the head, or null.
    pub fn pop(l: *OverflowList) ?*Session {
        const s = l.head orelse return null;
        l.unlink(s);
        return s;
    }

    pub fn empty(l: *const OverflowList) bool {
        return l.head == null;
    }
};

/// The worker's overflow-pending reap lists; kept in a global table so the
/// Server struct stays the size it had before this list existed.
pub var worker_overflow_lists: [metrics.MAX_WORKERS]OverflowList = @splat(.{});

/// Overflow list for a Session never bound to a worker (unit tests, the
/// window before bindOverflow); threadlocal matches the dirty fallback.
threadlocal var fallback_overflow_list: OverflowList = .{};

/// The overflow list a session on `worker_id` binds at accept
/// (Session.bindOverflow). Ids past the table share the threadlocal
/// fallback so a misconfigured worker can never index out of bounds.
pub fn overflowForWorker(worker_id: u16) *OverflowList {
    if (worker_id < metrics.MAX_WORKERS) return &worker_overflow_lists[worker_id];
    return &fallback_overflow_list;
}

test "OverflowList: duplicate links keep one node; pop and unlink are idempotent" {
    var l: OverflowList = .{};
    var a: Session = undefined;
    var b: Session = undefined;
    a.init(-1, 1, "localhost", false, std.testing.allocator);
    defer a.deinit();
    b.init(-1, 2, "localhost", false, std.testing.allocator);
    defer b.deinit();

    l.link(&a);
    l.link(&a);
    l.link(&b);
    l.link(&b);
    try std.testing.expectEqual(@as(usize, 2), l.count);

    // FIFO: first linked pops first; an empty pop is null.
    try std.testing.expectEqual(&a, l.pop().?);
    try std.testing.expect(!a.on_overflow);
    try std.testing.expectEqual(&b, l.pop().?);
    try std.testing.expectEqual(@as(?*Session, null), l.pop());
    try std.testing.expect(l.empty());

    // unlink is safe on unlinked sessions; a mid-chain unlink keeps the rest.
    l.unlink(&a);
    l.link(&a);
    l.link(&b);
    l.unlink(&a);
    try std.testing.expectEqual(@as(usize, 1), l.count);
    try std.testing.expectEqual(&b, l.head);
    try std.testing.expect(!a.on_overflow);
}

test "markOverflow: flags once, links once on the bound list, unlinks at deinit" {
    var l: OverflowList = .{};
    var s: Session = undefined;
    s.init(-1, 1, "localhost", false, std.testing.allocator);
    s.bindOverflow(&l);
    s.markOverflow();
    s.markOverflow(); // duplicate marks queue one entry
    try std.testing.expect(s.sm_overflow);
    try std.testing.expectEqual(@as(usize, 1), l.count);

    // Teardown frees the memory: nothing may stay linked.
    s.deinit();
    try std.testing.expect(!s.on_overflow);
    try std.testing.expect(l.empty());

    // An unbound session (unit tests) sets the flag and links nowhere.
    var u: Session = undefined;
    u.init(-1, 2, "localhost", false, std.testing.allocator);
    defer u.deinit();
    u.markOverflow();
    try std.testing.expect(u.sm_overflow);
    try std.testing.expect(!u.on_overflow);
    try std.testing.expect(l.empty());
}

test "OverflowList: a snapshot-bounded walk leaves mid-walk links for the next pass" {
    var l: OverflowList = .{};
    var a: Session = undefined;
    var b: Session = undefined;
    var mid: Session = undefined;
    a.init(-1, 1, "localhost", false, std.testing.allocator);
    defer a.deinit();
    b.init(-1, 2, "localhost", false, std.testing.allocator);
    defer b.deinit();
    mid.init(-1, 3, "localhost", false, std.testing.allocator);
    defer mid.deinit();

    l.link(&a);
    l.link(&b);
    var todo = l.count;
    var visited: usize = 0;
    while (todo > 0) : (todo -= 1) {
        const s = l.pop() orelse break;
        visited += 1;
        if (visited == 1) l.link(&mid); // a mark raised while the walk runs
        _ = s;
    }
    try std.testing.expectEqual(@as(usize, 2), visited);
    try std.testing.expectEqual(&mid, l.head);
    try std.testing.expectEqual(@as(usize, 1), l.count);
}

test "overflowForWorker: slot ids index the table, past-table ids use the fallback" {
    try std.testing.expectEqual(&worker_overflow_lists[0], overflowForWorker(0));
    try std.testing.expectEqual(
        &fallback_overflow_list,
        overflowForWorker(@intCast(metrics.MAX_WORKERS)),
    );
}

/// Per-connection session state. Bundles a Connection with its XML parser,
/// XMPP stream FSM, and SASL state.
pub const Session = struct {
    conn: Connection,
    reader: xml.Reader,
    stream: xmpp.Stream,
    /// Buffer for building XML responses within a single event handler call.
    write_scratch: [4096]u8 = undefined,

    /// Auth daemon IPC exchange state.
    auth_state: AuthState = .none,
    /// Generation counter for IPC correlation — prevents stale auth responses
    /// from applying to a session that reused the same slot.
    auth_ipc_gen: u16 = 0,
    /// Stable copy of authenticated username (IPC message data is transient).
    auth_username_buf: [precis.max_username_octets]u8 = undefined,
    auth_username_len: usize = 0,
    /// Protocol v2 SCRAM (ADR-6): token into the worker's exchange pool for
    /// the pieces parked between client-first and client-final. TOKEN_NONE
    /// when this session holds no slot; the pool owns release.
    scram_ex: u32 = scram_exchange_mod.TOKEN_NONE,
    /// Which SASL element we're collecting text content for.
    sasl_collecting: SaslCollecting = .none,
    /// Buffer for accumulating SASL text content (base64 from XML).
    sasl_buf: [4096]u8 = undefined,
    sasl_buf_len: usize = 0,
    /// Mechanism name from the last <auth> element.
    sasl_mechanism: []const u8 = "",

    /// Stanza accumulation for message/presence forwarding.
    /// Child XML content is serialized into stanza_buf between element_start
    /// and element_end at stream-child depth. dispatchStanza() then routes
    /// the reconstructed stanza with rewritten 'from' attribute.
    stanza_kind: StanzaKind = .none,
    stanza_buf: [16384]u8 = undefined,
    stanza_buf_len: usize = 0,
    /// Set when stanza accumulation overflowed stanza_buf. The buffered XML is
    /// then a partial stanza and must never be delivered (E5); the stanza is
    /// failed closed at dispatch instead. Reset with the rest of the stanza
    /// state, so it never carries across stanzas.
    stanza_overflow: bool = false,
    stanza_sm_counted: bool = false,
    stanza_address_rejected: bool = false,
    refusal_header: ?xml.StanzaHeader = null,
    stanza_to: []const u8 = "",
    stanza_id: []const u8 = "",
    stanza_type: []const u8 = "",
    /// F6 ingress preparation scratch: stanza-level to/from attr values are
    /// prepared into session-owned buffers so the folded localpart and the
    /// configured domain spelling stay valid for the stanza's whole life
    /// (reader-arena slices do not). prep_attrs rebuilds the attr table.
    prep_to_buf: [xmpp.max_jid_octets]u8 = undefined,
    prep_from_buf: [xmpp.max_jid_octets]u8 = undefined,
    prep_attrs: [64]xml.Attribute = undefined,

    /// Bind IQ accumulation — deferred until </iq> so <resource> text is parsed.
    bind_iq_id: []const u8 = "",
    /// Session-owned copy of the bind IQ id (T220): the reader slice dies at
    /// the next top-level element and the parked cross-worker kick path needs
    /// the id intact when completeBindAfterKick finally answers.
    bind_iq_id_buf: [256]u8 = undefined,
    bind_iq_id_len: usize = 0,
    bind_resource_buf: [256]u8 = undefined,
    bind_resource_len: usize = 0,
    bind_collecting_resource: bool = false,
    bind_pending: bool = false,

    /// Set when <starttls> arrived with a separate close tag: the upgrade
    /// triggers on </starttls> (T215).
    starttls_close_pending: bool = false,

    /// Worker-owned FIFO links. A nonzero deadline marks membership.
    tls_deferred_until_ms: u64 = 0,
    tls_deferred_prev: u32 = 0,
    tls_deferred_next: u32 = 0,

    /// IQ stanza accumulation — tracks child element namespace for dispatching.
    iq_active: bool = false,
    iq_type: []const u8 = "",
    iq_id: []const u8 = "",
    iq_to: []const u8 = "",
    iq_child_ns: []const u8 = "",
    iq_child_name: []const u8 = "",
    /// PEP node name from <publish node='...'> or <items node='...'> (XEP-0163).
    iq_pep_node: []const u8 = "",
    /// First pubsub-namespaced child of <pubsub> seen this IQ: the set verb
    /// dispatchIq routes on (XEP-0060).
    iq_pubsub_verb: []const u8 = "",
    /// Roster item attributes from <item> inside roster query.
    iq_roster_item_jid: []const u8 = "",
    iq_roster_item_name: []const u8 = "",
    iq_roster_item_sub: []const u8 = "",
    /// The `affiliation` attribute of a MUC admin <item> (XEP-0045 9.1). No
    /// affiliation change is implemented, so its presence answers the IQ.
    iq_muc_item_affiliation: []const u8 = "",
    /// Number of <item> elements seen inside a roster set IQ (for multi-item rejection).
    iq_roster_item_count: u8 = 0,
    /// Number of <group> elements seen inside the current roster <item>.
    iq_roster_group_count: u8 = 0,
    /// Whether a zero-length <group/> or <group></group> was seen.
    iq_roster_has_empty_group: bool = false,
    /// Whether duplicate group names were seen within the current <item>.
    iq_roster_has_duplicate_group: bool = false,
    /// Buffer for collecting <group> text content.
    iq_roster_group_text_buf: [256]u8 = undefined,
    iq_roster_group_text_len: usize = 0,
    /// Whether we're currently collecting text inside a <group> element.
    iq_roster_collecting_group: bool = false,
    /// Buffer of group name hashes seen in the current item (for duplicate detection).
    /// Stores FNV-1a hashes of group names — up to 16 groups per item.
    iq_roster_group_hashes: [16]u64 = undefined,
    iq_roster_group_hash_count: u8 = 0,
    /// Accumulated serialized groups: [len_be(2) | text] * N for storage.
    iq_roster_groups_buf: [generic_roster.groups_len_max]u8 = undefined,
    iq_roster_groups_len: usize = 0,

    /// F6: session-owned scratch holding the IQ payload JID prepared for the
    /// configured domain. Shared by the roster/block item JID
    /// (iq_roster_item_jid) and the MAM 'with' JID (mam_with): one IQ
    /// dispatch prepares only one of them, so they are never live together.
    iq_jid_prep_buf: [xmpp.max_jid_octets]u8 = undefined,

    /// XEP-0115 §5.3: disco#info query node attribute (for caps verification).
    disco_node: []const u8 = "",

    /// XEP-0115: Accumulated feature bitmap from disco#info response to our caps query.
    caps_disco_features: u64 = 0,

    /// MAM query accumulation (XEP-0313) — populated by handleIqChild.
    mam_query_id: []const u8 = "",
    mam_with: []const u8 = "",
    mam_start: []const u8 = "",
    mam_end: []const u8 = "",
    mam_after: []const u8 = "",
    mam_before: []const u8 = "",
    mam_max: []const u8 = "",
    /// Which MAM text field we're currently collecting (from nested value/max elements).
    mam_collecting: MamCollecting = .none,
    /// Buffer for MAM text content accumulation.
    mam_text_buf: [256]u8 = undefined,
    mam_text_len: usize = 0,
    /// Current <field var='...'> name being parsed inside <x> data form.
    mam_field_var: []const u8 = "",

    /// vCard XML accumulation (for IQ set vcard-temp).
    vcard_collecting: bool = false,
    vcard_buf: [4096]u8 = undefined,
    vcard_buf_len: usize = 0,
    vcard_overflow: bool = false,
    /// Depth at which vcard_collecting was started (to detect the matching close tag).
    vcard_collect_depth: u8 = 0,

    /// PEP item payload accumulation (dynamic — avatars can be 100KB+).
    pep_collecting: bool = false,
    pep_payload: std.ArrayList(u8) = .empty,

    /// Presence priority accumulation — tracks <priority> child text during presence stanza.
    pres_priority_collecting: bool = false,
    pres_priority_buf: [8]u8 = undefined,
    pres_priority_len: u8 = 0,

    /// RFC 6121 §3.1.5: Last broadcast presence inner XML (priority, show, status).
    /// Stored on each available presence dispatch so that subscription approval can
    /// forward the full current presence (not just bare `<presence/>`).
    last_presence_inner: [4096]u8 = undefined,
    last_presence_inner_len: usize = 0,

    /// XEP-0280: Message Carbons enabled for this session.
    carbons_enabled: bool = false,

    /// XEP-0352: Client State Indication — false when client is backgrounded/inactive.
    csi_active: bool = true,

    /// XEP-0115: Client's caps `ver` hash from presence (for PEP +notify filtering).
    caps_ver_buf: [caps_mod.MAX_VER_LEN]u8 = undefined,
    caps_ver_len: u8 = 0,

    /// RFC 6121 §2.1.6: Whether this resource has requested the roster (is "interested").
    /// Interested resources receive roster pushes for subscription changes.
    roster_interested: bool = false,

    /// Registration (XEP-0077) text accumulation. A value that outgrows its
    /// buffer sets reg_field_overflow and the IQ is refused: a truncated
    /// username or password would create or re-key the wrong credential.
    reg_field_overflow: bool = false,
    reg_collecting_password: bool = false,
    reg_password_buf: [256]u8 = undefined,
    reg_password_len: usize = 0,
    reg_collecting_username: bool = false,
    reg_username_buf: [256]u8 = undefined,
    reg_username_len: usize = 0,
    /// Whether the current jabber:x:data <field> in the registration form is
    /// the invite/token field (set on <field>, consumed on <value>).
    reg_invite_field: bool = false,
    reg_collecting_invite: bool = false,
    reg_invite_buf: [256]u8 = undefined,
    reg_invite_len: usize = 0,
    /// Whether a <remove/> element was seen inside jabber:iq:register (account deletion).
    reg_has_remove: bool = false,
    /// IQ id for a pending password change/deletion response (awaiting auth daemon reply).
    /// Points into reg_pending_iq_buf (never the reader arena, S11).
    reg_pending_iq_id: []const u8 = "",
    reg_pending_iq_buf: [256]u8 = undefined,
    reg_pending_iq_len: usize = 0,

    /// XEP-0198: Stream Management state.
    sm_enabled: bool = false,
    /// Inbound stanza counter (stanzas received from client).
    sm_in_h: u32 = 0,
    /// Outbound stanza counter (stanzas sent to client — last acked by client).
    sm_out_h: u32 = 0,
    /// Server's outbound stanza sequence (incremented on each stanza sent to client).
    sm_out_seq: u32 = 0,
    /// Whether resume was negotiated (client sent resume='true' on enable).
    sm_resume_enabled: bool = false,
    /// Hex-encoded SM-ID (32 chars) for resume token.
    sm_id: [sm_state.SM_ID_HEX_LEN]u8 = undefined,
    /// Length of valid SM-ID data (0 = no SM-ID assigned).
    sm_id_len: u8 = 0,
    /// Whether this session is detached (connection closed, awaiting resume).
    sm_detached: bool = false,
    /// Monotonic timestamp (seconds) when the session was detached.
    sm_detach_time: i64 = 0,
    /// C11 expiry-wheel link (detached sessions only): an intrusive
    /// doubly-linked node in one of the worker's per-second buckets.
    /// `sm_expiry_linked` guards unlink so every teardown path can call it
    /// unconditionally; the wheel removes the node before the memory is
    /// freed.
    sm_expiry_prev: ?*Session = null,
    sm_expiry_next: ?*Session = null,
    sm_expiry_deadline: i64 = 0,
    sm_expiry_linked: bool = false,
    /// Unacked stanza queue for resume replay. Allocated when resume is enabled.
    sm_unacked: ?*sm_state.SmUnackedQueue = null,
    /// S13: offline delivery stalled on a full send buffer (or a store
    /// error). Set until the writable handler drains the tail; new
    /// messages to this session are held in the offline store so they
    /// cannot overtake the tail.
    offline_pending: bool = false,
    /// S13: consecutive offline-drain stalls caused by a store error rather
    /// than a full send buffer. Prompt retries are bounded so a failing store
    /// cannot spin the event loop; a one-shot timer owns the next retry.
    offline_store_stalls: u8 = 0,
    /// Whether the session's one-shot offline retry timer is armed. The flag
    /// rejects a stale timer after the session slot has been reused.
    offline_retry_timer_armed: bool = false,
    /// Sequence of the last offline pointer handed to this session's
    /// connection but not yet deleted. A failed delete returns to this pointer
    /// on the next drain; knowing it was already written means the retry only
    /// redoes the delete instead of sending the stanza again.
    offline_last_sent_sequence: u64 = 0,
    /// Set when outbound delivery cannot preserve integrity, either because
    /// the SM unacked queue overflowed or a live write buffer is full. Reaped
    /// at batch end: live sessions get resource-constraint; detached sessions
    /// are destroyed because they cannot be resumed safely.
    sm_overflow: bool = false,
    /// Intrusive links for the overflow list bound by bindOverflow:
    /// markOverflow appends, the batch-end reapOutboundOverflow pops, and
    /// deinit detaches so the chain never outlives the session. conn.close()
    /// leaves them: a detached session stays pending its reap.
    overflow_next: ?*Session = null,
    overflow_prev: ?*Session = null,
    on_overflow: bool = false,
    /// The worker's overflow list, or null before bindOverflow; an unbound
    /// markOverflow sets the flag without linking.
    overflow_list: ?*OverflowList = null,
    /// T178: an <r/> ack request is in flight (sent when the unacked queue
    /// crossed the threshold, cleared on <a/>). Prevents <r/> spam while
    /// waiting for the client — and guarantees that a queue reaching full
    /// capacity belongs to a client that ignored our ack requests.
    sm_r_outstanding: bool = false,

    /// T177: async cross-worker resume in flight. This session received a
    /// <resume/> whose SM-ID belongs to another worker; it stays parked in
    /// features_bind until the owning worker's handoff reply arrives on the
    /// MPSC queue. The epoch is bumped per request so a late reply can never
    /// apply to a different session that reused this slot.
    sm_resume_pending: bool = false,
    sm_resume_epoch: u32 = 0,
    sm_resume_previd: [sm_state.SM_ID_HEX_LEN]u8 = undefined,

    /// T154: async cross-worker resource takeover in flight. The bind hit
    /// AlreadyBound against a session owned by another worker; this session
    /// waits for the session_kick reply, then retries the bind. Epoch is
    /// bumped per kick round (ABA on slot reuse); rounds bound ping-pong
    /// retries against concurrent takers.
    bind_kick_pending: bool = false,
    bind_kick_epoch: u32 = 0,
    bind_kick_rounds: u8 = 0,
    bind_kick_resource_buf: [64]u8 = undefined,
    bind_kick_resource_len: u8 = 0,

    /// Initialize into the caller's `self` slot (out-param, same shape as
    /// Server.init: no Session-sized temporary on the caller's stack).
    pub fn init(self: *Session, fd: posix.fd_t, id: usize, server_host: []const u8, direct_tls: bool, allocator: std.mem.Allocator) void {
        self.* = .{
            .conn = Connection.init(fd, id, allocator),
            .reader = xml.Reader.init(allocator),
            .stream = xmpp.Stream.init(server_host, direct_tls),
        };
        // Pre-auth cap: negotiation elements are small, and an unauthenticated
        // peer must not be able to spend the post-auth budget (H6).
        self.reader.setMaxItemBytes(xml.max_item_bytes_pre_auth);
    }

    pub fn deinit(self: *Session) void {
        // The pending overflow chain must not outlive the session: unlink
        // from any list position before anything else is released.
        if (self.overflow_list) |list| list.unlink(self);
        std.debug.assert(self.tls_deferred_until_ms == 0);
        if (self.sm_unacked) |queue| {
            queue.deinit();
            self.reader.allocator.destroy(queue);
            self.sm_unacked = null;
        }
        if (self.pep_payload.capacity > 0) self.pep_payload.deinit(self.reader.allocator);
        self.reader.deinit();
        self.conn.deinit();
    }

    /// Reset SASL negotiation state. A held scram_ex slot is not touched
    /// here: its release needs the Server's pool, so it happens where the
    /// exchange is consumed or where the session is destroyed.
    pub fn resetSasl(self: *Session) void {
        self.sasl_collecting = .none;
        self.sasl_buf_len = 0;
        self.sasl_mechanism = "";
        self.auth_state = .none;
    }

    /// Encode session slot + auth generation into IPC conn_id.
    /// Upper 16 bits = auth_ipc_gen, lower 16 bits = conn.id.
    /// The auth daemon echoes this back unchanged, allowing us to detect
    /// stale responses from a previous session on a reused slot.
    pub fn ipcConnId(self: *const Session) u32 {
        return (@as(u32, self.auth_ipc_gen) << 16) | @as(u32, @intCast(self.conn.id));
    }

    pub fn resetStanza(self: *Session) void {
        self.stanza_kind = .none;
        self.stanza_buf_len = 0;
        self.stanza_overflow = false;
        self.stanza_to = "";
        self.stanza_id = "";
        self.stanza_type = "";
    }

    pub fn clearIq(self: *Session) void {
        self.iq_active = false;
        iq_handler.resetIqPayload(self);
    }

    /// The outcome of handing one outbound element to the send path
    /// (ADR-2). Only `.failed_closed` is a refusal; noteQueueDrop
    /// classifies it (dead fd vs full ring vs oversize).
    pub const SendResult = enum {
        /// Buffered on the live connection.
        queued,
        /// Detached SM session: counted into the unacked queue with no
        /// fd to write to; delivery happens on resume.
        tracked_detached,
        /// Accepted into the bounded spill behind the ring.
        spilled,
        /// Refused: the conn is closed or the outbox is full. The append
        /// already bumped the per-worker drop counter by reason.
        failed_closed,
    };

    /// Queue a complete outbound stanza (message/presence/iq) and count it
    /// for XEP-0198 (S15). Counting is not optional: `<a h='...'/>` maps by
    /// position, so every stanza sent outside this helper shifts the ack
    /// window and makes a later ack discard a stanza the client never saw.
    /// Nonzas (`<r/>`, `<a/>`, features, SASL elements, stream errors) must
    /// go through nonza().
    ///
    /// Compat !void form of stanza() for call sites not yet converted to
    /// the SendResult API: failed_closed maps back to the pre-Outbox
    /// error pair, while tracked_detached is success: a detached SM
    /// session that buffers for resume is delivering, not dropping.
    pub fn queueSendStanza(self: *Session, data: []const u8) !void {
        switch (self.stanza(data)) {
            .queued, .spilled, .tracked_detached => {},
            .failed_closed => return if (self.conn.isClosed())
                error.ConnectionClosed
            else
                error.WriteBufferFull,
        }
    }

    /// Queue a complete outbound stanza (message/presence/iq) and count it
    /// for XEP-0198 (S15, ADR-2). A refused stanza that could still fit
    /// the outbox is tracked anyway: the unacked queue is authoritative,
    /// so a slow-reader refusal lands in replay rather than vanishing.
    /// A stanza longer than the whole outbound bound can never go out;
    /// it stays untracked like the pre-Outbox drop (an SM entry that can
    /// never be sent would wedge the replay queue). A detached session
    /// has no fd; its stanzas go straight to unacked.
    pub fn stanza(self: *Session, data: []const u8) SendResult {
        return self.stanzaBlob(data, null);
    }

    /// stanza() carrying the delivery slot's shared blob (ADR-3, C11): the
    /// unacked queue stores the reference instead of producing a private
    /// copy, so a cross-worker payload is allocated once.
    pub fn stanzaBlob(self: *Session, data: []const u8, blob: ?*delivery_queue_mod.Blob) SendResult {
        if (self.sm_detached) {
            self.smTrackOutbound(data, blob);
            return .tracked_detached;
        }
        return self.finishTrack(data, sendResult(self.conn.append(data)), blob);
    }

    /// stanza() with the queueSendWithFlush policy: one non-blocking
    /// flush first when the outbox cannot fit the stanza whole, so a
    /// buffer the server filled itself is drained rather than torn down.
    pub fn stanzaWithFlush(self: *Session, data: []const u8) SendResult {
        if (self.sm_detached) {
            self.smTrackOutbound(data, null);
            return .tracked_detached;
        }
        return self.finishTrack(data, sendResult(self.conn.appendWithFlush(data)), null);
    }

    /// Append a stanza being replayed after SM resume: stanza-classed like
    /// stanza() but untracked. The unacked queue it replays from is already
    /// the ledger, so re-tracking would count it twice.
    pub fn stanzaReplay(self: *Session, data: []const u8) SendResult {
        return sendResult(self.conn.append(data));
    }

    /// Track after the append: delivered results count like the
    /// pre-Outbox path, and a refused stanza that could fit the bound
    /// counts too: SM replay is where it goes next. The oversize drop
    /// (len > spill_limit) stays untracked.
    fn finishTrack(self: *Session, data: []const u8, r: SendResult, blob: ?*delivery_queue_mod.Blob) SendResult {
        if (r != .failed_closed or data.len <= self.conn.outbox.spill_limit) {
            self.smTrackOutbound(data, blob);
        }
        return r;
    }

    /// Queue a nonza: anything that is not a message/presence/iq stanza:
    /// SM elements, stream features and errors, SASL elements, the stream
    /// close. Never counted for XEP-0198.
    pub fn nonza(self: *Session, data: []const u8) SendResult {
        return sendResult(self.conn.append(data));
    }

    fn sendResult(r: net.AppendResult) SendResult {
        return switch (r) {
            .queued => .queued,
            .spilled => .spilled,
            .failed_closed => .failed_closed,
        };
    }

    /// Point this session's overflow links at the worker's reap list,
    /// beside conn.bindOutbox at accept. Unbound sessions still get the
    /// flag from markOverflow but are never visited by the reaper.
    pub fn bindOverflow(self: *Session, list: *OverflowList) void {
        self.overflow_list = list;
    }

    /// Flag this session's outbound overflow and link it on the bound
    /// worker's overflow-pending list for the batch-end
    /// reapOutboundOverflow. The early return keeps repeated marks (one
    /// slow reader failing many deliveries) at one list node and one reap.
    pub fn markOverflow(self: *Session) void {
        if (self.sm_overflow) return;
        self.sm_overflow = true;
        if (self.overflow_list) |list| list.link(self);
    }

    /// Track an outbound stanza for SM purposes.
    /// Increments sm_out_seq and buffers the stanza in the unacked queue (if resume enabled).
    /// Call this after successfully queueing a complete stanza (message/presence/iq) to the client.
    /// On queue overflow the session is flagged for failure (T178) and reaped
    /// by session_lifecycle.reapOutboundOverflow at the end of the event batch.
    pub fn smTrackOutbound(self: *Session, stanza_data: []const u8, blob: ?*delivery_queue_mod.Blob) void {
        if (!self.sm_enabled) return;
        self.sm_out_seq +%= 1;
        if (self.sm_unacked) |queue| {
            const result = if (blob) |b|
                queue.pushBlob(b)
            else
                queue.push(stanza_data);
            switch (result) {
                .pushed => {},
                // A stanza the client will count but we cannot replay is the
                // same silent-gap class as overflow (S15) — fail the session.
                .alloc_failed, .overflow, .bytes_refused => {
                    self.markOverflow();
                    log.warn("connection {d} SM unacked queue failure ({d} stanzas) — failing session", .{ self.conn.id, sm_state.UNACKED_CAPACITY });
                },
            }
            // T178: give the client the chance to ack before the queue can
            // fill — XEP-0198 only requires acks when the server requests
            // them, so without <r/> a compliant client (Smack) may never ack
            // and overflow-kill would hit innocent busy sessions. One <r/>
            // outstanding at a time; <r/> is not a stanza (not counted in
            // sm_out_seq). Nothing to request from a detached session.
            if (!self.sm_detached and !self.sm_r_outstanding and
                queue.pending() >= sm_state.SM_R_THRESHOLD)
            {
                if (self.nonza("<r xmlns='urn:xmpp:sm:3'/>") == .failed_closed) return;
                self.sm_r_outstanding = true;
            }
        }
    }
};

/// Final TLS-establishment steps shared by the test-only direct driver and
/// the F7 pool completion path. The connection must already own the fd and
/// TLS object and be marked established.
pub fn completeTlsHandshake(self: *Server, id: usize, session: *Session, changes: *ChangeList) void {
    log.info("connection {d} TLS handshake complete", .{id});
    // AGENTS.md: kTLS engagement and cipher must be logged after
    // every handshake; userland fallback is otherwise silent.
    if (session.conn.tls) |*t| {
        log.info("connection {d} tls: {s} cipher={s} ktls tx={} rx={}", .{
            id, t.conn.versionName(), t.conn.cipherName(), t.ktls_tx, t.ktls_rx,
        });
    }
    session.stream.tlsEstablished();
    session.reader.reset();
    session.conn.read_start = 0;
    session.conn.read_end = 0;

    // OpenSSL may have buffered application data internally during the
    // handshake (client pipelines Finished + new stream open). Drain it now;
    // kqueue only reports new socket bytes, not OpenSSL-internal plaintext.
    if (session.conn.tlsPending() > 0) {
        handleReadable(self, id, changes);
    }
    if (self.sessions[id] != null and !session.conn.isClosed()) {
        changes.addRead(session.conn.fd, self.sessionToken(id).toUdata()) catch |err| {
            // Without read interest nothing can drive the session again;
            // closing it lets the client reconnect.
            log.warn("connection {d} read arm after TLS failed ({s}); closing session", .{ id, @errorName(err) });
            session_lifecycle.closeSession(self, id, changes);
        };
    }
}

pub fn continueTlsHandshake(self: *Server, id: usize, session: *Session, changes: *ChangeList) void {
    const complete = session.conn.continueHandshake() catch {
        log.err("connection {d} TLS handshake failed", .{id});
        session_lifecycle.closeSession(self, id, changes);
        return;
    };

    if (complete) {
        completeTlsHandshake(self, id, session, changes);
    } else {
        // Re-arm the appropriate kqueue filter. The write knote is the
        // accept-time DISPATCH registration: a bare enableWrite re-arms
        // it, and the next delivery auto-disables it again (S10).
        if (session.conn.tls_state) |state| {
            const armed = switch (state) {
                .handshake_want_read => changes.addRead(session.conn.fd, self.sessionToken(id).toUdata()),
                .handshake_want_write => changes.enableWrite(session.conn.fd, self.sessionToken(id).toUdata()),
                .established => {},
            };
            armed catch |err| {
                // A handshake with no armed filter would wait forever.
                log.warn("connection {d} TLS handshake re-arm failed ({s}); closing session", .{ id, @errorName(err) });
                session_lifecycle.closeSession(self, id, changes);
            };
        }
    }
}

/// Read and parse all available data from a connection.
///
/// Outer loop drains OpenSSL's internal buffer: after parsing all data from
/// one recv(), if TLS has buffered decrypted bytes (SSL_pending > 0), we
/// recv() again immediately. kqueue only fires on new *socket* data, so
/// without this loop, OpenSSL-buffered data would stall indefinitely.
///
/// The parse loop runs until the parser needs more data (event == null).
/// Per-connection work is naturally bounded by the 8KB read buffer — one
/// recv() produces at most 8KB of XML regardless of element count.
pub fn handleReadable(self: *Server, id: usize, changes: *ChangeList) void {
    const session = self.sessions[id] orelse return;
    if (isStaleSessionEvent(session)) {
        self.stale_event_skips += 1;
        log.debug("connection {d} stale readable event on a detached or closed session, skipped", .{id});
        return;
    }

    while (true) {
        // Read from socket (or OpenSSL's internal buffer via tls.read)
        const n = session.conn.recv() catch |err| {
            switch (err) {
                error.WouldBlock => break,
                else => {
                    log.info("connection {d} recv error: {}", .{ id, err });
                    session_lifecycle.closeSession(self, id, changes);
                    return;
                },
            }
        };

        if (n == 0) {
            log.info("connection {d} closed by peer", .{id});
            session_lifecycle.closeSession(self, id, changes);
            return;
        }

        // Parse all XML events from the read buffer
        const data = session.conn.readableSlice();

        // T160: a TLS ClientHello on the STARTTLS port would otherwise be
        // fed to the XML parser and surface as a misleading
        // InvalidEntityReference. Detect the TLS record header (content
        // type 0x16 = handshake, major version 0x03) on a fresh plaintext
        // stream and close with a clear log line instead.
        if (session.stream.state == .awaiting_stream_open and
            session.conn.tls == null and
            data.len >= 2 and data[0] == 0x16 and data[1] == 0x03)
        {
            log.info("connection {d}: TLS handshake on the STARTTLS port — client is configured for direct TLS, closing", .{id});
            session_lifecycle.forceCloseSession(self, id, changes);
            return;
        }

        // T215: while <proceed/> is queued the peer must wait for the
        // upgrade; any further plaintext, in this segment or a later
        // one, is a protocol violation (RFC 6120 5.4.3.2).
        if (session.stream.state == .starttls_pending) {
            log.info("connection {d} plaintext while STARTTLS pending: policy-violation", .{id});
            sendStreamError(self, session, .policy_violation);
            session.conn.flushSync();
            session_lifecycle.forceCloseSession(self, id, changes);
            return;
        }

        var pos: usize = 0;

        while (true) {
            // The item cap follows authentication: pre-auth elements are
            // negotiation only, and an authenticated client gets a cap no
            // larger than a stanza can be delivered through (H6).
            session.reader.setMaxItemBytes(if (session.stream.isAuthenticated())
                xml.max_item_bytes_authenticated
            else
                xml.max_item_bytes_pre_auth);
            const event = nextInboundEvent(self, session, changes, data, &pos) catch |err| {
                closeOnInboundError(self, session, changes, err);
                return;
            };

            if (event == null) break; // Need more data

            if (session.reader.depth > MAX_ELEMENT_DEPTH) {
                log.warn("connection {d} exceeded max depth ({d})", .{ id, MAX_ELEMENT_DEPTH });
                sendStreamError(self, session, .policy_violation);
                session_lifecycle.forceCloseSession(self, id, changes);
                return;
            }

            const starttls_was_pending = session.stream.state == .starttls_pending;
            processXmlEvent(self, session, event.?, changes);

            if (self.sessions[id] == null) return;

            // T215: anything past the complete <starttls/> element is
            // plaintext read-ahead — a protocol violation (RFC 6120
            // 5.4.3.2).
            if (!starttls_was_pending and
                session.stream.state == .starttls_pending and
                pos < data.len)
            {
                log.info("connection {d} plaintext read-ahead past <starttls/> — policy-violation", .{id});
                sendStreamError(self, session, .policy_violation);
                session.conn.flushSync();
                session_lifecycle.forceCloseSession(self, id, changes);
                return;
            }
            if (session.conn.isTlsHandshaking()) {
                session.conn.consume(pos);
                return;
            }
        }

        session.conn.consume(pos);

        // If OpenSSL has more decrypted data buffered internally, loop
        // to recv() again — kqueue won't fire for it.
        if (session.conn.tlsPending() == 0) break;
    }

    if (self.sessions[id] == null) return;

    if (session.conn.hasPendingWrite()) {
        _ = session.conn.flushSend() catch {};
    }
}

noinline fn closeOnInboundError(
    server: *Server,
    session: *Session,
    changes: *ChangeList,
    err: anyerror,
) void {
    log.warn("connection {d} inbound stanza failed: {}", .{ session.conn.id, err });
    const reason: xmpp.stream.StreamError = if (err == error.ChangeListFull)
        .resource_constraint
    else if (err == error.OutOfMemory or err == error.Unsupported)
        .internal_server_error
    else if (xml.isResourceLimit(err))
        .policy_violation
    else
        .not_well_formed;
    sendStreamError(server, session, reason);
    session.conn.flushSync();
    session_lifecycle.forceCloseSession(server, session.conn.id, changes);
}

fn nextInboundEvent(
    server: *Server,
    session: *Session,
    changes: *ChangeList,
    data: []const u8,
    pos: *usize,
) !?xml.Event {
    if (session.stanza_overflow) try beginRefusal(server, session, changes);
    while (true) {
        if (session.reader.discard_names == null) {
            if (session.reader.next(data, pos)) |event| {
                return event;
            } else |err| {
                if (err != error.ItemTooLong) return err;
                try beginRefusal(server, session, changes);
            }
        }
        switch (try session.reader.discard(data, pos, MAX_ELEMENT_DEPTH)) {
            .need_more => return null,
            .limit => return error.ItemTooLong,
            .done => try answerRefusal(server, session),
        }
    }
}

fn countInboundStanza(session: *Session) void {
    if (!session.sm_enabled) return;
    session.sm_in_h +%= 1;
    session.stanza_sm_counted = true;
}

fn beginRefusal(server: *Server, session: *Session, changes: *ChangeList) !void {
    if (!session.stream.isActive() or session.refusal_header == null or
        session.reader.depth < 2)
        return error.ItemTooLong;
    try session.reader.beginDiscard(.{ .max_depth = MAX_ELEMENT_DEPTH });
    try armDiscardTimer(server, session, changes, xml.discard_timeout_ms);
    if (!session.stanza_sm_counted) countInboundStanza(session);
    session.resetStanza();
    session.clearIq();
    session.bind_pending = false;
    session.bind_collecting_resource = false;
    session.pep_payload.deinit(session.reader.allocator);
    session.pep_payload = .empty;
    session.pres_priority_collecting = false;
    session.pres_priority_len = 0;
}

pub fn armDiscardTimer(
    server: *Server,
    session: *Session,
    changes: *ChangeList,
    delay_ms: u32,
) !void {
    const id = session.conn.id;
    try changes.addTimer(
        discard_timer_base + id,
        delay_ms,
        true,
        server.sessionToken(id).toUdata(),
    );
}

pub fn expireDiscard(server: *Server, session: *Session, changes: *ChangeList) void {
    if (session.sm_detached) return;
    const remaining_ms = session.reader.discardRemainingMs() orelse return;
    if (remaining_ms > 0) {
        armDiscardTimer(server, session, changes, remaining_ms) catch |err|
            closeOnInboundError(server, session, changes, err);
        return;
    }
    log.warn("connection {d}: stanza discard timed out", .{session.conn.id});
    sendStreamError(server, session, .policy_violation);
    session.conn.flushSync();
    session_lifecycle.forceCloseSession(server, session.conn.id, changes);
}

noinline fn answerRefusal(server: *Server, session: *Session) !void {
    const header = session.refusal_header.?;
    log.info("connection {d}: refused oversized {s}", .{ session.conn.id, header.tag });
    if (session.stanza_address_rejected or !header.canReply()) return;
    const to = session.stream.boundFull();
    const from = header.to orelse server.server_host;
    var small: [2048]u8 = undefined;
    var fixed: std.Io.Writer = .fixed(&small);
    if (header.writeRefusal(&fixed, from, to)) |_| {
        queueStanzaOrDrop(session, fixed.buffered(), "size refusal");
    } else |_| {
        if (!std.mem.eql(u8, header.tag, "iq")) return error.ItemTooLong;
        // Decoded bytes can grow by at most six on XML re-escaping.
        const max = 6 * (xml.max_item_bytes_authenticated + to.len) + small.len;
        const buf = try server.allocator.alloc(u8, max);
        defer server.allocator.free(buf);
        var large: std.Io.Writer = .fixed(buf);
        header.writeRefusal(&large, from, to) catch |err| {
            log.warn("connection {d}: cannot serialize size refusal: {}", .{ session.conn.id, err });
            return error.ItemTooLong;
        };
        queueStanzaOrDrop(session, large.buffered(), "size refusal");
    }
}

pub fn processXmlEvent(self: *Server, session: *Session, event: xml.Event, changes: *ChangeList) void {
    switch (event) {
        .xml_declaration => {
            // Expected at stream start, no action needed
        },
        .stream_open => |elem| {
            handleStreamOpen(self, session, elem, changes);
        },
        .stream_close => {
            _ = session.stream.handleClose();
            sendRaw(self, session, "</stream:stream>");
            // Flush the closing tag before teardown so the peer receives it.
            if (session.conn.hasPendingWrite()) {
                session.conn.flushSync();
            }
            session_lifecycle.forceCloseSession(self, session.conn.id, changes);
        },
        .element_start => |elem| {
            if (session.reader.depth == @as(u32, if (elem.self_closing) 1 else 2)) {
                session.stanza_sm_counted = false;
                session.stanza_address_rejected = false;
                session.refusal_header = xml.StanzaHeader.fromElement(elem);
            }
            var e = elem;
            handleElementStart(self, session, &e, changes);
        },
        .element_end => |name| {
            handleElementEnd(self, session, name, changes);
        },
        .text => |text| {
            handleText(self, session, text);
        },
    }
}

pub fn handleStreamOpen(self: *Server, session: *Session, elem: xml.Element, changes: *ChangeList) void {
    // Extract 'to' attribute
    var to: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "to")) {
            to = attr.value;
            break;
        }
    }

    const action = session.stream.handleStreamOpen(to, "1.0");
    executeAction(self, session, action, changes);
}

/// Verdict of enforcePreBindStanzaPolicy (T182).
pub const PreBindVerdict = enum {
    /// Not a message/IQ (e.g. presence) — pre-bind presence stays
    /// silently ignored; caller continues.
    not_stanza,
    /// Stanza addressed to the server itself or the client's own account
    /// — not processed pre-bind, but answered with a not-authorized
    /// stanza error (IQs must always be answered). Connection stays open.
    server_addressed,
    /// Stanza addressed to a third party — RFC 6120 §7.1: MUST NOT be
    /// processed, stream closed with a not-authorized stream error.
    /// The session is destroyed; the caller must return immediately
    /// without touching the session again.
    third_party_closed,
};

/// RFC 6120 §7.1 (T182): enforce the pre-bind stanza policy for a
/// message/IQ element received before resource binding completes.
/// Third-party-addressed stanzas close the stream with a not-authorized
/// stream error; server/account-addressed stanzas are only classified
/// (the caller answers with a stanza error or proceeds for bind/register).
pub fn enforcePreBindStanzaPolicy(self: *Server, session: *Session, elem: xml.Element, changes: *ChangeList) PreBindVerdict {
    const is_message = std.mem.eql(u8, elem.local_name, "message");
    const is_iq = std.mem.eql(u8, elem.local_name, "iq");
    if (!is_message and !is_iq) return .not_stanza;

    var to_attr: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "to")) {
            to_attr = attr.value;
            break;
        }
    }

    // Addressed to the server itself (no 'to', or the bare domain) or to
    // the client's own account (its authenticated bare JID)?
    var server_addressed = to_attr.len == 0 or std.ascii.eqlIgnoreCase(to_attr, self.server_host);
    if (!server_addressed) {
        if (session.stream.authenticated_jid) |aj| {
            // The ingress-prepared 'to' carries a prepared localpart, so
            // the account string prepares the authenticated name under
            // the same profile. A prepared username can be 1023 octets
            // and the domain another 1023, so the buffer must hold a
            // full JID, not just FULL_JID_MAX.
            var acc_buf: [xmpp.max_jid_octets]u8 = undefined;
            var account: []const u8 = "";
            if (prebind_precis_scratch.localpart(aj.local)) |prepared| {
                var acc_fbs = std.io.fixedBufferStream(&acc_buf);
                const aw = acc_fbs.writer();
                aw.writeAll(prepared) catch {};
                aw.writeByte('@') catch {};
                aw.writeAll(aj.domain) catch {};
                account = acc_buf[0..acc_fbs.pos];
            } else |_| {}
            const to_bare = if (std.mem.indexOfScalar(u8, to_attr, '/')) |sp| to_attr[0..sp] else to_attr;
            server_addressed = account.len > 0 and std.mem.eql(u8, to_bare, account);
        }
    }
    if (server_addressed) return .server_addressed;

    log.info("connection {d} {s} to a third party before resource binding — closing stream (not-authorized)", .{ session.conn.id, elem.local_name });
    // writeStreamError includes the closing </stream:stream> tag.
    sendStreamError(self, session, .not_authorized);
    // Flush the error and closing tag before teardown so the client sees them.
    session.conn.flushSync();
    session_lifecycle.forceCloseSession(self, session.conn.id, changes);
    return .third_party_closed;
}

/// Answer a pre-bind stanza addressed to the server/own account with a
/// not-authorized stanza error (T182). Stanza error, not stream error —
/// the connection stays open so the client can proceed to bind. Error
/// stanzas are never answered with further errors (RFC 6120 §8.3.1).
pub fn sendPreBindStanzaError(self: *Server, session: *Session, elem: xml.Element, changes: *ChangeList) void {
    _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
    _ = self;
    var to_attr: []const u8 = "";
    var id_attr: []const u8 = "";
    var type_attr: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "to")) {
            to_attr = attr.value;
        } else if (std.mem.eql(u8, attr.local_name, "id")) {
            id_attr = attr.value;
        } else if (std.mem.eql(u8, attr.local_name, "type")) {
            type_attr = attr.value;
        }
    }
    if (std.mem.eql(u8, type_attr, "error")) return;

    const tag_name: []const u8 = if (std.mem.eql(u8, elem.local_name, "iq")) "iq" else "message";
    var fbs = std.io.fixedBufferStream(&session.write_scratch);
    const w = fbs.writer();
    const reply_xml = stanza: {
        w.writeByte('<') catch break :stanza null;
        w.writeAll(tag_name) catch break :stanza null;
        w.writeAll(" type='error'") catch break :stanza null;
        if (to_attr.len > 0) {
            w.writeAll(" from='") catch break :stanza null;
            xml.escapeWrite(w, to_attr) catch break :stanza null;
            w.writeByte('\'') catch break :stanza null;
        }
        if (id_attr.len > 0) {
            w.writeAll(" id='") catch break :stanza null;
            xml.escapeWrite(w, id_attr) catch break :stanza null;
            w.writeByte('\'') catch break :stanza null;
        }
        w.writeAll("><error type='auth'><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></") catch break :stanza null;
        w.writeAll(tag_name) catch break :stanza null;
        w.writeByte('>') catch break :stanza null;
        break :stanza fbs.getWritten();
    } orelse {
        noteJidOverflow("pre-bind stanza error to connection {d} exceeds {d} bytes; dropped", .{ session.conn.id, session.write_scratch.len });
        return;
    };
    queueStanzaOrDrop(session, reply_xml, "pre-bind stanza error");
}

/// F6: fold local-domain to/from attribute values once at stanza ingress
/// into session-owned buffers, then rebuild elem.attributes onto the
/// prepared spellings. Remote-domain JIDs pass through unchanged. Returns
/// false when a value fails preparation: the caller must stop processing
/// the stanza (a jid-malformed reply has already been queued, except for
/// type='error' stanzas which are dropped silently per RFC 6120 §8.3.1).
pub fn prepareStanzaAddresses(
    self: *Server,
    session: *Session,
    elem: *xml.Element,
    changes: *ChangeList,
) bool {
    // A table wider than the rebuild buffer cannot be rewritten; the
    // scanner's own attribute cap keeps this unreachable in practice.
    if (elem.attributes.len > session.prep_attrs.len) return true;

    // Scan the type first: an early error must still know whether the
    // stanza itself is type='error', wherever the attribute sits.
    var type_str: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "type")) type_str = attr.value;
    }
    const is_error_stanza = std.mem.eql(u8, type_str, "error");

    for (elem.attributes, 0..) |attr, i| {
        var a = attr;
        const buf = if (std.mem.eql(u8, attr.local_name, "to"))
            &session.prep_to_buf
        else if (std.mem.eql(u8, attr.local_name, "from"))
            &session.prep_from_buf
        else
            null;
        if (buf) |b| {
            a.value = xmpp.prepareLocalDomainJid(attr.value, self.server_host, b) catch {
                session.stanza_address_rejected = true;
                if (!session.stream.isActive()) {
                    // RFC 6120 7.1 (T182): a malformed address cannot be
                    // classified, so the pre-bind policy runs on the raw
                    // attributes; third party closes the stream with
                    // not-authorized, server/account-addressed gets the
                    // stanza error, presence stays silently ignored.
                    switch (enforcePreBindStanzaPolicy(self, session, elem.*, changes)) {
                        .third_party_closed, .not_stanza => {},
                        .server_addressed => sendPreBindStanzaError(self, session, elem.*, changes),
                    }
                } else if (!is_error_stanza) {
                    self.sendIngressJidMalformed(session, elem, changes);
                }
                return false;
            };
        }
        session.prep_attrs[i] = a;
    }
    elem.attributes = session.prep_attrs[0..elem.attributes.len];
    return true;
}

pub fn writeJidMalformedReply(buf: []u8, tag_name: []const u8, from: []const u8, to: []const u8, id: []const u8) ?[]const u8 {
    var fbs = std.io.fixedBufferStream(buf);
    const w = fbs.writer();
    w.writeByte('<') catch return null;
    w.writeAll(tag_name) catch return null;
    if (from.len > 0) {
        w.writeAll(" from='") catch return null;
        xml.escapeWrite(w, from) catch return null;
        w.writeByte('\'') catch return null;
    }
    if (to.len > 0) {
        w.writeAll(" to='") catch return null;
        xml.escapeWrite(w, to) catch return null;
        w.writeByte('\'') catch return null;
    }
    w.writeAll(" type='error'") catch return null;
    if (id.len > 0) {
        w.writeAll(" id='") catch return null;
        xml.escapeWrite(w, id) catch return null;
        w.writeByte('\'') catch return null;
    }
    w.writeAll("><error type='modify'><jid-malformed xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></") catch return null;
    w.writeAll(tag_name) catch return null;
    w.writeByte('>') catch return null;
    return fbs.getWritten();
}

pub fn handleElementStart(self: *Server, session: *Session, elem: *xml.Element, changes: *ChangeList) void {
    // If accumulating a message/presence stanza, serialize child elements into buffer
    if (session.stanza_kind != .none) {
        // Detect <priority> child inside presence stanza for RFC 6121 §4.7.2.3
        if (session.stanza_kind == .presence and std.mem.eql(u8, elem.local_name, "priority")) {
            session.pres_priority_collecting = true;
            session.pres_priority_len = 0;
        }
        accumulateStanzaElement(self, session, elem.*);
        return;
    }

    // F6: prepare local-domain to/from once at stanza ingress so every
    // downstream compare and store key sees the folded localpart and the
    // configured domain spelling. The reader reports a top-level open
    // stanza at depth 2 but restores depth to 1 before emitting a
    // self-closing element, so a self-closing element seen at depth 2 is
    // a stanza child, never a stanza.
    const stanza_top = (session.reader.depth == 2 and !elem.self_closing) or
        (session.reader.depth == 1 and elem.self_closing);
    if (stanza_top and
        (std.mem.eql(u8, elem.local_name, "message") or
            std.mem.eql(u8, elem.local_name, "presence") or
            std.mem.eql(u8, elem.local_name, "iq")))
    {
        if (!prepareStanzaAddresses(self, session, elem, changes)) return;
    }

    const ns = elem.namespace_uri;

    // STARTTLS namespace
    if (std.mem.eql(u8, ns, xml.ns.tls)) {
        if (std.mem.eql(u8, elem.local_name, "starttls")) {
            if (elem.self_closing) {
                const action = session.stream.handleStarttls();
                executeAction(self, session, action, changes);
            } else {
                // <starttls></starttls> form: trigger on the close tag so
                // the read-ahead check (T215) sees a complete element.
                session.starttls_close_pending = true;
            }
        }
        return;
    }

    // SASL namespace
    if (std.mem.eql(u8, ns, xml.ns.sasl)) {
        if (std.mem.eql(u8, elem.local_name, "auth")) {
            handleSaslAuth(self, session, elem.*, changes);
        } else if (std.mem.eql(u8, elem.local_name, "response")) {
            // Start collecting SCRAM response text
            session.sasl_collecting = .response;
            session.sasl_buf_len = 0;
        }
        return;
    }

    // Pre-auth IQ for registration (XEP-0077) — in features_sasl state
    if (session.stream.state == .features_sasl or session.stream.state == .sasl_negotiating) {
        if (std.mem.eql(u8, elem.local_name, "iq") and std.mem.eql(u8, ns, xml.ns.client)) {
            // RFC 6120 §7.1 (T182): a pre-auth stanza addressed to a third
            // party is not processed — the stream is closed instead.
            if (enforcePreBindStanzaPolicy(self, session, elem.*, changes) == .third_party_closed) return;
            // Start IQ accumulation for registration
            iq_handler.handleIq(session, elem.*, self.server_host);
            return;
        }
        // IQ child elements during pre-auth registration
        if (session.iq_active) {
            if (session.vcard_collecting) {
                accumulateVcardElement(self, session, elem.*);
                return;
            }
            self.handleIqChild(session, elem.*);
            return;
        }
    }

    // Bind namespace — defer to </iq> so <resource> text is parsed
    if (std.mem.eql(u8, ns, xml.ns.bind)) {
        if (std.mem.eql(u8, elem.local_name, "bind")) {
            session.bind_pending = true;
            session.bind_resource_len = 0;
            session.bind_collecting_resource = false;
        } else if (std.mem.eql(u8, elem.local_name, "resource") and session.bind_pending) {
            session.bind_collecting_resource = true;
            session.bind_resource_len = 0;
        }
        return;
    }

    // XEP-0198: SM resume at features_bind — client sends <resume/> instead of <bind/>
    if (session.stream.state == .features_bind and std.mem.eql(u8, ns, xml.ns.sm)) {
        if (std.mem.eql(u8, elem.local_name, "resume")) {
            c2s_sm.handleSmResume(self, session, elem.*, changes);
        }
        return;
    }

    // Pre-bind IQ wrapper — capture the IQ id for the bind result
    if (!session.stream.isActive() and session.stream.state == .features_bind) {
        // RFC 6120 §7.1 (T182): a stanza addressed to a third party
        // before resource binding is not processed — the stream closes
        // with a not-authorized stream error. The bind wrapper IQ itself
        // is server-addressed and continues below.
        switch (enforcePreBindStanzaPolicy(self, session, elem.*, changes)) {
            .third_party_closed => return,
            .not_stanza => return, // presence pre-bind: silently ignored
            .server_addressed => {},
        }
        if (std.mem.eql(u8, elem.local_name, "iq")) {
            for (elem.attributes) |attr| {
                if (std.mem.eql(u8, attr.local_name, "id")) {
                    // An id too long to mirror must not be staged
                    // truncated: the client would get back a different
                    // id than it sent (S11).
                    if (attr.value.len > session.bind_iq_id_buf.len) {
                        log.warn("connection {d} bind id exceeds {d} bytes, policy-violation", .{ session.conn.id, session.bind_iq_id_buf.len });
                        sendStreamError(self, session, .policy_violation);
                        session.conn.flushSync();
                        session_lifecycle.forceCloseSession(self, session.conn.id, changes);
                        return;
                    }
                    // Keep a session-owned copy and swap the pointer onto
                    // it: the reader slice is gone by the next stanza and
                    // the cross-worker kick path answers later (T220).
                    const n = attr.value.len;
                    @memcpy(session.bind_iq_id_buf[0..n], attr.value[0..n]);
                    session.bind_iq_id_len = n;
                    session.bind_iq_id = session.bind_iq_id_buf[0..n];
                    break;
                }
            }
        } else if (std.mem.eql(u8, elem.local_name, "message")) {
            // Server/account-addressed message pre-bind — not processed,
            // but answered with a not-authorized stanza error.
            sendPreBindStanzaError(self, session, elem.*, changes);
        }
        return;
    }

    // XEP-0352: Client State Indication — stream-level active/inactive signals
    if (std.mem.eql(u8, ns, xml.ns.csi)) {
        if (std.mem.eql(u8, elem.local_name, "active")) {
            session.csi_active = true;
        } else if (std.mem.eql(u8, elem.local_name, "inactive")) {
            session.csi_active = false;
        }
        return;
    }

    // XEP-0198: Stream Management namespace — handle in active or just-bound state
    if (std.mem.eql(u8, ns, xml.ns.sm)) {
        if (std.mem.eql(u8, elem.local_name, "enable")) {
            if (session.stream.isActive()) {
                c2s_sm.handleSmEnable(self, session, elem.*, changes);
            } else {
                // XEP-0198 §3.1: SM enable before resource bind — reject
                c2s_sm.sendSmFailed(self, session, "unexpected-request", changes);
            }
        } else if (std.mem.eql(u8, elem.local_name, "r") and session.sm_enabled) {
            c2s_sm.handleSmRequest(self, session, changes);
        } else if (std.mem.eql(u8, elem.local_name, "a") and session.sm_enabled) {
            // Client acknowledges our stanzas
            session.sm_r_outstanding = false;
            for (elem.attributes) |attr| {
                if (std.mem.eql(u8, attr.local_name, "h")) {
                    const client_h = std.fmt.parseInt(u32, attr.value, 10) catch {
                        // A malformed handled-count cannot be trusted;
                        // parsing it as 0 would silently desync the ack
                        // window (S24). It cannot be echoed back, so no h
                        // is reported on the error.
                        c2s_sm.sendSmHandledCountError(self, session, null, changes);
                        return;
                    };
                    // S24: validate the report before recording it. With a
                    // resume queue the queue is authoritative (it discards
                    // on success); with SM and no resume there is no queue,
                    // so the sent count is checked here. sm_out_h advances
                    // only for an accepted report, so a duplicate or
                    // backwards h cannot corrupt it.
                    const verdict: sm_state.SmUnackedQueue.AckResult = if (session.sm_unacked) |queue|
                        queue.ack(client_h)
                    else
                        sm_state.classifyAck(client_h, session.sm_out_h, session.sm_out_seq);
                    switch (verdict) {
                        .ok => session.sm_out_h = client_h,
                        // XEP-0198 Example 17: h above the number of
                        // stanzas sent fails the stream.
                        .too_high => {
                            c2s_sm.sendSmHandledCountError(self, session, client_h, changes);
                            return;
                        },
                        // A duplicate or out-of-order report discards
                        // nothing and must not move sm_out_h.
                        .backwards => {},
                    }
                    break;
                }
            }
        } else if (std.mem.eql(u8, elem.local_name, "resume") and session.stream.state == .features_bind) {
            c2s_sm.handleSmResume(self, session, elem.*, changes);
        }
        return;
    }

    // RFC 6120 §7.1 (T182): stanzas received before authentication are not
    // processed. Third-party-addressed message/IQ close the stream with a
    // not-authorized stream error; server/account-addressed ones get a
    // stanza error instead (IQs are answered via dispatchIq's pre-bind
    // gate); presence stays silently ignored.
    if (!session.stream.isActive()) {
        switch (enforcePreBindStanzaPolicy(self, session, elem.*, changes)) {
            .third_party_closed, .not_stanza => return,
            .server_addressed => {
                // Client-namespace IQs were handled above (registration /
                // dispatchIq). A server-addressed message is bounced.
                if (std.mem.eql(u8, elem.local_name, "message")) {
                    sendPreBindStanzaError(self, session, elem.*, changes);
                }
                return;
            },
        }
    }

    // Active state — stanzas (message, presence, iq)
    if (session.stream.isActive()) {
        // If we're inside an IQ stanza, handle child elements
        if (session.iq_active) {
            if (session.vcard_collecting) {
                accumulateVcardElement(self, session, elem.*);
                return;
            }
            self.handleIqChild(session, elem.*);
            return;
        }

        if (std.mem.eql(u8, elem.local_name, "message")) {
            countInboundStanza(session);
            handleMessage(self, session, elem.*, changes);
        } else if (std.mem.eql(u8, elem.local_name, "presence")) {
            countInboundStanza(session);
            handlePresence(self, session, elem.*, changes);
        } else if (std.mem.eql(u8, elem.local_name, "iq")) {
            countInboundStanza(session);
            self.handleIq(session, elem.*, changes);
        }
    }
}

pub fn handleText(self: *Server, session: *Session, text: []const u8) void {
    // Stanza content accumulation (message/presence body text)
    if (session.stanza_kind != .none) {
        // Also capture <priority> text for presence stanzas (RFC 6121 §4.7.2.3)
        if (session.pres_priority_collecting) {
            const remaining = session.pres_priority_buf.len - session.pres_priority_len;
            const to_copy: u8 = @intCast(@min(text.len, remaining));
            if (to_copy > 0) {
                @memcpy(session.pres_priority_buf[session.pres_priority_len .. session.pres_priority_len + to_copy], text[0..to_copy]);
                session.pres_priority_len += to_copy;
            }
        }
        accumulateStanzaText(self, session, text);
        return;
    }

    // Bind resource text accumulation
    if (session.bind_collecting_resource) {
        const remaining = session.bind_resource_buf.len - session.bind_resource_len;
        const to_copy = @min(text.len, remaining);
        if (to_copy > 0) {
            @memcpy(session.bind_resource_buf[session.bind_resource_len .. session.bind_resource_len + to_copy], text[0..to_copy]);
            session.bind_resource_len += to_copy;
        }
        return;
    }

    // vCard XML text accumulation (for vcard-temp SET)
    if (session.vcard_collecting) {
        accumulateVcardText(self, session, text);
        return;
    }

    // Registration text accumulation (XEP-0077)
    if (session.reg_collecting_username) {
        const remaining = session.reg_username_buf.len - session.reg_username_len;
        const to_copy = @min(text.len, remaining);
        if (text.len > remaining) session.reg_field_overflow = true;
        if (to_copy > 0) {
            @memcpy(session.reg_username_buf[session.reg_username_len .. session.reg_username_len + to_copy], text[0..to_copy]);
            session.reg_username_len += to_copy;
        }
        return;
    }
    if (session.reg_collecting_password) {
        const remaining = session.reg_password_buf.len - session.reg_password_len;
        const to_copy = @min(text.len, remaining);
        if (text.len > remaining) session.reg_field_overflow = true;
        if (to_copy > 0) {
            @memcpy(session.reg_password_buf[session.reg_password_len .. session.reg_password_len + to_copy], text[0..to_copy]);
            session.reg_password_len += to_copy;
        }
        return;
    }
    if (session.reg_collecting_invite) {
        const remaining = session.reg_invite_buf.len - session.reg_invite_len;
        const to_copy = @min(text.len, remaining);
        if (text.len > remaining) session.reg_field_overflow = true;
        if (to_copy > 0) {
            @memcpy(session.reg_invite_buf[session.reg_invite_len .. session.reg_invite_len + to_copy], text[0..to_copy]);
            session.reg_invite_len += to_copy;
        }
        return;
    }

    // Roster <group> text accumulation
    if (session.iq_roster_collecting_group) {
        const remaining = session.iq_roster_group_text_buf.len - session.iq_roster_group_text_len;
        const to_copy = @min(text.len, remaining);
        if (to_copy > 0) {
            @memcpy(session.iq_roster_group_text_buf[session.iq_roster_group_text_len .. session.iq_roster_group_text_len + to_copy], text[0..to_copy]);
            session.iq_roster_group_text_len += to_copy;
        }
        return;
    }

    // MAM query text accumulation (field values, RSM elements)
    if (session.mam_collecting != .none) {
        const remaining = session.mam_text_buf.len - session.mam_text_len;
        const to_copy = @min(text.len, remaining);
        if (to_copy > 0) {
            @memcpy(session.mam_text_buf[session.mam_text_len .. session.mam_text_len + to_copy], text[0..to_copy]);
            session.mam_text_len += to_copy;
        }
        return;
    }

    if (session.sasl_collecting == .none) return;

    // Accumulate text into SASL buffer
    const remaining = session.sasl_buf.len - session.sasl_buf_len;
    const to_copy = @min(text.len, remaining);
    if (to_copy > 0) {
        @memcpy(session.sasl_buf[session.sasl_buf_len .. session.sasl_buf_len + to_copy], text[0..to_copy]);
        session.sasl_buf_len += to_copy;
    }
}

pub fn handleElementEnd(self: *Server, session: *Session, name: []const u8, changes: *ChangeList) void {
    // <starttls></starttls> form (T215): upgrade on the close tag.
    if (session.starttls_close_pending) {
        session.starttls_close_pending = false;
        const local = if (std.mem.lastIndexOfScalar(u8, name, ':')) |c| name[c + 1 ..] else name;
        if (std.mem.eql(u8, local, "starttls")) {
            const action = session.stream.handleStarttls();
            executeAction(self, session, action, changes);
            return;
        }
    }
    // Stanza accumulation — child close tag or stanza dispatch
    if (session.stanza_kind != .none) {
        if (session.reader.depth > 1) {
            // Still inside the stanza — accumulate the child close tag
            accumulateStanzaClose(self, session, name);
            // Stop collecting <priority> text on </priority>
            if (session.pres_priority_collecting and std.mem.eql(u8, name, "priority")) {
                session.pres_priority_collecting = false;
            }
        } else {
            // Stanza complete (depth back to stream level): route to targets.
            // The accumulation buffer holds only a partial stanza after
            // overflow; never deliver it. Scanner token caps do not replace
            // this whole-stanza limit.
            if (session.stanza_overflow) {
                log.warn("connection {d} stanza exceeds {d} bytes: policy-violation", .{ session.conn.id, session.stanza_buf.len });
                sendStreamError(self, session, .policy_violation);
                session.conn.flushSync();
                session_lifecycle.forceCloseSession(self, session.conn.id, changes);
                return;
            }
            if (session.stanza_kind == .presence and session.stanza_to.len == 0) {
                // Own presence (no 'to') — update availability + broadcast
                presence_handler.dispatchPresence(self, session, changes);
            } else {
                // Message, IQ, or directed/subscription presence — route to target
                if (session.stanza_kind == .presence and presence_handler.isSubscriptionType(session.stanza_type)) {
                    const ptype = xmpp.PresenceType.fromString(session.stanza_type);
                    const inner_xml = session.stanza_buf[0..session.stanza_buf_len];
                    presence_handler.dispatchSubscription(self, session, ptype, inner_xml, changes);
                } else {
                    dispatchStanza(self, session, changes);
                }
            }
        }
        return;
    }

    // Bind accumulation — stop resource collection, dispatch on </iq>
    if (session.bind_pending) {
        if (session.bind_collecting_resource) {
            session.bind_collecting_resource = false;
        }
        if (session.reader.depth == 1) {
            // </iq> at stream-child level — perform bind with collected resource
            const resource = session.bind_resource_buf[0..session.bind_resource_len];
            if (!session_lifecycle.handleBind(self, session, resource, changes)) {
                return; // session was destroyed (AlreadyBound conflict) — do not touch it
            }
            session.bind_pending = false;
            session.bind_resource_len = 0;
            // T220: if the bind is parked on a cross-worker kick, the IQ id
            // must survive until completeBindAfterKick emits the final
            // result. session_lifecycle clears it on final answer.
            if (!session.bind_kick_pending) {
                session.bind_iq_id = "";
                session.bind_iq_id_len = 0;
            }
            return;
        }
        return;
    }

    // Pre-bind IQ that was not a bind request — IQs MUST always be
    // answered (RFC 6120 §7.6 / T182): reply not-authorized, stanza
    // error only, the connection stays open.
    if (session.stream.state == .features_bind and session.reader.depth == 1 and session.bind_iq_id.len > 0) {
        iq_handler.sendIqErrorWithType(self, session, session.bind_iq_id, "auth", "not-authorized");
        session.bind_iq_id = "";
        session.bind_iq_id_len = 0;
        return;
    }

    // SASL text accumulation
    switch (session.sasl_collecting) {
        .auth => {
            processSaslAuthComplete(self, session, changes);
            return;
        },
        .response => {
            processSaslResponseComplete(self, session, changes);
            return;
        },
        .none => {},
    }

    // vCard/PEP XML close tag accumulation
    if (session.iq_active and session.vcard_collecting) {
        if (session.reader.depth > session.vcard_collect_depth) {
            accumulateVcardClose(self, session, name);
        } else {
            // Reached the depth where collecting started — stop.
            // For vCard (depth=2), include the closing tag (stores full <vCard>...</vCard>).
            // For PEP items (depth>2), skip the closing </item> tag (stores inner payload only).
            if (session.vcard_collect_depth <= 2) {
                accumulateVcardClose(self, session, name);
            }
            session.vcard_collecting = false;
        }
    }

    // Roster <group> text — commit on </group>
    if (session.iq_active and session.iq_roster_collecting_group) {
        session.iq_roster_collecting_group = false;
        const group_text = session.iq_roster_group_text_buf[0..session.iq_roster_group_text_len];
        if (group_text.len == 0) {
            session.iq_roster_has_empty_group = true;
        } else {
            // Check for duplicate via FNV-1a hash
            const hash = std.hash.Fnv1a_64.hash(group_text);
            var is_dup = false;
            for (session.iq_roster_group_hashes[0..session.iq_roster_group_hash_count]) |h| {
                if (h == hash) {
                    is_dup = true;
                    break;
                }
            }
            if (is_dup) {
                session.iq_roster_has_duplicate_group = true;
            } else if (session.iq_roster_group_hash_count < session.iq_roster_group_hashes.len) {
                session.iq_roster_group_hashes[session.iq_roster_group_hash_count] = hash;
                session.iq_roster_group_hash_count += 1;
                // Append to serialized groups buffer: [len_be(2) | text]
                const needed = 2 + group_text.len;
                if (session.iq_roster_groups_len + needed <= session.iq_roster_groups_buf.len) {
                    std.mem.writeInt(u16, session.iq_roster_groups_buf[session.iq_roster_groups_len..][0..2], @intCast(group_text.len), .big);
                    @memcpy(session.iq_roster_groups_buf[session.iq_roster_groups_len + 2 .. session.iq_roster_groups_len + needed], group_text);
                    session.iq_roster_groups_len += needed;
                }
            }
        }
    }

    // Registration text — stop collecting on </username>, </password> or </value>
    if (session.iq_active and session.reg_collecting_username) {
        session.reg_collecting_username = false;
    }
    if (session.iq_active and session.reg_collecting_password) {
        session.reg_collecting_password = false;
    }
    if (session.iq_active and session.reg_collecting_invite) {
        session.reg_collecting_invite = false;
    }

    // MAM text accumulation — commit collected text on element close
    if (session.iq_active and session.mam_collecting != .none) {
        iq_handler.commitMamText(session);
    }

    // IQ stanza dispatch — when the IQ closes (depth back to stream child level)
    if (session.iq_active and session.reader.depth == 1) {
        self.dispatchIq(session, changes);
    }
}

pub fn handleSaslAuth(self: *Server, session: *Session, elem: xml.Element, changes: *ChangeList) void {
    // Get mechanism from attribute
    var mechanism: []const u8 = "";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "mechanism")) {
            mechanism = attr.value;
            break;
        }
    }

    // Tell the stream FSM we're starting SASL
    const action = session.stream.handleSaslAuth(mechanism);
    switch (action) {
        .begin_sasl => {
            // Start collecting the initial response text content
            session.sasl_collecting = .auth;
            session.sasl_buf_len = 0;
            session.sasl_mechanism = mechanism;
        },
        else => executeAction(self, session, action, changes),
    }
}

/// Called when </auth> is reached — we have the full base64 payload.
pub fn processSaslAuthComplete(self: *Server, session: *Session, changes: *ChangeList) void {
    session.sasl_collecting = .none;

    if (!self.ipc.connected) {
        log.warn("connection {d} auth request but no auth daemon", .{session.conn.id});
        // Retryable: the reconnect timer re-links the auth daemon.
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return;
    }

    // Decode base64 from XML into raw SASL payload
    const b64_data = session.sasl_buf[0..session.sasl_buf_len];
    var decoded_buf: [3072]u8 = undefined;
    const decoded = stanza_writer.b64Decode(b64_data, &decoded_buf) orelse {
        log.warn("connection {d} invalid base64 in SASL auth", .{session.conn.id});
        const fail_action = session.stream.saslFailure("not-authorized");
        executeAction(self, session, fail_action, changes);
        return;
    };

    // Determine mechanism ID
    const mech_id = ipc_protocol.MechanismId.fromName(session.sasl_mechanism) orelse {
        const fail_action = session.stream.saslFailure("not-authorized");
        executeAction(self, session, fail_action, changes);
        return;
    };

    // Extract channel binding data from TLS session. An allocation
    // failure is not "no binding": the exchange fails closed rather than
    // silently downgrading a -PLUS client to an unbound exchange.
    const cb = session.conn.getChannelBinding() catch {
        log.warn("connection {d} channel binding unavailable (allocation failure)", .{session.conn.id});
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return;
    };

    // Increment generation before encoding — the response must carry this gen
    session.auth_ipc_gen +%= 1;

    if (mech_id == .scram_sha_256) {
        processScramAuthComplete(self, session, decoded, cb, changes);
        return;
    }

    // Send AuthRequest to auth daemon (PLAIN and OAUTHBEARER are unchanged
    // one-round-trip auth_request exchanges).
    self.ipc.send(.{
        .auth_request = .{
            .conn_id = session.ipcConnId(),
            .mechanism = mech_id,
            .client_ip = session.conn.peerAddr(),
            .cb_type = cb.cb_type,
            .cb_data = cb.data,
            .username = "", // auth daemon extracts from payload
            .payload = decoded,
        },
    }) catch {
        log.err("connection {d} failed to send auth request via IPC", .{session.conn.id});
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return;
    };

    session.auth_state = .awaiting_result;

    // Write interest: reconcileIpcWriteInterest (S10).
}

/// SCRAM client-first under protocol v2 (ADR-6): park the exchange pieces,
/// consult the params cache, and either issue the challenge inline or take
/// one params round trip to the auth daemon.
fn processScramAuthComplete(self: *Server, session: *Session, client_first: []const u8, cb: anytype, changes: *ChangeList) void {
    const parsed = sasl.scram.parseClientFirst(client_first) catch {
        log.warn("connection {d} malformed SCRAM client-first", .{session.conn.id});
        const fail_action = session.stream.saslFailure("not-authorized");
        executeAction(self, session, fail_action, changes);
        return;
    };

    const ex = self.scramExchangeAcquire(session) orelse {
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return;
    };

    if (parsed.bare.len > ex.bare_buf.len or
        parsed.raw_name.len > ex.user_buf.len or
        parsed.client_nonce.len > ex.cnonce_buf.len or
        cb.data.len > ex.cb_buf.len)
    {
        const fail_action = session.stream.saslFailure("not-authorized");
        executeAction(self, session, fail_action, changes);
        return;
    }
    ex.gs2_flag = parsed.gs2_flag;
    @memcpy(ex.bare_buf[0..parsed.bare.len], parsed.bare);
    ex.bare_len = parsed.bare.len;
    @memcpy(ex.user_buf[0..parsed.raw_name.len], parsed.raw_name);
    ex.user_len = parsed.raw_name.len;
    @memcpy(ex.cnonce_buf[0..parsed.client_nonce.len], parsed.client_nonce);
    ex.cnonce_len = parsed.client_nonce.len;
    ex.cb_type = cb.cb_type;
    @memcpy(ex.cb_buf[0..cb.data.len], cb.data);
    ex.cb_len = cb.data.len;

    if (self.scramParamsLookup(ex.user_buf[0..ex.user_len])) |params| {
        if (!sendScramChallenge(self, session, params.salt[0..], params.iterations, changes)) return;
        session.auth_state = .awaiting_client_final;
        return;
    }

    // Cache miss: one lookup round trip. The raw n= name is enough for the
    // daemon to prepare it and answer a deterministic fake for unknown users.
    self.ipc.send(.{ .scram_params_request = .{
        .conn_id = session.ipcConnId(),
        .username = ex.user_buf[0..ex.user_len],
        .client_ip = session.conn.peerAddr(),
    } }) catch {
        log.err("connection {d} failed to send scram params request via IPC", .{session.conn.id});
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return;
    };
    session.auth_state = .awaiting_params;
}

/// Build server-first ("r=cnonce+snonce,s=b64(salt),i=iters") from the
/// parked client nonce plus (cached or replied) params, and send it as the
/// SASL <challenge>. False when the send could not be staged.
pub fn sendScramChallenge(self: *Server, session: *Session, salt: []const u8, iterations: u32, changes: *ChangeList) bool {
    const ex = self.scramExchangeOf(session) orelse {
        // A challenge without a parked exchange is a caller bug.
        std.debug.assert(false);
        return false;
    };
    const cnonce = ex.cnonce_buf[0..ex.cnonce_len];

    // The server nonce carries this core's issue time (u64 seconds) plus
    // 18 random bytes; the auth daemon's freshness window bounds how long
    // it can be replayed, and the client proof covers the timestamp.
    var snonce_b64: [sasl.scram.server_nonce_b64_len]u8 = undefined;
    const snonce = sasl.scram.mintServerNonce(&snonce_b64, std.time.timestamp());
    const encoder = std.base64.standard.Encoder;

    var salt_b64: [44]u8 = undefined;
    const enc_len = encoder.calcSize(salt.len);
    if (enc_len > salt_b64.len) {
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return false;
    }
    const salt_enc = encoder.encode(salt_b64[0..enc_len], salt);

    var fbs = std.io.fixedBufferStream(&ex.sfirst_buf);
    fbs.writer().print("r={s}{s},s={s},i={d}", .{ cnonce, snonce, salt_enc, iterations }) catch {
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return false;
    };
    ex.sfirst_len = fbs.pos;

    // <challenge> carries the server-first base64'd, matching the old
    // daemon-built path byte for byte.
    var xml_fbs = std.io.fixedBufferStream(&session.write_scratch);
    const w = xml_fbs.writer();
    const challenge_xml = stanza: {
        w.writeAll("<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>") catch break :stanza null;
        stanza_writer.b64EncodeWrite(w, ex.sfirst_buf[0..ex.sfirst_len]) catch break :stanza null;
        w.writeAll("</challenge>") catch break :stanza null;
        break :stanza xml_fbs.getWritten();
    } orelse {
        noteDrop("SCRAM challenge to connection {d} exceeds {d} bytes; dropped", .{ session.conn.id, session.write_scratch.len });
        return false;
    };
    if (session.nonza(challenge_xml) == .failed_closed) {
        noteSendDrop(session, challenge_xml, "SCRAM challenge");
        return false;
    }
    return true;
}

/// Called when </response> is reached: the client-final for a parked v2
/// SCRAM exchange goes to the auth daemon in one scram_verify.
pub fn processSaslResponseComplete(self: *Server, session: *Session, changes: *ChangeList) void {
    session.sasl_collecting = .none;

    // A <response> is only meaningful after this core issued a challenge;
    // there is no other multi-step SASL element left under protocol v2.
    if (session.auth_state != .awaiting_client_final) {
        log.warn("connection {d} SASL response with no SCRAM challenge in flight", .{session.conn.id});
        const fail_action = session.stream.saslFailure("not-authorized");
        executeAction(self, session, fail_action, changes);
        return;
    }

    if (!self.ipc.connected) {
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return;
    }

    // Decode base64
    const b64_data = session.sasl_buf[0..session.sasl_buf_len];
    var decoded_buf: [3072]u8 = undefined;
    const decoded = stanza_writer.b64Decode(b64_data, &decoded_buf) orelse {
        log.warn("connection {d} invalid base64 in SASL response", .{session.conn.id});
        const fail_action = session.stream.saslFailure("not-authorized");
        executeAction(self, session, fail_action, changes);
        return;
    };

    const ex = self.scramExchangeOf(session) orelse {
        // awaiting_client_final without a parked exchange is a caller bug.
        std.debug.assert(false);
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        return;
    };

    self.ipc.send(.{ .scram_verify = .{
        .conn_id = session.ipcConnId(),
        .client_ip = session.conn.peerAddr(),
        .cb_type = ex.cb_type,
        .cb_data = ex.cb_buf[0..ex.cb_len],
        .gs2_flag = ex.gs2_flag,
        .client_first_bare = ex.bare_buf[0..ex.bare_len],
        .server_first = ex.sfirst_buf[0..ex.sfirst_len],
        .client_final = decoded,
    } }) catch {
        log.err("connection {d} failed to send SCRAM verify via IPC", .{session.conn.id});
        const fail_action = session.stream.saslFailure("temporary-auth-failure");
        executeAction(self, session, fail_action, changes);
        self.scramExchangeRelease(session);
        return;
    };

    // The parked pieces were consumed into the wire message; the slot goes
    // back now rather than with the reply. A scram_stale answer carries the
    // username itself so eviction does not need this state.
    self.scramExchangeRelease(session);
    session.auth_state = .awaiting_result;

    // Write interest: reconcileIpcWriteInterest (S10).
}

pub fn handleMessage(self: *Server, session: *Session, elem: xml.Element, changes: *ChangeList) void {
    // Extract attributes for routing (saved for dispatch on stanza close)
    var to_str: []const u8 = "";
    var id_str: []const u8 = "";
    var type_str: []const u8 = "normal";
    for (elem.attributes) |attr| {
        if (std.mem.eql(u8, attr.local_name, "to")) to_str = attr.value;
        if (std.mem.eql(u8, attr.local_name, "id")) id_str = attr.value;
        if (std.mem.eql(u8, attr.local_name, "type")) type_str = attr.value;
    }

    if (to_str.len == 0) return;

    // Start stanza accumulation — child content (body, thread, etc.) will be
    // serialized into stanza_buf. On </message>, dispatchStanza() constructs
    // the full stanza with rewritten 'from' and routes to target session(s).
    session.stanza_kind = .message;
    session.stanza_buf_len = 0;
    session.stanza_to = to_str;
    session.stanza_id = id_str;
    session.stanza_type = type_str;

    // Self-closing message (no children) — dispatch immediately
    if (elem.self_closing) {
        dispatchStanza(self, session, changes);
    }
}

/// Serialize a child element opening tag into the stanza accumulation buffer.
/// On overflow the whole stanza is marked bad and never dispatched (E5).
pub fn accumulateStanzaElement(self: *Server, session: *Session, elem: xml.Element) void {
    _ = self;
    if (session.stanza_overflow) return;
    var fbs = std.io.fixedBufferStream(session.stanza_buf[session.stanza_buf_len..]);
    stanza_writer.writeStanzaOpenTag(fbs.writer(), elem) catch {
        session.stanza_overflow = true;
        return;
    };
    session.stanza_buf_len += fbs.pos;
}

/// Serialize text content (XML-escaped) into the stanza accumulation buffer.
pub fn accumulateStanzaText(self: *Server, session: *Session, text: []const u8) void {
    _ = self;
    if (session.stanza_overflow) return;
    var fbs = std.io.fixedBufferStream(session.stanza_buf[session.stanza_buf_len..]);
    stanza_writer.xmlEscapeWrite(fbs.writer(), text) catch {
        session.stanza_overflow = true;
        return;
    };
    session.stanza_buf_len += fbs.pos;
}

/// Serialize a child element close tag into the stanza accumulation buffer.
pub fn accumulateStanzaClose(self: *Server, session: *Session, name: []const u8) void {
    _ = self;
    if (session.stanza_overflow) return;
    var fbs = std.io.fixedBufferStream(session.stanza_buf[session.stanza_buf_len..]);
    stanza_writer.writeStanzaCloseTag(fbs.writer(), name) catch {
        session.stanza_overflow = true;
        return;
    };
    session.stanza_buf_len += fbs.pos;
}

pub fn writeVcardElement(session: *Session, elem: xml.Element) !usize {
    var fbs = std.io.fixedBufferStream(session.vcard_buf[session.vcard_buf_len..]);
    const w = fbs.writer();

    try w.writeByte('<');
    try w.writeAll(elem.name);

    if (elem.namespace_uri.len > 0 and !std.mem.eql(u8, elem.namespace_uri, xml.ns.client) and
        !std.mem.eql(u8, elem.namespace_uri, "vcard-temp"))
    {
        if (elem.prefix.len > 0) {
            try w.writeAll(" xmlns:");
            try w.writeAll(elem.prefix);
            try w.writeAll("='");
            try xml.escapeWrite(w, elem.namespace_uri);
            try w.writeByte('\'');
        } else {
            try w.writeAll(" xmlns='");
            try xml.escapeWrite(w, elem.namespace_uri);
            try w.writeByte('\'');
        }
    }

    for (elem.attributes) |attr| {
        try w.writeByte(' ');
        try w.writeAll(attr.name);
        try w.writeAll("='");
        try stanza_writer.xmlEscapeWrite(w, attr.value);
        try w.writeByte('\'');
    }

    if (elem.self_closing) {
        try w.writeAll("/>");
    } else {
        try w.writeByte('>');
    }
    return fbs.pos;
}

pub fn accumulateVcardElement(self: *Server, session: *Session, elem: xml.Element) void {
    if (session.pep_collecting) {
        accumulatePepElement(self, session, elem);
        return;
    }
    if (session.vcard_overflow) return;
    const written = writeVcardElement(session, elem) catch {
        session.vcard_overflow = true;
        return;
    };
    session.vcard_buf_len += written;
}

pub fn accumulateVcardText(self: *Server, session: *Session, text: []const u8) void {
    if (session.pep_collecting) {
        accumulatePepText(self, session, text);
        return;
    }
    if (session.vcard_overflow) return;
    var fbs = std.io.fixedBufferStream(session.vcard_buf[session.vcard_buf_len..]);
    stanza_writer.xmlEscapeWrite(fbs.writer(), text) catch {
        session.vcard_overflow = true;
        return;
    };
    session.vcard_buf_len += fbs.pos;
}

pub fn accumulateVcardClose(self: *Server, session: *Session, name: []const u8) void {
    if (session.pep_collecting) {
        accumulatePepClose(self, session, name);
        return;
    }
    if (session.vcard_overflow) return;
    var fbs = std.io.fixedBufferStream(session.vcard_buf[session.vcard_buf_len..]);
    const w = fbs.writer();
    w.writeAll("</") catch {
        session.vcard_overflow = true;
        return;
    };
    w.writeAll(name) catch {
        session.vcard_overflow = true;
        return;
    };
    w.writeByte('>') catch {
        session.vcard_overflow = true;
        return;
    };
    session.vcard_buf_len += fbs.pos;
}

pub fn accumulatePepElement(self: *Server, session: *Session, elem: xml.Element) void {
    const a = self.allocator;
    const w = session.pep_payload.writer(a);
    w.writeByte('<') catch return;
    w.writeAll(elem.name) catch return;

    if (elem.namespace_uri.len > 0 and !std.mem.eql(u8, elem.namespace_uri, xml.ns.client) and
        !std.mem.eql(u8, elem.namespace_uri, xml.ns.pubsub))
    {
        // Escaped: the scanner decodes entities, so a raw write lets a
        // quote close the attribute and inject markup (S1).
        if (elem.prefix.len > 0) {
            w.writeAll(" xmlns:") catch return;
            w.writeAll(elem.prefix) catch return;
            w.writeAll("='") catch return;
            xml.escapeWrite(w, elem.namespace_uri) catch return;
            w.writeByte('\'') catch return;
        } else {
            w.writeAll(" xmlns='") catch return;
            xml.escapeWrite(w, elem.namespace_uri) catch return;
            w.writeByte('\'') catch return;
        }
    }

    for (elem.attributes) |attr| {
        w.writeByte(' ') catch return;
        w.writeAll(attr.name) catch return;
        w.writeAll("='") catch return;
        xml.escapeWrite(w, attr.value) catch return;
        w.writeByte('\'') catch return;
    }

    if (elem.self_closing) {
        w.writeAll("/>") catch return;
    } else {
        w.writeByte('>') catch return;
    }
}

pub fn accumulatePepText(self: *Server, session: *Session, text: []const u8) void {
    xml.escapeWrite(session.pep_payload.writer(self.allocator), text) catch return;
}

pub fn accumulatePepClose(self: *Server, session: *Session, name: []const u8) void {
    const a = self.allocator;
    session.pep_payload.appendSlice(a, "</") catch return;
    session.pep_payload.appendSlice(a, name) catch return;
    session.pep_payload.append(a, '>') catch return;
}

pub fn dispatchStanza(self: *Server, session: *Session, changes: *ChangeList) void {
    if (session.stanza_kind == .presence and
        presence_handler.dispatchMucPresence(self, session, changes)) return;
    router.dispatchStanza(self, session, changes);
}

pub fn handlePresence(self: *Server, session: *Session, elem: xml.Element, changes: *ChangeList) void {
    presence_handler.handlePresence(self, session, elem, changes);
}

pub fn executeAction(self: *Server, session: *Session, action: xmpp.StreamAction, _: *ChangeList) void {
    var fbs = std.io.fixedBufferStream(&session.write_scratch);
    const writer = fbs.writer();

    switch (action) {
        .send_stream_open => |params| {
            xmpp.stream.writeStreamOpen(writer, params) catch return;
            if (session.nonza(fbs.getWritten()) == .failed_closed) return;
            session.stream.response_opened = true;

            // Immediately send features after stream open
            if (session.stream.getFeatures()) |features| {
                var fbs2 = std.io.fixedBufferStream(session.write_scratch[fbs.pos..]);
                xmpp.stream.writeFeatures(fbs2.writer(), self.applyDynamicMechanisms(features)) catch return;
                if (session.nonza(fbs2.getWritten()) == .failed_closed) return;
            }
        },
        .send_features => |features| {
            xmpp.stream.writeFeatures(writer, self.applyDynamicMechanisms(features)) catch return;
            if (session.nonza(fbs.getWritten()) == .failed_closed) return;
        },
        .send_tls_proceed, .start_tls => {
            writer.writeAll("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>") catch return;
            if (session.nonza(fbs.getWritten()) == .failed_closed) return;
            // T215: the handshake starts only after the plaintext
            // <proceed/> has fully flushed; leftover bytes would be
            // written through the TLS record layer. The batch tail (or
            // handleWritable) completes the upgrade once the outbox
            // drains: readableSlice() is only honest after consume(),
            // so no upgrade decision may be taken inside the parse.
        },
        .send_sasl_success => |server_final| {
            writer.writeAll("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>") catch return;
            writer.writeAll(server_final) catch return;
            writer.writeAll("</success>") catch return;
            if (session.nonza(fbs.getWritten()) == .failed_closed) return;
            // Reset XML reader and clear read buffer for post-SASL stream restart
            // (same treatment as post-STARTTLS at line ~706)
            session.reader.reset();
            session.conn.read_start = 0;
            session.conn.read_end = 0;
        },
        .send_sasl_failure => |reason| {
            writer.writeAll("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><") catch return;
            writer.writeAll(reason) catch return;
            writer.writeAll("/></failure>") catch return;
            if (session.nonza(fbs.getWritten()) == .failed_closed) return;
        },
        .send_bind_result => {
            writer.writeAll("<iq type='result'") catch return;
            if (session.bind_iq_id.len > 0) {
                writer.writeAll(" id='") catch return;
                xml.escapeWrite(writer, session.bind_iq_id) catch return;
                writer.writeByte('\'') catch return;
            }
            writer.writeAll("><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>") catch return;
            xml.escapeWrite(writer, session.stream.boundFull()) catch return;
            writer.writeAll("</jid></bind></iq>") catch return;
            if (session.stanza(fbs.getWritten()) == .failed_closed) return;
        },
        .send_error => |err| {
            sendStreamError(self, session, err);
        },
        .session_established => {
            // Nothing to send — session is now active
        },
        .close => {
            writer.writeAll("</stream:stream>") catch return;
            if (session.nonza(fbs.getWritten()) == .failed_closed) return;
        },
        .none, .begin_sasl, .send_sasl_challenge => {},
    }
}

/// One bounded outbox flush for a live session, shared by the
/// fd_writable event and the worker's end-of-iteration dirty walk
/// (ADR-2). EVFILT_WRITE arms only on a real EAGAIN (want_write) or a
/// spent budget: the accept-time DISPATCH knote re-arms with a bare
/// enableWrite and every delivery auto-disables it. A want_read stall
/// marks flush_want_read so the next readable event re-drives the
/// flush through the dirty list. The deferred continuations run on
/// every drain path, not just the fd_writable event: a batch-tail
/// drain arms nothing, so they would never fire otherwise. Returns
/// false when the flush error or a failed STARTTLS upgrade closed the
/// session: callers must stop touching it.
pub fn flushSessionOutbox(self: *Server, session: *Session, changes: *ChangeList) bool {
    if (session.tls_deferred_until_ms != 0) return true;
    const conn = &session.conn;
    switch (conn.flushOutbox(connection_mod.FLUSH_BUDGET_BYTES)) {
        .drained => {},
        .want_write, .budget_left => {
            // A budget_left flush proved the socket writable, so the
            // level-triggered arm also covers the spill-continuation
            // case; want_write is the real EAGAIN.
            changes.enableWrite(conn.fd, self.sessionToken(conn.id).toUdata()) catch {
                // The staged arm is lost; re-link so the dirty walk
                // re-drives the flush instead of stranding the outbox.
                conn.linkDirty();
            };
        },
        .want_read => conn.flush_want_read = true,
        .err => |e| {
            log.debug("connection {d} outbox flush failed ({s}); closing session", .{ conn.id, @errorName(e) });
            session_lifecycle.closeSession(self, conn.id, changes);
            return false;
        },
    }
    // With <proceed/> fully on the wire, a STARTTLS upgrade deferred by
    // backpressure starts now (T215). A failed upgrade frees the
    // session, so nothing below may touch it.
    if (!conn.hasPendingWrite() and
        session.stream.state == .starttls_pending and !conn.isTlsHandshaking())
    {
        if (!startTlsUpgrade(self, session, changes)) return false;
    }
    // S13: with the buffer at the low-water mark, continue a stalled
    // offline drain; the tail goes out before any newer traffic.
    if (session.offline_pending and
        conn.pendingWriteBytes() <= connection_mod.WRITE_SUPPRESS_LOW)
    {
        session_lifecycle.drainOfflinePending(self, session, changes);
    }
    applyReadBackpressure(self, session, changes);
    return true;
}

pub fn handleWritable(self: *Server, id: usize, changes: *ChangeList) void {
    const session = self.sessions[id] orelse return;
    if (isStaleSessionEvent(session)) {
        self.stale_event_skips += 1;
        log.debug("connection {d} stale writable event on a detached or closed session, skipped", .{id});
        return;
    }

    // The DISPATCH knote auto-disabled on this delivery; flushSession-
    // Outbox re-arms it only while bytes remain and runs the drain
    // continuations.
    _ = flushSessionOutbox(self, session, changes);
}

/// Begin the TLS handshake once the plaintext <proceed/> is fully
/// flushed (T215). Called from executeAction and handleWritable. A
/// failed upgrade closes the session: it would otherwise sit in
/// starttls_pending forever. Closing frees the session, so false means
/// the caller must stop touching it.
pub fn startTlsUpgrade(self: *Server, session: *Session, changes: *ChangeList) bool {
    if (self.ssl_ctx) |ctx| {
        // ADR-2 upgrade-point rule (net.Conn.startTls): anything queued
        // behind the upgrade or buffered past it would be written
        // through or parsed past the TLS layer. Callers hold
        // starttls_pending until <proceed/> drains, so a non-empty
        // outbox or read-ahead here is a real protocol violation.
        if (!session.conn.outbox.empty() or session.conn.readableSlice().len != 0) {
            log.warn("connection {d} STARTTLS refused: outbox={d} read-ahead={d} bytes", .{
                session.conn.id, session.conn.outbox.bytes(), session.conn.readableSlice().len,
            });
            session_lifecycle.closeSession(self, session.conn.id, changes);
            return false;
        }
        if (self.fail_next_tls_upgrade) {
            self.fail_next_tls_upgrade = false;
            log.warn("connection {d} TLS upgrade failed", .{session.conn.id});
            session_lifecycle.closeSession(self, session.conn.id, changes);
            return false;
        }
        session.conn.upgradeToTls(ctx) catch {
            log.warn("connection {d} TLS upgrade failed", .{session.conn.id});
            session_lifecycle.closeSession(self, session.conn.id, changes);
            return false;
        };
        if (self.handshake_pool != null) {
            return handshake.admit(self, session, changes);
        } else {
            // Tests may drive the direct state machine without a pool. The
            // daemon main always configures one when TLS is enabled (F7).
            log.info("connection {d} starting TLS handshake", .{session.conn.id});
        }
    } else {
        log.warn("connection {d} STARTTLS requested but no TLS configured", .{session.conn.id});
    }
    return true;
}

/// T110 client-side backpressure: while a connection's write buffer
/// holds more than WRITE_SUPPRESS_HIGH bytes, disable its EVFILT_READ so
/// we stop consuming stanzas we cannot forward — TCP windows close and
/// flow control propagates to whoever is flooding us. Re-enable once the
/// buffer drains to WRITE_SUPPRESS_LOW.
///
/// Called from handleWritable: every write-buffer growth path arms the
/// fd's write watch, and EVFILT_WRITE is level-triggered, so this
/// function runs at most one event batch after the buffer crosses the
/// threshold, and keeps running until the buffer is fully drained (which
/// is below the low-water mark — suppression always lifts).
pub fn applyReadBackpressure(self: *Server, session: *Session, changes: *ChangeList) void {
    const conn = &session.conn;
    if (conn.closed or conn.fd < 0) return;
    const pending = conn.pendingWriteBytes();
    if (!conn.read_suppressed and pending >= connection_mod.WRITE_SUPPRESS_HIGH) {
        // The flag follows the staged change: a refused change leaves it
        // clear, so the next flush tries again.
        changes.disableRead(conn.fd, self.sessionToken(conn.id).toUdata()) catch return;
        conn.read_suppressed = true;
    } else if (conn.read_suppressed and pending <= connection_mod.WRITE_SUPPRESS_LOW) {
        changes.enableRead(conn.fd, self.sessionToken(conn.id).toUdata()) catch {
            // The staged resume is lost. Keep the flag and re-link the
            // conn so the dirty walk retries: clearing the flag here would
            // leave the kernel filter disabled with nothing to re-enable it.
            conn.linkDirty();
            return;
        };
        conn.read_suppressed = false;
    }
}

pub fn sendStreamError(self: *Server, session: *Session, err: xmpp.stream.StreamError) void {
    var fbs = std.io.fixedBufferStream(&session.write_scratch);
    // RFC 6120 4.9.1: open the stream before the error, so the client can
    // parse it. `to` is the peer's requested host and is omitted when we
    // never accepted one - echoing our own hostname would claim the client
    // asked for something it did not, and the rejected open is not stored.
    const open_params: ?xmpp.stream.StreamOpenParams = if (session.stream.response_opened) null else .{
        .from = self.server_host,
        .to = null,
        .id = &session.stream.stream_id_hex,
    };
    xmpp.stream.writeStreamError(fbs.writer(), err, open_params) catch return;
    if (session.nonza(fbs.getWritten()) == .failed_closed) return;
    session.stream.response_opened = true;
}

pub fn sendRaw(_: *Server, session: *Session, data: []const u8) void {
    _ = session.nonza(data);
}

/// Helper: fill the connection's write buffer so it has pending bytes that
/// cannot flush at once (unix socketpairs ignore SO_SNDBUF and buffer 64 KiB).
/// Returns true once something is left queued. Test-only; split so the S15
/// ratchet, which greps for raw sends, counts this one site rather than a
/// copy per test.
pub fn fillWriteBuffer(session: *Session) bool {
    var filler: [12000]u8 = undefined;
    @memset(&filler, 'x');
    var fill: usize = 0;
    while (fill < 8) : (fill += 1) {
        session.conn.queueSend(&filler) catch break;
        _ = session.conn.flushSend() catch {};
    }
    return session.conn.hasPendingWrite();
}

/// Helper: create a socketpair for testing.
pub fn makeSocketPair() ![2]posix.fd_t {
    var fds: [2]posix.fd_t = undefined;
    const rc = std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds);
    if (rc != 0) return error.SocketPairFailed;
    return fds;
}

test "Server: read backpressure toggles EVFILT_READ across write-buffer thresholds (T110)" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [32]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // Fill the write buffer past the suppression threshold without flushing.
    var payload: [connection_mod.WRITE_SUPPRESS_HIGH + 128]u8 = @splat('x');
    try session.conn.queueSend(&payload);
    try std.testing.expectEqual(connection_mod.WRITE_SUPPRESS_HIGH + 128, session.conn.pendingWriteBytes());
    try std.testing.expect(!session.conn.read_suppressed);

    applyReadBackpressure(&server, session, &changes);
    try std.testing.expect(session.conn.read_suppressed);
    // Expect an EV.DISABLE change for the READ filter on this fd
    var saw_disable = false;
    for (changes.slice()) |ev| {
        if (ev.ident == session.conn.fd and ev.filter == std.c.EVFILT.READ and (ev.flags & std.c.EV.DISABLE) != 0) saw_disable = true;
    }
    try std.testing.expect(saw_disable);

    // Suppression is sticky in the hysteresis band (between LOW and HIGH)
    changes.reset();
    session.conn.outbox.used = connection_mod.WRITE_SUPPRESS_HIGH - 16;
    applyReadBackpressure(&server, session, &changes);
    try std.testing.expect(session.conn.read_suppressed);
    try std.testing.expectEqual(@as(usize, 0), changes.count());

    // Drained at/below low-water: read watch re-enabled
    changes.reset();
    session.conn.outbox.used = connection_mod.WRITE_SUPPRESS_LOW;
    applyReadBackpressure(&server, session, &changes);
    try std.testing.expect(!session.conn.read_suppressed);
    var saw_enable = false;
    for (changes.slice()) |ev| {
        if (ev.ident == session.conn.fd and ev.filter == std.c.EVFILT.READ and (ev.flags & std.c.EV.ENABLE) != 0) saw_enable = true;
    }
    try std.testing.expect(saw_enable);
}

test "H6: the c2s reader cap follows authentication" {
    const allocator = std.testing.allocator;
    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try allocator.create(Session);
    defer {
        session.deinit();
        allocator.destroy(session);
    }
    session.init(fds[0], 1, "localhost", false, allocator);

    // Before auth the reader holds the pre-auth budget, not the 1 MiB default.
    try std.testing.expectEqual(xml.max_item_bytes_pre_auth, session.reader.scan.max_item_bytes);
    try std.testing.expectEqual(
        xml.memoryBudgetFor(xml.max_item_bytes_pre_auth),
        session.reader.max_item_memory,
    );
    try std.testing.expect(session.reader.scan.max_item_bytes < xml.default_max_item_bytes);
}

test "H6: an oversized pre-auth element is a policy violation, not a silent drop" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);

    // One element larger than the pre-auth cap. It is never authenticated, so
    // the pre-auth cap applies and the stream is failed closed with a
    // policy-violation rather than buffered. Feeds one read event's worth at a
    // time, as the loop does in production.
    _ = try posix.write(fds[1], "<presence><show>");
    var big: [4096]u8 = undefined;
    @memset(&big, 'A');
    var fed: usize = 0;
    while (fed <= xml.max_item_bytes_pre_auth and server.sessions[1] != null) : (fed += big.len) {
        _ = try posix.write(fds[1], &big);
        handleReadable(&server, 1, &changes);
    }

    try std.testing.expect(server.sessions[1] == null);
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "policy-violation") != null);
}

test "H6: a stanza the accumulator can deliver is accepted after auth" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    // Authenticated, so the post-auth cap applies.
    session.stream.authenticated = true;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);

    // A body that fills most of the 16 KiB stanza accumulator: legal today, so
    // the authenticated cap must not reject it (the cap is a memory bound, not
    // a new stanza limit).
    const body_len = 15000;
    var msg: [body_len + 64]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&msg);
    const w = fbs.writer();
    try w.writeAll("<message to='localhost' type='chat'><body>");
    @memset(msg[fbs.pos..][0..body_len], 'A');
    fbs.pos += body_len;
    try w.writeAll("</body></message>");
    _ = try posix.write(fds[1], fbs.getWritten());
    handleReadable(&server, 1, &changes);

    try std.testing.expect(server.sessions[1] != null);
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "policy-violation") == null);

    // The loop must have raised the cap once the stream was authenticated;
    // otherwise the session still runs on the pre-auth budget.
    try std.testing.expectEqual(
        xml.max_item_bytes_authenticated,
        session.reader.scan.max_item_bytes,
    );
}

test "large stanza refusal: c2s skip limit closes an unfinished stanza" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    // Bound and active: a pre-bind message is refused by the RFC 6120 7.1
    // policy before its accumulation could overflow, so the stanza has to be
    // one the server would otherwise route.
    session.stream.authenticated = true;
    session.stream.state = .active;
    session.stream.authenticated_jid = .{ .local = "alice", .domain = "localhost" };
    session.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "mobile" });

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);

    // A stanza whose children pass the 16 KiB accumulator with no
    // </message> ever sent. Each child carries a 200-byte text run, so the
    // accumulator grows about as fast as the reader's own accounting and is
    // what gives out first; the stanza is still incomplete when it does.
    _ = try posix.write(fds[1], "<message to='localhost' type='chat'>");
    var chunk: [1024]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&chunk);
    while (fbs.pos + 208 <= chunk.len) {
        try fbs.writer().writeAll("<a>");
        try fbs.writer().writeByteNTimes('x', 200);
        try fbs.writer().writeAll("</a>");
    }
    var fed: usize = 0;
    const limit = 2 * 1024 * 1024;
    while (fed < limit and server.sessions[1] != null) : (fed += fbs.pos) {
        _ = try posix.write(fds[1], fbs.getWritten());
        handleReadable(&server, 1, &changes);
    }

    // Neither the accumulator nor the reader limit closes an identifiable
    // stanza. Once the discard budget is used, the incomplete item is fatal.
    try std.testing.expect(server.sessions[1] == null);
    try std.testing.expect(fed < limit);
    try std.testing.expect(fed > 1024 * 1024);

    var buf: [8192]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "policy-violation") != null);
}

test "Server: stream open produces response" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // Create a direct socketpair to bypass listener
    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    // Manually create a session
    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    // Simulate client sending stream open
    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);

    // Process the readable event
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleReadable(&server, 1, &changes);

    // Server should have queued (and, since handleReadable flushes eagerly,
    // likely already sent) a response — flush covers both cases.
    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    const response = buf[0..n];

    // Should contain stream open + features with STARTTLS
    try std.testing.expect(std.mem.indexOf(u8, response, "<stream:stream") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "<stream:features>") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "<starttls") != null);
}

test "Server: stream open with mixed-case 'to' produces response" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='LOCALHOST' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleReadable(&server, 1, &changes);

    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    const response = buf[0..n];

    try std.testing.expect(std.mem.indexOf(u8, response, "<stream:stream") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "host-unknown") == null);
}

test "Server: pre-bind stanza to the domain in another case is server-addressed" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    const to_attr = [_]xml.Attribute{
        .{ .name = "to", .value = "LOCALHOST", .prefix = "", .local_name = "to" },
    };
    const elem = xml.Element{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:client",
        .attributes = &to_attr,
        .self_closing = false,
    };
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    try std.testing.expectEqual(PreBindVerdict.server_addressed, enforcePreBindStanzaPolicy(&server, session, elem, &changes));
}

test "F6: ingress preparation folds the local 'to' before routing" {
    const allocator = std.testing.allocator;

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);

    const target_fds = try makeSocketPair();
    defer posix.close(target_fds[1]);
    const target = try allocator.create(Session);
    target.init(target_fds[0], 5, "localhost", false, allocator);
    target.stream.state = .active;
    target.stream.authenticated = true;
    target.stream.setBoundJid(xmpp.Jid.parse("naplestb@localhost/desk") catch null);
    // A bodiless message is typing-only under XEP-0352 and is skipped for
    // CSI-inactive sessions.
    target.csi_active = true;
    server.sessions[5] = target;
    _ = try sm.bind(0, server.sessionToken(5), "naplestb", "localhost", "desk");
    sm.setPresenceAvailable("naplestb", "localhost", "desk", true);

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    const alice = try allocator.create(Session);
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    alice.stream.state = .active;
    alice.stream.authenticated = true;
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mob") catch null);
    server.sessions[9] = alice;
    // Stand in for the reader state at a self-closing top-level stanza's
    // element_start: depth was incremented and restored before the event.
    alice.reader.depth = 1;

    const attrs = [_]xml.Attribute{
        .{ .name = "to", .value = "NaplesTB@LOCALHOST", .prefix = "", .local_name = "to" },
        .{ .name = "type", .value = "chat", .prefix = "", .local_name = "type" },
        .{ .name = "id", .value = "m1", .prefix = "", .local_name = "id" },
    };
    var elem = xml.Element{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:client",
        .attributes = &attrs,
        .self_closing = true,
    };
    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleElementStart(&server, alice, &elem, &changes);

    // Routed to the folded account and serialized with the prepared spelling.
    _ = target.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(target_fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "to='naplestb@localhost'") != null);
}

test "F6: pre-bind stanza to the folded account is server-addressed" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    session.stream.state = .features_bind;
    session.stream.authenticated_jid = .{ .local = "NaplesTB", .domain = "localhost" };
    session.reader.depth = 1;

    const attrs = [_]xml.Attribute{
        .{ .name = "to", .value = "NaplesTB@localhost", .prefix = "", .local_name = "to" },
    };
    var elem = xml.Element{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:client",
        .attributes = &attrs,
        .self_closing = true,
    };
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleElementStart(&server, session, &elem, &changes);

    // Own-account: answered with a stanza error, the stream stays open.
    try std.testing.expect(server.sessions[1] != null);
    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "not-authorized") != null);
}

test "F6: a 320-octet localpart survives the pre-bind account compare" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    var local_upper: [320]u8 = undefined;
    @memset(&local_upper, 'A');
    var to_buf: [512]u8 = undefined;
    const to = try std.fmt.bufPrint(&to_buf, "{s}@localhost", .{&local_upper});

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    session.stream.state = .features_bind;
    session.stream.authenticated_jid = .{ .local = &local_upper, .domain = "localhost" };
    session.reader.depth = 1;

    const attrs = [_]xml.Attribute{
        .{ .name = "to", .value = to, .prefix = "", .local_name = "to" },
    };
    var elem = xml.Element{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:client",
        .attributes = &attrs,
        .self_closing = true,
    };
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleElementStart(&server, session, &elem, &changes);

    try std.testing.expect(server.sessions[1] != null);
    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "not-authorized") != null);
}

test "F6: a maximum-length prepared username is not judged third party" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    // 1023-octet localpart + '@localhost' = a 1033-octet bare JID; the
    // account buffer must hold it whole or the write is silently truncated
    // and an own-account stanza closes the stream as third party (LOW-5).
    var local_upper: [1023]u8 = undefined;
    @memset(&local_upper, 'A');
    var to_buf: [1200]u8 = undefined;
    const to = try std.fmt.bufPrint(&to_buf, "{s}@localhost", .{&local_upper});

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    session.stream.state = .features_bind;
    session.stream.authenticated_jid = .{ .local = &local_upper, .domain = "localhost" };
    session.reader.depth = 1;

    const attrs = [_]xml.Attribute{
        .{ .name = "to", .value = to, .prefix = "", .local_name = "to" },
    };
    var elem = xml.Element{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:client",
        .attributes = &attrs,
        .self_closing = true,
    };
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleElementStart(&server, session, &elem, &changes);

    // Own-account: stanza error, the stream stays open.
    try std.testing.expect(server.sessions[1] != null);
    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "not-authorized") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "</stream:stream>") == null);
}

test "F6: malformed local 'to' gets jid-malformed for message and iq" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    session.stream.state = .active;
    session.stream.authenticated = true;
    session.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mob") catch null);
    session.reader.depth = 1;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    var buf: [2048]u8 = undefined;

    const msg_attrs = [_]xml.Attribute{
        .{ .name = "to", .value = "a@b@c", .prefix = "", .local_name = "to" },
        .{ .name = "type", .value = "chat", .prefix = "", .local_name = "type" },
        .{ .name = "id", .value = "m2", .prefix = "", .local_name = "id" },
    };
    var msg_elem = xml.Element{
        .name = "message",
        .prefix = "",
        .local_name = "message",
        .namespace_uri = "jabber:client",
        .attributes = &msg_attrs,
        .self_closing = true,
    };
    handleElementStart(&server, session, &msg_elem, &changes);
    _ = try session.conn.flushSend();
    var n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "jid-malformed") != null);
    try std.testing.expect(server.sessions[1] != null);

    const iq_attrs = [_]xml.Attribute{
        .{ .name = "to", .value = "x@@y", .prefix = "", .local_name = "to" },
        .{ .name = "type", .value = "get", .prefix = "", .local_name = "type" },
        .{ .name = "id", .value = "i1", .prefix = "", .local_name = "id" },
    };
    var iq_elem = xml.Element{
        .name = "iq",
        .prefix = "",
        .local_name = "iq",
        .namespace_uri = "jabber:client",
        .attributes = &iq_attrs,
        .self_closing = true,
    };
    handleElementStart(&server, session, &iq_elem, &changes);
    _ = try session.conn.flushSend();
    n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "jid-malformed") != null);
    try std.testing.expect(server.sessions[1] != null);
}

/// F6 ingress-routing fixture: a bound naplestb target registered in the
/// session map plus an alice session whose stream opened over a real
/// socketpair. Stanzas are fed as wire bytes through handleReadable so the
/// reader's own depth/self-closing state drives the ingress gate.
pub const F6WirePair = struct {
    target: *Session,
    alice: *Session,
};

pub fn f6WireSetup(allocator: std.mem.Allocator, server: *Server, sm: *SessionMap, target_fds: [2]posix.fd_t, alice_fds: [2]posix.fd_t) !F6WirePair {
    return f6WireSetupBound(allocator, server, sm, target_fds, alice_fds, "naplestb");
}

pub fn f6WireSetupBound(allocator: std.mem.Allocator, server: *Server, sm: *SessionMap, target_fds: [2]posix.fd_t, alice_fds: [2]posix.fd_t, bound_local: []const u8) !F6WirePair {
    server.worker_id = 0;
    try server.configureSessionMap(sm);
    const target = try allocator.create(Session);
    target.init(target_fds[0], 5, "localhost", false, allocator);
    target.stream.state = .active;
    target.stream.authenticated = true;
    target.stream.setBoundJid(.{ .local = bound_local, .domain = "localhost", .resource = "desk" });
    target.csi_active = true;
    server.sessions[5] = target;
    _ = try sm.bind(0, server.sessionToken(5), bound_local, "localhost", "desk");
    sm.setPresenceAvailable(bound_local, "localhost", "desk", true);

    const alice = try allocator.create(Session);
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    server.sessions[9] = alice;
    var changes_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&changes_buf);
    _ = try posix.write(alice_fds[1], "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>");
    handleReadable(server, 9, &changes);
    _ = alice.conn.flushSend() catch {};
    var drain: [4096]u8 = undefined;
    _ = posix.read(alice_fds[1], &drain) catch 0;
    alice.stream.state = .active;
    alice.stream.authenticated = true;
    alice.stream.authenticated_jid = .{ .local = "alice", .domain = "localhost" };
    alice.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "mob" });
    return .{ .target = target, .alice = alice };
}

pub fn f6Feed(server: *Server, s: *Session, id: u32, fd: posix.fd_t, bytes: []const u8) !void {
    var changes_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&changes_buf);
    _ = try posix.write(fd, bytes);
    handleReadable(server, id, &changes);
    _ = s.conn.flushSend() catch {};
}

pub fn f6Read(fd: posix.fd_t, buf: []u8) []const u8 {
    const n = posix.read(fd, buf) catch 0;
    return buf[0..n];
}

fn feedRefusalWire(server: *Server, fd: posix.fd_t, wire: []const u8) !void {
    var events: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&events);
    var pos: usize = 0;
    while (pos != wire.len and server.sessions[9] != null) {
        const end = @min(pos + 997, wire.len);
        try std.testing.expectEqual(end - pos, try posix.write(fd, wire[pos..end]));
        handleReadable(server, 9, &changes);
        changes.reset();
        pos = end;
    }
}

test "large stanza refusal: c2s accumulation and reader limits preserve routing and SM" {
    const alloc = std.testing.allocator;
    var sm = try SessionMap.init(alloc, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, alloc, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const pair = try f6WireSetup(alloc, &server, &sm, tf, af);
    pair.alice.sm_enabled = true;
    var body: [22000]u8 = @splat('x');
    var wire: [23000]u8 = undefined;
    var rx: [24000]u8 = undefined;
    const template = "<message to='naplestb@localhost' from='untrusted@localhost' id='a&amp;&lt;&quot;&apos;'><body>{s}</body></message>";

    for ([_]usize{ 8192, 16350, 16371 }) |size| {
        const wire_slice = try std.fmt.bufPrint(&wire, template, .{body[0..size]});
        try feedRefusalWire(&server, af[1], wire_slice);
        pair.target.conn.flushSync();
        try std.testing.expect(std.mem.indexOf(u8, f6Read(tf[1], &rx), body[0..size]) != null);
    }
    for ([_]usize{ 16372, body.len }) |size| {
        const wire_slice = try std.fmt.bufPrint(&wire, template, .{body[0..size]});
        try feedRefusalWire(&server, af[1], wire_slice);
        try std.testing.expect(server.sessions[9] != null);
        const reply = f6Read(af[1], &rx);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, reply, "<message "));
        try std.testing.expect(std.mem.indexOf(u8, reply, "id='a&amp;&lt;&quot;&apos;'") != null);
        try std.testing.expect(std.mem.indexOf(u8, reply, "from='naplestb@localhost' to='alice@localhost/mob'") != null);
        try std.testing.expect(std.mem.indexOf(u8, reply, "<error type='modify'><policy-violation") != null);
        _ = try pair.target.conn.flushSend();
        try std.testing.expectEqual(@as(usize, 0), f6Read(tf[1], &rx).len);
    }
    try feedRefusalWire(&server, af[1], "<message to='naplestb@localhost'><body>next</body></message><r xmlns='urn:xmpp:sm:3'/>");
    _ = try pair.target.conn.flushSend();
    try std.testing.expect(std.mem.indexOf(u8, f6Read(tf[1], &rx), "<body>next</body>") != null);
    try std.testing.expect(std.mem.indexOf(u8, f6Read(af[1], &rx), "h='6'") != null);
}

test "large stanza refusal: malformed message and IQ get one reply and one SM count each" {
    const alloc = std.testing.allocator;
    var sm = try SessionMap.init(alloc, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, alloc, 64);
    defer server.deinit();
    const target = try makeSocketPair();
    defer posix.close(target[1]);
    const sender = try makeSocketPair();
    defer posix.close(sender[1]);
    const pair = try f6WireSetup(alloc, &server, &sm, target, sender);
    pair.alice.sm_enabled = true;

    var reply_buf: [2048]u8 = undefined;
    var xml_buf: [22_128]u8 = undefined;
    for ([_][]const u8{ "message", "iq" }) |tag| {
        const header = try std.fmt.bufPrint(
            &xml_buf,
            "<{s} to='x@@localhost' type='get' id='bad'><body>",
            .{tag},
        );
        try feedRefusalWire(&server, sender[1], header);
        const early = f6Read(sender[1], &reply_buf);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, early, "jid-malformed"));
        const tail = try std.fmt.bufPrint(&xml_buf, "{s}</body></{s}>", .{ "x" ** 22_000, tag });
        try feedRefusalWire(&server, sender[1], tail);
        try std.testing.expect(server.sessions[9] != null);
        try std.testing.expectEqual(@as(usize, 0), f6Read(sender[1], &reply_buf).len);
    }

    try feedRefusalWire(&server, sender[1], "<r xmlns='urn:xmpp:sm:3'/>");
    try std.testing.expect(std.mem.indexOf(u8, f6Read(sender[1], &reply_buf), "h='2'") != null);
}

test "large stanza refusal: a full timer changelist closes with resource-constraint" {
    const alloc = std.testing.allocator;
    var sm = try SessionMap.init(alloc, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, alloc, 64);
    defer server.deinit();
    const target = try makeSocketPair();
    defer posix.close(target[1]);
    const sender = try makeSocketPair();
    defer posix.close(sender[1]);
    _ = try f6WireSetup(alloc, &server, &sm, target, sender);
    try feedRefusalWire(&server, sender[1], "<message to='naplestb@localhost'><body>");

    var no_room: [0]posix.Kevent = .{};
    var changes = ChangeList.init(&no_room);
    const chunk = "x" ** 997;
    for (0..24) |_| {
        try std.testing.expectEqual(chunk.len, try posix.write(sender[1], chunk));
        handleReadable(&server, 9, &changes);
        if (server.sessions[9] == null) break;
    }
    try std.testing.expect(server.sessions[9] == null);
    var reply_buf: [2048]u8 = undefined;
    const reply = f6Read(sender[1], &reply_buf);
    try std.testing.expect(std.mem.indexOf(u8, reply, "resource-constraint") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "not-well-formed") == null);
}

test "large stanza refusal: oversized MUC leave cannot part and normal joins defer" {
    const alloc = std.testing.allocator;
    var sm = try SessionMap.init(alloc, 2, 0);
    defer sm.deinit();
    var registry = RoomRegistry.init(alloc);
    defer registry.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, alloc, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    _ = try f6WireSetup(alloc, &server, &sm, tf, af);
    server.muc_host = "conference.localhost";
    server.room_registry = &registry;
    var rx: [8192]u8 = undefined;

    try feedRefusalWire(&server, af[1], "<presence to='room@conference.localhost/Nick'><x xmlns='http://jabber.org/protocol/muc'><history maxstanzas='0'/></x>");
    try std.testing.expectEqual(@as(usize, 0), f6Read(af[1], &rx).len);
    try feedRefusalWire(&server, af[1], "</presence>");
    try std.testing.expect(std.mem.indexOf(u8, f6Read(af[1], &rx), "code='110'") != null);
    try feedRefusalWire(&server, af[1], "<presence to='room@conference.localhost/NewNick'/>");
    const room = registry.findByJid("room@conference.localhost").?;
    // An available presence from the same full JID is a rejoin in 0.9.1.
    try std.testing.expect(room.findByNick("Nick") != null);
    try std.testing.expect(room.findByNick("NewNick") == null);
    _ = f6Read(af[1], &rx);
    try feedRefusalWire(&server, af[1], "<presence to='room@conference.localhost/Nick' type='unavailable' id='leave'><status>");
    const body: [22000]u8 = @splat('x');
    try feedRefusalWire(&server, af[1], &body);
    try feedRefusalWire(&server, af[1], "</status></presence>");
    try std.testing.expect(server.sessions[9] != null);
    try std.testing.expect(std.mem.indexOf(u8, f6Read(af[1], &rx), "policy-violation") != null);
    try feedRefusalWire(&server, af[1], "<message to='room@conference.localhost' type='groupchat'><body>not delivered:");
    try feedRefusalWire(&server, af[1], &body);
    try feedRefusalWire(&server, af[1], "</body></message>");
    const refused = f6Read(af[1], &rx);
    try std.testing.expect(std.mem.indexOf(u8, refused, "policy-violation") != null);
    try std.testing.expect(std.mem.indexOf(u8, refused, "not delivered:") == null);
    try feedRefusalWire(&server, af[1], "<message to='room@conference.localhost' type='groupchat'><body>still here</body></message>");
    try std.testing.expect(std.mem.indexOf(u8, f6Read(af[1], &rx), "still here") != null);
    try feedRefusalWire(&server, af[1], "<presence to='room@conference.localhost/Nick' type='unavailable'/>");
    try std.testing.expectEqual(@as(usize, 0), room.occupant_count);

    _ = f6Read(af[1], &rx);
    var config = room_store_mod.RoomConfig{ .persistent = false };
    try config.setPassword("A&B");
    const secret = try registry.createRoom("secret@conference.localhost", config);
    try feedRefusalWire(&server, af[1], "<presence to='secret@conference.localhost/Nick'><x xmlns='http://jabber.org/protocol/muc'><password>A&amp;B</password></x></presence>");
    try std.testing.expect(secret.findByNick("Nick") != null);
}

test "large stanza refusal: oversized avatar does not replace an existing PEP item" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const path = try tmp.dir.realpathAlloc(alloc, "op");
    defer alloc.free(path);
    var db = try OpBackendType.open(path, .{});
    defer db.close();
    var pep = GenericPepStore.init(&db);
    const node = "urn:xmpp:avatar:data";
    const previous = "<data xmlns='urn:xmpp:avatar:data'>b2xk</data>";
    try pep.publish("alice@localhost", node, "avatar", previous);

    var sm = try SessionMap.init(alloc, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, alloc, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const pair = try f6WireSetup(alloc, &server, &sm, tf, af);
    server.pep_store = &pep;

    const bytes = try alloc.alloc(u8, 100000);
    defer alloc.free(bytes);
    @memset(bytes, 'A');
    var rx: [8192]u8 = undefined;
    for ([_]usize{ 40000, 100000 }) |size| {
        try feedRefusalWire(&server, af[1], "<iq type='set' id='update'><pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='urn:xmpp:avatar:data'><item id='avatar'><data xmlns='urn:xmpp:avatar:data'>");
        try std.testing.expect(pair.alice.pep_payload.items.len > 0);
        try feedRefusalWire(&server, af[1], bytes[0..size]);
        try feedRefusalWire(&server, af[1], "</data></item></publish></pubsub></iq>");
        try std.testing.expect(server.sessions[9] != null);
        const reply = f6Read(af[1], &rx);
        try std.testing.expect(std.mem.indexOf(u8, reply, "<iq type='error'") != null);
        try std.testing.expect(std.mem.indexOf(u8, reply, "id='update'") != null);
        try std.testing.expectEqual(@as(usize, 0), pair.alice.pep_payload.capacity);
        const stored = (try pep.getItem(alloc, "alice@localhost", node, "avatar")) orelse
            return error.MissingAvatar;
        defer alloc.free(stored);
        try std.testing.expectEqualStrings(previous, stored);
    }
    try feedRefusalWire(&server, af[1], "<iq type='get' id='read'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:avatar:data'/></pubsub></iq>");
    try std.testing.expect(std.mem.indexOf(u8, f6Read(af[1], &rx), "b2xk") != null);
}

test "large stanza refusal: resumption acknowledges drops and does not replay acked errors" {
    const alloc = std.testing.allocator;
    var sm = try SessionMap.init(alloc, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, alloc, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const pair = try f6WireSetup(alloc, &server, &sm, tf, af);
    const body: [22000]u8 = @splat('x');
    var rx: [8192]u8 = undefined;
    try feedRefusalWire(&server, af[1], "<enable xmlns='urn:xmpp:sm:3' resume='true'/>");
    try std.testing.expect(pair.alice.sm_resume_enabled);
    _ = f6Read(af[1], &rx);
    const id = pair.alice.sm_id;
    for ([_][]const u8{ "get", "set", "result", "error" }) |kind| {
        var opening: [96]u8 = undefined;
        const tag = try std.fmt.bufPrint(&opening, "<iq type='{s}' id='iq-{s}'><foo>", .{ kind, kind });
        try feedRefusalWire(&server, af[1], tag);
        try feedRefusalWire(&server, af[1], &body);
        try feedRefusalWire(&server, af[1], "</foo></iq>");
        try std.testing.expect(server.sessions[9] != null);
        const reply = f6Read(af[1], &rx);
        if (std.mem.eql(u8, kind, "get") or std.mem.eql(u8, kind, "set")) {
            try std.testing.expect(std.mem.indexOf(u8, reply, "policy-violation") != null);
            const expected_id = try std.fmt.bufPrint(&opening, "id='iq-{s}'", .{kind});
            try std.testing.expect(std.mem.indexOf(u8, reply, expected_id) != null);
        } else try std.testing.expectEqual(@as(usize, 0), reply.len);
    }
    for ([_][]const u8{ "message", "presence" }) |tag| {
        var buf: [64]u8 = undefined;
        const start = try std.fmt.bufPrint(&buf, "<{s} type='error'><x>", .{tag});
        try feedRefusalWire(&server, af[1], start);
        try feedRefusalWire(&server, af[1], &body);
        const end = try std.fmt.bufPrint(&buf, "</x></{s}>", .{tag});
        try feedRefusalWire(&server, af[1], end);
        try std.testing.expect(server.sessions[9] != null);
        try std.testing.expectEqual(@as(usize, 0), f6Read(af[1], &rx).len);
    }
    var events: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&events);
    session_lifecycle.closeSession(&server, 9, &changes);
    try std.testing.expect(pair.alice.sm_detached);
    const rf = try makeSocketPair();
    defer posix.close(rf[1]);
    const resumed = try alloc.create(Session);
    resumed.init(rf[0], 10, "localhost", false, alloc);
    server.sessions[10] = resumed;
    try f6Feed(&server, resumed, 10, rf[1], "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>");
    _ = f6Read(rf[1], &rx);
    resumed.stream.state = .features_bind;
    resumed.stream.authenticated = true;
    resumed.stream.authenticated_jid = .{ .local = "alice", .domain = "localhost" };
    var resume_buf: [128]u8 = undefined;
    const request = try std.fmt.bufPrint(&resume_buf, "<resume xmlns='urn:xmpp:sm:3' previd='{s}' h='2'/>", .{id});
    try f6Feed(&server, resumed, 10, rf[1], request);
    const reply = f6Read(rf[1], &rx);
    try std.testing.expect(std.mem.indexOf(u8, reply, "<resumed") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "h='6'") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "policy-violation") == null);
}

test "F6: self-closing top-level message with malformed 'to' gets jid-malformed" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<message to='a@b@c' type='chat' id='p1'/>");
    const r = f6Read(af[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "jid-malformed") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "id='p1'") != null);
}

test "F6: self-closing top-level message to a mixed-case local JID is routed folded" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<message to='NaplesTB@LOCALHOST' type='chat' id='b2'/>");
    _ = s.target.conn.flushSend() catch {};
    const r = f6Read(tf[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "to='naplestb@localhost'") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "id='b2'") != null);
}

test "F6: a non-ASCII localpart reaches the account under its prepared spelling" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    // The target binds the UsernameCaseMapped form of the address, exactly
    // the spelling registration and SASL store and authenticate.
    const s = try f6WireSetupBound(allocator, &server, &sm, tf, af, "\xCE\xBF\xCE\xB4\xCE\xBF\xCF\x83");

    var buf: [8192]u8 = undefined;
    // to='\xCE\x9F\xCE\x94\xCE\x9F\xCE\xA3@localhost' is the typed form
    // U+039F U+0394 U+039F U+03A3, preparing to "οδοσ@localhost".
    try f6Feed(&server, s.alice, 9, af[1], "<message to='\xCE\x9F\xCE\x94\xCE\x9F\xCE\xA3@localhost' type='chat' id='g1'/>");
    _ = s.target.conn.flushSend() catch {};
    const r = f6Read(tf[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "to='\xCE\xBF\xCE\xB4\xCE\xBF\xCF\x83@localhost'") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "id='g1'") != null);
}

test "F6: a migrated account receives mail addressed to its legacy spelling" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    // After `xmppctl migrate-precis` the account exists only under the
    // prepared key "naplestb"; a stanza addressed with the pre-migration
    // spelling must still reach it.
    const s = try f6WireSetupBound(allocator, &server, &sm, tf, af, "naplestb");

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<message to='NaplesTB@localhost' type='chat' id='m9'><body>hi</body></message>");
    _ = s.target.conn.flushSend() catch {};
    const r = f6Read(tf[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "to='naplestb@localhost'") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "id='m9'") != null);
}

test "F6: self-closing presence subscribe to a mixed-case local JID is routed folded" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(db_path);
    var db = try OpBackendMod.Backend.open(db_path, .{});
    defer db.close();
    var roster = GenericRosterStore.init(&db);
    server.roster = &roster;
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<presence to='NaplesTB@LOCALHOST' type='subscribe'/>");
    _ = s.target.conn.flushSend() catch {};
    const r = f6Read(tf[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "<presence") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "type='subscribe'") != null);
    // The pending subscription was filed under the folded contact spelling.
    try std.testing.expect(std.mem.indexOf(u8, r, "to='naplestb@localhost'") != null);
}

test "F6: a self-closing stanza-named child inside an IQ is not prepared" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<iq type='get' id='q1'><query xmlns='jabber:iq:roster'/><message to='a@b@c'/></iq>");
    const r = f6Read(af[1], &buf);
    // The child's 'to' is not a stanza address: the IQ must be answered
    // normally, never with a jid-malformed stanza error.
    try std.testing.expect(std.mem.indexOf(u8, r, "jid-malformed") == null);
    try std.testing.expect(std.mem.indexOf(u8, r, "id='q1'") != null);
}

test "F6: type=error stanza with malformed 'to' is dropped without a reply" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<message to='a@b@c' type='error' id='e1'><body>x</body></message>");
    const r = f6Read(af[1], &buf);
    // RFC 6120 8.3.1: an error stanza is never answered, even when its own
    // address is malformed.
    try std.testing.expectEqual(@as(usize, 0), r.len);
}

test "F6: presence with malformed 'to' gets a jid-malformed reply to the full JID" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<presence to='@localhost' type='subscribe' id='pr1'></presence>");
    const r = f6Read(af[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "<presence") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "jid-malformed") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "to='alice@localhost/mob'") != null);
    // The reply's 'from' echoes the offending address.
    try std.testing.expect(std.mem.indexOf(u8, r, "from='@localhost'") != null);
}

test "F6: a malformed 'from' gets jid-malformed" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<message from='a@b@c' to='naplestb@localhost' type='chat' id='m3'/>");
    const r = f6Read(af[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "jid-malformed") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "id='m3'") != null);
}

test "F6: jid-malformed reply echoes the offending 'to' in its 'from'" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<message to='a@b@c' type='chat' id='m15'/>");
    const r = f6Read(af[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "jid-malformed") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "from='a@b@c'") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "id='m15'") != null);
}

test "F6: pre-auth stanza with a malformed 'to' closes the stream not-authorized (T182)" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const alice = try allocator.create(Session);
    alice.init(af[0], 9, "localhost", false, allocator);
    server.sessions[9] = alice;

    var changes_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&changes_buf);
    _ = try posix.write(af[1], "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>");
    handleReadable(&server, 9, &changes);
    _ = alice.conn.flushSend() catch {};
    var buf: [8192]u8 = undefined;
    _ = f6Read(af[1], &buf);

    // RFC 6120 7.1 (T182): an unclassifiable address before bind defers to
    // the pre-bind policy; third party, so the stream closes with
    // not-authorized instead of answering jid-malformed.
    _ = try posix.write(af[1], "<message to='@localhost' type='chat' id='f1'><body>x</body></message>");
    handleReadable(&server, 9, &changes);
    try std.testing.expect(server.sessions[9] == null);
    const r = f6Read(af[1], &buf);
    try std.testing.expect(std.mem.indexOf(u8, r, "not-authorized") != null);
}

test "F6: groupchat message to the MUC host in another case stays local" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var registry = RoomRegistry.init(allocator);
    defer registry.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);
    server.muc_host = "conference.localhost";
    server.room_registry = &registry;

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<message to='Room@CONFERENCE.localhost' type='groupchat' id='m1'><body>hi</body></message>");
    const r = f6Read(af[1], &buf);
    // MUC answers item-not-found for the missing room; a case-sensitive
    // compare would send the stanza to S2S and bounce service-unavailable.
    try std.testing.expect(std.mem.indexOf(u8, r, "item-not-found") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "service-unavailable") == null);
}

test "F6: directed presence to the MUC host in another case joins the room" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var registry = RoomRegistry.init(allocator);
    defer registry.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);
    server.muc_host = "conference.localhost";
    server.room_registry = &registry;

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<presence to='Room@CONFERENCE.localhost/Nick'/>");
    const r = f6Read(af[1], &buf);
    // The join creates the room and answers with MUC self-presence
    // (status 110) addressed from the configured host spelling.
    try std.testing.expect(std.mem.indexOf(u8, r, "code='110'") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "service-unavailable") == null);
}

test "F6: disco info to the MUC host in another case is the conference service" {
    const allocator = std.testing.allocator;
    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    const tf = try makeSocketPair();
    defer posix.close(tf[1]);
    const af = try makeSocketPair();
    defer posix.close(af[1]);
    const s = try f6WireSetup(allocator, &server, &sm, tf, af);
    server.muc_host = "conference.localhost";

    var buf: [8192]u8 = undefined;
    try f6Feed(&server, s.alice, 9, af[1], "<iq to='CONFERENCE.localhost' type='get' id='i1'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>");
    const r = f6Read(af[1], &buf);
    // The MUC service answers with its conference identity; a
    // case-sensitive compare falls to the server identity instead.
    try std.testing.expect(std.mem.indexOf(u8, r, "category='conference'") != null);
    try std.testing.expect(std.mem.indexOf(u8, r, "category='server'") == null);
}

test "F6: Session carries one shared IQ payload prep buffer" {
    // LOW-3: the roster/block item JID and the MAM 'with' JID share
    // iq_jid_prep_buf; a second 3071-octet payload buffer must not return.
    // 80512 covers the 1023-octet auth_username_buf, iq_pubsub_verb and the
    // SslConn DANE fields the shared verifier added (fatal, syscall_errno).
    // 80512 adds the Outbox bookkeeping (ring ptr, spill list, counters)
    // and the Transport/Tls union to the pre-C2 size.
    try std.testing.expect(@sizeOf(Session) <= 80512);
}

test "Server: registration submits are PRECIS-prepared and invalid names get not-acceptable" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // Stand-in for xmppd-auth on the other end of the IPC socketpair.
    const ipc_fds = try makeSocketPair();
    defer posix.close(ipc_fds[1]);
    server.ipc.fd = ipc_fds[0];
    server.ipc.connected = true;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // Stream handshake: registration IQs are only taken pre-auth in the
    // features_sasl state.
    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    _ = try session.conn.flushSend();
    var buf: [4096]u8 = undefined;
    const n0 = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n0], "<stream:stream") != null);

    // Registration is a pre-auth IQ taken in the features_sasl state; the
    // test skips the STARTTLS+SASL-feature dance and establishes that
    // precondition directly.
    session.stream.state = .features_sasl;

    // An invalid PRECIS name is rejected at the call site with
    // not-acceptable and never reaches the auth daemon.
    const bad_reg = "<iq type='set' id='r1'><query xmlns='jabber:iq:register'><username>a b</username><password>pw</password></query></iq>";
    _ = try posix.write(fds[1], bad_reg);
    handleReadable(&server, 1, &changes);
    _ = try session.conn.flushSend();
    const n1 = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n1], "<not-acceptable") != null);
    var ipc_buf: [4096]u8 = undefined;
    try std.testing.expect((posix.read(ipc_fds[1], &ipc_buf) catch 0) == 0);

    // RFC 7622 Section 3.3.1 additionally excludes "@" even though the
    // IdentifierClass permits it.
    const excluded_reg = "<iq type='set' id='r1x'><query xmlns='jabber:iq:register'><username>a@b</username><password>pw</password></query></iq>";
    _ = try posix.write(fds[1], excluded_reg);
    handleReadable(&server, 1, &changes);
    _ = try session.conn.flushSend();
    const n1x = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n1x], "<not-acceptable") != null);
    try std.testing.expect((posix.read(ipc_fds[1], &ipc_buf) catch 0) == 0);

    // A valid name is forwarded to the auth daemon in canonical form:
    // "ΟΔΟΣ" (U+039F U+0394 U+039F U+03A3) prepares to "οδοσ" (U+03A3 folds
    // to U+03C3 unconditionally; no final-sigma rule).
    const good_reg = "<iq type='set' id='r2'><query xmlns='jabber:iq:register'><username>\u{039F}\u{0394}\u{039F}\u{03A3}</username><password>pw</password></query></iq>";
    _ = try posix.write(fds[1], good_reg);
    handleReadable(&server, 1, &changes);
    _ = try session.conn.flushSend();

    // One length-prefixed frame lands on the IPC socket: a register_request
    // carrying the prepared name.
    const total = posix.read(ipc_fds[1], &ipc_buf) catch 0;
    try std.testing.expect(total > 4);
    const payload_len = std.mem.readInt(u32, ipc_buf[0..4], .little);
    try std.testing.expectEqual(@as(usize, payload_len), total - 4);
    const msg = try ipc_protocol.decode(ipc_buf[4..total]);
    try std.testing.expect(msg == .register_request);
    try std.testing.expectEqualStrings("\u{03BF}\u{03B4}\u{03BF}\u{03C3}", msg.register_request.username);
}

test "Server: TLS ClientHello on STARTTLS port is closed without XML parse error (T160)" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 3, "localhost", false, std.testing.allocator);
    server.sessions[3] = session;

    // Simulate a direct-TLS client sending a TLS record header (ClientHello)
    const client_hello_prefix = "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03";
    _ = try posix.write(fds[1], client_hello_prefix);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleReadable(&server, 3, &changes);

    // Session must be closed immediately, without feeding bytes to the XML parser
    try std.testing.expect(server.sessions[3] == null);

    // No stream error / features should have been sent to the TLS client
    var buf: [256]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), n);
}

test "Server: T215 proceed must fully flush before the TLS upgrade starts" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // A real cert so the deferred upgrade actually starts (without it the
    // startTlsUpgrade calls could be deleted and the test stayed green).
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // Drive the stream open so the FSM reaches features_tls.
    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);

    // Drain the peer side, then fill the kernel send path (unix pairs
    // buffer 64 KiB and ignore SO_SNDBUF): with the socket full the
    // queued <proceed/> cannot flush at once.
    var drain_buf: [16384]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;
    try std.testing.expect(fillWriteBuffer(session));

    _ = try posix.write(fds[1], "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
    handleReadable(&server, 1, &changes);

    // Upgrade deferred: FSM is pending but TLS has NOT started.
    try std.testing.expect(session.stream.state == .starttls_pending);
    try std.testing.expect(session.conn.tls == null);
    try std.testing.expect(session.conn.hasPendingWrite());

    // Drain the peer, then let the write-ready handler finish.
    while (posix.read(fds[1], &drain_buf)) |n| {
        if (n == 0) break;
    } else |_| {}
    handleWritable(&server, 1, &changes);
    try std.testing.expect(!session.conn.hasPendingWrite());

    // Buffer drained: the deferred upgrade has started the handshake.
    try std.testing.expect(session.conn.tls != null);
    try std.testing.expect(session.conn.isTlsHandshaking());
}

// ADR-2 upgrade-point rule: bytes queued behind <proceed/> or client
// bytes read ahead of the upgrade would cross the TLS boundary in
// plaintext, so the upgrade refuses and closes the session.
test "Server: STARTTLS upgrade refuses a non-empty outbox" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    _ = session.nonza("<proceed/>");
    try std.testing.expect(!session.conn.outbox.empty());

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try std.testing.expect(!startTlsUpgrade(&server, session, &changes));
    try std.testing.expect(server.sessions[1] == null);
}

test "Server: STARTTLS upgrade refuses unread client bytes" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    // Bytes pipelined past <starttls/> sit in the read buffer: upgrading
    // now would feed them to the TLS layer as handshake bytes.
    session.conn.read_end = 7;
    try std.testing.expect(session.conn.readableSlice().len != 0);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try std.testing.expect(!startTlsUpgrade(&server, session, &changes));
    try std.testing.expect(server.sessions[1] == null);
}

// The normal negotiation: nothing after <starttls/>, <proceed/> flushes
// promptly. The upgrade must still run at the deferred flush; a guard
// that reads the un-consumed parse window would refuse it here.
test "Server: STARTTLS upgrade proceeds through the deferred flush" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);

    _ = try posix.write(fds[1], "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
    handleReadable(&server, 1, &changes);

    // handleReadable's tail flush already put <proceed/> on the wire,
    // but the upgrade itself waits for the deferred continuation.
    try std.testing.expect(session.stream.state == .starttls_pending);
    try std.testing.expect(session.conn.tls == null);
    try std.testing.expect(session.conn.outbox.empty());

    try std.testing.expect(flushSessionOutbox(&server, session, &changes));
    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expect(session.conn.isTlsHandshaking());
}

test "Server: T215 failed deferred upgrade does not touch the freed session" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // A real cert so the deferred path is reached at all: without ssl_ctx,
    // startTlsUpgrade only logs and never closes the session.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);

    // Park the FSM in starttls_pending with <proceed/> still unflushed, so
    // the upgrade is deferred to handleWritable.
    var drain_buf: [16384]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;
    try std.testing.expect(fillWriteBuffer(session));

    _ = try posix.write(fds[1], "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
    handleReadable(&server, 1, &changes);
    try std.testing.expect(session.stream.state == .starttls_pending);

    // The upgrade will fail, and a failure closes the session and frees it.
    server.fail_next_tls_upgrade = true;

    while (posix.read(fds[1], &drain_buf)) |n| {
        if (n == 0) break;
    } else |_| {}
    handleWritable(&server, 1, &changes);

    // handleWritable must stop at the failed upgrade. Continuing into the
    // offline-pending drain and read-backpressure re-arm would access freed
    // session state.
    try std.testing.expect(server.sessions[1] == null);
    try std.testing.expect(!server.fail_next_tls_upgrade);
}

test "Server: T215 plaintext in a later segment while STARTTLS pending is a policy-violation" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    var drain_buf: [4096]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;

    // <starttls/> alone: the FSM parks in starttls_pending.
    _ = try posix.write(fds[1], "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
    handleReadable(&server, 1, &changes);
    try std.testing.expect(session.stream.state == .starttls_pending);
    try std.testing.expect(server.sessions[1] != null);

    // Plaintext in a LATER segment: the peer must send nothing until the
    // upgrade. Reject and close (RFC 6120 5.4.3.2).
    _ = try posix.write(fds[1], "<message to='a@b'><body>x</body></message>");
    handleReadable(&server, 1, &changes);

    try std.testing.expect(server.sessions[1] == null);
    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (posix.read(fds[1], buf[total..])) |n| {
        if (n == 0) break; // EOF: the server closed its side
        total += n;
    } else |_| {}
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "policy-violation") != null);
}

test "Server: T215 plaintext read-ahead past <starttls/> is a policy-violation" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    var drain_buf: [4096]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;

    // <starttls/> followed by more plaintext in the same flight.
    _ = try posix.write(fds[1], "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><message to='a@b'><body>x</body></message>");
    handleReadable(&server, 1, &changes);

    // Protocol violation: the session is closed with a stream error.
    try std.testing.expect(server.sessions[1] == null);
    const n = posix.read(fds[1], &drain_buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, drain_buf[0..n], "policy-violation") != null);
}

test "Server: S27 nested stream:stream closes with not-well-formed" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);

    // A second stream header inside the open stream: protocol violation.
    const nested = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], nested);
    handleReadable(&server, 1, &changes);

    try std.testing.expect(server.sessions[1] == null);
    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (posix.read(fds[1], buf[total..])) |n| {
        if (n == 0) break; // EOF: the server closed its side
        total += n;
    } else |_| {}
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "not-well-formed") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, buf[0..total], "<stream:stream"));
}

/// Feed a bad stream root, then keep feeding stanzas. The connection must
/// close on the root and the reader arena must stay bounded.
pub fn expectBadRootBounded(root: []const u8) !void {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    var drain_buf: [8192]u8 = undefined;

    _ = try posix.write(fds[1], root);
    handleReadable(&server, 1, &changes);
    var err_buf: [4096]u8 = undefined;
    var err_total: usize = 0;
    while (posix.read(fds[1], err_buf[err_total..])) |n| {
        if (n == 0) break;
        err_total += n;
    } else |_| {}
    const err_xml = err_buf[0..err_total];
    try std.testing.expect(std.mem.indexOf(u8, err_xml, "not-well-formed") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, err_xml, "<stream:stream"));
    try std.testing.expect(std.mem.startsWith(u8, err_xml, "<?xml version='1.0'?><stream:stream"));

    var cap_max: usize = 0;
    var chunk_buf: [4096]u8 = undefined;
    var fed: usize = 0;
    while (fed < 20000) {
        const s = server.sessions[1] orelse break;
        const cap = s.reader.arena.queryCapacity();
        if (cap > cap_max) cap_max = cap;

        var fbs = std.io.fixedBufferStream(&chunk_buf);
        for (0..100) |_| {
            fbs.writer().writeAll("<presence><show>away</show></presence>") catch break;
        }
        const chunk = fbs.getWritten();
        var off: usize = 0;
        while (off < chunk.len) {
            const n = posix.write(fds[1], chunk[off..]) catch break;
            if (n == 0) break;
            off += n;
        }
        handleReadable(&server, 1, &changes);
        while (posix.read(fds[1], &drain_buf)) |n| {
            if (n == 0) break;
        } else |_| break;
        fed += 100;
    }

    // The root is a stream error, so the connection is gone and nothing can
    // keep growing. Both halves matter: a live session with a bounded arena
    // would still be a peer-controlled resource leak.
    try std.testing.expect(server.sessions[1] == null);
    try std.testing.expect(cap_max < 256 * 1024);
}

test "Server: E1 a self-closing stream header closes with not-well-formed" {
    try expectBadRootBounded("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'/>");
}

test "Server: E1 a stream root with an unbound prefix closes with not-well-formed" {
    try expectBadRootBounded("<stream:stream xmlns='jabber:client'>");
}

test "Server: E1 a non-stream root closes with not-well-formed" {
    try expectBadRootBounded("<foo xmlns='jabber:client'>");
}

test "Server: direct TLS skips STARTTLS features" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    // Create session with direct_tls=true
    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 2, "localhost", true, std.testing.allocator);
    server.sessions[2] = session;

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    handleReadable(&server, 2, &changes);

    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    const response = buf[0..n];

    // Should have SASL mechanisms, NOT STARTTLS
    try std.testing.expect(std.mem.indexOf(u8, response, "<mechanisms") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "SCRAM-SHA-256") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "<starttls") == null);
}

test "S1: PEP accumulator escapes attributes, namespaces and text" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 4);
    defer server.deinit();

    var fds: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM | std.c.SOCK.NONBLOCK, 0, &fds));
    defer posix.close(fds[1]);

    const session = try allocator.create(Session);
    defer allocator.destroy(session);
    session.init(fds[0], 0, server.server_host, false, allocator);
    defer session.deinit();

    // The scanner decodes entities, so these values arrive decoded; a raw
    // re-emit closes the attribute and injects a second stanza (S1).
    const attrs = [_]xml.Attribute{
        .{ .name = "lat", .value = "1'><message from='admin@localhost'><body>pwn</body></message><x a='", .prefix = "", .local_name = "lat" },
    };
    const elem: xml.Element = .{
        .name = "geoloc",
        .prefix = "",
        .local_name = "geoloc",
        .namespace_uri = "urn:x'y",
        .attributes = &attrs,
        .self_closing = false,
    };
    accumulatePepElement(&server, session, elem);
    accumulatePepText(&server, session, "10</lat><evil/>");
    accumulatePepClose(&server, session, "geoloc");

    const payload = session.pep_payload.items;
    try std.testing.expect(std.mem.indexOf(u8, payload, "<message") == null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "<evil/>") == null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "xmlns='urn:x&apos;y'") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "&lt;evil/&gt;") != null);
}

test "S15: queueSendStanza counts the stanza for XEP-0198" {
    const allocator = std.testing.allocator;
    const fds = try makeSocketPair();
    // session.deinit() closes fds[0].
    defer posix.close(fds[1]);
    var session: Session = undefined;
    session.init(fds[0], 1, "localhost", false, allocator);
    defer session.deinit();
    session.sm_enabled = true;
    // Owned by session.deinit once assigned.
    const queue = try allocator.create(sm_state.SmUnackedQueue);
    queue.* = sm_state.SmUnackedQueue.init(allocator, sm_state.DEFAULT_MAX_UNACKED_BYTES);
    session.sm_unacked = queue;

    const before = session.sm_out_seq;
    try session.queueSendStanza("<message from='a@localhost' to='b@localhost'/>");
    try std.testing.expectEqual(before + 1, session.sm_out_seq);
    try std.testing.expectEqual(@as(u32, 1), queue.pending());
}

test "S15: live router delivery tracks the stanza for XEP-0198" {
    const allocator = std.testing.allocator;

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);

    const target_fds = try makeSocketPair();
    defer posix.close(target_fds[1]);
    const target = try allocator.create(Session);
    target.init(target_fds[0], 5, "localhost", false, allocator);
    target.stream.state = .active;
    target.stream.authenticated = true;
    target.stream.setBoundJid(xmpp.Jid.parse("bob@localhost/desktop") catch null);
    target.sm_enabled = true;
    const queue = try allocator.create(sm_state.SmUnackedQueue);
    queue.* = sm_state.SmUnackedQueue.init(allocator, sm_state.DEFAULT_MAX_UNACKED_BYTES);
    target.sm_unacked = queue;
    server.sessions[5] = target;

    _ = try sm.bind(0, server.sessionToken(5), "bob", "localhost", "desktop");
    sm.setPresenceAvailable("bob", "localhost", "desktop", true);

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";
    alice.stanza_id = "track1";
    const body = "<body>counted</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    // Delivered live, and counted exactly once.
    _ = target.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(target_fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<body>counted</body>") != null);
    try std.testing.expectEqual(@as(u32, 1), target.sm_out_seq);
    try std.testing.expectEqual(@as(u32, 1), queue.pending());
}

test "S15: an oversize stanza is refused untracked, a fitting refusal still counts" {
    const allocator = std.testing.allocator;
    const fds = try makeSocketPair();
    // session.deinit() closes fds[0].
    defer posix.close(fds[1]);
    var session: Session = undefined;
    session.init(fds[0], 1, "localhost", false, allocator);
    defer session.deinit();
    session.sm_enabled = true;
    // Owned by session.deinit once assigned.
    const queue = try allocator.create(sm_state.SmUnackedQueue);
    queue.* = sm_state.SmUnackedQueue.init(allocator, sm_state.DEFAULT_MAX_UNACKED_BYTES);
    session.sm_unacked = queue;
    // Shrink the outbound bound to the ring so the fixtures stay small.
    session.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;

    // A stanza longer than the whole outbound bound can never go out, on
    // this session or a resumed one: counting it would wedge the unacked
    // queue over a stanza the client can never receive.
    const big = try allocator.alloc(u8, connection_mod.WRITE_BUF_SIZE + 32);
    defer allocator.free(big);
    @memset(big, 'x');
    try std.testing.expectEqual(Session.SendResult.failed_closed, session.stanza(big));
    try std.testing.expectEqual(@as(u32, 0), session.sm_out_seq);
    try std.testing.expectEqual(@as(u32, 0), queue.pending());

    // A stanza that could still fit is tracked even when the ring refuses
    // it: the unacked queue is authoritative and replay delivers it next.
    try std.testing.expect(session.conn.ensureWriteBuf());
    @memset(session.conn.write_buf.?[0..], 'x');
    session.conn.outbox.head = 0;
    session.conn.outbox.used = connection_mod.WRITE_BUF_SIZE;
    try std.testing.expectEqual(Session.SendResult.failed_closed, session.stanza("<presence/>"));
    try std.testing.expectEqual(@as(u32, 1), session.sm_out_seq);
    try std.testing.expectEqual(@as(u32, 1), queue.pending());
}

test "R-385: an oversized queued iq result keeps the session and answers resource-constraint" {
    const allocator = std.testing.allocator;

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    var session: Session = undefined;
    session.init(fds[0], 0, server.server_host, false, allocator);
    defer session.deinit();
    session.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    session.iq_to = "localhost";
    // A reply longer than the outbound bound: the append refuses it even
    // with the outbox empty, so this is oversize, not a slow reader.
    session.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;

    const stanza = try allocator.alloc(u8, connection_mod.WRITE_BUF_SIZE + 32);
    defer allocator.free(stanza);
    const head = "<iq type='result' from='localhost' to='alice@localhost/mobile' id='big1'><query>";
    @memcpy(stanza[0..head.len], head);
    @memset(stanza[head.len .. stanza.len - 5], 'x');
    @memcpy(stanza[stanza.len - 5 ..], "</iq>");

    const drops_before = delivery_queue_mod.oversize_queue_drops.load(.monotonic);
    queueStanzaOrDrop(&session, stanza, "oversize iq result");

    try std.testing.expect(!session.sm_overflow);
    try std.testing.expectEqual(drops_before + 1, delivery_queue_mod.oversize_queue_drops.load(.monotonic));

    _ = session.conn.flushSend() catch {};
    var wire: [4096]u8 = undefined;
    const n = posix.read(fds[1], &wire) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "id='big1'") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "resource-constraint") != null);
}

test "R-385: a full buffer on a deliverable stanza still flags overflow teardown" {
    const allocator = std.testing.allocator;

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    var session: Session = undefined;
    session.init(fds[0], 0, server.server_host, false, allocator);
    defer session.deinit();

    try std.testing.expect(session.conn.ensureWriteBuf());
    @memset(session.conn.write_buf.?[0..], 'x');
    session.conn.outbox.head = 0;
    session.conn.outbox.used = connection_mod.WRITE_BUF_SIZE;
    session.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;

    const drops_before = delivery_queue_mod.oversize_queue_drops.load(.monotonic);
    queueStanzaOrDrop(&session, "<iq type='result' id='q1'/>", "small iq result");

    try std.testing.expect(session.sm_overflow);
    try std.testing.expectEqual(drops_before, delivery_queue_mod.oversize_queue_drops.load(.monotonic));
}

test "Server: S11 stray close tag closes the stream not-well-formed" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);
    var drain_buf: [4096]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;

    // A close tag with no matching open: depth must not desync.
    _ = try posix.write(fds[1], "</junk>");
    handleReadable(&server, 1, &changes);

    try std.testing.expect(server.sessions[1] == null);
    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (posix.read(fds[1], buf[total..])) |n| {
        if (n == 0) break;
        total += n;
    } else |_| {}
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "not-well-formed") != null);
}

test "Server: S11 overlong bind id is rejected, not truncated" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);
    var drain_buf: [4096]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;

    session.stream.state = .features_bind;
    const long_id = "i" ** 300;
    const iq = "<iq type='set' id='" ++ long_id ++ "'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></iq>";
    _ = try posix.write(fds[1], iq);
    handleReadable(&server, 1, &changes);

    try std.testing.expect(server.sessions[1] == null);
    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (posix.read(fds[1], buf[total..])) |n| {
        if (n == 0) break;
        total += n;
    } else |_| {}
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "policy-violation") != null);
}

test "Server: S11 register flow iq ids survive the reader-arena reset" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    var drain_buf: [8192]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;

    // Registration is handled pre-auth; the TLS-offering state would
    // demand STARTTLS first.
    session.stream.state = .features_sasl;

    _ = try posix.write(fds[1], "<iq type='get' id='reg1'><query xmlns='jabber:iq:register'/></iq>");
    handleReadable(&server, 1, &changes);
    const n1 = posix.read(fds[1], &drain_buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, drain_buf[0..n1], "id='reg1'") != null);

    // The next stanza resets the reader arena the id slice came from; the
    // mirrored id in the reply must still be the client's.
    _ = try posix.write(fds[1], "<iq type='get' id='reg2-longer-id'><query xmlns='jabber:iq:register'/></iq>");
    handleReadable(&server, 1, &changes);
    const n2 = posix.read(fds[1], &drain_buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, drain_buf[0..n2], "id='reg2-longer-id'") != null);
    try std.testing.expect(server.sessions[1] != null);
}

test "Server: E5 an oversized body is not delivered and fails the stream" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    try tmp.dir.makePath("archive");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    const arch_path = try tmp.dir.realpathAlloc(allocator, "archive");
    defer allocator.free(arch_path);

    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var arch_db = try ArchiveBackendMod.Backend.open(arch_path, .{});
    defer arch_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);
    var arch_store = archive_store_mod.ArchiveStore(ArchiveBackendType).init(&arch_db, allocator);

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var delivery_sys = try DeliverySystem.init(allocator, 1);
    defer delivery_sys.deinit();

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.delivery_system = &delivery_sys;
    server.offline = &offline_store;
    server.archive = &arch_store;

    // bob is online, so anything routed to him reaches his socket.
    const bob_fds = try makeSocketPair();
    defer posix.close(bob_fds[1]);
    const bob = try allocator.create(Session);
    bob.init(bob_fds[0], 5, "localhost", false, allocator);
    server.sessions[5] = bob;
    _ = try sm.bind(0, server.sessionToken(5), "bob", "localhost", "desktop");
    sm.setPresenceAvailable("bob", "localhost", "desktop", true);

    // alice sends a message whose body exceeds the accumulation buffer.
    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    const alice = try allocator.create(Session);
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    server.sessions[9] = alice;
    alice.stream.state = .active;
    alice.stream.authenticated = true;
    alice.stream.authenticated_jid = .{ .local = "alice", .domain = "localhost" };
    alice.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "mobile" });
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // A 20 KiB body overflows accumulation and must reject the whole stanza
    // without routing or storing partial content.
    const body_elem = xml.Element{
        .name = "body",
        .prefix = "",
        .local_name = "body",
        .namespace_uri = "",
        .attributes = &[_]xml.Attribute{},
        .self_closing = false,
    };
    accumulateStanzaElement(&server, alice, body_elem);
    var big: [20000]u8 = undefined;
    @memset(&big, 'A');
    accumulateStanzaText(&server, alice, &big);
    accumulateStanzaClose(&server, alice, "body");
    try std.testing.expect(alice.stanza_overflow);

    // The stanza completes: the partial is not routed, the stream is failed
    // closed, and the session is torn down.
    handleElementEnd(&server, alice, "message", &changes);

    // Nothing reached bob.
    _ = bob.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(bob_fds[1], &buf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), n);

    // The sender saw a policy-violation (so this is not a silent drop).
    // alice's session is already destroyed; only the socket end is read here.
    var abuf: [4096]u8 = undefined;
    const an = posix.read(alice_fds[1], &abuf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, abuf[0..an], "policy-violation") != null);
    try std.testing.expect(server.sessions[9] == null);
}

test "Server: G4 an oversized vCard is rejected without replacing the stored value" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var vcard_store = GenericVCardStore.init(&op_db);
    const old_vcard = "<vCard xmlns='vcard-temp'><FN>Old</FN></vCard>";
    try vcard_store.set("alice@localhost", old_vcard);

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();
    server.vcard = &vcard_store;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;
    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    try std.testing.expectEqual(stream_open.len, try posix.write(fds[1], stream_open));
    handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);
    session.stream.state = .active;
    session.stream.authenticated = true;
    session.stream.authenticated_jid = .{ .local = "alice", .domain = "localhost" };
    session.stream.setBoundJid(.{ .local = "alice", .domain = "localhost", .resource = "mobile" });

    const prefix = "<iq type='set' id='v1'><vCard xmlns='vcard-temp'><FN>";
    const suffix = "</FN></vCard></iq>";
    const payload = try allocator.alloc(u8, 6000);
    defer allocator.free(payload);
    @memcpy(payload[0..prefix.len], prefix);
    @memset(payload[prefix.len..][0 .. payload.len - prefix.len - suffix.len], 'N');
    @memcpy(payload[payload.len - suffix.len ..], suffix);
    try std.testing.expectEqual(payload.len, try posix.write(fds[1], payload));
    for (0..2) |_| handleReadable(&server, 1, &changes);

    _ = session.conn.flushSend() catch {};
    var response: [8192]u8 = undefined;
    const n = posix.read(fds[1], &response) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "not-acceptable") != null);

    const stored = try vcard_store.get(allocator, "alice@localhost");
    defer if (stored) |value| allocator.free(value);
    try std.testing.expectEqualStrings(old_vcard, stored.?);
}

test "Server: E6 non-whitespace between stanzas closes the stream" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // A stream open, then non-whitespace text before any stanza. The text is
    // terminated by the stream close so the scanner emits it as a token.
    const payload = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>GARBAGE</stream:stream>";
    _ = try posix.write(fds[1], payload);
    handleReadable(&server, 1, &changes);

    // The stream is failed closed with a not-well-formed stream error and the
    // session is gone.
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "not-well-formed") != null);
    try std.testing.expect(server.sessions[1] == null);
}

test "Server: E6 an over-long token is a policy-violation" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // A stream open, then an element name longer than the 512 KiB scanner cap.
    const prefix = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'><";
    const name_len = 512 * 1024 + 1;
    const data = try allocator.alloc(u8, prefix.len + name_len);
    defer allocator.free(data);
    @memcpy(data[0..prefix.len], prefix);
    @memset(data[prefix.len..], 'a');

    // Feed in chunks. handleReadable performs one recv (8 KiB) per call and
    // the socketpair is non-blocking with a 64 KiB buffer, so write less than
    // one recv's worth and parse after each, letting the scanner accumulate the
    // name across passes until it is rejected.
    var written: usize = 0;
    while (written < data.len and server.sessions[1] != null) {
        const chunk = @min(@as(usize, 4096), data.len - written);
        const n = posix.write(fds[1], data[written..][0..chunk]) catch break;
        if (n == 0) break;
        written += n;
        handleReadable(&server, 1, &changes);
    }

    // A policy-violation (not not-well-formed) closed the stream.
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "policy-violation") != null);
    try std.testing.expect(server.sessions[1] == null);
}

test "Server: S4 jid-malformed subscription escapes the stanza id" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, server.server_host, false, allocator);
    server.sessions[1] = session;
    session.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/res") catch null);
    session.stream.authenticated_jid = session.stream.bound_jid;

    var to_buf: [600]u8 = undefined;
    @memset(&to_buf, 'a');
    @memcpy(to_buf[588..], "@example.org");
    session.stanza_to = &to_buf;
    session.stanza_id = "sess-'&<";

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    presence_handler.dispatchSubscription(&server, session, .subscribe, "", &changes);

    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    const reply = buf[0..n];
    try std.testing.expect(std.mem.indexOf(u8, reply, "type='error'") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "jid-malformed") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "id='sess-&apos;&amp;&lt;'") != null);
    try std.testing.expect(std.mem.indexOf(u8, reply, "id='sess-'&<'") == null);
}

test "Server: a full SCRAM exchange pool answers temporary-auth-failure, counted" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    server.scram_exchange_slots = 1;
    server.ensureScramPool();

    metrics.bind(11);
    defer metrics.current = null;
    const c = metrics.get().?;
    const full_before = c.scram_exchange_full.load(.monotonic);

    const fds1 = try makeSocketPair();
    defer posix.close(fds1[1]);
    const s1 = try allocator.create(Session);
    s1.init(fds1[0], 1, "localhost", false, allocator);
    server.sessions[1] = s1;

    const fds2 = try makeSocketPair();
    defer posix.close(fds2[1]);
    const s2 = try allocator.create(Session);
    s2.init(fds2[0], 2, "localhost", false, allocator);
    server.sessions[2] = s2;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const client_first = "n,,n=user,r=abcdef";
    const cb = .{ .cb_type = @as(u8, 0), .data = @as([]const u8, "") };

    // The first exchange parks the only slot; the params-cache hit issues
    // the challenge inline so no IPC round trip is involved.
    var salt: [32]u8 = undefined;
    @memset(&salt, 0x5A);
    server.growScramParamCache();
    server.scramParamsStore("user", &salt, 4096);
    processScramAuthComplete(&server, s1, client_first, cb, &changes);
    try std.testing.expect(s1.scram_ex != scram_exchange_mod.TOKEN_NONE);

    processScramAuthComplete(&server, s2, client_first, cb, &changes);
    try std.testing.expectEqual(@as(u64, 1), c.scram_exchange_full.load(.monotonic) - full_before);
    try std.testing.expectEqual(scram_exchange_mod.TOKEN_NONE, s2.scram_ex);

    // The refused attempt fails soft on the wire: the client retries.
    _ = try s2.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds2[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "temporary-auth-failure") != null);

    server.scramExchangeRelease(s1);
    processScramAuthComplete(&server, s2, client_first, cb, &changes);
    try std.testing.expectEqual(AuthState.awaiting_client_final, s2.auth_state);
    try std.testing.expectEqual(@as(u64, 1), c.scram_exchange_full.load(.monotonic) - full_before);
}

test "Server: one worker parks 500 concurrent SCRAM exchanges without refusing" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    var counters: metrics.Counters = .{};
    metrics.current = &counters;
    defer metrics.current = null;

    const sessions = try allocator.alloc(Session, 500);
    defer allocator.free(sessions);
    var initialized: usize = 0;
    defer for (sessions[0..initialized]) |*session| {
        server.scramExchangeRelease(session);
        session.deinit();
    };

    server.ensureScramPool();
    server.growScramParamCache();
    server.scramParamsStore("user", &([_]u8{0x5A} ** 32), 4096);
    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const cb = .{ .cb_type = @as(u8, 0), .data = @as([]const u8, "") };

    var challenged: usize = 0;
    for (sessions, 1..) |*session, id| {
        session.init(-1, id, "localhost", false, allocator);
        initialized += 1;
        processScramAuthComplete(&server, session, "n,,n=user,r=abcdef", cb, &changes);
        if (session.auth_state == .awaiting_client_final) challenged += 1;
    }
    try std.testing.expectEqual(sessions.len, challenged);
    try std.testing.expectEqual(@as(u64, 0), counters.scram_exchange_full.load(.monotonic));
}

test "Server: the exchange slot returns to the pool once the verify is sent" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    server.scram_exchange_slots = 2;
    server.ensureScramPool();

    // A real IPC socketpair: the verify lands on the wire for the check.
    const ipc_fds = try makeSocketPair();
    defer posix.close(ipc_fds[1]);
    server.ipc.fd = ipc_fds[0];
    server.ipc.connected = true;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // Cache hit: the challenge is issued inline, exchange still parked.
    var salt: [32]u8 = undefined;
    @memset(&salt, 0x5A);
    server.growScramParamCache();
    server.scramParamsStore("user", &salt, 4096);

    const cb = .{ .cb_type = @as(u8, 0), .data = @as([]const u8, "") };
    processScramAuthComplete(&server, session, "n,,n=user,r=abcdef", cb, &changes);
    try std.testing.expect(session.auth_state == .awaiting_client_final);
    const ex = server.scramExchangeOf(session).?;
    var issued: [512]u8 = undefined;
    @memcpy(issued[0..ex.sfirst_len], ex.sfirst_buf[0..ex.sfirst_len]);
    const issued_sfirst = issued[0..ex.sfirst_len];

    // A client-final arrives; the verify carries every parked piece to the
    // daemon and the slot goes back to the pool.
    const enc = std.base64.standard.Encoder;
    const cf_str = "c=biws,r=xyz,p=qq";
    var cf_b64: [64]u8 = undefined;
    const cf = enc.encode(cf_b64[0..enc.calcSize(cf_str.len)], cf_str);
    @memcpy(session.sasl_buf[0..cf.len], cf);
    session.sasl_buf_len = cf.len;
    processSaslResponseComplete(&server, session, &changes);

    try std.testing.expectEqual(scram_exchange_mod.TOKEN_NONE, session.scram_ex);
    try std.testing.expectEqual(@as(usize, 2), server.scram_pool.freeCount());
    try std.testing.expect(session.auth_state == .awaiting_result);

    var frame_buf: [4096]u8 = undefined;
    const n = posix.read(ipc_fds[1], &frame_buf) catch 0;
    try std.testing.expect(n > ipc_protocol.HEADER_SIZE);
    const decoded = try ipc_protocol.decode(frame_buf[ipc_protocol.HEADER_SIZE..n]);
    try std.testing.expect(decoded == .scram_verify);
    const v = decoded.scram_verify;
    try std.testing.expectEqualStrings(issued_sfirst, v.server_first);
    try std.testing.expectEqualStrings("n=user,r=abcdef", v.client_first_bare);
}

test "Server: an over-long registration password is not-acceptable, not truncated" {
    // Goal: XEP-0077 registration never stores the prefix of a password
    // that outgrew the accumulation buffer. Method: submit a 300-byte
    // password pre-auth; the reply must be not-acceptable. A truncating
    // server would go on to the auth IPC and answer internal-server-error
    // here, because no auth daemon is connected.
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    handleReadable(&server, 1, &changes);
    var drain_buf: [8192]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;
    session.stream.state = .features_sasl;

    const long_password = "p" ** 300;
    _ = try posix.write(fds[1], "<iq type='set' id='reg-long'><query xmlns='jabber:iq:register'>" ++
        "<username>newuser</username><password>" ++ long_password ++ "</password></query></iq>");
    handleReadable(&server, 1, &changes);
    const n = posix.read(fds[1], &drain_buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, drain_buf[0..n], "id='reg-long'") != null);
    try std.testing.expect(std.mem.indexOf(u8, drain_buf[0..n], "not-acceptable") != null);

    // A password that fits is not affected by the earlier overflow.
    _ = try posix.write(fds[1], "<iq type='set' id='reg-ok'><query xmlns='jabber:iq:register'>" ++
        "<username>newuser</username><password>short</password></query></iq>");
    handleReadable(&server, 1, &changes);
    const n2 = posix.read(fds[1], &drain_buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, drain_buf[0..n2], "id='reg-ok'") != null);
    try std.testing.expect(std.mem.indexOf(u8, drain_buf[0..n2], "not-acceptable") == null);
}

test "Server: read backpressure keeps its flag when the changelist refuses the change" {
    // Goal: read_suppressed always mirrors the kernel filter, so a refused
    // staged change is retried instead of stranding the session. Method: a
    // zero-capacity changelist refuses every change; a normal one accepts.
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    var no_room: [0]posix.Kevent = .{};
    var refusing = ChangeList.init(&no_room);

    // Above the high-water mark, change refused: not suppressed yet.
    session.conn.outbox.used = connection_mod.WRITE_SUPPRESS_HIGH + 128;
    applyReadBackpressure(&server, session, &refusing);
    try std.testing.expect(!session.conn.read_suppressed);
    applyReadBackpressure(&server, session, &changes);
    try std.testing.expect(session.conn.read_suppressed);

    // Drained, resume refused: still suppressed, because the kernel filter
    // is still disabled. The retry with room resumes reads.
    session.conn.outbox.used = connection_mod.WRITE_SUPPRESS_LOW;
    applyReadBackpressure(&server, session, &refusing);
    try std.testing.expect(session.conn.read_suppressed);
    changes.reset();
    applyReadBackpressure(&server, session, &changes);
    try std.testing.expect(!session.conn.read_suppressed);
    try std.testing.expectEqual(@as(usize, 1), changes.count());
}
