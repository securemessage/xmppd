//! # Server — XMPP core daemon main loop
//!
//! Ties together the event loop, listener, connections, XML reader, stream FSM,
//! and SASL authentication into a working XMPP server.
//!
//! ## Event loop pattern
//!
//! Uses `ChangeList` + `submitAndPoll()` exclusively — all fd registrations,
//! removals, and modifications are batched into a single `kevent()` syscall
//! per iteration. No convenience `addFd()`/`removeFd()` calls.
//!
//! ```
//! ┌─────────────────────────────────────────────────┐
//! │              Main Event Loop                     │
//! │                                                  │
//! │  changes = ChangeList.init(&buf)                 │
//! │  changes.addRead(listener.fd, ...)   ← initial   │
//! │                                                  │
//! │  loop:                                           │
//! │    events = submitAndPoll(changes, null)          │
//! │    changes.reset()                               │
//! │                                                  │
//! │    for events:                                   │
//! │      listener readable → accept, addRead         │
//! │      conn readable    → recv, parse XML, respond │
//! │      conn writable    → flush write buffer       │
//! │      signal           → shutdown                 │
//! │                                                  │
//! │    (changes accumulate for next submitAndPoll)    │
//! └─────────────────────────────────────────────────┘
//! ```

const std = @import("std");
const posix = std.posix;
const xml = @import("xml");
const xmpp = @import("xmpp");
const sasl = @import("sasl");
const precis = @import("precis_username");
const EventLoop = @import("loop.zig").EventLoop;
const ChangeList = @import("loop.zig").ChangeList;
const Connection = @import("../connection.zig").Connection;
pub const connection_mod = @import("../connection.zig");
const Listener = @import("../listener.zig").Listener;
const Event = @import("loop.zig").Event;

const ssl = @import("ssl");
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

comptime {
    // The session-map bind bound must stay within the widest router stanza
    // buffer so an over-long bound JID is counted, never clipped (S4).
    std.debug.assert(session_map_mod.MAX_JID_OCTETS <= router.JID_STANZA_MAX);
}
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
const presence_sub = @import("../presence/subscription.zig");
const muc_actor = @import("../muc/actor.zig");
pub const sub_cache_mod = @import("../subscription_cache.zig");
pub const caps_mod = @import("../caps.zig");
const router = @import("../routing/router.zig");
const session_lifecycle = @import("../c2s/lifecycle.zig");
const sm_drain_exec_mod = @import("../c2s/sm_drain_exec.zig");
const stanza_writer = @import("../stanza/writer.zig");
const stanza_facts = @import("../stanza/facts.zig");
const room_registry_mod = @import("room_registry");
const room_mailbox_mod = @import("room_mailbox");
const RoomRegistry = room_registry_mod.RoomRegistry;
const room_store_mod = @import("room_store");
const GenericRoomStore = room_store_mod.RoomStore(OpBackendType);
const fanout_mod = @import("../muc/fanout.zig");
const FanoutQueue = fanout_mod.FanoutQueue;
const routed_payload_mod = @import("../routing/routed_payload.zig");
const actor_message = @import("../xworker/envelope.zig");
pub const sm_state = @import("../c2s/sm_state.zig");
const sm_handoff = @import("../c2s/sm_handoff.zig");
const sm_wheel = @import("../c2s/sm_wheel.zig");
const c2s_session = @import("../c2s/session.zig");
const c2s_sm = @import("../c2s/sm.zig");
const routing_deliver = @import("../routing/deliver.zig");
const block_store_mod = @import("block_store");
const metrics = @import("metrics.zig");
const scram_exchange = @import("scram_exchange.zig");
const GenericBlockStore = block_store_mod.BlockStore(OpBackendType);
const pep_store_mod = @import("pep_store");
const GenericPepStore = pep_store_mod.PepStore(OpBackendType);
const token_kinds = @import("token_kinds");
const Token = @import("net_token").Token;
const handshake_pool_mod = @import("handshake_pool");

const log = std.log.scoped(.xmppd);

pub const Session = c2s_session.Session;
pub const StanzaKind = c2s_session.StanzaKind;
pub const MamCollecting = c2s_session.MamCollecting;
const AuthState = c2s_session.AuthState;
const SaslCollecting = c2s_session.SaslCollecting;

const noteDrop = c2s_session.noteDrop;
const noteJidOverflow = c2s_session.noteJidOverflow;
const queueStanzaOrDrop = c2s_session.queueStanzaOrDrop;
pub const noteQueueOverflow = c2s_session.noteQueueOverflow;
const fillWriteBuffer = c2s_session.fillWriteBuffer;
const makeSocketPair = c2s_session.makeSocketPair;
const writeJidMalformedReply = c2s_session.writeJidMalformedReply;
const isStaleSessionEvent = c2s_session.isStaleSessionEvent;

/// Default maximum simultaneous connections (configurable via init).
pub const DEFAULT_MAX_SESSIONS: usize = 4096;

/// udata for the listener fd knote: a Token, like every core registration
/// (ADR-4). Kind-only sentinels (index 0, gen 0) never name a session slot.
const LISTENER_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.listener }).toUdata();

/// udata for the auth IPC fd knote.
pub const IPC_AUTH_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.ipc_auth }).toUdata();

/// udata for the S2S IPC fd knote.
pub const IPC_S2S_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.ipc_s2s }).toUdata();

/// udata for the delivery system wake pipe knote.
const WAKE_PIPE_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.wake_pipe }).toUdata();

/// udata for the F7 handshake-pool completion pipe knote.
const HANDSHAKE_PIPE_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.handshake_pipe }).toUdata();

/// udata for the fixed timers. Dispatch stays keyed on ident;
/// the kind tag exists so a stale session token cannot impersonate one.
const SM_EXPIRY_TIMER_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.timer_sm_expiry }).toUdata();
const AUTH_RECONNECT_TIMER_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.timer_auth_reconnect }).toUdata();
const OFFLINE_RETRY_TIMER_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.timer_offline_sweep }).toUdata();
const S2S_RECONNECT_TIMER_UDATA: usize = (Token{ .index = 0, .gen = 0, .kind = token_kinds.timer_s2s_reconnect }).toUdata();

/// Timer ident for the single one-shot SM detached-session expiry timer
/// (C11). Per-session retry timers use the session id as ident; the fixed
/// idents live far above every possible session id.
const SM_EXPIRY_TIMER_IDENT = std.math.maxInt(usize) - 10;

/// Timer ident for auth-IPC reconnect retries.
const AUTH_RECONNECT_TIMER_IDENT = std.math.maxInt(usize) - 11;

/// Timer ident for retrying offline drains stalled on a store error (S13).
const OFFLINE_RETRY_TIMER_IDENT = std.math.maxInt(usize) - 12;

/// Timer ident for S2S-IPC reconnect retries (S10).
const S2S_RECONNECT_TIMER_IDENT = std.math.maxInt(usize) - 13;

/// Auth-IPC reconnect backoff (milliseconds). One-shot timer, re-armed on
/// failure — constant pacing is deliberate: the auth daemon restarts in
/// O(100ms) under the supervisor, and longer backoffs just extend the
/// no-auth window for the whole worker.
const AUTH_RECONNECT_MS: u32 = 1_000;

/// S2S-IPC reconnect backoff (milliseconds). One-shot timer, re-armed on
/// failure. Same pacing rationale as the auth link.
const S2S_RECONNECT_MS: u32 = 1_000;

/// Build the event loop's changelist, holding back the tail slots the IPC
/// reconcile needs (S10). Every loop iteration ends with that reconcile, so its
/// arm and disarm must survive a batch that event handling filled up.
fn initLoopChangeList(buf: []posix.Kevent) ChangeList {
    var changes = ChangeList.init(buf);
    changes.reserve(IPC_RECONCILE_RESERVED);
    return changes;
}

/// Maximum changelist entries per event loop iteration.
/// Must be large enough to accommodate presence broadcasts, roster pushes,
/// and SM acks across many concurrent connections without silent drops.
const CHANGE_BUF_SIZE = 1024;

/// Tail of the changelist held back for reconcileIpcWriteInterest (S10). The
/// reconcile stages at most two reconnect timers and two writes or removals,
/// one of each kind per IPC link, so four of the eight are ever spent. Holding
/// them back prevents event handling from consuming entries required to arm or
/// disarm a link. Timers are staged on every exit, including the drop path,
/// since a link dropped there needs a retry before the next wait. A timer that
/// still cannot be staged leaves its pending flag set for the next iteration.
/// dropIpcAuth's per-session writes stay best-effort because one entry per
/// mid-SASL session cannot be bounded by a fixed tail.
const IPC_RECONCILE_RESERVED = 8;

/// Upper bound on dirty-list pops per batch tail. A link placed during
/// the walk (a flush error's close broadcasts, a re-drive after a lost
/// arm) extends the walk; the cap keeps that bounded and leftovers
/// re-drive through the wake pipe.
const DIRTY_FLUSH_POPS_MAX: u32 = 256;

/// The XMPP core server.
/// Public SCRAM parameters (salt, iterations) cached per raw n= username
/// (ADR-6). The values are public: the auth daemon returns deterministic
/// fakes for unknown users, which cache identically, so an eviction only
/// costs one params round trip. Fixed direct-mapped table per worker; the
/// TTL is checked at use, never swept.
pub const SCRAM_PARAM_CACHE_SIZE = 1024;
pub const SCRAM_PARAM_TTL_SECONDS: i64 = 300;
pub const SCRAM_PARAM_USER_MAX = 256;
pub const ScramParamEntry = struct {
    user_hash: u64 = 0,
    user_len: usize = 0,
    user: [SCRAM_PARAM_USER_MAX]u8 = undefined,
    salt: [32]u8 = undefined,
    salt_len: usize = 0,
    iterations: u32 = 0,
    fetched_at: i64 = 0,
    occupied: bool = false,
};

pub const Server = struct {
    loop: EventLoop,
    listener: Listener,
    allocator: std.mem.Allocator,
    server_host: []const u8,
    running: bool = true,

    /// Process start time (epoch seconds). XEP-0012 domain uptime answer.
    start_time: i64 = 0,

    /// Per-process entropy for `mintHoldToken`, drawn once at init. The stanza
    /// id alone is (wall second, worker, counter), so an incarnation that
    /// restarted within the same second as its predecessor would re-mint the
    /// tokens that predecessor already stored, and the store would answer a
    /// new message as already held.
    hold_token_seed: u64 = 0,

    /// Session table — indexed by session ID. Heap-allocated, size configurable.
    sessions: []?*Session = &.{},
    max_sessions: usize = DEFAULT_MAX_SESSIONS,

    /// Free-list stack for O(1) session ID allocation (T128).
    free_ids: []usize = &.{},
    free_count: usize = 0,

    /// Generation per session slot (ADR-4). Bumped when a slot returns to
    /// the free pool, so a Token minted before the free no longer resolves:
    /// a stale kqueue event or cross-worker delivery aimed at a reused slot
    /// is counted and dropped instead of hitting the next session in it.
    /// Generation 0 is never issued (see lib/net/token.zig).
    slot_gen: []u24 = &.{},

    /// TLS context — shared across all connections. Null if TLS is not configured.
    /// In production every worker copy names the same underlying process-wide
    /// SSL_CTX; ssl_ctx_owned is false there because main owns the object.
    ssl_ctx: ?ssl.SslContext = null,
    ssl_ctx_owned: bool = true,

    /// Process-wide F7 handshake pool and this worker's completion endpoint.
    handshake_pool: ?*handshake_pool_mod.Pool = null,

    /// Multi-worker startup/teardown latch owned by main. When set, every
    /// worker loop exits even if no process signal was the cause.
    shared_shutdown: ?*std.atomic.Value(bool) = null,

    /// Test seam (T215): when set, the next TLS upgrade fails instead of
    /// starting a handshake, which exercises the teardown that frees the
    /// session. A real `upgradeToTls` failure needs `SSL_new` to run out of
    /// memory, so no test can arrange one otherwise. Never set in production.
    fail_next_tls_upgrade: bool = false,

    /// Runs right after a drain reads its pointer list, so a test can store a
    /// row from a second handle and prove the drain notices it. A real race
    /// needs two worker threads and an interleaving no test can arrange.
    /// Never set in production.
    test_after_offline_pointers: ?*const fn (*Server, []const u8) void = null,

    /// IPC client for auth daemon communication.
    ipc: IpcClient = .{},
    /// Whether EVFILT_WRITE is armed for the auth/S2S IPC fds. Reconciled
    /// once per loop iteration; see reconcileIpcWriteInterest (S10).
    ipc_write_armed: bool = false,
    /// S10: a reconnect attempt is owed for this link. Set at drop and by a
    /// failed attempt, cleared once the timer is staged. reconcileIpcWrite-
    /// Interest stages it inside its reserved tail, so a batch filled by event
    /// handling cannot cost the only thing that would ever retry the link.
    auth_reconnect_pending: bool = false,

    /// Auth daemon socket path copy (for reconnects, T243). Empty = no
    /// reconnect configured (e.g. configureAuth never ran).
    auth_ipc_path_buf: [108]u8 = undefined,
    auth_ipc_path_len: usize = 0,

    /// IPC client for S2S daemon communication (federation).
    s2s_ipc: IpcClient = .{},
    s2s_write_armed: bool = false,
    /// S10: see auth_reconnect_pending.
    s2s_reconnect_pending: bool = false,

    /// S2S daemon socket path copy (for reconnects, S10). Empty = no
    /// reconnect configured (e.g. configureS2s never ran).
    s2s_ipc_path_buf: [108]u8 = undefined,
    s2s_ipc_path_len: usize = 0,

    /// Session map — unified JID-keyed routing table (thread-safe, replaces both
    /// SessionRegistry and SharedSessionRegistry). Null before configureServer().
    session_map: ?*SessionMap = null,

    /// This worker's thread ID (0..N-1). Used for cross-thread routing decisions.
    worker_id: u16 = 0,

    /// Cross-thread delivery system (MPSC queues + wake pipes).
    /// Null in single-thread mode.
    delivery_system: ?*DeliverySystem = null,

    /// Roster store — per-user contact lists with subscription states.
    roster: ?*GenericRosterStore = null,

    /// Generic offline store — delivery pointers for unavailable recipients.
    offline: ?*GenericOfflineStore(OpBackendType) = null,
    /// Set when a per-session offline retry timer cannot be staged. The
    /// periodic fallback checks this flag before scanning session slots.
    offline_retry_sweep_needed: bool = false,

    /// Archive store — MAM message archive (stanza payloads). Read path
    /// (queries/history/offline fetch) stays inline; WRITES go through
    /// archive_writer when attached.
    archive: ?*archive_store_mod.ArchiveStore(ArchiveBackendType) = null,

    /// S18: the set of resources one dispatch actually handed the stanza to,
    /// consulted by the <received> carbons fan-out. Grown lazily to the
    /// session map's resource cap (a config-derived bound); this is routing
    /// bookkeeping, not a session-map result buffer.
    delivered_targets: []session_map_mod.RouteRef = &.{},

    /// S18: per-worker scratch one fan-out's copied routing entries land in.
    /// SessionMap.collectBound/collectAvailable fill it under a shared-lock
    /// hold that only selects and copies; delivery iterates the slice after
    /// the lock is released, so serialization, enqueues and logging never
    /// extend a shard hold (ADR-4). Reserved to the session map's resource
    /// cap when the map is configured - the same bound the map enforces on
    /// each account's entry list, so the scratch can never truncate a
    /// fan-out. One live iteration per call tree: a loop that reaches a
    /// nested collect on this server must snapshot its entries elsewhere first.
    fanout_entries: []session_map_mod.SessionEntry = &.{},

    /// S18: per-worker heap scratch for stanza serialization, replacing the
    /// 20 KiB stack buffers that held dispatchStanza, sendCarbons and
    /// broadcastToOwnResources above a 16 KiB frame. BYTE_BANK_COUNT banks of
    /// BYTE_BANK_SIZE are allocated lazily as one block and leased out, so a
    /// function nesting inside another takes a distinct bank rather than
    /// sharing the outer one's bytes. Allocated on the worker heap, not the
    /// stack: a Server value is returned by value from init, so growing the
    /// struct itself would move the cost to every caller's frame.
    byte_scratch: []u8 = &.{},
    byte_scratch_in_use: [BYTE_BANK_COUNT]bool = .{false} ** BYTE_BANK_COUNT,

    /// T87 async archive writer queue. Null in dev/single-process setups
    /// without a writer thread — writers then fall back to inline store()
    /// against `archive`.
    archive_writer: ?*archive_queue_mod.ArchiveWriteQueue = null,

    /// Inline archive store failures (no writer thread wired) - for ops
    /// visibility; queue-mode failures are counted on the queue instead.
    archive_store_failed: u64 = 0,

    /// VCard store — per-user vCard XML blobs (XEP-0054).
    vcard: ?*GenericVCardStore = null,

    /// MUC room registry — in-memory rooms and occupants.
    room_registry: ?*RoomRegistry = null,

    /// MUC room store — persistent room configs and affiliations.
    room_store: ?*GenericRoomStore = null,

    /// Block store — per-user block lists (XEP-0191).
    block_store: ?*GenericBlockStore = null,

    /// PEP store — per-user PubSub nodes (XEP-0163).
    pep_store: ?*GenericPepStore = null,

    /// Subscription cache — avoids LMDB prefix scans on presence broadcast (T129).
    sub_cache: sub_cache_mod.SubscriptionCache = .{},

    /// XEP-0115: Entity Capabilities cache — maps client ver hash → feature bitmap.
    caps_cache: caps_mod.CapsCache = .{},

    /// XEP-0115: Server's own caps hash + pre-built <c> element.
    /// Initialized at runtime in configureServer().
    server_caps: caps_mod.ServerCaps = .{},

    /// MUC service hostname (e.g., "conference.example.com").
    muc_host: ?[]const u8 = null,

    /// Pending fan-out queue — bounded continuation for MUC groupchat delivery.
    fanout_queue: FanoutQueue = .{},

    /// Whether OIDC photo import to vCard is enabled ([oidc] import_avatar config flag).
    oidc_import_avatar: bool = false,

    /// Number of currently detached SM sessions (T124 — avoids full sweep when 0).
    detached_count: u16 = 0,

    /// Per-session bound on retained unacked stanza bytes ([core]
    /// sm_max_unacked_bytes). Every SM unacked queue charges its entries
    /// to its own account against this bound; a refusal fails that
    /// session only.
    sm_max_unacked_bytes: u64 = sm_state.DEFAULT_MAX_UNACKED_BYTES,

    /// FIFO of unacked queues parked for a chunked section-5 drain
    /// (T-265C5A0E). drainSmUnackedTick empties it at the batch tail,
    /// SM_DRAIN_CHUNK credits per iteration.
    sm_drain_head: ?*session_lifecycle.SmDrain = null,
    sm_drain_tail: ?*session_lifecycle.SmDrain = null,

    /// Off-loop executor for the drain's offline stores: commits run on
    /// its writer thread and completions land on sm_drain_completed via
    /// the self-wake knote for drainSmUnackedTick to settle.
    sm_drain_exec: sm_drain_exec_mod.Executor = .{},
    /// Drain store jobs finished by the executor, popped by
    /// drainSmUnackedTick.
    sm_drain_completed: std.atomic.Value(?*sm_drain_exec_mod.Job) = std.atomic.Value(?*sm_drain_exec_mod.Job).init(null),
    /// Retention held by parked drains: freed session slots recycle while
    /// parked queues stay, so the parked list is bounded separately from
    /// the per-session queue bound.
    sm_drain_parked_nodes: u32 = 0,
    sm_drain_parked_bytes: u64 = 0,
    /// Per-iteration credit for section-5 drain work, shared by the
    /// parked tick and the inline overload drains; reset at the top of
    /// each loop iteration. Exhausted credit switches the overload path
    /// to bulk counted drops.
    sm_drain_turn_credit: u32 = session_lifecycle.SM_DRAIN_CHUNK,

    /// Stale per-session events skipped because the session was detached or
    /// closed after kevent returned this batch (S28). Counted and logged at
    /// debug so a regression here is visible instead of silent.
    stale_event_skips: u64 = 0,

    /// Tokens that failed generation or kind validation: stale kqueue
    /// udata, stale session retry timers, and cross-worker deliveries
    /// addressed to a freed-then-reused slot (ADR-4, V13).
    stale_token_skips: u64 = 0,

    /// destroySession calls against an already-released slot (T316):
    /// counted no-ops instead of a second free_ids push.
    double_destroy_skips: u64 = 0,

    /// SM-ID → session slot index map for O(1) resume lookup (T127, S17).
    /// AutoHashMapUnmanaged: inserts and removals keep their probe chains
    /// valid, so a full map grows instead of dropping an SM-ID.
    sm_id_map: std.AutoHashMapUnmanaged([sm_state.SM_ID_HEX_LEN]u8, usize) = .empty,

    /// C11: detached-session expiry wheel. Worker-local; every link lives
    /// and dies on this loop thread. One one-shot EVFILT_TIMER at the
    /// wheel's earliest deadline bounds expiry work to the due entries:
    /// armed is true while the knote stands at
    /// armed_deadline, pending marks an owed re-arm (a mutation mid-batch
    /// or a stage lost to a full changelist), settled by armSmExpiry at the
    /// iteration tail.
    sm_expiry: sm_wheel.Wheel = .{},
    sm_expiry_armed: bool = false,
    sm_expiry_armed_deadline: i64 = 0,
    sm_expiry_pending: bool = false,

    /// T177: SM-ID → worker redirects for sessions handed off to another
    /// worker by a cross-worker resume. The SM-ID prefix permanently names
    /// the worker that ISSUED the id, so a repeat resume of a relocated
    /// session would otherwise route to a worker that no longer holds it.
    /// Breadcrumbs form a chain (A→B→C) resolved hop by hop; entries expire
    /// with the SM resume window. Worker-local memory: only this worker
    /// touches its own map, always on its own event loop.
    sm_redirects: std.AutoHashMapUnmanaged([sm_state.SM_ID_HEX_LEN]u8, c2s_sm.SmRedirect) = .empty,

    /// Monotonic counter for generating unique stanza IDs (XEP-0359).
    /// Combined with worker_id to ensure uniqueness across threads.
    stanza_id_counter: u32 = 0,

    /// SASL mechanism names received from auth daemon (dynamic advertisement).
    /// Stored as slices into auth_mechanism_name_buf.
    auth_mechanisms: [8][]const u8 = .{""} ** 8,
    auth_mechanism_count: u8 = 0,
    /// Backing storage for mechanism name strings.
    auth_mechanism_name_buf: [256]u8 = undefined,

    /// Per-worker cache of public SCRAM params by raw n= username (ADR-6).
    /// Heap-allocated with the other large tables so Server stays off the
    /// stack; an empty slice means "no cache" (tests) and always misses.
    scram_param_cache: []ScramParamEntry = &.{},
    /// Bounded pool of parked SCRAM exchanges (ADR-6); sessions carry a
    /// token into it instead of ~2 KiB of inline buffers.
    scram_pool: scram_exchange.ScramExchangePool = .{},
    /// Explicit cap from core.scram_exchange_slots; zero uses the worker quota.
    scram_exchange_slots: usize = 0,
    /// ensureScramPool runs once: an alloc failure must not retry per
    /// login attempt.
    scram_pool_ready: bool = false,

    /// Wire the backlog allocators once the Server exists (allocator field
    /// is set during init{,FromFd}).
    fn bindIpcAllocators(self: *Server) void {
        self.ipc.alloc = self.allocator;
        self.s2s_ipc.alloc = self.allocator;
    }

    /// Initialize the server into the caller's `self` slot.
    ///
    /// Out-param rather than `!Server`: a failed init materializes only a
    /// `!void` union on the caller's stack, while `!Server` reserved a full
    /// Server-sized error slot per `try` and pushed several src/core
    /// functions over the 16 KiB stack-frame cap.
    ///
    /// - `host` — the XMPP server hostname (e.g., "example.com")
    /// - `address` — bind address (e.g., "0.0.0.0", "127.0.0.1")
    /// - `port` — TCP port (e.g., 5222)
    /// - `allocator` — allocator for session objects
    pub fn init(
        self: *Server,
        host: []const u8,
        address: []const u8,
        port: u16,
        allocator: std.mem.Allocator,
    ) !void {
        return self.initWithMaxSessions(host, address, port, allocator, DEFAULT_MAX_SESSIONS);
    }

    pub fn initWithMaxSessions(
        self: *Server,
        host: []const u8,
        address: []const u8,
        port: u16,
        allocator: std.mem.Allocator,
        max_sessions: usize,
    ) !void {
        if (max_sessions > std.math.maxInt(u32)) {
            log.err("max_sessions ({d}) exceeds the u32 token index space", .{max_sessions});
            return error.MaxSessionsTooLarge;
        }
        const sessions = try allocator.alloc(?*Session, max_sessions);
        errdefer allocator.free(sessions);
        @memset(sessions, null);

        // Pre-populate free-list with all valid IDs (1..max_sessions-1) in reverse order
        const free_ids = try allocator.alloc(usize, max_sessions);
        errdefer allocator.free(free_ids);
        var fc: usize = 0;
        var idx: usize = max_sessions - 1;
        while (idx >= 1) : (idx -= 1) {
            free_ids[fc] = idx;
            fc += 1;
            if (idx == 1) break;
        }

        const slot_gen = try allocator.alloc(u24, max_sessions);
        errdefer allocator.free(slot_gen);
        @memset(slot_gen, 1);

        const loop = try EventLoop.init(allocator, 256);
        errdefer {
            var l = loop;
            l.deinit();
        }

        // Backlog sized for connect bursts (T32 load driver): 128 overflowed
        // the syncache at a few hundred connects/sec while the worker loop is
        // busy in serial TLS handshakes. listen(2) clamps to
        // kern.ipc.soacceptqueue either way.
        const listener = try Listener.init(address, port, false, 4096);

        self.* = .{
            .loop = loop,
            .listener = listener,
            .sessions = sessions,
            .max_sessions = max_sessions,
            .free_ids = free_ids,
            .free_count = fc,
            .slot_gen = slot_gen,
            .allocator = allocator,
            .server_host = host,
            .start_time = std.time.timestamp(),
            .hold_token_seed = std.crypto.random.int(u64),
        };
        self.bindIpcAllocators();
    }

    /// Initialize with a pre-bound listener fd (received from master via fd inheritance).
    /// If `skip_tls` is true, SASL is offered without requiring STARTTLS (for benchmarks/trusted networks).
    pub fn initFromFd(
        self: *Server,
        host: []const u8,
        fd: std.posix.fd_t,
        allocator: std.mem.Allocator,
        max_sessions: usize,
    ) !void {
        return self.initFromFdOpts(host, fd, allocator, max_sessions, false);
    }

    pub fn initFromFdOpts(
        self: *Server,
        host: []const u8,
        fd: std.posix.fd_t,
        allocator: std.mem.Allocator,
        max_sessions: usize,
        skip_tls: bool,
    ) !void {
        if (max_sessions > std.math.maxInt(u32)) {
            log.err("max_sessions ({d}) exceeds the u32 token index space", .{max_sessions});
            return error.MaxSessionsTooLarge;
        }
        const sessions = try allocator.alloc(?*Session, max_sessions);
        errdefer allocator.free(sessions);
        @memset(sessions, null);

        // Pre-populate free-list with all valid IDs (1..max_sessions-1) in reverse order
        const free_ids = try allocator.alloc(usize, max_sessions);
        errdefer allocator.free(free_ids);
        var fc: usize = 0;
        var idx: usize = max_sessions - 1;
        while (idx >= 1) : (idx -= 1) {
            free_ids[fc] = idx;
            fc += 1;
            if (idx == 1) break;
        }

        const slot_gen = try allocator.alloc(u24, max_sessions);
        errdefer allocator.free(slot_gen);
        @memset(slot_gen, 1);

        const loop = try EventLoop.init(allocator, 256);
        errdefer {
            var l = loop;
            l.deinit();
        }

        const listener = Listener.initFromFd(fd, skip_tls);

        self.* = .{
            .loop = loop,
            .listener = listener,
            .sessions = sessions,
            .max_sessions = max_sessions,
            .free_ids = free_ids,
            .free_count = fc,
            .slot_gen = slot_gen,
            .allocator = allocator,
            .server_host = host,
            .start_time = std.time.timestamp(),
            .hold_token_seed = std.crypto.random.int(u64),
        };
        self.bindIpcAllocators();
    }

    /// Connect to the auth daemon IPC socket.
    /// Must be called before `run()`. Without this, SASL auth requests
    /// will receive temporary-auth-failure. The path is retained: when the
    /// daemon dies mid-run the worker reconnects on a 1 s one-shot timer
    /// instead of failing all authentication forever (T243).
    pub fn configureAuth(self: *Server, socket_path: []const u8) !void {
        if (socket_path.len > self.auth_ipc_path_buf.len) return error.PathTooLong;
        @memcpy(self.auth_ipc_path_buf[0..socket_path.len], socket_path);
        self.auth_ipc_path_len = socket_path.len;
        self.ipc.connect(socket_path) catch |err| {
            log.err("failed to connect to auth daemon at {s}: {}", .{ socket_path, err });
            return error.AuthConfigFailed;
        };
        log.info("connected to auth daemon at {s}", .{socket_path});
    }

    fn authIpcPath(self: *const Server) ?[]const u8 {
        if (self.auth_ipc_path_len == 0) return null;
        return self.auth_ipc_path_buf[0..self.auth_ipc_path_len];
    }

    /// S10: record that a reconnect attempt is owed. The timer itself is
    /// staged by reconcileIpcWriteInterest out of its reserved tail, so a
    /// changelist filled by event handling cannot drop the only thing that
    /// would ever retry the link.
    fn armAuthReconnect(self: *Server) void {
        self.auth_reconnect_pending = true;
    }

    /// Auth-IPC link died (EOF, reset, or churn-failure receipt): drop it,
    /// fail every session mid-SASL with a retryable error, purge the fd's
    /// staged changes, and start the reconnect timer.
    fn dropIpcAuth(self: *Server, changes: *ChangeList) void {
        // NB: IpcClient.recv()/flush() clear .connected themselves before
        // returning the error, so keyed on connected we'd never act — and
        // the unclosed fd's EOF knote would spin the loop (measured:
        // ~860k log lines/min). Guard on "we still hold a link" instead.
        if (self.ipc.fd < 0) return;
        const old_fd = self.ipc.fd;
        log.warn("auth daemon IPC lost (fd={d}) — failing in-flight SASL, reconnect armed in {d}ms", .{ old_fd, AUTH_RECONNECT_MS });
        self.ipc.close();
        self.ipc_write_armed = false;
        changes.purgeFd(old_fd);
        // Sessions parked mid-exchange would hang forever without a reply.
        for (self.sessions) |maybe| {
            const session = maybe orelse continue;
            if (session.auth_state == .none) continue;
            session.auth_state = .none;
            session.sasl_collecting = .none;
            c2s_session.executeAction(self, session, session.stream.saslFailure("temporary-auth-failure"), changes);
        }
        // The mechanism list is re-sent by the daemon on connect; don't
        // advertise a dead daemon's set meanwhile.
        self.auth_mechanism_count = 0;
        self.armAuthReconnect();
    }

    fn tryAuthReconnect(self: *Server, changes: *ChangeList) void {
        if (self.ipc.connected) return;
        const path = self.authIpcPath() orelse return;
        self.ipc.connect(path) catch |err| {
            log.warn("auth daemon reconnect failed: {}, retrying in {d}ms", .{ err, AUTH_RECONNECT_MS });
            self.armAuthReconnect();
            return;
        };
        // Read interest is what drives the handshake reply; without it a
        // connected link never delivers anything and the retry timer is gone,
        // so the failure is invisible and permanent. Treat it as a failed
        // connect: drop the link and owe another attempt (S10).
        changes.addRead(self.ipc.fd, IPC_AUTH_UDATA) catch |err| {
            log.warn("auth daemon reconnect read arm failed ({}), retrying in {d}ms", .{ err, AUTH_RECONNECT_MS });
            const dead_fd = self.ipc.fd;
            self.ipc.close();
            self.ipc_write_armed = false;
            changes.purgeFd(dead_fd);
            self.armAuthReconnect();
            return;
        };
        log.info("auth daemon IPC reconnected ({s})", .{path});
        // Write interest: reconcileIpcWriteInterest (S10).
    }

    fn s2sIpcPath(self: *const Server) ?[]const u8 {
        if (self.s2s_ipc_path_len == 0) return null;
        return self.s2s_ipc_path_buf[0..self.s2s_ipc_path_len];
    }

    /// S10: see armAuthReconnect.
    fn armS2sReconnect(self: *Server) void {
        self.s2s_reconnect_pending = true;
    }

    fn sendS2sWorkerHello(self: *Server) !void {
        try self.s2s_ipc.send(.{ .s2s_worker_hello = .{ .worker_id = self.worker_id } });
    }

    fn dropHalfConnectedS2s(self: *Server, changes: *ChangeList, op: []const u8, err: anyerror) void {
        log.warn("S2S daemon reconnect {s} failed ({}), retrying in {d}ms", .{ op, err, S2S_RECONNECT_MS });
        const dead_fd = self.s2s_ipc.fd;
        self.s2s_ipc.close();
        self.s2s_write_armed = false;
        changes.purgeFd(dead_fd);
        self.armS2sReconnect();
    }

    fn tryS2sReconnect(self: *Server, changes: *ChangeList) void {
        if (self.s2s_ipc.connected) return;
        const path = self.s2sIpcPath() orelse return;
        self.s2s_ipc.connect(path) catch |err| {
            log.warn("S2S daemon reconnect failed: {}, retrying in {d}ms", .{ err, S2S_RECONNECT_MS });
            self.armS2sReconnect();
            return;
        };
        // See tryAuthReconnect: an unarmed link is a dead one, and the retry
        // timer that would have noticed it is already spent (S10). The hello
        // is equally part of lane setup: without it the daemon must refuse
        // deliveries because delivery failures would have no provenance.
        changes.addRead(self.s2s_ipc.fd, IPC_S2S_UDATA) catch |err| {
            self.dropHalfConnectedS2s(changes, "read arm", err);
            return;
        };
        self.sendS2sWorkerHello() catch |err| {
            self.dropHalfConnectedS2s(changes, "hello", err);
            return;
        };
        log.info("S2S daemon IPC reconnected ({s})", .{path});
        // Write interest: reconcileIpcWriteInterest (S10).
    }

    /// S2S-IPC link died (recv error, undecodable frame, flush error, or a
    /// kqueue error event): close it, purge the fd's staged changes, and arm
    /// a reconnect. Without the retry a daemon restart leaves federation dead
    /// for this worker's whole lifetime (S10).
    fn dropS2sIpc(self: *Server, changes: *ChangeList) void {
        // IpcClient.recv()/flush() clear .connected before returning, so this
        // is keyed on holding a link, not on .connected (see dropIpcAuth).
        if (self.s2s_ipc.fd < 0) return;
        const dead_fd = self.s2s_ipc.fd;
        log.warn("S2S daemon IPC lost (fd={d}), reconnect armed in {d}ms", .{ dead_fd, S2S_RECONNECT_MS });
        self.s2s_ipc.close();
        self.s2s_write_armed = false;
        changes.purgeFd(dead_fd);
        self.armS2sReconnect();
    }

    /// Configure the roster store (generic backend-backed).
    pub fn configureRoster(self: *Server, roster_store: *GenericRosterStore) void {
        self.roster = roster_store;
        log.info("roster store configured", .{});
    }

    /// Connect to the S2S federation daemon IPC socket.
    /// Optional: without this, stanzas to remote domains are bounced. The
    /// path is retained so a daemon that dies mid-run is reconnected on a
    /// one-shot timer instead of leaving federation dead for the worker's
    /// whole lifetime (S10).
    pub fn configureS2s(self: *Server, socket_path: []const u8) !void {
        if (socket_path.len > self.s2s_ipc_path_buf.len) return error.PathTooLong;
        @memcpy(self.s2s_ipc_path_buf[0..socket_path.len], socket_path);
        self.s2s_ipc_path_len = socket_path.len;
        self.s2s_ipc.connect(socket_path) catch |err| {
            log.err("failed to connect to S2S daemon at {s}: {}", .{ socket_path, err });
            return error.S2sConfigFailed;
        };
        self.sendS2sWorkerHello() catch |err| {
            log.err("failed to identify worker to S2S daemon at {s}: {}", .{ socket_path, err });
            self.s2s_ipc.close();
            return error.S2sConfigFailed;
        };
        log.info("connected to S2S daemon at {s}", .{socket_path});
    }

    /// Configure the offline + archive stores.
    pub fn configureOffline(self: *Server, offline_store: *GenericOfflineStore(OpBackendType), arch_store: *archive_store_mod.ArchiveStore(ArchiveBackendType)) void {
        self.offline = offline_store;
        self.archive = arch_store;
        log.info("offline + archive stores configured", .{});
    }

    /// Attach the shared T87 archive writer queue.
    pub fn configureArchiveWriter(self: *Server, queue: *archive_queue_mod.ArchiveWriteQueue) void {
        self.archive_writer = queue;
    }

    /// T87: archive a stanza. Enqueues onto the writer thread's queue when
    /// wired (never blocks the event loop on storage); otherwise falls back
    /// to an inline store().
    pub fn archiveStore(self: *Server, owner: []const u8, with: []const u8, stanza_id: []const u8, timestamp: u64, stanza_xml: []const u8) void {
        if (self.archive_writer) |q| {
            q.enqueue(owner, with, stanza_id, timestamp, stanza_xml);
            return;
        }
        if (self.archive) |archive| {
            archive.store(owner, with, stanza_id, timestamp, stanza_xml) catch |err| {
                self.archive_store_failed += 1;
                // Log the first failure and every power of two after it.
                if (archive_queue_mod.logEveryPowerOfTwo(self.archive_store_failed)) {
                    log.warn("inline archive store failed ({d} total): {}", .{ self.archive_store_failed, err });
                }
            };
        }
    }

    /// Configure the vCard store (XEP-0054).
    pub fn configureVcard(self: *Server, vcard_store: *GenericVCardStore) void {
        self.vcard = vcard_store;
        log.info("vcard store configured", .{});
    }

    /// Configure the block store (XEP-0191: Blocking Command).
    pub fn configureBlockStore(self: *Server, bs: *GenericBlockStore) void {
        self.block_store = bs;
        log.info("block store configured", .{});
    }

    /// Configure the PEP store (XEP-0163: Personal Eventing Protocol).
    pub fn configurePepStore(self: *Server, ps: *GenericPepStore) void {
        self.pep_store = ps;
        log.info("PEP store configured", .{});
    }

    /// Configure TLS with a certificate and key file.
    /// Must be called before `run()`. Without this, STARTTLS is advertised
    /// but upgrade requests fail.
    pub fn configureTls(self: *Server, cert_path: [*:0]const u8, key_path: [*:0]const u8) !void {
        self.ssl_ctx = ssl.SslContext.initServer(cert_path, key_path) catch {
            return error.TlsConfigFailed;
        };
        self.ssl_ctx_owned = true;
    }

    /// Adopt the process-wide SSL_CTX by value. The small SslContext wrapper
    /// is copied, but every copy names the same underlying OpenSSL object;
    /// main owns its lifetime.
    pub fn adoptSharedTls(self: *Server, ctx: ssl.SslContext) void {
        if (self.ssl_ctx_owned) {
            if (self.ssl_ctx) |*old| old.deinit();
        }
        self.ssl_ctx = ctx;
        self.ssl_ctx_owned = false;
    }

    /// Attach the worker loop to its F7 completion endpoint. The pipe itself
    /// stays owned by the pool and outlives every worker loop.
    pub fn configureHandshakePool(self: *Server, pool: *handshake_pool_mod.Pool) !void {
        self.handshake_pool = pool;
        try self.loop.addFd(pool.completionFd(self.worker_id), .read, HANDSHAKE_PIPE_UDATA);
    }

    pub fn deinit(self: *Server) void {
        // Close all sessions
        for (self.sessions) |session_opt| {
            if (session_opt) |session| {
                session.deinit();
                self.allocator.destroy(session);
            }
        }
        self.allocator.free(self.sessions);
        if (self.free_ids.len > 0) self.allocator.free(self.free_ids);
        if (self.slot_gen.len > 0) self.allocator.free(self.slot_gen);
        if (self.scram_param_cache.len > 0) self.allocator.free(self.scram_param_cache);
        self.scram_pool.deinit();
        if (self.delivered_targets.len > 0) self.allocator.free(self.delivered_targets);
        if (self.fanout_entries.len > 0) self.allocator.free(self.fanout_entries);
        if (self.byte_scratch.len > 0) self.allocator.free(self.byte_scratch);
        // The drain executor's writer thread must join before its jobs
        // or the loop go away: completions wake this loop's knote and
        // jobs release blobs owned by this allocator.
        self.sm_drain_exec.stop();
        var drain_completed = self.sm_drain_completed.swap(null, .acq_rel);
        while (drain_completed) |job| {
            const next = job.next;
            job.destroy();
            drain_completed = next;
        }
        self.sm_drain_exec.deinit();
        // Parked section-5 drains own the sessions' old unacked queues;
        // return their blob charges before the allocator goes away.
        while (self.sm_drain_head) |node| {
            self.sm_drain_head = node.next;
            node.queue.deinit();
            self.allocator.destroy(node.queue);
            self.allocator.destroy(node);
        }
        self.sm_drain_tail = null;
        self.sm_id_map.deinit(self.allocator);
        self.sm_redirects.deinit(self.allocator);
        self.listener.deinit();
        self.loop.deinit();
        if (self.ssl_ctx_owned) {
            if (self.ssl_ctx) |*ctx| ctx.deinit();
        }
        if (self.ipc.connected) self.ipc.close();
        if (self.s2s_ipc.connected) self.s2s_ipc.close();
        self.ipc.deinit();
        self.s2s_ipc.deinit();
    }

    /// ADR-4: the token that names session slot `id` at its current
    /// generation. Minted at kqueue registration and when addressing a
    /// session across workers; validation always happens on the receiver.
    pub fn sessionToken(self: *const Server, id: usize) Token {
        return .{
            .index = @intCast(id),
            .gen = self.slot_gen[id],
            .kind = token_kinds.session,
        };
    }

    /// ADR-4: does this token still name a live session slot on this
    /// worker? One kind check, one bounds check, one generation compare:
    /// no lock, no map scan.
    pub fn validateSessionToken(self: *const Server, token: Token) bool {
        return token.kind == token_kinds.session and
            token.index < self.sessions.len and
            self.slot_gen[token.index] == token.gen;
    }

    /// Resolve an event token to its session, counting and dropping stale
    /// ones: a freed-then-reused slot, or a non-session udata that fell
    /// through dispatch.
    pub fn sessionForEventToken(self: *Server, token: Token) ?*Session {
        if (!self.validateSessionToken(token)) {
            self.stale_token_skips += 1;
            return null;
        }
        return self.sessions[token.index];
    }

    /// ADR-4: return a session slot to the free pool exactly once per live
    /// session (T316). Bumping the generation retires every token minted
    /// before the free. A slot whose generation would wrap is retired
    /// rather than reissued under a generation an ancient token could hold.
    pub fn releaseSessionSlot(self: *Server, id: usize) void {
        if (self.slot_gen[id] == std.math.maxInt(u24)) {
            if (metrics.get()) |c| metrics.bump(&c.slots_retired, 1);
            return;
        }
        self.slot_gen[id] += 1;
        self.free_ids[self.free_count] = id;
        self.free_count += 1;
    }

    /// Presence batching resolves this many bare JIDs per chunk, bounding
    /// stack use per visitor batch call.
    pub const PRESENCE_CHUNK_JIDS = 32;

    /// One stanza-serialization bank. Sized to the largest stanza buffer in
    /// the tree: the 16384-byte accumulation limit plus room for the attributes
    /// added on the way out.
    pub const BYTE_BANK_SIZE: usize = 20480;

    /// Byte banks cover the deepest live nesting of stanza serialization,
    /// which is sendPepNotification: its shared suffix stays live across the
    /// subscriber list, and each delivery builds one notification on top of
    /// both. Nesting deeper than the pool takes a heap allocation instead of
    /// dropping the stanza.
    pub const BYTE_BANK_COUNT: usize = 3;

    /// The delivered set for one dispatch, grown lazily to the session map's
    /// per-account resource cap (a config-derived bound).
    pub fn deliveredTargets(self: *Server) []session_map_mod.RouteRef {
        const sm = self.session_map orelse return &.{};
        if (self.delivered_targets.len < sm.max_resources) {
            if (self.delivered_targets.len > 0) self.allocator.free(self.delivered_targets);
            self.delivered_targets = self.allocator.alloc(session_map_mod.RouteRef, sm.max_resources) catch {
                log.err("delivered-targets alloc of {d} entries failed", .{sm.max_resources});
                self.delivered_targets = &.{};
                return self.delivered_targets;
            };
        }
        return self.delivered_targets;
    }

    /// Attach the session map and reserve the bounded fan-out scratch before
    /// the worker starts routing. Allocation failure propagates out of worker
    /// startup: a worker that enters the loop without a full-capacity scratch
    /// could mistake that internal failure for "no recipients" and suppress or
    /// misroute fan-out traffic (R5). On failure the previous map, if any,
    /// remains attached and the caller owns the startup decision.
    pub fn configureSessionMap(self: *Server, sm: *SessionMap) !void {
        if (self.fanout_entries.len < sm.max_resources) {
            const entries = try self.allocator.alloc(session_map_mod.SessionEntry, sm.max_resources);
            if (self.fanout_entries.len > 0) self.allocator.free(self.fanout_entries);
            self.fanout_entries = entries;
        }
        self.session_map = sm;
    }

    /// Return the full-capacity fan-out scratch collectBound/collectAvailable
    /// copy into. configureSessionMap owns the allocation, so an unreserved
    /// or undersized scratch is a startup-contract violation, never a
    /// zero-recipient routing result.
    pub fn fanoutScratch(self: *Server) []session_map_mod.SessionEntry {
        const sm = self.session_map orelse @panic("session map used before configureSessionMap");
        if (self.fanout_entries.len < sm.max_resources) @panic("fanout scratch below session map capacity");
        return self.fanout_entries;
    }

    /// An in-use claim on one byte-scratch bank. Release with `release`,
    /// normally through `defer`, before the buffer slice is allowed to go
    /// stale. Releasing twice is a no-op, so a lease can be given back early
    /// without also having to drop the `defer`. Do not copy a lease after
    /// acquisition; only its owner may release it.
    pub const ByteLease = struct {
        server: *Server,
        bank: usize = 0,
        /// Set when the buffer is heap-allocated rather than pooled.
        owned: bool = false,
        active: bool = true,
        buf: []u8,

        pub fn release(self: *ByteLease) void {
            if (!self.active) return;
            self.active = false;
            if (self.owned) {
                self.server.allocator.free(self.buf);
            } else {
                self.server.byte_scratch_in_use[self.bank] = false;
            }
            self.buf = &.{};
        }
    };

    /// Claim a byte-scratch buffer and return it. Banks come from a pool so a
    /// serializer running inside another one's live buffer takes a different
    /// bank and cannot overwrite the outer stanza.
    ///
    /// When every bank is already out, allocate an independent buffer instead
    /// of overwriting a live lease or dropping the stanza. Return null only on
    /// allocation failure; callers then discard the stanza without emitting
    /// partial output.
    pub fn leaseByteScratch(self: *Server) ?ByteLease {
        self.growByteScratch();
        for (0..BYTE_BANK_COUNT) |bank| {
            if (self.byte_scratch_in_use[bank]) continue;
            const start = bank * BYTE_BANK_SIZE;
            const end = start + BYTE_BANK_SIZE;
            if (self.byte_scratch.len < end) break;
            self.byte_scratch_in_use[bank] = true;
            return .{ .server = self, .bank = bank, .buf = self.byte_scratch[start..end] };
        }
        const buf = self.allocator.alloc(u8, BYTE_BANK_SIZE) catch {
            log.err("byte scratch fallback allocation of {d} bytes failed", .{BYTE_BANK_SIZE});
            return null;
        };
        return .{ .server = self, .bank = 0, .owned = true, .buf = buf };
    }

    /// Allocate the byte-scratch block, backing every bank with one
    /// allocation. Runs at most once per Server: no bank can be leased before
    /// the block exists, so the allocation never moves a buffer that is
    /// currently leased out.
    fn growByteScratch(self: *Server) void {
        if (self.byte_scratch.len > 0) return;
        const total = BYTE_BANK_COUNT * BYTE_BANK_SIZE;
        self.byte_scratch = self.allocator.alloc(u8, total) catch {
            log.warn("byte scratch pool alloc of {d} bytes failed; using heap fallback", .{total});
            return;
        };
    }

    /// One-time params-table allocation at run() start. Kept out of
    /// init{,WithMaxSessions,FromFdOpts}: a `try` there reserves a full
    /// !Server slot in the Debug frame (stack_frames caps), and an alloc
    /// failure degrades to every-miss lookups instead of failing startup.
    pub fn growScramParamCache(self: *Server) void {
        if (self.scram_param_cache.len > 0) return;
        self.scram_param_cache = self.allocator.alloc(ScramParamEntry, SCRAM_PARAM_CACHE_SIZE) catch {
            log.err("scram params cache alloc of {d} entries failed; every lookup misses", .{SCRAM_PARAM_CACHE_SIZE});
            self.scram_param_cache = &.{};
            return;
        };
        for (self.scram_param_cache) |*e| e.* = .{};
    }

    /// The blob budget that bounds this worker's SM unacked queues (ADR-3):
    /// the producer-side budget of the delivery system when one is wired,
    /// else a server-owned fallback so tests and rigs without a delivery
    /// system still run with a real bound.
    pub fn smBlobBudget(self: *Server) *delivery_queue_mod.BlobBudget {
        if (self.delivery_system) |ds| {
            if (self.worker_id < ds.worker_count) {
                return &ds.budgets[self.worker_id];
            }
        }
        if (self.sm_blob_budget_fallback == null) {
            self.sm_blob_budget_fallback = .{
                .allocator = self.allocator,
                .limit = delivery_queue_mod.BlobBudget.DEFAULT_LIMIT,
            };
        }
        return &self.sm_blob_budget_fallback.?;
    }

    /// The budget carrying blob charges retained by this worker's
    /// detached SM unacked queues (T-265C5A0E): detached queues move
    /// their charges here at detach so a resume tail never starves the
    /// producing ring budgets. Hard-bounded at SM_RETENTION_LIMIT; a full
    /// budget fails the detaching session so its queue drains counted.
    pub fn smRetentionBudget(self: *Server) *delivery_queue_mod.BlobBudget {
        if (self.sm_retention_budget == null) {
            self.sm_retention_budget = .{
                .allocator = self.allocator,
                .limit = delivery_queue_mod.BlobBudget.SM_RETENTION_LIMIT,
            };
        }
        return &self.sm_retention_budget.?;
    }

    /// Run the main event loop. Blocks until SIGTERM or `stop()` is called.
    pub fn run(self: *Server) !void {
        var change_buf: [CHANGE_BUF_SIZE]posix.Kevent = undefined;
        var changes = initLoopChangeList(&change_buf);

        // M1: per-worker counters live on this thread; SIGUSR1 dumps them.
        metrics.bind(self.worker_id);
        self.growScramParamCache();
        self.ensureScramPool();
        try self.loop.addSignal(posix.SIG.USR1);

        // Initial registration: listener for read
        try changes.addRead(self.listener.fd, LISTENER_UDATA);

        // Register auth IPC fd for reads if connected
        if (self.ipc.connected and self.ipc.fd >= 0) {
            try changes.addRead(self.ipc.fd, IPC_AUTH_UDATA);
        }

        // Register S2S IPC fd for reads if connected
        if (self.s2s_ipc.connected and self.s2s_ipc.fd >= 0) {
            try changes.addRead(self.s2s_ipc.fd, IPC_S2S_UDATA);
        }

        // Register delivery system wake pipe for reads (cross-thread wakeup)
        if (self.delivery_system) |ds| {
            try changes.addRead(ds.getPipeReadFd(self.worker_id), WAKE_PIPE_UDATA);
        }

        // C11: no SM expiry registration here. The wheel starts empty; the
        // first detach stages the single one-shot timer via armSmExpiry.

        // Fallback for offline retry timers that could not be staged.
        try changes.addTimer(OFFLINE_RETRY_TIMER_IDENT, session_lifecycle.OFFLINE_RETRY_DELAY_MS, false, OFFLINE_RETRY_TIMER_UDATA);

        // Auth daemon not connected at boot (standalone run or it crashed
        // before we came up): owe a reconnect attempt (T243).
        if (!self.ipc.connected and self.authIpcPath() != null) {
            self.armAuthReconnect();
        }

        // Same for federation: configured but down at boot means retry, not
        // a permanent no-S2S worker (S10).
        if (!self.s2s_ipc.connected and self.s2sIpcPath() != null) {
            self.armS2sReconnect();
        }

        // Start owed reconnect deadlines before the first wait rather than
        // delaying them until after the first unrelated event.
        self.reconcileIpcWriteInterest(&changes);

        // The SM drain's offline commits run on a dedicated writer
        // thread so LMDB write latency never reaches this loop; the
        // executor is only submitted to when a store is configured. A
        // spawn failure fails the worker: submissions that can never be
        // pumped would strand their stanzas uncounted.
        if (self.offline != null) try self.sm_drain_exec.start();
        defer self.sm_drain_exec.stop();

        while (self.running and !self.sharedShutdownRequested()) {
            // Mark active before processing events (coalesced signaling)
            if (self.delivery_system) |ds| {
                ds.getState(self.worker_id).setActive();
            }

            // T238 proof obligation (safe builds): nothing staged may
            // reference an fd purged by a same-iteration close.
            changes.assertNoPurgedEntries();
            const staged_changes = changes.count();
            const events = try self.loop.submitAndPoll(changes.slice(), null);
            changes.reset();

            // M1: time event processing only, not the blocked kevent wait.
            var iter_timer = std.time.Timer.start() catch null;

            // Process MPSC wake pipe first (if in event batch) to deliver cross-thread
            // messages before any session-closing events in the same batch.
            for (events) |ev| {
                switch (ev) {
                    .fd_readable => |e| {
                        if (e.udata == WAKE_PIPE_UDATA) {
                            routing_deliver.handleDeliveryWake(self, &changes);
                        }
                    },
                    else => {},
                }
            }

            // C11/T-265C5A0E: one credit bounds all section-5 drain work
            // per iteration - parked tick chunks and inline overload
            // drains share it; exhausted credit bulk-counts drops.
            self.sm_drain_turn_credit = session_lifecycle.SM_DRAIN_CHUNK;

            self.dispatchEvents(events, &changes);

            self.settleAfterDispatch(&changes);

            if (iter_timer) |*t| metrics.recordIteration(t.read());
            if (metrics.get()) |c| {
                metrics.bump(&c.kevent_events, events.len);
                metrics.bump(&c.kevent_changes, staged_changes);
            }
        }
    }

    noinline fn settleAfterDispatch(self: *Server, changes: *ChangeList) void {
        // Drain pending fan-outs (bounded continuation — one batch per slot per tick)
        if (self.fanout_queue.hasPending()) {
            for (&self.fanout_queue.slots) |*slot| {
                if (slot.active) {
                    _ = muc_handler.drainPendingFanout(self, slot, changes);
                }
            }
        }

        // Double-check pattern: mark idle, then re-check for pending deliveries.
        // Prevents lost wakeup when a producer enqueues between our last drain
        // and entering kevent() wait.
        if (self.delivery_system) |ds| {
            ds.getState(self.worker_id).setIdle();
            if (ds.getQueue(self.worker_id).hasPending()) {
                routing_deliver.drainDeliveryQueue(self, changes);
                _ = muc_actor.drainRoomMailboxes(self, changes);
                muc_actor.drainActorRetries(self);
                // Self-wake only for MPSC queue CAS race (producer reserved
                // slot but hasn't stored ready=true yet). Room mailboxes
                // don't need self-wake — they only grow from MPSC deliveries
                // which have their own pipe-based wakeup.
                if (ds.getQueue(self.worker_id).hasPending()) {
                    ds.wakeWorker(self.worker_id);
                }
            } else {
                // No MPSC pending, but drain room mailboxes opportunistically
                _ = muc_actor.drainRoomMailboxes(self, changes);
                muc_actor.drainActorRetries(self);
            }
        }

        // Fail sessions whose outbound delivery overflowed in this batch.
        session_lifecycle.reapOutboundOverflow(self, changes);

        // C11/T-265C5A0E: chunked section-5 drain. Parked unacked
        // queues lose at most SM_DRAIN_CHUNK stanzas per iteration;
        // leftovers re-drive the loop on the self-wake knote.
        session_lifecycle.drainSmUnackedTick(self);

        // C11: settle the expiry wheel's one-shot arm once per batch
        // (detaches, destroys and drains all mark sm_expiry_pending).
        self.armSmExpiry(changes);

        // ADR-2 end-of-iteration flush: every conn that accepted
        // outbound bytes this batch sits on outbox_dirty; flush each
        // once so EVFILT_WRITE arms only after a real EAGAIN.
        self.flushDirtyOutboxes(changes);

        // S10: single point of truth for IPC write interest; heals
        // any re-arm lost while handling this batch.
        self.reconcileIpcWriteInterest(changes);
    }

    /// M1: SIGUSR1 handler — dump this worker's counters (own thread).
    fn dumpMetrics(self: *Server) void {
        metrics.dump(self.worker_id, .{
            .room_mailbox_drops = room_mailbox_mod.mailbox_drops.load(.monotonic),
            .ring_drops_full = delivery_queue_mod.ring_drops_full.load(.monotonic),
            .ring_drops_payload = delivery_queue_mod.ring_drops_payload.load(.monotonic),
            .jid_overflow_drops = router.jid_overflow_drops.load(.monotonic),
            .cross_worker_drops = delivery_queue_mod.cross_worker_drops.load(.monotonic),
            .s2s_bounces = delivery_queue_mod.s2s_bounces.load(.monotonic),
            .offline_not_stored = delivery_queue_mod.offline_not_stored.load(.monotonic),
            .offline_hold_bounces = delivery_queue_mod.offline_hold_bounces.load(.monotonic),
            .offline_drain_drops = delivery_queue_mod.offline_drain_drops.load(.monotonic),
            .presence_scan_drops = presence_handler.presence_scan_drops.load(.monotonic),
            .pep_remote_skips = iq_handler.pep_remote_skips.load(.monotonic),
            .sm_unacked_stored = delivery_queue_mod.sm_unacked_stored.load(.monotonic),
            .sm_unacked_bounced = delivery_queue_mod.sm_unacked_bounced.load(.monotonic),
            .sm_unacked_dropped = delivery_queue_mod.sm_unacked_dropped.load(.monotonic),
            .sm_unacked_bounce_failed = delivery_queue_mod.sm_unacked_bounce_failed.load(.monotonic),
            .sm_offline_refused = delivery_queue_mod.sm_offline_refused.load(.monotonic),
            .sm_drain_park_overflow = delivery_queue_mod.sm_drain_park_overflow.load(.monotonic),
            .sm_drain_overload_drops = delivery_queue_mod.sm_drain_overload_drops.load(.monotonic),
        });
    }

    fn sharedShutdownRequested(self: *const Server) bool {
        const shutdown = self.shared_shutdown orelse return false;
        return shutdown.load(.acquire);
    }

    /// Stop the server (callable from signal handler or test).
    pub fn stop(self: *Server) void {
        self.running = false;
    }

    // ========================================================================
    // Accept
    // ========================================================================

    // ========================================================================
    // Read handler — XML parsing → stream FSM → response
    // ========================================================================

    // ========================================================================
    // TLS handshake dispatch
    // ========================================================================

    fn handleReadableOrHandshake(self: *Server, token: Token, changes: *ChangeList) void {
        const session = self.sessionForEventToken(token) orelse return;
        const id: usize = token.index;
        // A flush that stalled on TLS want_read gets its read event now:
        // re-link so the batch tail retries it (ADR-2).
        if (session.conn.flush_want_read) {
            session.conn.flush_want_read = false;
            session.conn.linkDirty();
        }
        if (session.conn.isTlsHandshaking()) {
            if (!session.conn.tls_pool_inflight) {
                c2s_session.continueTlsHandshake(self, id, session, changes);
            }
            return;
        }
        c2s_session.handleReadable(self, id, changes);
    }

    /// The ADR-2 end-of-iteration walk: each conn that accepted outbound
    /// bytes this batch links itself on the worker's dirty list and is
    /// flushed once here. Only the population linked at walk start belongs
    /// to this iteration; a link placed mid-walk (a failed write arm's
    /// re-link, a flush error's close broadcasts) appends at the tail past
    /// that bound, so no conn is ever popped twice in one walk. Pop count
    /// is bounded so the tail cannot spin forever; leftovers re-drive on
    /// the loop's own EVFILT_USER knote, which exists on every worker
    /// whether or not a delivery system does.
    fn flushDirtyOutboxes(self: *Server, changes: *ChangeList) void {
        const dirty = connection_mod.dirtyForWorker(self.worker_id);
        var todo = dirty.count;
        var pops: u32 = 0;
        while (pops < DIRTY_FLUSH_POPS_MAX and todo > 0) : (pops += 1) {
            const conn = dirty.pop() orelse break;
            todo -= 1;
            // close() unlinks, so a popped conn is normally live; a link
            // that raced an inline close pops a dead conn, skip it.
            if (conn.closed) continue;
            const session: *Session = @fieldParentPtr("conn", conn);
            _ = c2s_session.flushSessionOutbox(self, session, changes);
        }
        if (!dirty.empty()) {
            // The pop cap or a mid-walk link left conns queued; the
            // self-wake knote guarantees another iteration to finish
            // them (single-worker mode has no delivery pipe to lean on).
            self.loop.selfWake() catch |err| {
                log.warn("dirty-list self-wake failed: {s}; leftovers wait for the next event", .{@errorName(err)});
            };
        }
    }

    fn destroyHandshakeCompletion(comp: *handshake_pool_mod.Completion) void {
        comp.tls.conn.deinit();
        if (comp.fd >= 0) posix.close(comp.fd);
        comp.fd = -1;
    }

    /// Drain the F7 completion pipe, then the bounded completion ring. The
    /// pipe byte is only a wake; ordering it before the ring drain means a
    /// completion arriving after the drain leaves a byte for the next event.
    fn handleHandshakeCompletions(self: *Server, changes: *ChangeList) void {
        const pool = self.handshake_pool orelse return;
        const fd = pool.completionFd(self.worker_id);
        var buf: [128]u8 = undefined;
        while (true) {
            _ = posix.read(fd, &buf) catch |err| switch (err) {
                error.WouldBlock => break,
                else => break,
            };
        }

        while (pool.popCompletion(self.worker_id)) |comp_in| {
            var comp = comp_in;
            const token = Token.fromUdata(comp.token_udata);
            const live = self.validateSessionToken(token) and
                self.sessions[token.index] != null and
                self.sessions[token.index].?.conn.tls_pool_inflight;
            if (!live) {
                self.stale_token_skips += 1;
                destroyHandshakeCompletion(&comp);
                continue;
            }

            const id: usize = token.index;
            const session = self.sessions[token.index].?;
            if (comp.status != .success or comp.fd < 0) {
                switch (comp.status) {
                    .timed_out => log.info("connection {d} TLS handshake timed out", .{id}),
                    .local_failed => log.info("connection {d} TLS handshake pool failed locally", .{id}),
                    .handshake_failed => log.info("connection {d} TLS handshake failed", .{id}),
                    .verification_failed => log.info("connection {d} TLS certificate verification failed", .{id}),
                    .verification_inconclusive => log.info("connection {d} TLS certificate verification inconclusive", .{id}),
                    .success => log.info("connection {d} TLS handshake detach failed", .{id}),
                }
                destroyHandshakeCompletion(&comp);
                session.conn.failTlsPoolHandoff();
                session_lifecycle.closeSession(self, id, changes);
                continue;
            }

            session.conn.adoptTlsFromPool(comp.fd, comp.tls);
            c2s_session.completeTlsHandshake(self, id, session, changes);
            if (self.sessions[id] != null and !session.conn.isClosed()) {
                changes.addWriteDisabled(session.conn.fd, self.sessionToken(id).toUdata()) catch {
                    session_lifecycle.closeSession(self, id, changes);
                    continue;
                };
            }
        }
    }

    fn handleWritableOrHandshake(self: *Server, token: Token, changes: *ChangeList) void {
        const session = self.sessionForEventToken(token) orelse return;
        const id: usize = token.index;
        if (session.conn.isTlsHandshaking()) {
            if (!session.conn.tls_pool_inflight) {
                c2s_session.continueTlsHandshake(self, id, session, changes);
            }
            return;
        }
        c2s_session.handleWritable(self, id, changes);
    }

    /// Route one batch of kqueue events to their handlers. The wake pipe is
    /// drained before this, in a separate pass, so cross-thread deliveries
    /// land ahead of any session-closing event in the same batch.
    fn dispatchEvents(self: *Server, events: []const Event, changes: *ChangeList) void {
        for (events) |ev| {
            switch (ev) {
                .fd_readable => |e| {
                    if (e.udata == LISTENER_UDATA) {
                        session_lifecycle.acceptConnections(self, changes);
                    } else if (e.udata == IPC_AUTH_UDATA) {
                        self.handleIpcReadable(changes);
                    } else if (e.udata == IPC_S2S_UDATA) {
                        self.handleS2sIpcReadable(changes);
                    } else if (e.udata == WAKE_PIPE_UDATA) {
                        // Already handled in the first pass
                    } else if (e.udata == HANDSHAKE_PIPE_UDATA) {
                        self.handleHandshakeCompletions(changes);
                    } else {
                        self.handleReadableOrHandshake(Token.fromUdata(e.udata), changes);
                    }
                },
                .user => |u| {
                    // The dirty-list self-wake carries no work itself; the
                    // batch tail below re-flushes whatever stayed linked.
                    if (u.ident != @import("loop.zig").SELF_WAKE_IDENT) {
                        log.warn("unknown EVFILT_USER event ident={d}", .{u.ident});
                    }
                },
                .fd_writable => |e| {
                    if (e.udata == IPC_AUTH_UDATA) {
                        self.flushIpc(changes);
                    } else if (e.udata == IPC_S2S_UDATA) {
                        self.flushS2sIpc(changes);
                    } else {
                        self.handleWritableOrHandshake(Token.fromUdata(e.udata), changes);
                    }
                },
                .signal => |s| {
                    if (s.signo == posix.SIG.TERM or s.signo == posix.SIG.INT) {
                        self.running = false;
                    } else if (s.signo == posix.SIG.USR1) {
                        self.dumpMetrics();
                    }
                },
                .timer => |t| {
                    if (t.ident == SM_EXPIRY_TIMER_IDENT) {
                        session_lifecycle.expireDetachedSessions(self, changes);
                    } else if (t.ident == OFFLINE_RETRY_TIMER_IDENT) {
                        session_lifecycle.retryStalledOfflineDrains(self, changes);
                    } else if (t.ident == AUTH_RECONNECT_TIMER_IDENT) {
                        self.tryAuthReconnect(changes);
                    } else if (t.ident == S2S_RECONNECT_TIMER_IDENT) {
                        self.tryS2sReconnect(changes);
                    } else {
                        // Per-session offline retry: the token in udata is
                        // checked against the slot's live generation so a
                        // timer queued for a freed slot cannot fire on the
                        // session that reused it (ADR-4).
                        const timer_token = Token.fromUdata(t.udata);
                        if (self.validateSessionToken(timer_token)) {
                            self.handleSessionTimer(t.ident, timer_token.index, changes);
                        } else {
                            self.stale_token_skips += 1;
                        }
                    }
                },
                .fd_error => |e| {
                    if (e.udata == IPC_AUTH_UDATA) {
                        self.dropIpcAuth(changes);
                    } else if (e.udata == IPC_S2S_UDATA) {
                        self.dropS2sIpc(changes);
                    } else if (e.udata != LISTENER_UDATA and e.udata != WAKE_PIPE_UDATA) {
                        self.handleSessionError(Token.fromUdata(e.udata), changes);
                    }
                },
                else => {},
            }
        }
    }

    noinline fn handleSessionTimer(self: *Server, ident: usize, index: usize, changes: *ChangeList) void {
        if (ident != c2s_session.discard_timer_base + index) {
            session_lifecycle.retryOfflineDrain(self, index, changes);
            return;
        }
        if (self.sessions[index]) |session| c2s_session.expireDiscard(self, session, changes);
    }

    /// C11: settle the expiry wheel's arm state into at most one staged
    /// timer entry. When the wheel has entries this stages a single
    /// EV_ONESHOT EVFILT_TIMER at the earliest deadline; when it is empty
    /// any live arm is deleted. Called once per iteration tail, so repeated
    /// mutations inside a batch collapse to a single stage. A stage lost
    /// to a full batch leaves sm_expiry_pending set and the next iteration
    /// retries: the arm is owed, never dropped silently.
    fn armSmExpiry(self: *Server, changes: *ChangeList) void {
        if (self.sm_expiry.nextDeadline()) |deadline| {
            if (self.sm_expiry_armed and self.sm_expiry_armed_deadline == deadline) {
                self.sm_expiry_pending = false;
                return;
            }
            const now = sm_state.monotonicSeconds();
            const delay_ms: u32 = if (deadline <= now)
                1
            else
                @intCast(@min((deadline - now) * 1000, std.math.maxInt(u32)));
            changes.addTimer(SM_EXPIRY_TIMER_IDENT, delay_ms, true, SM_EXPIRY_TIMER_UDATA) catch |err| {
                switch (err) {
                    error.ChangeListFull => {
                        self.sm_expiry_pending = true;
                        return;
                    },
                }
            };
            self.sm_expiry_armed = true;
            self.sm_expiry_armed_deadline = deadline;
            self.sm_expiry_pending = false;
            return;
        }
        if (self.sm_expiry_armed) {
            changes.removeTimer(SM_EXPIRY_TIMER_IDENT) catch |err| {
                switch (err) {
                    error.ChangeListFull => {
                        self.sm_expiry_pending = true;
                        return;
                    },
                }
            };
            self.sm_expiry_armed = false;
        }
        self.sm_expiry_pending = false;
    }

    /// kqueue reported an error on a session fd (EV_ERROR / EV_EOF with an
    /// error). Detached or already-closed sessions are skipped for the same
    /// reason as a stale readable/writable event (S28).
    fn handleSessionError(self: *Server, token: Token, changes: *ChangeList) void {
        const session = self.sessionForEventToken(token) orelse return;
        const id: usize = token.index;
        if (isStaleSessionEvent(session)) {
            self.stale_event_skips += 1;
            log.debug("connection {d} stale error event on a detached or closed session, skipped", .{id});
            return;
        }
        session_lifecycle.closeSession(self, id, changes);
    }

    // ========================================================================
    // Read handler — XML parsing → stream FSM → response
    // ========================================================================

    // ========================================================================
    // XML event → Stream FSM dispatch
    // ========================================================================

    /// F6: jid-malformed reply for a stanza whose to/from failed ingress
    /// preparation. message/iq echo the sender's 'to' and 'id' like
    /// sendPreBindStanzaError; presence also addresses the reply to the
    /// account's full JID, mirroring rejectOversizeSubscriptionTo. noinline:
    /// on the per-stanza path only while inlined it cost one probed frame
    /// inside handleElementStart.
    pub noinline fn sendIngressJidMalformed(self: *Server, session: *Session, elem: *xml.Element, changes: *ChangeList) void {
        _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
        _ = self;
        var to_attr: []const u8 = "";
        var id_attr: []const u8 = "";
        for (elem.attributes) |attr| {
            if (std.mem.eql(u8, attr.local_name, "to")) to_attr = attr.value;
            if (std.mem.eql(u8, attr.local_name, "id")) id_attr = attr.value;
        }
        var reply_to: []const u8 = "";
        var full_buf: [router.FULL_JID_MAX]u8 = undefined;
        if (std.mem.eql(u8, elem.local_name, "presence")) {
            const jid = session.stream.bound_jid orelse session.stream.authenticated_jid orelse return;
            var fbs = std.io.fixedBufferStream(&full_buf);
            const w = fbs.writer();
            const built = stanza: {
                w.writeAll(jid.local) catch break :stanza false;
                w.writeByte('@') catch break :stanza false;
                w.writeAll(jid.domain) catch break :stanza false;
                if (jid.resource.len > 0) {
                    w.writeByte('/') catch break :stanza false;
                    w.writeAll(jid.resource) catch break :stanza false;
                }
                break :stanza true;
            };
            if (!built) {
                noteJidOverflow("jid-malformed reply target for connection {d} exceeds {d} bytes; not sent", .{ session.conn.id, router.FULL_JID_MAX });
                return;
            }
            reply_to = fbs.getWritten();
        }
        const stanza = writeJidMalformedReply(&session.write_scratch, elem.local_name, to_attr, reply_to, id_attr) orelse
            // An offending JID that escapes wider than the buffer still gets
            // its answer; the 'from' echo is optional.
            writeJidMalformedReply(&session.write_scratch, elem.local_name, "", reply_to, id_attr) orelse {
            noteJidOverflow("jid-malformed reply to connection {d} exceeds {d} bytes; dropped", .{ session.conn.id, session.write_scratch.len });
            return;
        };
        queueStanzaOrDrop(session, stanza, "jid-malformed reply");
    }

    // ========================================================================
    // Text content accumulation for SASL elements
    // ========================================================================

    // ========================================================================
    // SASL handling (via auth daemon IPC)
    // ========================================================================

    // ========================================================================
    // IPC response handling — auth daemon responses dispatched to sessions
    // ========================================================================

    fn handleIpcReadable(self: *Server, changes: *ChangeList) void {
        const rr = self.ipc.recv() catch |err| {
            log.err("auth daemon IPC recv error: {}", .{err});
            self.dropIpcAuth(changes);
            return;
        };
        if (rr == .eof) {
            log.warn("auth daemon closed the IPC link - dropping", .{});
            self.dropIpcAuth(changes);
            return;
        }

        // Process all complete messages
        while (true) {
            const msg = self.ipc.nextMessage() catch |err| {
                // A decode error does not consume the frame; keeping the
                // link retries the same bytes forever and wedges every
                // SASL exchange behind it. Drop and reconnect (S10).
                log.warn("auth daemon IPC decode error: {} len={d} consumed={d} — dropping link", .{ err, self.ipc.reader.len, self.ipc.reader.consumed });
                self.dropIpcAuth(changes);
                return;
            };
            if (msg == null) break;
            self.dispatchAuthResponse(msg.?, changes);
        }
    }

    fn flushIpc(self: *Server, changes: *ChangeList) void {
        _ = self.ipc.flush() catch {
            log.err("auth daemon IPC flush error", .{});
            self.dropIpcAuth(changes);
            return;
        };
        // Write interest (arm on backlog, disarm on drain) is reconciled
        // once per loop iteration; see reconcileIpcWriteInterest (S10).
    }

    /// S10: stage the IPC reconnect timers owed this iteration. Called on
    /// every exit of reconcileIpcWriteInterest, including the drop path, since
    /// a link dropped there sets a pending flag that nothing else would stage
    /// and the next submitAndPoll blocks until a timer fires.
    fn stageReconnectTimers(self: *Server, changes: *ChangeList) void {
        if (self.auth_reconnect_pending) {
            // Keep the flag set if the arm could not be staged, so the next
            // iteration retries it rather than losing the only trigger.
            if (changes.addTimer(AUTH_RECONNECT_TIMER_IDENT, AUTH_RECONNECT_MS, true, AUTH_RECONNECT_TIMER_UDATA)) |_| {
                self.auth_reconnect_pending = false;
            } else |err| {
                log.warn("auth IPC reconnect timer deferred ({})", .{err});
            }
        }
        if (self.s2s_reconnect_pending) {
            if (changes.addTimer(S2S_RECONNECT_TIMER_IDENT, S2S_RECONNECT_MS, true, S2S_RECONNECT_TIMER_UDATA)) |_| {
                self.s2s_reconnect_pending = false;
            } else |err| {
                log.warn("s2s IPC reconnect timer deferred ({})", .{err});
            }
        }
    }

    /// S10: sole owner of IPC write interest, called once per loop
    /// iteration. Central re-arming keeps a full changelist from stranding
    /// pending frames; disarming here keeps an idle link from re-firing
    /// writable every kevent. Also the sole owner of IPC reconnect timers.
    fn reconcileIpcWriteInterest(self: *Server, changes: *ChangeList) void {
        // Spend the reserved tail: this runs last in every iteration, so a
        // batch filled by event handling must not cost us an arm or a disarm.
        // A lost arm strands pending frames; a lost disarm leaves a persistent
        // filter firing writable every kevent.
        changes.beginReserved();
        // Deferred, LIFO: stageReconnectTimers runs first so a link dropped on
        // the write-arm path below still gets its timer, then endReserved.
        // Both run inside the reserved tail, so a full batch cannot cost the
        // only thing that would ever retry the link.
        defer changes.endReserved();
        defer self.stageReconnectTimers(changes);

        if (self.ipc.connected and self.ipc.fd >= 0) {
            if (self.ipc.hasPendingSend()) {
                if (!self.ipc_write_armed) {
                    changes.addWrite(self.ipc.fd, IPC_AUTH_UDATA) catch |err| {
                        log.err("auth IPC write arm failed ({}) — dropping link", .{err});
                        self.dropIpcAuth(changes);
                        return;
                    };
                    self.ipc_write_armed = true;
                }
            } else if (self.ipc_write_armed) {
                // Keep the flag set if the removal could not be staged, so the
                // next iteration retries it instead of leaking a live filter.
                // Falling through, not returning: the s2s link below still
                // needs reconciling in this iteration.
                if (changes.removeWrite(self.ipc.fd)) |_| {
                    self.ipc_write_armed = false;
                } else |err| {
                    log.warn("auth IPC write disarm deferred ({})", .{err});
                }
            }
        } else {
            self.ipc_write_armed = false;
        }

        if (self.s2s_ipc.connected and self.s2s_ipc.fd >= 0) {
            if (self.s2s_ipc.hasPendingSend()) {
                if (!self.s2s_write_armed) {
                    changes.addWrite(self.s2s_ipc.fd, IPC_S2S_UDATA) catch |err| {
                        log.err("s2s IPC write arm failed ({}) — dropping link", .{err});
                        self.dropS2sIpc(changes);
                        return;
                    };
                    self.s2s_write_armed = true;
                }
            } else if (self.s2s_write_armed) {
                if (changes.removeWrite(self.s2s_ipc.fd)) |_| {
                    self.s2s_write_armed = false;
                } else |err| {
                    log.warn("s2s IPC write disarm deferred ({})", .{err});
                }
            }
        } else {
            self.s2s_write_armed = false;
        }
    }

    /// Override sasl_mechanisms in a FeatureSet with the dynamic list from auth daemon.
    /// If auth hasn't reported yet (count=0), returns features unchanged (falls back to FSM default).
    pub fn applyDynamicMechanisms(self: *Server, features: xmpp.stream.FeatureSet) xmpp.stream.FeatureSet {
        if (self.auth_mechanism_count == 0) return features;
        if (features.sasl_mechanisms.len == 0) return features;
        var f = features;
        f.sasl_mechanisms = self.auth_mechanisms[0..self.auth_mechanism_count];
        return f;
    }

    /// Cache lookup by raw n= username; null on miss, name mismatch or a
    /// stale entry past the TTL (checked at use, not swept).
    pub fn scramParamsLookup(self: *Server, username: []const u8) ?*const ScramParamEntry {
        if (username.len == 0 or username.len > SCRAM_PARAM_USER_MAX) return null;
        if (self.scram_param_cache.len == 0) return null;
        const hash = std.hash.Wyhash.hash(0, username);
        const entry = &self.scram_param_cache[hash % SCRAM_PARAM_CACHE_SIZE];
        if (!entry.occupied or entry.user_hash != hash) return null;
        if (!std.mem.eql(u8, entry.user[0..entry.user_len], username)) return null;
        if (std.time.timestamp() - entry.fetched_at > SCRAM_PARAM_TTL_SECONDS) {
            entry.occupied = false;
            return null;
        }
        return entry;
    }

    /// Drop the cached params for one raw n= username: the auth daemon
    /// answered scram_stale, meaning the entry's (salt, iterations) no
    /// longer match the stored credentials after a password change.
    pub fn scramParamsEvict(self: *Server, username: []const u8) void {
        if (username.len == 0 or username.len > SCRAM_PARAM_USER_MAX) return;
        if (self.scram_param_cache.len == 0) return;
        const hash = std.hash.Wyhash.hash(0, username);
        const entry = &self.scram_param_cache[hash % SCRAM_PARAM_CACHE_SIZE];
        if (!entry.occupied or entry.user_hash != hash) return;
        if (!std.mem.eql(u8, entry.user[0..entry.user_len], username)) return;
        entry.occupied = false;
    }

    /// Provision pool metadata and the initial chunk once. run() warms this
    /// at startup; the first acquire also handles tests without run().
    pub fn ensureScramPool(self: *Server) void {
        if (self.scram_pool_ready) return;
        self.scram_pool_ready = true;
        const configured = self.scram_exchange_slots;
        const quota = if (configured == 0) self.max_sessions else configured;
        const hard_cap = @min(quota, scram_exchange.MAX_SLOTS);
        self.scram_pool.init(self.allocator, hard_cap) catch |err| {
            log.err("SCRAM exchange pool startup failed at hard cap {d}; every acquire refuses: {}", .{
                hard_cap, err,
            });
            return;
        };
    }

    /// Lease the exchange slot for a session: an already-held token is
    /// reused (a retry overwrites the parked pieces), a missing one comes
    /// out of the pool. Exhaustion or allocation failure is counted.
    pub fn scramExchangeAcquire(self: *Server, session: *Session) ?*scram_exchange.ScramExchange {
        if (self.scram_pool.get(session.scram_ex)) |ex| return ex;
        std.debug.assert(session.scram_ex == scram_exchange.TOKEN_NONE);
        self.ensureScramPool();
        const token = self.scram_pool.acquire() orelse {
            if (metrics.get()) |c| metrics.bump(&c.scram_exchange_full, 1);
            return null;
        };
        session.scram_ex = token;
        return self.scram_pool.get(token);
    }

    /// The session's parked exchange, or null when it holds no live slot.
    pub fn scramExchangeOf(self: *Server, session: *Session) ?*scram_exchange.ScramExchange {
        return self.scram_pool.get(session.scram_ex);
    }

    /// Return the session's exchange slot to the pool (idempotent).
    pub fn scramExchangeRelease(self: *Server, session: *Session) void {
        if (session.scram_ex == scram_exchange.TOKEN_NONE) return;
        self.scram_pool.release(session.scram_ex);
        session.scram_ex = scram_exchange.TOKEN_NONE;
    }

    /// Cache insert keyed by the same raw n= username the request carried.
    /// Direct-mapped overwrite: a collision only costs a re-fetch.
    pub fn scramParamsStore(self: *Server, username: []const u8, salt: []const u8, iterations: u32) void {
        if (username.len == 0 or username.len > SCRAM_PARAM_USER_MAX) return;
        if (self.scram_param_cache.len == 0) return;
        if (salt.len == 0 or salt.len > 32 or iterations == 0) return;
        const hash = std.hash.Wyhash.hash(0, username);
        const entry = &self.scram_param_cache[hash % SCRAM_PARAM_CACHE_SIZE];
        @memcpy(entry.user[0..username.len], username);
        entry.user_hash = hash;
        entry.user_len = username.len;
        @memcpy(entry.salt[0..salt.len], salt);
        entry.salt_len = salt.len;
        entry.iterations = iterations;
        entry.fetched_at = std.time.timestamp();
        entry.occupied = true;
    }

    fn dispatchAuthResponse(self: *Server, msg: ipc_protocol.Message, changes: *ChangeList) void {
        // Handle MechanismList separately (not per-connection)
        switch (msg) {
            .mechanism_list => |ml| {
                self.auth_mechanism_count = 0;
                var buf_pos: usize = 0;
                for (ml.slice()) |mech_id| {
                    const name = mech_id.toName();
                    if (buf_pos + name.len > self.auth_mechanism_name_buf.len) break;
                    @memcpy(self.auth_mechanism_name_buf[buf_pos .. buf_pos + name.len], name);
                    self.auth_mechanisms[self.auth_mechanism_count] = self.auth_mechanism_name_buf[buf_pos .. buf_pos + name.len];
                    self.auth_mechanism_count += 1;
                    buf_pos += name.len;
                }
                log.info("auth daemon advertises {d} mechanisms", .{self.auth_mechanism_count});
                return;
            },
            else => {},
        }

        const raw_id: u32 = switch (msg) {
            .scram_params => |m| m.conn_id,
            .scram_stale => |m| m.conn_id,
            .auth_success => |m| m.conn_id,
            .auth_failure => |m| m.conn_id,
            .register_result => |m| m.conn_id,
            .password_change_result => |m| m.conn_id,
            .account_delete_result => |m| m.conn_id,
            else => return,
        };

        // conn_id encodes generation in upper 16 bits, slot index in lower 16
        const expected_gen: u16 = @truncate(raw_id >> 16);
        const conn_id: usize = @intCast(raw_id & 0xFFFF);

        const session = self.sessions[conn_id] orelse {
            log.warn("auth response for unknown connection {d}", .{conn_id});
            return;
        };

        // Reject stale responses from a previous session that reused this slot
        if (session.auth_ipc_gen != expected_gen) {
            log.warn("auth response for connection {d} has stale generation (got {d}, expected {d})", .{ conn_id, expected_gen, session.auth_ipc_gen });
            return;
        }

        switch (msg) {
            .scram_params => |m| {
                // Params-cache miss reply (ADR-6): cache the public pair,
                // then build server-first and issue the challenge inline.
                if (session.auth_state != .awaiting_params) {
                    log.warn("scram_params for connection {d} in unexpected auth state", .{conn_id});
                    return;
                }
                const ex = self.scramExchangeOf(session) orelse {
                    // awaiting_params without a parked exchange is a bug.
                    std.debug.assert(false);
                    return;
                };
                self.scramParamsStore(
                    ex.user_buf[0..ex.user_len],
                    m.salt,
                    m.iteration_count,
                );
                if (!c2s_session.sendScramChallenge(self, session, m.salt, m.iteration_count, changes)) return;
                session.auth_state = .awaiting_client_final;
            },
            .auth_success => |m| {
                // Base64-encode server_final for the <success> element
                var b64_buf: [2048]u8 = undefined;
                var server_final_b64: []const u8 = "";
                if (m.server_final.len > 0) {
                    const encoder = std.base64.standard.Encoder;
                    const enc_len = encoder.calcSize(m.server_final.len);
                    if (enc_len <= b64_buf.len) {
                        server_final_b64 = encoder.encode(b64_buf[0..enc_len], m.server_final);
                    }
                }

                // Copy username into session-owned storage — the IPC recv buffer
                // is transient and will be reused for other connections' auth.
                const ulen = @min(m.username.len, session.auth_username_buf.len);
                @memcpy(session.auth_username_buf[0..ulen], m.username[0..ulen]);
                session.auth_username_len = ulen;
                const stable_username = session.auth_username_buf[0..ulen];

                // OIDC profile photo import: if enabled and the IdP provided a picture URL
                // and the user has no stored vCard, create one with the photo.
                if (self.oidc_import_avatar and m.photo_url.len > 0) {
                    if (self.vcard) |vcard| vcard_import: {
                        // Build bare JID for vCard lookup
                        var jid_buf: [router.BARE_JID_MAX]u8 = undefined;
                        const bare_jid = router.buildBareJid(stable_username, self.server_host, &jid_buf) catch {
                            noteDrop("OIDC photo import skipped: bare JID for '{s}' exceeds {d} bytes", .{ stable_username, router.BARE_JID_MAX });
                            break :vcard_import;
                        };

                        const existing = vcard.get(self.allocator, bare_jid) catch null;
                        if (existing) |data| {
                            self.allocator.free(data);
                        } else {
                            // No existing vCard — create one with OIDC photo
                            var vc_buf: [1024]u8 = undefined;
                            var vc_fbs = std.io.fixedBufferStream(&vc_buf);
                            const vw = vc_fbs.writer();
                            const vcard_xml = stanza: {
                                vw.writeAll("<vCard xmlns='vcard-temp'><PHOTO><EXTVAL>") catch break :stanza null;
                                xml.escapeWrite(vw, m.photo_url) catch break :stanza null;
                                vw.writeAll("</EXTVAL></PHOTO></vCard>") catch break :stanza null;
                                break :stanza vc_fbs.getWritten();
                            } orelse {
                                noteDrop("OIDC photo vCard for '{s}' exceeds {d} bytes; import skipped", .{ stable_username, vc_buf.len });
                                break :vcard_import;
                            };
                            vcard.set(bare_jid, vcard_xml) catch |err| {
                                noteDrop("OIDC photo vCard for '{s}' could not be stored: {s}", .{ stable_username, @errorName(err) });
                                break :vcard_import;
                            };
                            log.info("OIDC photo imported for '{s}'", .{stable_username});
                        }
                    }
                }

                const success_action = session.stream.saslSuccess(stable_username, server_final_b64);
                c2s_session.executeAction(self, session, success_action, changes);
                session.resetSasl();
                if (session.conn.hasPendingWrite()) {
                    // Flush immediately rather than deferring to kqueue
                    // EVFILT_WRITE which intermittently fails to fire.
                    _ = session.conn.flushSend() catch {};
                }
                // OpenSSL may have buffered the client's post-auth stream open
                // internally. kqueue won't fire for data already consumed from
                // the socket. Drain the SSL buffer immediately — same pattern
                // as post-TLS and the S2S post-SASL fix.
                if (session.conn.tls) |*t| {
                    if (t.conn.pending() > 0) {
                        c2s_session.handleReadable(self, conn_id, changes);
                    }
                }
            },
            .scram_stale => |m| {
                // The password changed after we cached (salt, iterations):
                // evict so the next attempt re-fetches, and fail this one
                // soft so the client retries rather than locking out.
                self.scramParamsEvict(m.username);
                if (metrics.get()) |c| metrics.bump(&c.scram_stale, 1);
                log.info("connection {d} SCRAM params stale; cache entry evicted", .{conn_id});
                const fail_action = session.stream.saslFailure("temporary-auth-failure");
                c2s_session.executeAction(self, session, fail_action, changes);
                session.resetSasl();
            },
            .auth_failure => |m| {
                log.info("connection {d} auth failed: {s}", .{ conn_id, m.reason });
                const fail_action = session.stream.saslFailure(m.reason);
                c2s_session.executeAction(self, session, fail_action, changes);
                session.resetSasl();
            },
            .register_result => |m| {
                const iq_id = session.reg_pending_iq_id;
                session.reg_pending_iq_id = "";

                var fbs = std.io.fixedBufferStream(&session.write_scratch);
                const w = fbs.writer();
                const reply_xml = stanza: {
                    if (m.success) {
                        iq_handler.writeIqHeader(self, w, session, "result", iq_id) catch break :stanza null;
                        w.writeAll("/>") catch break :stanza null;
                    } else {
                        iq_handler.writeIqHeader(self, w, session, "error", iq_id) catch break :stanza null;
                        w.writeAll("><error type='cancel'><") catch break :stanza null;
                        w.writeAll(m.reason) catch break :stanza null;
                        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :stanza null;
                    }
                    break :stanza fbs.getWritten();
                } orelse {
                    noteJidOverflow("register result to connection {d} exceeds {d} bytes; dropped", .{ conn_id, session.write_scratch.len });
                    return;
                };
                if (session.stanza(reply_xml) == .failed_closed) {
                    c2s_session.noteSendDrop(session, reply_xml, "register result");
                    return;
                }
            },
            .password_change_result => |m| {
                const iq_id = session.reg_pending_iq_id;
                session.reg_pending_iq_id = "";

                var fbs = std.io.fixedBufferStream(&session.write_scratch);
                const w = fbs.writer();
                const reply_xml = stanza: {
                    if (m.success) {
                        iq_handler.writeIqHeader(self, w, session, "result", iq_id) catch break :stanza null;
                        w.writeAll("/>") catch break :stanza null;
                    } else {
                        iq_handler.writeIqHeader(self, w, session, "error", iq_id) catch break :stanza null;
                        w.writeAll("><error type='modify'><") catch break :stanza null;
                        w.writeAll(m.reason) catch break :stanza null;
                        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :stanza null;
                    }
                    break :stanza fbs.getWritten();
                } orelse {
                    noteJidOverflow("password-change result to connection {d} exceeds {d} bytes; dropped", .{ conn_id, session.write_scratch.len });
                    return;
                };
                queueStanzaOrDrop(session, reply_xml, "password-change result");
            },
            .account_delete_result => |m| {
                const iq_id = session.reg_pending_iq_id;
                session.reg_pending_iq_id = "";
                session.reg_has_remove = false;

                if (m.success) {
                    // Cascade cleanup in core stores
                    const username = session.auth_username_buf[0..session.auth_username_len];
                    if (username.len > 0) {
                        self.cascadeAccountDelete(username);
                    }

                    // Send IQ result then close the stream
                    var fbs = std.io.fixedBufferStream(&session.write_scratch);
                    const w = fbs.writer();
                    const reply_xml = stanza: {
                        iq_handler.writeIqHeader(self, w, session, "result", iq_id) catch break :stanza null;
                        w.writeAll("/>") catch break :stanza null;
                        break :stanza fbs.getWritten();
                    } orelse {
                        noteJidOverflow("account-delete result to connection {d} exceeds {d} bytes; dropped", .{ conn_id, session.write_scratch.len });
                        return;
                    };
                    queueStanzaOrDrop(session, reply_xml, "account-delete result");

                    // Close the stream per XEP-0077 §3.2
                    _ = session.nonza("</stream:stream>");
                } else {
                    var fbs = std.io.fixedBufferStream(&session.write_scratch);
                    const w = fbs.writer();
                    const reply_xml = stanza: {
                        iq_handler.writeIqHeader(self, w, session, "error", iq_id) catch break :stanza null;
                        w.writeAll("><error type='cancel'><") catch break :stanza null;
                        w.writeAll(m.reason) catch break :stanza null;
                        w.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>") catch break :stanza null;
                        break :stanza fbs.getWritten();
                    } orelse {
                        noteJidOverflow("account-delete error to connection {d} exceeds {d} bytes; dropped", .{ conn_id, session.write_scratch.len });
                        return;
                    };
                    queueStanzaOrDrop(session, reply_xml, "account-delete error");
                }
            },
            else => {},
        }
    }

    /// Cascade cleanup for a deleted account, called after the auth daemon
    /// confirms credential deletion. Removes the roster and vCard, as
    /// before. The offline queue, PEP nodes, block list and MAM archive
    /// are NOT removed: their purge is unbounded storage work that must
    /// run through a bounded off-loop executor owned by the account
    /// operation rather than by the reply socket (review 1064; today the
    /// cascade only runs when the requesting session is still connected,
    /// and synchronous per-row deletes would stall the worker loop). A
    /// later registration of the same name inherits those rows until that
    /// executor exists.
    fn cascadeAccountDelete(self: *Server, username: []const u8) void {
        // Build bare JID for store lookups: username@server_host
        var bare_buf: [router.BARE_JID_MAX]u8 = undefined;
        const bare_jid = router.buildBareJid(username, self.server_host, &bare_buf) catch {
            noteDrop("cascade: bare JID for '{s}' exceeds {d} bytes; store cleanup skipped", .{ username, router.BARE_JID_MAX });
            return;
        };

        if (self.roster) |roster| {
            if (roster.getAllItems(self.allocator, bare_jid)) |items| {
                defer GenericRosterStore.freeAllItems(self.allocator, items);
                for (items) |item| {
                    roster.removeItem(bare_jid, item.contact_jid) catch |err| {
                        log.warn("cascade: roster item removal failed for {s}: {}", .{ bare_jid, err });
                    };
                }
            } else |err| {
                log.warn("cascade: roster getAllItems failed for {s}: {}", .{ bare_jid, err });
            }
            presence_sub.invalidateSubCache(self, bare_jid);
        }

        if (self.vcard) |vcard| {
            vcard.delete(bare_jid) catch |err| {
                log.warn("cascade: vcard cleanup failed for {s}: {}", .{ bare_jid, err });
            };
        }

        log.warn("cascade: offline queue, PEP nodes, block list and MAM archive for {s} remain; their purge needs the bounded off-loop executor (review 1064)", .{bare_jid});

        // Session map unbind happens in closeSession() when the connection closes
        // after we send </stream:stream>.

        log.info("cascade cleanup complete for {s}", .{bare_jid});
    }

    // ========================================================================
    // S2S IPC — federation stanza forwarding
    // ========================================================================

    fn handleS2sIpcReadable(self: *Server, changes: *ChangeList) void {
        const rr = self.s2s_ipc.recv() catch {
            log.err("S2S daemon IPC recv error", .{});
            self.dropS2sIpc(changes);
            return;
        };
        if (rr == .eof) {
            log.warn("S2S daemon closed the IPC link - dropping", .{});
            self.dropS2sIpc(changes);
            return;
        }

        while (true) {
            const msg = self.s2s_ipc.nextMessage() catch {
                // Same wedge class as the auth link (S10): an unconsumed
                // bad frame would be retried forever.
                log.warn("S2S daemon IPC decode error — dropping link", .{});
                self.dropS2sIpc(changes);
                return;
            };
            if (msg == null) break;
            self.dispatchS2sResponse(msg.?, changes);
        }
    }

    fn flushS2sIpc(self: *Server, changes: *ChangeList) void {
        _ = self.s2s_ipc.flush() catch {
            log.err("S2S daemon IPC flush error", .{});
            self.dropS2sIpc(changes);
            return;
        };
        // Write interest: reconcileIpcWriteInterest (S10).
    }

    pub fn dispatchS2sResponse(self: *Server, msg: ipc_protocol.Message, changes: *ChangeList) void {
        _ = changes; // Sends dirty-link the conn for the batch-tail flush (ADR-2).
        switch (msg) {
            .s2s_inbound => |m| {
                // Inbound stanza from remote — deliver to local session(s) by
                // writing the stanza XML directly to the target connection(s).
                const to_jid = xmpp.Jid.parse(m.to_jid) catch {
                    log.warn("S2S inbound: invalid to_jid: {s}", .{m.to_jid});
                    return;
                };

                const s2s_sm = self.session_map orelse return;
                // A full JID is a point lookup; a bare JID fans out through
                // the visitor below. `has_target` gates the offline/bounce
                // branch the way the old result-buffer count did.
                const single_entry: ?SessionEntry = if (to_jid.resource.len > 0)
                    s2s_sm.findByFullJid(to_jid.local, to_jid.domain, to_jid.resource)
                else
                    null;
                const has_target = if (to_jid.resource.len > 0)
                    single_entry != null
                else
                    s2s_sm.isAvailable(to_jid.local, to_jid.domain);

                // Single timestamp for all S2S archive operations (T123)
                const s2s_archive_ts: u64 = @intCast(std.time.timestamp());

                // S2S carries the root facts it validated before namespace
                // reconstruction. Only a pre-metadata IPC peer needs the
                // serialized-root fallback.
                var parsed_parts: ?stanza_facts.StanzaParts = null;
                defer if (parsed_parts) |*p| p.deinit(self.allocator);

                var is_message = false;
                var is_iq = false;
                var msg_type: []const u8 = "";
                var msg_id: []const u8 = "";
                var body_scan: []const u8 = m.stanza_xml;
                if (m.stanza_tag.len != 0) {
                    const in_stanza_ns = std.mem.eql(u8, m.stanza_namespace, xml.ns.server) or
                        std.mem.eql(u8, m.stanza_namespace, xml.ns.client);
                    is_message = in_stanza_ns and std.mem.eql(u8, m.stanza_tag, "message");
                    is_iq = in_stanza_ns and std.mem.eql(u8, m.stanza_tag, "iq");
                    msg_type = m.stanza_type;
                    msg_id = m.stanza_id;
                } else {
                    parsed_parts = stanza_facts.extractStanzaParts(self.allocator, m.stanza_xml) catch |err| {
                        log.warn("S2S inbound to {s}: routing facts unavailable: {s}", .{ m.to_jid, @errorName(err) });
                        return;
                    };
                    const facts = &parsed_parts.?;
                    is_message = facts.is_message;
                    is_iq = facts.is_iq;
                    msg_type = facts.msg_type;
                    msg_id = facts.msg_id;
                    body_scan = facts.inner_xml;
                }

                if (!has_target) {
                    if (is_message and std.mem.eql(u8, msg_type, "groupchat")) {
                        log.warn("S2S groupchat to {s}: recipient unavailable, bouncing", .{m.to_jid});
                        routing_deliver.bounceS2sInbound(self, m.from_jid, m.to_jid, "message", msg_id);
                        return;
                    }
                    if (is_iq) {
                        if (std.mem.eql(u8, msg_type, "get") or std.mem.eql(u8, msg_type, "set")) {
                            log.warn("S2S IQ to {s}: recipient unavailable, bouncing", .{m.to_jid});
                            routing_deliver.bounceS2sInbound(self, m.from_jid, m.to_jid, "iq", msg_id);
                        }
                        return;
                    }
                    // An error stanza is never stored and never bounced back, or
                    // two servers could bounce it at each other.
                    if (is_message and !std.mem.eql(u8, msg_type, "error")) {
                        if (self.offline) |store| {
                            var recip_buf: [router.BARE_JID_MAX]u8 = undefined;
                            const recipient_bare = router.buildBareJid(to_jid.local, to_jid.domain, &recip_buf) catch |err| {
                                log.warn("S2S message to {s} has an invalid offline key: {s}", .{ m.to_jid, @errorName(err) });
                                routing_deliver.bounceS2sInbound(self, m.from_jid, m.to_jid, "message", msg_id);
                                return;
                            };

                            const stanza_id = if (msg_id.len > 0) msg_id else "s2s-offline";

                            // Payload goes down with the pointer. The archive row is
                            // also written here, but a failed write must not leave a
                            // pointer behind: the drain would find neither copy, drop
                            // the pointer, and the message would vanish (E2b).
                            if (self.archive != null) {
                                self.archiveStore(recipient_bare, m.from_jid, stanza_id, s2s_archive_ts, m.stanza_xml);
                            }
                            const held = store.storeHeldPointer(recipient_bare, m.from_jid, stanza_id, s2s_archive_ts, m.stanza_xml) catch |err| blk: {
                                // A storage error is logged with its name and still
                                // bounces below, never a silent drop (G7).
                                log.warn("S2S offline hold failed for {s}: {s}", .{ recipient_bare, @errorName(err) });
                                break :blk false;
                            };
                            if (held) {
                                log.info("S2S inbound to {s} stored offline", .{m.to_jid});
                                return;
                            }
                        }
                        // Quota reached, or no offline store at all: tell the remote
                        // sender instead of dropping the stanza on the floor (E2b).
                        log.warn("S2S inbound to {s}: recipient offline and not storable, bouncing", .{m.to_jid});
                        routing_deliver.bounceS2sInbound(self, m.from_jid, m.to_jid, "message", msg_id);
                        return;
                    }
                    log.info("S2S inbound to {s}: recipient unavailable, nothing stored", .{m.to_jid});
                    return;
                }

                // Archive S2S inbound messages delivered to online recipients (T81)
                if (self.archive != null) {
                    if (is_message and std.mem.indexOf(u8, body_scan, "<body") != null) archive_msg: {
                        var recip_buf: [router.BARE_JID_MAX]u8 = undefined;
                        const recipient_bare = router.buildBareJid(to_jid.local, to_jid.domain, &recip_buf) catch {
                            noteDrop("S2S inbound to {s} archived nowhere: recipient bare JID exceeds {d} bytes", .{ m.to_jid, router.BARE_JID_MAX });
                            break :archive_msg;
                        };

                        var s2s_sid_buf: [32]u8 = undefined;
                        const s2s_stanza_id = self.generateStanzaId(&s2s_sid_buf);

                        // Archive under recipient bare JID (via the T87 queue when wired)
                        self.archiveStore(recipient_bare, m.from_jid, s2s_stanza_id, s2s_archive_ts, m.stanza_xml);
                    }
                }

                // One token per inbound stanza: identical remote stanzas are
                // separate dispatches and must not collapse in the store.
                const s2s_hold_token = self.mintHoldToken();

                const DeliverCtx = struct {
                    server: *Server,
                    to_jid: xmpp.Jid,
                    m: @TypeOf(m),
                    is_message: bool,
                    msg_type: []const u8,
                    msg_id: []const u8,
                    archive_ts: u64,
                    hold_token: offline_store_mod.HoldToken,
                    hold_stored: bool = false,
                    delivered: usize = 0,

                    fn deliver(ctx: *@This(), entry: SessionEntry) void {
                        ctx.delivered += 1;
                        const srv = ctx.server;
                        if (entry.worker_id == srv.worker_id) {
                            const target_session = srv.sessionForEventToken(entry.token) orelse return;
                            if (target_session.offline_pending and ctx.is_message and !std.mem.eql(u8, ctx.msg_type, "error")) {
                                // One bare JID, one row: every draining resource on
                                // this worker asks, and the store collapses them.
                                if (ctx.hold_stored) return;
                                const hold_id = if (ctx.msg_id.len > 0) ctx.msg_id else "s2s-offline";
                                if (routing_deliver.holdBehindOfflineTail(srv, target_session, ctx.to_jid.local, ctx.to_jid.domain, ctx.m.from_jid, hold_id, ctx.archive_ts, ctx.m.stanza_xml, ctx.hold_token)) {
                                    ctx.hold_stored = true;
                                    return;
                                }
                                // Held neither in the queue nor on the wire: tell
                                // the remote sender instead of dropping (H2).
                                log.warn("S2S message to {s} not held, bouncing to the sender", .{ctx.m.to_jid});
                                if (routing_deliver.sendS2sError(srv, ctx.m.from_jid, ctx.m.to_jid, "message", ctx.msg_id)) {
                                    _ = delivery_queue_mod.offline_hold_bounces.fetchAdd(1, .monotonic);
                                }
                                return;
                            }
                            fanout_mod.deliverToSession(target_session, ctx.m.stanza_xml, entry.token.index);
                        } else if (srv.delivery_system) |ds| {
                            // Carry this dispatch's token: the receiving worker holds
                            // under the same identity, so the store writes one row
                            // whichever worker reaches it first. Validated routing
                            // facts ride outside the blob's XML view because namespace
                            // reconstruction can make the serialized root exceed
                            // the receiver's attribute scan.
                            if (ctx.m.stanza_tag.len != 0) {
                                const facts: routed_payload_mod.Facts = .{
                                    .stanza_tag = ctx.m.stanza_tag,
                                    .stanza_namespace = ctx.m.stanza_namespace,
                                    .stanza_type = ctx.m.stanza_type,
                                    .stanza_id = ctx.m.stanza_id,
                                    .from_jid = ctx.m.from_jid,
                                    .to_jid = ctx.m.to_jid,
                                };
                                var routed_header: [routed_payload_mod.header_len]u8 = undefined;
                                routed_payload_mod.writeHeader(&routed_header, facts);
                                var routed_parts: [routed_payload_mod.aux_part_count][]const u8 = undefined;
                                routed_payload_mod.fillAuxParts(&routed_parts, &routed_header, facts);
                                const blob = ds.produceBlobPartsWithAux(srv.worker_id, &.{ctx.m.stanza_xml}, &routed_parts) catch {
                                    _ = delivery_queue_mod.cross_worker_drops.fetchAdd(1, .monotonic);
                                    return;
                                };
                                defer blob.release();
                                ds.deliverBlob(entry.worker_id, entry.token, blob, ctx.hold_token, ctx.archive_ts, .normal) catch {
                                    _ = delivery_queue_mod.cross_worker_drops.fetchAdd(1, .monotonic);
                                };
                            } else {
                                ds.deliverDelivery(srv.worker_id, entry.worker_id, entry.token, ctx.m.stanza_xml, ctx.hold_token, ctx.archive_ts, .normal) catch {
                                    _ = delivery_queue_mod.cross_worker_drops.fetchAdd(1, .monotonic);
                                };
                            }
                        }
                    }
                };
                var dctx: DeliverCtx = .{
                    .server = self,
                    .to_jid = to_jid,
                    .m = m,
                    .is_message = is_message,
                    .msg_type = msg_type,
                    .msg_id = msg_id,
                    .archive_ts = s2s_archive_ts,
                    .hold_token = s2s_hold_token,
                };
                if (single_entry) |e| {
                    dctx.deliver(e);
                } else {
                    // The collect copies bounded routing state under the
                    // shard lock; delivery and its logging run on the
                    // copies with the lock released (ADR-4).
                    const n = s2s_sm.collectAvailable(to_jid.local, to_jid.domain, self.fanoutScratch()) catch @panic("fanout scratch below session map capacity");
                    for (self.fanout_entries[0..n]) |*entry| dctx.deliver(entry.*);
                }
                log.info("S2S inbound from {s} delivered to {d} session(s)", .{ m.from_jid, dctx.delivered });
            },
            .s2s_delivery_failed => |m| {
                // Delivery to remote failed — bounce error to original sender
                const from_jid = xmpp.Jid.parse(m.from_jid) catch return;

                const fail_sm = self.session_map orelse return;
                const single_entry: ?SessionEntry = if (from_jid.resource.len > 0)
                    fail_sm.findByFullJid(from_jid.local, from_jid.domain, from_jid.resource)
                else
                    null;

                // Build error stanza once for all targets
                var err_buf: [1024]u8 = undefined;
                var err_fbs = std.io.fixedBufferStream(&err_buf);
                const ew = err_fbs.writer();
                ew.writeAll("<message type='error' from='") catch return;
                xml.escapeWrite(ew, m.to_jid) catch return;
                ew.writeAll("' to='") catch return;
                xml.escapeWrite(ew, m.from_jid) catch return;
                ew.writeAll("'><error type='cancel'><") catch return;
                xml.escapeWrite(ew, m.error_type) catch return;
                ew.writeAll(" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></message>") catch return;
                const err_xml = err_fbs.getWritten();

                const BounceCtx = struct {
                    server: *Server,
                    err_xml: []const u8,

                    fn deliver(ctx: *@This(), sentry: SessionEntry) void {
                        const srv = ctx.server;
                        if (sentry.worker_id == srv.worker_id) {
                            const sender_session = srv.sessionForEventToken(sentry.token) orelse return;
                            fanout_mod.deliverToSession(sender_session, ctx.err_xml, sentry.token.index);
                        } else if (srv.delivery_system) |ds| {
                            ds.deliver(srv.worker_id, sentry.worker_id, sentry.token, ctx.err_xml) catch {};
                        }
                    }
                };
                var bctx: BounceCtx = .{ .server = self, .err_xml = err_xml };
                if (single_entry) |e| {
                    bctx.deliver(e);
                } else {
                    const n = fail_sm.collectAvailable(from_jid.local, from_jid.domain, self.fanoutScratch()) catch @panic("fanout scratch below session map capacity");
                    for (self.fanout_entries[0..n]) |*entry| bctx.deliver(entry.*);
                }
                log.info("S2S delivery failed: {s} → {s}: {s}", .{ m.from_jid, m.to_jid, m.error_type });
            },
            else => {},
        }
    }

    // ========================================================================
    // Stanza handlers: message routing, presence, IQ
    // ========================================================================

    // ========================================================================
    // Stanza accumulation + dispatch (full stanza forwarding)
    // ========================================================================

    // ========================================================================
    // vCard XML accumulation (for IQ set vcard-temp)
    // ========================================================================

    /// Mint the identity of one dispatch, for `holdBehindOfflineTail`. The
    /// stanza id generator gives a value unique per worker and call; the
    /// per-process seed keeps it unique across incarnations too, so a restart
    /// in the same second cannot reproduce a token an older row still holds.
    pub fn mintHoldToken(self: *Server) offline_store_mod.HoldToken {
        var buf: [32]u8 = undefined;
        const id = self.generateStanzaId(&buf);
        var hasher = std.hash.Wyhash.init(0x686f6c64746f6b);
        var seed_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_bytes, self.hold_token_seed, .little);
        hasher.update(&seed_bytes);
        hasher.update(id);
        // Fold out the zero sentinel; a minted token must never look unminted.
        return hasher.final() | 1;
    }

    /// Generate a unique XEP-0359 stanza ID. Zero-padded timestamp, worker,
    /// and counter fields keep the representation fixed-width.
    pub fn generateStanzaId(self: *Server, buf: *[32]u8) []const u8 {
        const timestamp: u32 = @truncate(@as(u64, @intCast(std.time.timestamp())));
        const counter = self.stanza_id_counter;
        self.stanza_id_counter +%= 1;

        var fbs = std.io.fixedBufferStream(buf);
        const w = fbs.writer();
        // The fixed-width ID occupies 22 bytes of this 32-byte buffer.
        std.fmt.format(w, "{x:0>8}-{x:0>4}-{x:0>8}", .{ timestamp, self.worker_id, counter }) catch unreachable;
        return fbs.getWritten();
    }

    pub fn handleIq(self: *Server, session: *Session, elem: xml.Element, changes: *ChangeList) void {
        _ = changes;
        iq_handler.handleIq(session, elem, self.server_host);
    }

    /// Handle child elements inside an IQ stanza (query, item, etc.)
    pub fn handleIqChild(self: *Server, session: *Session, elem: xml.Element) void {
        _ = self;
        iq_handler.handleIqChild(session, elem);
    }

    /// Dispatch a complete IQ stanza based on accumulated state.
    pub fn dispatchIq(self: *Server, session: *Session, changes: *ChangeList) void {
        iq_handler.dispatchIq(self, session, changes);
    }

    /// Write an ISO 8601 timestamp from a unix timestamp.
    fn writeTimestamp(_: *Server, writer: anytype, timestamp: i64) !void {
        // Simple UTC timestamp: YYYY-MM-DDThh:mm:ssZ
        const epoch_secs: u64 = @intCast(if (timestamp < 0) 0 else timestamp);
        const epoch = std.time.epoch.EpochSeconds{ .secs = epoch_secs };
        const day = epoch.getDaySeconds();
        const year_day = epoch.getEpochDay().calculateYearDay();
        const month_day = year_day.calculateMonthDay();

        try writer.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
            year_day.year,
            @as(u32, @intFromEnum(month_day.month)),
            @as(u32, month_day.day_index) + 1,
            day.getHoursIntoDay(),
            day.getMinutesIntoHour(),
            day.getSecondsIntoMinute(),
        });
    }

    // ========================================================================
    // Execute StreamAction — write XML responses
    // ========================================================================

    // ========================================================================
    // Write handler
    // ========================================================================

    // ========================================================================
    // Helpers
    // ========================================================================

    // ========================================================================
    // XEP-0198: Stream Management
    // ========================================================================
};
// ============================================================================
// Tests
// ============================================================================

test "Server: init and deinit" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    try std.testing.expect(server.listener.fd >= 0);
    try std.testing.expect(server.running);
}

test "Server: session map configuration reserves full-capacity fanout scratch" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var sm = try SessionMap.init(std.testing.allocator, 1, 0);
    defer sm.deinit();

    try server.configureSessionMap(&sm);
    try std.testing.expectEqual(&sm, server.session_map.?);
    try std.testing.expectEqual(sm.max_resources, server.fanout_entries.len);
    try std.testing.expectEqual(server.fanout_entries.ptr, server.fanoutScratch().ptr);
}

test "Server: session map scratch allocation failure propagates" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var sm = try SessionMap.init(std.testing.allocator, 1, 0);
    defer sm.deinit();

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    server.allocator = failing.allocator();
    const result = server.configureSessionMap(&sm);
    server.allocator = std.testing.allocator;

    try std.testing.expectError(error.OutOfMemory, result);
    try std.testing.expect(server.session_map == null);
    try std.testing.expectEqual(@as(usize, 0), server.fanout_entries.len);
}
test "Server: S18 byte scratch pool failure uses the heap fallback" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer {
        server.allocator = std.testing.allocator;
        server.deinit();
    }

    var backing: [Server.BYTE_BANK_SIZE * 2]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&backing);
    server.allocator = fixed.allocator();

    var lease = server.leaseByteScratch() orelse return error.ExpectedScratchFallback;
    defer lease.release();
    try std.testing.expect(lease.owned);
    try std.testing.expectEqual(Server.BYTE_BANK_SIZE, lease.buf.len);
    for (server.byte_scratch_in_use) |in_use| try std.testing.expect(!in_use);
}

test "Server: S18 byte scratch banks are distinct and reusable" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // Every bank is handed out separately, so a serializer nested inside
    // another one's live buffer cannot overwrite the outer stanza.
    var a = server.leaseByteScratch().?;
    defer a.release();
    var b = server.leaseByteScratch().?;
    defer b.release();
    var c = server.leaseByteScratch().?;
    defer c.release();

    for ([3]*const Server.ByteLease{ &a, &b, &c }) |lease| {
        try std.testing.expectEqual(Server.BYTE_BANK_SIZE, lease.buf.len);
        try std.testing.expectEqual(false, lease.owned);
    }
    try std.testing.expect(!isOverlapping(a.buf, b.buf));
    try std.testing.expect(!isOverlapping(a.buf, c.buf));
    try std.testing.expect(!isOverlapping(b.buf, c.buf));

    // The block is allocated once and banks are fixed offsets into it, so a
    // lease taken earlier still points at the same bytes.
    const a_ptr = a.buf.ptr;
    const block = server.byte_scratch;
    try std.testing.expectEqual(Server.BYTE_BANK_COUNT * Server.BYTE_BANK_SIZE, block.len);
    try std.testing.expectEqual(@intFromPtr(block.ptr), @intFromPtr(a_ptr));

    // Writes land in the bank that was written, never in a sibling.
    @memset(c.buf, 'C');
    @memset(a.buf, 'A');
    @memset(b.buf, 'B');
    try std.testing.expectEqual(@as(u8, 'C'), c.buf[0]);
    try std.testing.expectEqual(@as(u8, 'A'), a.buf[0]);
    try std.testing.expectEqual(@as(u8, 'B'), b.buf[0]);

    // Exhausting the pool costs an allocation, not the stanza.
    var d = server.leaseByteScratch().?;
    defer d.release();
    try std.testing.expectEqual(true, d.owned);
    try std.testing.expectEqual(Server.BYTE_BANK_SIZE, d.buf.len);
    @memset(d.buf, 'D');
    try std.testing.expectEqual(@as(u8, 'A'), a.buf[1]);

    // A lease released early must not disturb a bank that a later lease has
    // taken over. Releasing `a` frees bank 0, `e` claims it, and `a`'s own
    // deferred release then fires again: bank 0 belongs to `e` and stays
    // claimed. Without the guard a stale release would hand the same bytes to
    // the next lease while `e` is still writing its stanza.
    a.release();
    try std.testing.expectEqual(@as(usize, 0), a.buf.len);
    try std.testing.expectEqual(false, server.byte_scratch_in_use[0]);

    var e = server.leaseByteScratch().?;
    defer e.release();
    try std.testing.expectEqual(false, e.owned);
    try std.testing.expectEqual(0, e.bank);
    @memset(e.buf, 'E');

    a.release();
    try std.testing.expectEqual(true, server.byte_scratch_in_use[0]);
    try std.testing.expectEqual(@as(u8, 'E'), e.buf[0]);

    // The fallback lease is still out, so the reused bank is a pool bank.
    try std.testing.expectEqual(@as(u8, 'D'), d.buf[0]);

    // Releasing the heap fallback repeatedly stays a no-op as well.
    d.release();
    d.release();
    try std.testing.expectEqual(@as(usize, 0), d.buf.len);
}

/// True when two buffers share any byte.
fn isOverlapping(x: []const u8, y: []const u8) bool {
    const xs = @intFromPtr(x.ptr);
    const ys = @intFromPtr(y.ptr);
    return xs < ys + y.len and ys < xs + x.len;
}

// Close on the overflow, not on the close tag: a peer that opens an over-long
// stanza and never closes it would otherwise keep its session and the reader's
// arena alive for as long as it stays connected. The stanza arrives in chunks
// so the parser sees it unterminated, the way a hostile peer would send it.
test "Server: the bound localpart keeps the full prepared auth username" {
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

    // A prepared localpart may exceed the old 256-octet session buffer. The
    // bound identity must contain all of it, without silent truncation.
    var username: [300]u8 = undefined;
    @memset(&username, 'n');
    server.dispatchAuthResponse(.{ .auth_success = .{
        .conn_id = 1,
        .username = &username,
        .server_final = "",
    } }, &changes);
    session.stream.state = .features_bind;
    _ = session.stream.handleBind("res");
    try std.testing.expectEqualStrings(&username, session.stream.bound_jid.?.local);
}

test "Server: S28 stale writable event does not destroy a detached session" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    defer {
        if (server.sessions[1]) |s| {
            server.sessions[1] = null;
            s.deinit();
            std.testing.allocator.destroy(s);
        }
    }

    // Bytes still buffered: this is the state an SM detach leaves behind, and
    // hasPendingWrite() reporting true here is what armed EVFILT_WRITE.
    // fillWriteBuffer rather than a raw conn.queueSend, which the S15 ratchet
    // deliberately rejects outside its allowlist.
    try std.testing.expect(fillWriteBuffer(session));
    try std.testing.expect(session.conn.outbox.used > session.conn.outbox.head);

    // Detach for SM resume: purge the fd, close it, keep the session.
    session.sm_resume_enabled = true;
    session.sm_detached = true;
    session.sm_detach_time = sm_state.monotonicSeconds();
    session.sm_id_len = sm_state.SM_ID_HEX_LEN;
    const sm_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    @memcpy(&session.sm_id, sm_id);
    server.detached_count = 1;
    c2s_sm.smIdMapInsert(&server, &session.sm_id, 1);
    session.conn.close();
    try std.testing.expectEqual(@as(posix.fd_t, -1), session.conn.fd);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // The stale event kevent already returned this batch, for the fd that no
    // longer exists.
    c2s_session.handleWritable(&server, 1, &changes);

    // The resumable session survives, and the skip was counted rather than
    // silently swallowed.
    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expect(server.sessions[1].?.sm_detached);
    try std.testing.expectEqual(@as(u64, 1), server.stale_event_skips);
    try std.testing.expectEqual(@as(u16, 1), server.detached_count);

    // Same for a stale readable event and a stale error event.
    c2s_session.handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expectEqual(@as(u64, 2), server.stale_event_skips);

    server.handleSessionError(server.sessionToken(1), &changes);
    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expect(server.sessions[1].?.sm_detached);
    try std.testing.expectEqual(@as(u64, 3), server.stale_event_skips);
    try std.testing.expectEqual(@as(u16, 1), server.detached_count);
}

test "Server: S28 a same-batch kqueue race keeps a detached session resumable" {
    // The real shape of the bug: kevent returns readable and writable for a
    // session fd, the session detaches for SM resume before that batch is
    // dispatched, and the stale events reach the handlers anyway.
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    defer {
        if (server.sessions[1]) |s| {
            server.sessions[1] = null;
            s.deinit();
            std.testing.allocator.destroy(s);
        }
    }

    // Arm both filters on the production event loop.
    var change_buf: [32]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try changes.addRead(session.conn.fd, server.sessionToken(1).toUdata());
    try changes.addWrite(session.conn.fd, server.sessionToken(1).toUdata());

    // Peer data makes the fd readable; a full write buffer keeps it pending.
    _ = try posix.write(fds[1], "<presence/>");
    try std.testing.expect(fillWriteBuffer(session));

    const events = try server.loop.submitAndPoll(changes.slice(), 1000);
    changes.reset();
    try std.testing.expect(events.len > 0);

    // The race window: detach after kevent returned, before dispatch.
    session.sm_resume_enabled = true;
    session.sm_detached = true;
    session.sm_detach_time = sm_state.monotonicSeconds();
    session.sm_id_len = sm_state.SM_ID_HEX_LEN;
    const sm_id = "b2c3d4e5f60718293a4b5c6d7e8f9001";
    @memcpy(&session.sm_id, sm_id);
    server.detached_count = 1;
    c2s_sm.smIdMapInsert(&server, &session.sm_id, 1);
    changes.purgeFd(session.conn.fd);
    session.conn.close();

    server.dispatchEvents(events, &changes);

    // The session is still there and still resumable, and the stale events
    // were counted rather than acted on.
    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expect(server.sessions[1].?.sm_detached);
    try std.testing.expect(server.detached_count == 1);
    try std.testing.expect(server.stale_event_skips > 0);
    // A resume can still find it by SM-ID: the stale events left the map alone.
    try std.testing.expectEqual(@as(?usize, 1), c2s_sm.findDetachedSession(&server, &session.sm_id));
}

test "Server: S28 a stale writable event on a closed live session is skipped" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;
    defer {
        if (server.sessions[1]) |s| {
            server.sessions[1] = null;
            s.deinit();
            std.testing.allocator.destroy(s);
        }
    }

    // Not detached, but closed: the fd is already gone.
    session.conn.close();
    try std.testing.expect(!session.sm_detached);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    c2s_session.handleWritable(&server, 1, &changes);

    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expectEqual(@as(u64, 1), server.stale_event_skips);
}

test "Server: M1 counters track client traffic through the read path" {
    metrics.bind(9);
    defer metrics.current = null;
    const c = metrics.get().?;
    const base_in = c.bytes_in.load(.monotonic);
    const base_out = c.bytes_out.load(.monotonic);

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
    c2s_session.handleReadable(&server, 1, &changes);
    try std.testing.expect(server.sessions[1] != null);

    // Client bytes were counted on recv; the features reply was counted
    // on flush.
    try std.testing.expect(c.bytes_in.load(.monotonic) >= base_in + stream_open.len);
    try std.testing.expect(c.bytes_out.load(.monotonic) > base_out);

    // The drop counters are bumped at their choke points, not per session.
    const base_full = c.drop_send_buffer_full.load(.monotonic);
    // The bounded spill makes the ring stop being the refusal bound;
    // shrink it so an oversized append still exercises failed_closed.
    session.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;
    const big = [_]u8{'x'} ** (16384 + 1);
    try std.testing.expectError(error.WriteBufferFull, session.conn.queueSend(&big));
    try std.testing.expectEqual(base_full + 1, c.drop_send_buffer_full.load(.monotonic));
}

// ADR-2: an append links the conn on the worker's dirty list and the
// end-of-iteration walk flushes it once; the socket took everything, so
// no EVFILT_WRITE arm may appear.
test "Server: an appended conn rides the dirty list to the batch-tail flush" {
    const allocator = std.testing.allocator;
    // The worker slot is process-global; reset it after server.deinit so a
    // failed run leaves no links into a freed Session for the next test.
    defer connection_mod.dirtyForWorker(0).* = .{};
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;
    var ctrs: connection_mod.OutboxCounters = .{};
    const dirty = connection_mod.dirtyForWorker(server.worker_id);
    session.conn.bindOutbox(&ctrs, dirty);

    _ = session.nonza("<features/>");

    // The append linked the conn; nothing reached the peer yet.
    try std.testing.expect(session.conn.on_dirty);
    try std.testing.expect(!dirty.empty());
    var buf: [256]u8 = undefined;
    try std.testing.expectError(error.WouldBlock, posix.read(fds[1], &buf));

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.flushDirtyOutboxes(&changes);

    try std.testing.expect(!session.conn.on_dirty);
    try std.testing.expect(dirty.empty());
    const n = try posix.read(fds[1], &buf);
    try std.testing.expectEqualStrings("<features/>", buf[0..n]);
    for (changes.slice()) |ev| {
        try std.testing.expect(ev.filter != std.c.EVFILT.WRITE);
    }
}

// ADR-2: when the tail's flush stalls on a real EAGAIN the conn arms
// EVFILT_WRITE once (a bare EV_ENABLE on the DISPATCH knote).
test "Server: a stalled batch-tail flush arms EVFILT_WRITE once" {
    const allocator = std.testing.allocator;
    defer connection_mod.dirtyForWorker(0).* = .{};
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;
    var ctrs: connection_mod.OutboxCounters = .{};
    const dirty = connection_mod.dirtyForWorker(server.worker_id);
    session.conn.bindOutbox(&ctrs, dirty);

    // Pack the kernel side so the tail flush cannot drain.
    try std.testing.expect(c2s_session.fillWriteBuffer(session));
    _ = session.nonza("<more/>");

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.flushDirtyOutboxes(&changes);

    try std.testing.expect(session.conn.hasPendingWrite());
    var armed = false;
    for (changes.slice()) |ev| {
        if (ev.ident == @as(usize, @intCast(session.conn.fd)) and
            ev.filter == std.c.EVFILT.WRITE and
            (ev.flags & std.c.EV.ENABLE) != 0) armed = true;
    }
    try std.testing.expect(armed);
}

// ADR-2 stranding fix: with no delivery system (single-worker mode) the
// loop's own EVFILT_USER knote re-drives dirty-list leftovers. More than
// DIRTY_FLUSH_POPS_MAX conns are linked; one tail walk pops only the cap
// and triggers the knote, so the next wait returns a .user event with no
// external input and a second walk drains the rest. Fails when the knote
// registration or the leftover trigger is removed.
test "Server: dirty-list leftovers re-drive on the loop self-wake" {
    const allocator = std.testing.allocator;
    defer connection_mod.dirtyForWorker(0).* = .{};
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    try std.testing.expect(server.delivery_system == null);

    const total = DIRTY_FLUSH_POPS_MAX + 16;
    const dirty = connection_mod.dirtyForWorker(server.worker_id);
    var ctrs: connection_mod.OutboxCounters = .{};
    var peers: [total]posix.fd_t = undefined;
    defer {
        for (peers) |fd| posix.close(fd);
    }

    for (0..total) |i| {
        const fds = try makeSocketPair();
        peers[i] = fds[1];
        const session = try allocator.create(Session);
        session.init(fds[0], i + 1, "localhost", false, allocator);
        session.conn.bindOutbox(&ctrs, dirty);
        server.sessions[i + 1] = session;
        _ = session.nonza("<x/>");
    }
    try std.testing.expectEqual(total, dirty.count);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.flushDirtyOutboxes(&changes);

    // The walk stopped at the pop cap and triggered the self-wake.
    try std.testing.expectEqual(total - DIRTY_FLUSH_POPS_MAX, dirty.count);

    // The next wait returns the .user event with no external input; a
    // 100 ms timeout caps the wait when the wake is broken.
    const events = try server.loop.submitAndPoll(&.{}, 100);
    var woke = false;
    for (events) |ev| {
        switch (ev) {
            .user => |u| {
                if (u.ident == @import("loop.zig").SELF_WAKE_IDENT) woke = true;
            },
            else => {},
        }
    }
    try std.testing.expect(woke);

    server.flushDirtyOutboxes(&changes);
    try std.testing.expect(dirty.empty());
}

// ADR-2 STARTTLS on the real path: a plaintext session drives
// <starttls/> through handleReadable and the batch-tail
// flushDirtyOutboxes with no manual flushSend. <proceed/> must reach
// the peer and the deferred upgrade must start the handshake. A guard
// that runs the upgrade inside the parse loop reads the un-consumed
// read window and refuses, so this fails when the deferred-only upgrade
// is reverted.
test "Server: STARTTLS negotiation upgrades through the batch-tail dirty flush" {
    const allocator = std.testing.allocator;
    defer connection_mod.dirtyForWorker(0).* = .{};
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    // A real cert so upgradeToTls runs; without ssl_ctx the upgrade path
    // only logs and the handshake assert could never fire.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    var ctrs: connection_mod.OutboxCounters = .{};
    const dirty = connection_mod.dirtyForWorker(server.worker_id);
    session.conn.bindOutbox(&ctrs, dirty);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    c2s_session.handleReadable(&server, 1, &changes);

    _ = try posix.write(fds[1], "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
    c2s_session.handleReadable(&server, 1, &changes);

    // A refusal inside the parse loop closes the session outright.
    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expect(session.stream.state == .starttls_pending);
    try std.testing.expect(session.conn.tls == null);
    try std.testing.expect(session.conn.on_dirty);

    // The batch tail flushes the queued <proceed/> and runs the upgrade.
    server.flushDirtyOutboxes(&changes);

    var buf: [4096]u8 = undefined;
    var got: usize = 0;
    while (true) {
        const n = posix.read(fds[1], buf[got..]) catch |err| switch (err) {
            error.WouldBlock => break,
            else => return err,
        };
        if (n == 0) break;
        got += n;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..got], "<proceed") != null);
    try std.testing.expect(server.sessions[1] != null);
    try std.testing.expect(session.conn.isTlsHandshaking());
}

// Channel binding must not silently downgrade: on a session that has
// binding data, a cb_data_buf allocation failure ends the exchange with
// temporary-auth-failure before any auth_request leaves for the auth
// daemon. Fails when getChannelBinding's error return is reverted to
// the (0, "") "no binding" answer.
test "Server: channel binding OOM fails the SASL exchange" {
    const allocator = std.testing.allocator;
    defer connection_mod.dirtyForWorker(0).* = .{};
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    // A socketpair stands in for the auth daemon link; its peer is read
    // at the end to prove no auth_request was encoded.
    const ipc_fds = try makeSocketPair();
    defer posix.close(ipc_fds[1]);
    server.ipc.fd = ipc_fds[0];
    server.ipc.connected = true;

    var client_ctx = try ssl.SslContext.initClient();
    defer client_ctx.deinit();
    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    var ctrs: connection_mod.OutboxCounters = .{};
    const dirty = connection_mod.dirtyForWorker(server.worker_id);
    session.conn.bindOutbox(&ctrs, dirty);
    server.sessions[1] = session;

    var client_tls = try ssl.SslConn.initClient(client_ctx, fds[1], null);
    defer client_tls.deinit();

    try session.conn.upgradeToTls(server.ssl_ctx.?);
    var client_done = false;
    var iter: usize = 0;
    while (iter < 10000 and !(session.conn.isTlsEstablished() and client_done)) : (iter += 1) {
        // ConnectionReset is fatal: bail to the established-check below.
        if (!session.conn.isTlsEstablished()) _ = session.conn.continueHandshake() catch break;
        if (!client_done) {
            client_done = (client_tls.doHandshake() catch .want_read) == .complete;
        }
    }
    try std.testing.expect(session.conn.isTlsEstablished());
    try std.testing.expect(client_done);

    // write_buf must exist before the allocator starts failing, or the
    // failure stanza itself could not queue.
    try std.testing.expect(session.conn.ensureWriteBuf());

    session.sasl_mechanism = "SCRAM-SHA-256";
    const payload = "biwsbj11c2VyLHI9YWJjZGVm"; // "n,,n=user,r=abcdef"
    @memcpy(session.sasl_buf[0..payload.len], payload);
    session.sasl_buf_len = payload.len;

    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    const real_alloc = session.conn.outbox.alloc;
    session.conn.outbox.alloc = failing.allocator();

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    c2s_session.processSaslAuthComplete(&server, session, &changes);
    session.conn.outbox.alloc = real_alloc;

    // The exchange failed closed and the peer gets temporary-auth-failure.
    try std.testing.expect(server.sessions[1] != null);
    server.flushDirtyOutboxes(&changes);
    var buf: [4096]u8 = undefined;
    var got: usize = 0;
    iter = 0;
    while (iter < 1000) : (iter += 1) {
        switch (client_tls.read(buf[got..]) catch .want_read) {
            .ok => |n| got += n,
            else => break,
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..got], "<temporary-auth-failure") != null);

    // No auth_request ever reached the auth daemon link.
    var ibuf: [64]u8 = undefined;
    try std.testing.expectError(error.WouldBlock, posix.read(ipc_fds[1], &ibuf));
}

test "Server: M1 SIGUSR1 dump runs against a live worker block" {
    metrics.bind(10);
    defer metrics.current = null;
    const c = metrics.get().?;
    metrics.bump(&c.stanzas_message, 3);
    metrics.bump(&c.wakes, 2);
    metrics.recordIteration(500);
    // Exercises the dump formatting against a bound worker; output goes to
    // the test log.
    metrics.dump(10, .{
        .room_mailbox_drops = 1,
        .ring_drops_full = 2,
        .ring_drops_payload = 3,
    });
    try std.testing.expectEqual(@as(u64, 3), c.stanzas_message.load(.monotonic));
}

// The live delivery path enqueues with queueSendWithFlush. Counting the call
// is not enough: the stanza still has to be tracked for XEP-0198, or the ack
// window shifts under the client.
test "S15: raw conn queue ratchet, stanzas go through queueSendStanza" {
    // XEP-0198 acks map stanzas by position, so any stanza sent via raw
    // conn.queueSend shifts the ack window (S15). Nonzas (stream features,
    // SASL, SM elements, stream errors) are the only legitimate raw sends.
    // Counts may only shrink; a new raw site must be justified as a nonza
    // here. `queueSendWithFlush` is the same raw enqueue plus a flush, so it
    // shifts the ack window too and is counted as well. Patterns are split so
    // this test does not match itself.
    const needles = [_][]const u8{
        "conn.queue" ++ "Send(",
        "conn.queue" ++ "SendWithFlush(",
    };
    const cases = .{
        .{ "connection.zig", @embedFile("../connection.zig"), 17 }, // Connection layer self-tests incl. the M1 counter test; no Session.
        .{ "muc/fanout.zig", @embedFile("../muc/fanout.zig"), 1 }, // MockSession.stanza in tests; the live path uses Session.stanza().
        .{ "presence/handler.zig", @embedFile("../presence/handler.zig"), 0 },
        .{ "presence/subscription.zig", @embedFile("../presence/subscription.zig"), 0 },
        .{ "presence/broadcast.zig", @embedFile("../presence/broadcast.zig"), 0 },
        .{ "routing/router.zig", @embedFile("../routing/router.zig"), 0 }, // local delivery goes through stanzaWithFlush().
        .{ "c2s/lifecycle.zig", @embedFile("../c2s/lifecycle.zig"), 0 },
        .{ "worker/worker.zig", @embedFile("worker.zig"), 1 }, // stream/SASL/SM nonzas went through nonza()/stanza(); 1 test filler remains.
        .{ "routing/deliver.zig", @embedFile("../routing/deliver.zig"), 0 }, // the cross-worker drain goes through stanza().
        .{ "c2s/session.zig", @embedFile("../c2s/session.zig"), 2 }, // stream/SASL nonzas went through nonza(); 2 test fillers remain.
        .{ "c2s/sm.zig", @embedFile("../c2s/sm.zig"), 0 }, // SM enable/resume/failed nonzas go through nonza().
        .{ "iq/dispatch.zig", @embedFile("../iq/dispatch.zig"), 0 },
        .{ "iq/carbons.zig", @embedFile("../iq/carbons.zig"), 0 },
        .{ "muc/handler.zig", @embedFile("../muc/handler.zig"), 0 },
        .{ "muc/actor.zig", @embedFile("../muc/actor.zig"), 0 },
        .{ "xworker/envelope.zig", @embedFile("../xworker/envelope.zig"), 0 },
        .{ "caps.zig", @embedFile("../caps.zig"), 0 },
        // Remaining core files (S15): a raw send added here must be caught
        // like any other, not smuggled in outside the allowlist.
        .{ "archive_queue.zig", @embedFile("../archive_queue.zig"), 0 },
        .{ "xworker/ring.zig", @embedFile("../xworker/ring.zig"), 0 },
        .{ "worker/loop.zig", @embedFile("loop.zig"), 0 },
        .{ "routing/address.zig", @embedFile("../routing/address.zig"), 0 },
        .{ "listener.zig", @embedFile("../listener.zig"), 0 },
        .{ "main.zig", @embedFile("../main.zig"), 0 },
        .{ "worker/metrics.zig", @embedFile("metrics.zig"), 0 },
        .{ "muc/mailbox.zig", @embedFile("../muc/mailbox.zig"), 0 },
        .{ "muc/registry.zig", @embedFile("../muc/registry.zig"), 0 },
        .{ "session_map.zig", @embedFile("../session_map.zig"), 0 },
        .{ "c2s/sm_handoff.zig", @embedFile("../c2s/sm_handoff.zig"), 0 },
        .{ "c2s/sm_state.zig", @embedFile("../c2s/sm_state.zig"), 0 },
        .{ "subscription_cache.zig", @embedFile("../subscription_cache.zig"), 0 },
        .{ "stanza/facts.zig", @embedFile("../stanza/facts.zig"), 0 },
        .{ "stanza/writer.zig", @embedFile("../stanza/writer.zig"), 0 },
    };
    if (cases.len != 32) {
        log.err("S15 ratchet: covers {d} core files, expected 32", .{cases.len});
        return error.RatchetCoverage;
    }
    inline for (cases) |case| {
        const name = case[0];
        const src = case[1];
        const expected = case[2];
        var count: usize = 0;
        for (needles) |needle| {
            var pos: usize = 0;
            while (std.mem.indexOfPos(u8, src, pos, needle)) |hit| {
                count += 1;
                pos = hit + needle.len;
            }
        }
        if (count != expected) {
            log.err("S15 ratchet: {s} has {d} raw sends, allowlist says {d}", .{ name, count, expected });
            return error.RatchetMismatch;
        }
    }
}

// The MUC fan-out tears down a session whose buffer is genuinely full rather
// than leaving it wedged. c2s delivery now answers the same condition the same
// way, so one stuck peer cannot be told two different stories depending on
// whether the stanza came from a room.
// A buffer the server filled itself earlier in the same pass is not a slow
// reader: everything buffered is deliverable there. queueSendWithFlush makes
// one non-blocking attempt before the caller decides the peer stopped reading.
test "Re-review 5.3: a buffer the server filled itself is flushed, not torn down" {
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
    target.stream.setBoundJid(xmpp.Jid.parse("bob@localhost/desktop") catch null);
    server.sessions[5] = target;
    _ = try sm.bind(0, server.sessionToken(5), "bob", "localhost", "desktop");
    sm.setPresenceAvailable("bob", "localhost", "desktop", true);

    // The buffer is nearly full, but the peer's socket is empty: a flush frees
    // all of it.
    target.conn.outbox.used = connection_mod.WRITE_BUF_SIZE - 16;

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";
    alice.stanza_id = "m1";
    const body = "<body>" ++ ("x" ** 64) ++ "</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    // Delivered, not torn down, and the sender got no bounce. The buffer was
    // pre-filled, so drain every writable pass to reach the stanza at the end.
    try std.testing.expect(!target.sm_overflow);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    var buf: [8192]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 32) : (rounds += 1) {
        _ = target.conn.flushSend() catch {};
        while (true) {
            const n = posix.read(target_fds[1], &buf) catch break;
            if (n == 0) break;
            try wire.appendSlice(allocator, buf[0..n]);
        }
        if (!target.conn.hasPendingWrite()) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, wire.items, "id='m1'") != null);

    _ = alice.conn.flushSend() catch {};
    const sender_n = posix.read(alice_fds[1], &buf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), sender_n);
}

test "Server: a full recipient buffer is marked for teardown like the MUC path" {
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
    // A peer that is not reading: the receive buffer is tiny and the send side
    // is packed until the kernel refuses more, so a flush cannot make progress.
    var tiny: c_int = 1024;
    _ = std.c.setsockopt(target_fds[1], std.c.SOL.SOCKET, std.c.SO.RCVBUF, &tiny, @sizeOf(c_int));
    const target = try allocator.create(Session);
    target.init(target_fds[0], 5, "localhost", false, allocator);
    target.stream.setBoundJid(xmpp.Jid.parse("bob@localhost/desktop") catch null);
    server.sessions[5] = target;
    _ = try sm.bind(0, server.sessionToken(5), "bob", "localhost", "desktop");
    sm.setPresenceAvailable("bob", "localhost", "desktop", true);
    // Pack the kernel's send side until it refuses more, so the flush below
    // cannot free anything. That is the genuine slow-reader case the teardown
    // is for, as opposed to a buffer the server itself filled.
    {
        const chunk = [_]u8{'x'} ** 4096;
        while (true) {
            _ = posix.write(target.conn.fd, &chunk) catch break;
        }
    }
    try std.testing.expect(target.conn.ensureWriteBuf());
    @memset(target.conn.write_buf.?[0..], 'x');
    target.conn.outbox.head = 0;
    target.conn.outbox.used = connection_mod.WRITE_BUF_SIZE;
    target.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;
    try std.testing.expectError(error.WouldBlock, target.conn.flushSend());

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";
    alice.stanza_id = "m1";
    const body = "<body>" ++ ("x" ** 64) ++ "</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    try std.testing.expect(target.sm_overflow);

    // The sender is told rather than left to guess.
    _ = alice.conn.flushSend() catch {};
    var buf: [1024]u8 = undefined;
    const n = posix.read(alice_fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "service-unavailable") != null);
}

test "Server: a non-archivable message stores offline with no archive" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);

    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.offline = &offline_store;

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    // type='normal' is not archivable, so the held copy is the only copy. It
    // does not need an archive row to exist: requiring one lost the message.
    alice.stanza_type = "normal";
    alice.stanza_id = "n1";
    const body = "<body>plain</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    try std.testing.expectEqual(@as(usize, 1), try offline_store.countMessages("bob@localhost"));
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    const held = try offline_store.getHeldStanza(ptrs[0]);
    try std.testing.expect(held != null);
    if (held) |h| {
        defer allocator.free(h);
        try std.testing.expect(std.mem.indexOf(u8, h, "<body>plain</body>") != null);
    }
}

// The tail is per bare JID but the drain flag is per session, so one resource
// draining the tail leaves every other resource of that JID marked pending.
// The empty-tail branch clears the flag, or that session parks every later
// message behind a tail that no longer exists.
test "Re-review 5.2: an empty tail clears offline_pending instead of stranding it" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.offline = &offline_store;

    const target_fds = try makeSocketPair();
    defer posix.close(target_fds[1]);
    const target = try allocator.create(Session);
    target.init(target_fds[0], 5, "localhost", false, allocator);
    target.stream.state = .active;
    target.stream.authenticated = true;
    target.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desktop" });
    server.sessions[5] = target;
    _ = try sm.bind(0, server.sessionToken(5), "bob", "localhost", "desktop");
    sm.setPresenceAvailable("bob", "localhost", "desktop", true);

    // bob's phone already drained the shared tail; this resource is still
    // marked pending from its own earlier stall.
    target.offline_pending = true;
    target.offline_store_stalls = 3;
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    target.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, target, &changes);

    // The flag is gone, so a later live message is delivered, not parked.
    try std.testing.expect(!target.offline_pending);
    try std.testing.expectEqual(@as(u8, 0), target.offline_store_stalls);

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";
    alice.stanza_id = "live1";
    const body = "<body>live</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;
    router.dispatchStanza(&server, &alice, &changes);

    _ = target.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(target_fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<body>live</body>") != null);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));
}

// A delete that keeps failing leaves the pointer behind. Recording the
// sequence that reached the wire makes the retry redo only the delete, instead
// of handing the same stanza to the connection again.
// The empty-tail branch clears the flag and the timer together. Leaving the
// timer armed would keep a dead retry in kqueue after the session is healthy.
test "Re-review 6.8: an empty tail cancels the retry timer" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();
    server.offline = &offline_store;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    session.stream.state = .active;
    session.stream.authenticated = true;
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[1] = session;

    // A stalled drain with its retry timer armed, and a tail that is now empty
    // because another resource drained it.
    session.offline_pending = true;
    session.offline_store_stalls = 4;
    session.offline_retry_timer_armed = true;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, session, &changes);

    try std.testing.expect(!session.offline_pending);
    try std.testing.expect(!session.offline_retry_timer_armed);
    var timers: usize = 0;
    for (changes.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.flags & std.c.EV.DELETE != 0) timers += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), timers);
}

// After the retry's delete lands, no row is outstanding for this session, so
// the recorded sequence must be cleared: it travels in the resume bundle, and
// a stale value would make a resumed drain delete a row without sending it.
test "Re-review 6.8: a successful retry delete clears the recorded sequence" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();
    server.offline = &offline_store;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    session.stream.state = .active;
    session.stream.authenticated = true;
    server.sessions[1] = session;
    server.free_count -= 1;

    _ = try offline_store.storeHeldPointer("bob@localhost", "alice@localhost", "t1", 1001, "<message id='t1'><body>x</body></message>");
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 1), ptrs.len);
    const seq = ptrs[0].sequence;

    session.offline_pending = true;
    session.offline_last_sent_sequence = seq;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, session, &changes);

    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));
    try std.testing.expectEqual(@as(u64, 0), session.offline_last_sent_sequence);
}

// A delivery form between the outbound bound and the scratch bank fits the
// serializer but never the outbox. That is not a slow reader: the form
// could never be queued for anyone, so it bounces and the recipient stays
// healthy.
test "Re-review 7.6: a form over the write buffer but inside the bank does not mark overflow" {
    const allocator = std.testing.allocator;

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);

    const bob_fds = try makeSocketPair();
    defer posix.close(bob_fds[1]);
    const bob = try allocator.create(Session);
    bob.init(bob_fds[0], 5, "localhost", false, allocator);
    bob.stream.state = .active;
    bob.stream.authenticated = true;
    bob.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[5] = bob;
    // Bound bob's outbox at the ring so the form below cannot queue.
    bob.conn.outbox.spill_limit = connection_mod.WRITE_BUF_SIZE;
    _ = try sm.bind(0, server.sessionToken(5), "bob", "localhost", "desk");
    sm.setPresenceAvailable("bob", "localhost", "desk", true);

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.state = .active;
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";
    alice.stanza_id = "band";
    // A full stanza: its delivery form clears the write buffer by the head and
    // tail alone, and still fits the 20 KiB scratch bank.
    @memset(alice.stanza_buf[0..16384], 'x');
    alice.stanza_buf_len = 16384;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    const drops_before = delivery_queue_mod.oversize_queue_drops.load(.monotonic);
    router.dispatchStanza(&server, &alice, &changes);

    try std.testing.expect(!bob.sm_overflow);
    try std.testing.expectEqual(@as(usize, 0), bob.conn.pendingWriteBytes());
    try std.testing.expectEqual(drops_before + 1, delivery_queue_mod.oversize_queue_drops.load(.monotonic));

    _ = alice.conn.flushSend() catch {};
    var wire: [4096]u8 = undefined;
    const n = posix.read(alice_fds[1], &wire) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "service-unavailable") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire[0..n], "id='band'") != null);
}

test "Re-review 5.4: a stuck delete retry deletes without resending" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();
    server.offline = &offline_store;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    session.stream.state = .active;
    session.stream.authenticated = true;
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[1] = session;
    server.free_count -= 1;

    _ = try offline_store.storeHeldPointer("bob@localhost", "alice@localhost", "t1", 1001, "<message id='t1'><body>once</body></message>");
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 1), ptrs.len);

    // The state a failed delete leaves behind: the stanza went out, the row
    // did not. The retry must delete it and must not put it on the wire again.
    session.offline_pending = true;
    session.offline_last_sent_sequence = ptrs[0].sequence;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, session, &changes);

    _ = session.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), n);

    // The delete went through and the retry state is cleared.
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));
    try std.testing.expectEqual(@as(u64, 0), session.offline_last_sent_sequence);
    try std.testing.expect(!session.offline_pending);
}

// A drain that hands a stanza to the connection and then fails its delete has
// to remember which row it already sent, or the retry puts a second copy on the
// wire. Recording the sequence is the only thing that keeps the retry to the
// delete alone, so a drain that forgets it shows up here as two copies.
test "Re-review 6.2: a real delete failure records the sequence, the retry does not resend" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();
    server.offline = &offline_store;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    session.stream.state = .active;
    session.stream.authenticated = true;
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[1] = session;
    server.free_count -= 1;

    _ = try offline_store.storeHeldPointer("bob@localhost", "alice@localhost", "d1", 1001, "<message id='d1'><body>once</body></message>");
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 1), ptrs.len);
    const sent_sequence = ptrs[0].sequence;

    // The first delete fails, after the stanza reached the connection.
    offline_store.test_fail_deletes = 1;
    session.offline_pending = true;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, session, &changes);

    _ = session.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const first = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..first], "<body>once</body>") != null);
    try std.testing.expectEqual(sent_sequence, session.offline_last_sent_sequence);
    try std.testing.expectEqual(@as(usize, 1), try offline_store.countMessages("bob@localhost"));

    // The retry redoes the delete and must not put a second copy on the wire.
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, session, &changes);

    _ = session.conn.flushSend() catch {};
    const second = posix.read(fds[1], &buf) catch 0;
    try std.testing.expectEqual(@as(usize, 0), second);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));
    try std.testing.expectEqual(@as(u64, 0), session.offline_last_sent_sequence);
    try std.testing.expect(!session.offline_pending);
}

test "Server: H4 an inbound S2S message lands behind an existing offline tail" {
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
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.offline = &offline_store;
    server.archive = &arch_store;

    const tail = "<message from='carol@example.com/res' to='bob@localhost' id='tail-0' type='chat'><body>tail</body></message>";
    try std.testing.expect(try offline_store.storeHeldPointer("bob@localhost", "carol@example.com/res", "tail-0", 1000, tail));

    const target_fds = try makeSocketPair();
    defer posix.close(target_fds[1]);
    const target = try allocator.create(Session);
    target.init(target_fds[0], 5, "localhost", false, allocator);
    target.stream.setBoundJid(xmpp.Jid.parse("bob@localhost/desktop") catch null);
    target.offline_pending = true;
    server.sessions[5] = target;
    _ = try sm.bind(0, server.sessionToken(5), "bob", "localhost", "desktop");
    sm.setPresenceAvailable("bob", "localhost", "desktop", true);

    const live = "<message from='carol@example.com/res' to='bob@localhost' id='live-1' type='chat'><body>live</body></message>";
    var change_buf: [32]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.dispatchS2sResponse(.{ .s2s_inbound = .{
        .from_jid = "carol@example.com/res",
        .to_jid = "bob@localhost",
        .stanza_xml = live,
    } }, &changes);

    try std.testing.expectEqual(@as(usize, 2), try offline_store.countMessages("bob@localhost"));
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 2), ptrs.len);
    try std.testing.expectEqualStrings("tail-0", ptrs[0].stanza_id);
    try std.testing.expectEqualStrings("live-1", ptrs[1].stanza_id);

    target.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, target, &changes);
    _ = target.conn.flushSend() catch {};
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = posix.read(target_fds[1], &buf) catch break;
        if (n == 0) break;
        try wire.appendSlice(allocator, buf[0..n]);
    }
    try std.testing.expect(!target.offline_pending);
    const tail_at = std.mem.indexOf(u8, wire.items, "<body>tail</body>");
    const live_at = std.mem.indexOf(u8, wire.items, "<body>live</body>");
    try std.testing.expect(tail_at != null);
    try std.testing.expect(live_at != null);
    try std.testing.expect(tail_at.? < live_at.?);
}

test "Server: H4 a type normal message lands behind an existing offline tail" {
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
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.offline = &offline_store;
    server.archive = &arch_store;

    const tail = "<message from='alice@localhost/mobile' to='bob@localhost' id='tail-0' type='chat'><body>tail</body></message>";
    try std.testing.expect(try offline_store.storeHeldPointer("bob@localhost", "alice@localhost/mobile", "tail-0", 1000, tail));

    const target_fds = try makeSocketPair();
    defer posix.close(target_fds[1]);
    const target = try allocator.create(Session);
    target.init(target_fds[0], 5, "localhost", false, allocator);
    target.stream.setBoundJid(xmpp.Jid.parse("bob@localhost/desktop") catch null);
    target.offline_pending = true;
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
    alice.stanza_type = "normal";
    alice.stanza_id = "live-1";
    const body = "<body>live</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;

    var change_buf: [32]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    try std.testing.expectEqual(@as(usize, 2), try offline_store.countMessages("bob@localhost"));
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 2), ptrs.len);
    try std.testing.expectEqualStrings("tail-0", ptrs[0].stanza_id);
    try std.testing.expectEqualStrings("live-1", ptrs[1].stanza_id);

    target.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, target, &changes);
    _ = target.conn.flushSend() catch {};
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = posix.read(target_fds[1], &buf) catch break;
        if (n == 0) break;
        try wire.appendSlice(allocator, buf[0..n]);
    }
    try std.testing.expect(!target.offline_pending);
    const tail_at = std.mem.indexOf(u8, wire.items, "<body>tail</body>");
    const live_at = std.mem.indexOf(u8, wire.items, "<body>live</body>");
    try std.testing.expect(tail_at != null);
    try std.testing.expect(live_at != null);
    try std.testing.expect(tail_at.? < live_at.?);
}

// S13: a message stored offline for an absent recipient points at an archive
// row that may still be sitting in the async writer queue. The payload is
// stored with the pointer, so the drain delivers it even when the archive row
// was never committed.
test "Server: S13 offline store delivers without a committed archive row" {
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

    // bob has no session at all, so alice's message goes to offline storage.
    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";
    alice.stanza_id = "o1";
    const body = "<body>for later</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    try std.testing.expectEqual(@as(usize, 1), try offline_store.countMessages("bob@localhost"));

    // The pointer resolves from its own held payload, with no archive row.
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    const held = try offline_store.getHeldStanza(ptrs[0]);
    try std.testing.expect(held != null);
    if (held) |h| {
        try std.testing.expect(std.mem.indexOf(u8, h, "<body>for later</body>") != null);
        allocator.free(h);
    }

    // bob comes online: the drain delivers it and clears the queue.
    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const bob = try allocator.create(Session);
    bob.init(fds[0], 7, "localhost", false, allocator);
    bob.stream.state = .active;
    bob.stream.authenticated = true;
    bob.stream.authenticated_jid = .{ .local = "bob", .domain = "localhost" };
    bob.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[7] = bob;
    server.free_count -= 1;

    bob.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, bob, &changes);

    _ = bob.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<body>for later</body>") != null);
    try std.testing.expect(!bob.offline_pending);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));
}

// E2d: a stanza whose archived form exceeds the serialization buffer is
// rejected before archive or held storage, never replayed with a missing close.
test "Server: E2d an oversized archive form is not stored offline" {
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

    // bob is offline: the stanza takes the offline-store path.
    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "chat";

    // A near-full body plus an id long enough to push the serialized archive
    // form past BYTE_BANK_SIZE. The id comes off the wire, and the scanner
    // allows an attribute token far larger than the bank.
    const body_prefix = "<body>";
    const body_suffix = "</body>";
    const filler_len = alice.stanza_buf.len - body_prefix.len - body_suffix.len;
    @memcpy(alice.stanza_buf[0..body_prefix.len], body_prefix);
    @memset(alice.stanza_buf[body_prefix.len..][0..filler_len], 'A');
    @memcpy(alice.stanza_buf[body_prefix.len + filler_len ..][0..body_suffix.len], body_suffix);
    alice.stanza_buf_len = alice.stanza_buf.len;

    const id_len = 5000;
    const long_id = try allocator.alloc(u8, id_len);
    defer allocator.free(long_id);
    @memset(long_id, 'x');
    alice.stanza_id = long_id;

    const not_stored_before = delivery_queue_mod.offline_not_stored.load(.monotonic);
    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    // Nothing was stored: a truncated form would have been archived and
    // replayed to bob when he next connects.
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));
    const archived = try arch_store.query("bob@localhost", .{});
    defer {
        for (archived.messages) |msg| {
            allocator.free(msg.stanza_id);
            if (msg.stanza_xml.len > 0) allocator.free(@constCast(msg.stanza_xml));
        }
        allocator.free(archived.messages);
    }
    try std.testing.expectEqual(@as(usize, 0), archived.messages.len);
    try std.testing.expectEqual(not_stored_before + 1, delivery_queue_mod.offline_not_stored.load(.monotonic));
}

test "Server: H3 a resume carries the stalled offline tail" {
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

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();
    server.offline = &offline_store;
    server.archive = &arch_store;
    sm_handoff.resetForTesting();

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try std.testing.allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, std.testing.allocator);
    server.sessions[1] = session;

    const previd = "cccccccccccccccccccccccccccccccc";
    session.sm_resume_pending = true;
    session.sm_resume_epoch = 7;
    @memcpy(&session.sm_resume_previd, previd);

    // A stanza waiting in the store for the resumed session.
    _ = try offline_store.storeHeldPointer(
        "alice@localhost",
        "bob@localhost/res",
        "tail-1",
        1000,
        "<message from='bob@localhost/res' to='alice@localhost' id='tail-1'><body>tail</body></message>",
    );

    // Hand the bundle over with the tail still pending.
    const bundle = sm_handoff.allocator.create(sm_handoff.ResumeBundle) catch unreachable;
    bundle.* = .{
        .previd = undefined,
        .sm_in_h = 0,
        .sm_out_seq = 1,
        .sm_out_h = 0,
        .r_outstanding = false,
        .roster_interested = false,
        .carbons_enabled = false,
        .csi_active = false,
        .username = sm_handoff.allocator.dupe(u8, "alice") catch unreachable,
        .resource = sm_handoff.allocator.dupe(u8, "res") catch unreachable,
        .last_presence = sm_handoff.allocator.dupe(u8, "") catch unreachable,
        .base_seq = 1,
        .last_h = 0,
        .offline_pending = true,
        .created = sm_state.monotonicSeconds(),
    };
    @memcpy(&bundle.previd, previd);
    try sm_handoff.put(previd, bundle);

    c2s_sm.handleSmResumeReply(&server, .{
        .previd = previd,
        .req_token = server.sessionToken(1),
        .req_epoch = 7,
        .status = "ok",
    }, &changes);

    // Resume sends no initial presence, so without the carried flag (and the
    // drain restart) the tail would wait for the next login.
    try std.testing.expect(!session.offline_pending);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("alice@localhost"));
    _ = session.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<resumed") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "tail-1") != null);
}

// The count runs before anything is armed, so a failure there must stage its
// own retry. Otherwise the session stays pending with no timer, no staged
// write, and no sweep, and the tail waits for the next login.
test "Re-review 6.4: a failed count arms a retry instead of parking the session" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();
    server.offline = &offline_store;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    session.stream.state = .active;
    session.stream.authenticated = true;
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "desk" });
    server.sessions[1] = session;
    server.free_count -= 1;

    _ = try offline_store.storeHeldPointer("bob@localhost", "alice@localhost", "c1", 1001, "<message id='c1'><body>once</body></message>");

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    offline_store.test_fail_counts = 1;
    session.offline_pending = true;
    session.offline_store_stalls = 0;

    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, session, &changes);

    // The stall is recorded and a prompt retry is staged on the connection:
    // a bare EV_ENABLE re-arms the accept-time DISPATCH write knote.
    try std.testing.expect(session.offline_pending);
    try std.testing.expectEqual(@as(u8, 1), session.offline_store_stalls);
    var staged_write = false;
    for (changes.buf[0..changes.len]) |ev| {
        if (ev.filter == std.c.EVFILT.WRITE and ev.ident == @as(usize, @intCast(session.conn.fd))) staged_write = true;
    }
    try std.testing.expect(staged_write);

    // With the store recovered the next drain sends the row.
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost" });
    session_lifecycle.deliverOfflineMessages(&server, session, &changes);
    _ = session.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<body>once</body>") != null);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));
    try std.testing.expect(!session.offline_pending);
}

// The drain had handed this row to the connection and then failed its delete.
// Resume must carry that sequence, or it resends the row the client already
// has on top of the SM replay of the same stanza.
test "Re-review 6.3: a cross-worker resume carries the recorded sequence" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    server.offline = &offline_store;
    sm_handoff.resetForTesting();

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    const previd = "dddddddddddddddddddddddddddddddd";
    session.sm_resume_pending = true;
    session.sm_resume_epoch = 3;
    @memcpy(&session.sm_resume_previd, previd);

    _ = try offline_store.storeHeldPointer(
        "alice@localhost",
        "bob@localhost/res",
        "tail-3",
        1000,
        "<message from='bob@localhost/res' to='alice@localhost' id='tail-3'><body>tail</body></message>",
    );
    const ptrs = try offline_store.getPointers("alice@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 1), ptrs.len);
    const sent_sequence = ptrs[0].sequence;

    const bundle = sm_handoff.allocator.create(sm_handoff.ResumeBundle) catch unreachable;
    bundle.* = .{
        .previd = undefined,
        .sm_in_h = 0,
        .sm_out_seq = 1,
        .sm_out_h = 0,
        .r_outstanding = false,
        .roster_interested = false,
        .carbons_enabled = false,
        .csi_active = false,
        .username = sm_handoff.allocator.dupe(u8, "alice") catch unreachable,
        .resource = sm_handoff.allocator.dupe(u8, "res") catch unreachable,
        .last_presence = sm_handoff.allocator.dupe(u8, "") catch unreachable,
        .base_seq = 1,
        .last_h = 0,
        .offline_pending = true,
        .offline_last_sent_sequence = sent_sequence,
        .created = sm_state.monotonicSeconds(),
    };
    @memcpy(&bundle.previd, previd);
    try sm_handoff.put(previd, bundle);

    c2s_sm.handleSmResumeReply(&server, .{
        .previd = previd,
        .req_token = server.sessionToken(1),
        .req_epoch = 3,
        .status = "ok",
    }, &changes);

    // Carried, then consumed by the retry: the row is deleted, not resent.
    try std.testing.expectEqual(@as(u64, 0), session.offline_last_sent_sequence);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("alice@localhost"));
    _ = session.conn.flushSend() catch {};
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<resumed") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "tail-3") == null);
}

// The local resume path restores the same per-session drain state as the
// cross-worker one, and losing the sequence there resends the stanza too.
test "Re-review 6.3: a local resume carries the recorded sequence" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    server.offline = &offline_store;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    _ = try offline_store.storeHeldPointer(
        "alice@localhost",
        "bob@localhost/res",
        "tail-4",
        1000,
        "<message from='bob@localhost/res' to='alice@localhost' id='tail-4'><body>tail</body></message>",
    );
    const ptrs = try offline_store.getPointers("alice@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 1), ptrs.len);
    const sent_sequence = ptrs[0].sequence;

    const det_fds = try makeSocketPair();
    defer posix.close(det_fds[1]);
    const detached = try allocator.create(Session);
    detached.init(det_fds[0], 2, "localhost", false, allocator);
    @memcpy(detached.auth_username_buf[0..5], "alice");
    detached.auth_username_len = 5;
    detached.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/res") catch null);
    detached.sm_detached = true;
    detached.sm_detach_time = sm_state.monotonicSeconds();
    detached.sm_resume_enabled = true;
    detached.offline_pending = true;
    detached.offline_last_sent_sequence = sent_sequence;
    const det_queue = try allocator.create(sm_state.SmUnackedQueue);
    det_queue.* = sm_state.SmUnackedQueue.init(allocator, sm_state.DEFAULT_MAX_UNACKED_BYTES);
    det_queue.base_seq = 1;
    detached.sm_unacked = det_queue;
    server.sessions[2] = detached;

    var previd: [sm_state.SM_ID_HEX_LEN]u8 = undefined;
    sm_state.generateSmId(server.worker_id, &previd);
    c2s_sm.smIdMapInsert(&server, &previd, 2);
    server.detached_count = 1;

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    c2s_session.handleReadable(&server, 1, &changes);
    var drain_buf: [4096]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;

    session.stream.state = .features_bind;
    session.stream.authenticated_jid = xmpp.Jid.parse("alice@localhost") catch null;
    while (true) {
        const wrote = session.conn.flushSend() catch break;
        while (posix.read(fds[1], &drain_buf)) |dn| {
            if (dn == 0) break;
        } else |_| {}
        if (wrote == 0 or !session.conn.hasPendingWrite()) break;
    }

    var resume_buf: [128]u8 = undefined;
    const resume_xml = std.fmt.bufPrint(&resume_buf, "<resume xmlns='urn:xmpp:sm:3' previd='{s}' h='0'/>", .{previd}) catch unreachable;
    _ = try posix.write(fds[1], resume_xml);
    c2s_session.handleReadable(&server, 1, &changes);

    // The retry deletes the row instead of resending it.
    try std.testing.expectEqual(@as(u64, 0), session.offline_last_sent_sequence);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("alice@localhost"));
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<resumed") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "tail-4") == null);
}

test "Server: H3 a local resume carries the stalled offline tail" {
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

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    server.offline = &offline_store;
    server.archive = &arch_store;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // Detached session on slot 2 with an undrained tail.
    const det_fds = try makeSocketPair();
    defer posix.close(det_fds[1]);
    const detached = try allocator.create(Session);
    detached.init(det_fds[0], 2, "localhost", false, allocator);
    @memcpy(detached.auth_username_buf[0..5], "alice");
    detached.auth_username_len = 5;
    detached.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/res") catch null);
    detached.sm_detached = true;
    detached.sm_detach_time = sm_state.monotonicSeconds();
    detached.sm_resume_enabled = true;
    detached.offline_pending = true;
    const det_queue = try allocator.create(sm_state.SmUnackedQueue);
    det_queue.* = sm_state.SmUnackedQueue.init(allocator, sm_state.DEFAULT_MAX_UNACKED_BYTES);
    det_queue.base_seq = 1;
    detached.sm_unacked = det_queue;
    server.sessions[2] = detached;

    var previd: [sm_state.SM_ID_HEX_LEN]u8 = undefined;
    sm_state.generateSmId(server.worker_id, &previd);
    c2s_sm.smIdMapInsert(&server, &previd, 2);
    server.detached_count = 1;

    _ = try offline_store.storeHeldPointer(
        "alice@localhost",
        "bob@localhost/res",
        "tail-2",
        1000,
        "<message from='bob@localhost/res' to='alice@localhost' id='tail-2'><body>tail</body></message>",
    );

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    const stream_open = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>";
    _ = try posix.write(fds[1], stream_open);
    c2s_session.handleReadable(&server, 1, &changes);
    var drain_buf: [4096]u8 = undefined;
    _ = posix.read(fds[1], &drain_buf) catch 0;

    session.stream.state = .features_bind;
    session.stream.authenticated_jid = xmpp.Jid.parse("alice@localhost") catch null;
    // Flush the stream-features reply so the offline tail has buffer room.
    while (true) {
        const wrote = session.conn.flushSend() catch break;
        while (posix.read(fds[1], &drain_buf)) |dn| {
            if (dn == 0) break;
        } else |_| {}
        if (wrote == 0 or !session.conn.hasPendingWrite()) break;
    }

    var resume_buf: [128]u8 = undefined;
    const resume_xml = std.fmt.bufPrint(&resume_buf, "<resume xmlns='urn:xmpp:sm:3' previd='{s}' h='0'/>", .{previd}) catch unreachable;
    _ = try posix.write(fds[1], resume_xml);
    c2s_session.handleReadable(&server, 1, &changes);

    try std.testing.expect(!session.offline_pending);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("alice@localhost"));
    var buf: [4096]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "<resumed") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "tail-2") != null);
}

// E2c: the stanza ID is the key tiebreaker within a timestamp
// (owner\x00timestamp_be\x00stanza_id), so its lexicographic order has to match
// the order the IDs were minted in. Unpadded hex broke that at every counter
// boundary, which reordered an offline queue. The counter field is compared
// directly so the test does not depend on the wall clock staying within one
// second.
test "Server: E2c stanza ids sort in generation order across counter boundaries" {
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, std.testing.allocator, 4);
    defer server.deinit();
    server.worker_id = 1;

    // Counters straddling every hex-digit rollover: 9->10, 15->16, 255->256.
    var buf_pool: [6][32]u8 = undefined;
    const counters = [_]u32{ 0, 9, 10, 15, 16, 256 };
    var ids: [6][]const u8 = undefined;

    for (counters, 0..) |counter, i| {
        server.stanza_id_counter = counter;
        ids[i] = server.generateStanzaId(&buf_pool[i]);

        // Fixed shape: 8 hex timestamp, 4 hex worker, 8 hex counter. Every
        // field padded, so lexicographic order tracks numeric order.
        try std.testing.expectEqual(@as(usize, 22), ids[i].len);
        try std.testing.expectEqual(@as(u8, '-'), ids[i][8]);
        try std.testing.expectEqual(@as(u8, '-'), ids[i][13]);
    }

    // The trailing counter field must sort in the order it was minted.
    for (ids[0 .. ids.len - 1], ids[1..]) |earlier, later| {
        const e_counter = earlier[14..];
        const l_counter = later[14..];
        try std.testing.expectEqual(std.math.Order.lt, std.mem.order(u8, e_counter, l_counter));
    }
}

// E2c: generated stanza ids are not offline queue keys. Rows inserted at one
// timestamp must retain insertion order across the id counter's lexical boundary.
test "Server: E2c an offline queue drains in the order it was filled" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 4);
    defer server.deinit();
    server.worker_id = 1;

    // Nine rows at one timestamp, IDs minted across the f->10 boundary where
    // an unpadded counter stops sorting by value.
    const timestamp: u64 = 1_700_000_000;
    var buf_pool: [9][32]u8 = undefined;
    var stored_ids: [9][]const u8 = undefined;
    server.stanza_id_counter = 12;
    for (0..9) |i| {
        stored_ids[i] = server.generateStanzaId(&buf_pool[i]);
        const ok = try offline_store.storePointer("bob@localhost", "alice@localhost/desk", stored_ids[i], timestamp);
        try std.testing.expect(ok);
    }

    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    try std.testing.expectEqual(@as(usize, 9), ptrs.len);

    for (stored_ids, ptrs) |want, got| {
        try std.testing.expectEqualStrings(want, got.stanza_id);
    }
}

test "Server: G2 offline insertion order survives an operational backend reopen" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);

    {
        var op_db = try OpBackendMod.Backend.open(op_path, .{});
        defer op_db.close();
        var store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);
        try std.testing.expect(try store.storeHeldPointer("bob@localhost", "alice@localhost/first", "reused-id", 1000, "<message id='first'/>"));
    }
    {
        var op_db = try OpBackendMod.Backend.open(op_path, .{});
        defer op_db.close();
        var store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);
        try std.testing.expect(try store.storeHeldPointer("bob@localhost", "alice@localhost/second", "reused-id", 1000, "<message id='second'/>"));

        const pointers = try store.getPointers("bob@localhost");
        defer store.freePointers(pointers);
        try std.testing.expectEqual(@as(usize, 2), pointers.len);
        try std.testing.expectEqualStrings("alice@localhost/first", pointers[0].from_jid);
        try std.testing.expectEqualStrings("alice@localhost/second", pointers[1].from_jid);
        try std.testing.expectEqualStrings("reused-id", pointers[0].stanza_id);
        try std.testing.expectEqualStrings("reused-id", pointers[1].stanza_id);
    }
}

test "Server: G2 two workers cannot exceed the shared offline quota" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("op");
    const op_path = try tmp.dir.realpathAlloc(allocator, "op");
    defer allocator.free(op_path);
    var op_db = try OpBackendMod.Backend.open(op_path, .{});
    defer op_db.close();
    try op_db.put(offline_store_mod.NS_OFFLINE, "warmup", "");
    try op_db.delete(offline_store_mod.NS_OFFLINE, "warmup");

    const Store = GenericOfflineStore(OpBackendType);
    const Context = struct {
        store: *Store,
        ready: *std.Thread.Semaphore,
        start: *std.Thread.Semaphore,
        successes: *std.atomic.Value(usize),
        errors: *std.atomic.Value(usize),
        worker: usize,
        /// Message index of each successful store, in the order this worker
        /// made them. The store must hand them back in that order.
        accepted: [150]usize = undefined,
        accepted_len: usize = 0,

        fn run(ctx: *@This()) void {
            ctx.ready.post();
            ctx.start.wait();
            for (0..150) |i| {
                var id_buf: [32]u8 = undefined;
                const id = std.fmt.bufPrint(&id_buf, "worker-{d}-message-{d}", .{ ctx.worker, i }) catch unreachable;
                var from_buf: [48]u8 = undefined;
                const from = std.fmt.bufPrint(&from_buf, "alice@localhost/worker-{d}-{d}", .{ ctx.worker, i }) catch unreachable;
                const timestamp: u64 = 10_000 + ctx.worker * 1000 + i;
                const stored = ctx.store.storePointer("bob@localhost", from, id, timestamp) catch {
                    _ = ctx.errors.fetchAdd(1, .monotonic);
                    return;
                };
                if (stored) {
                    _ = ctx.successes.fetchAdd(1, .monotonic);
                    ctx.accepted[ctx.accepted_len] = i;
                    ctx.accepted_len += 1;
                }
            }
        }
    };

    var first_store = Store.init(&op_db, allocator);
    var second_store = Store.init(&op_db, allocator);
    var ready: std.Thread.Semaphore = .{};
    var start: std.Thread.Semaphore = .{};
    var successes = std.atomic.Value(usize).init(0);
    var errors = std.atomic.Value(usize).init(0);
    var contexts = [2]Context{
        .{ .store = &first_store, .ready = &ready, .start = &start, .successes = &successes, .errors = &errors, .worker = 0 },
        .{ .store = &second_store, .ready = &ready, .start = &start, .successes = &successes, .errors = &errors, .worker = 1 },
    };
    const first_thread = try std.Thread.spawn(.{}, Context.run, .{&contexts[0]});
    const second_thread = try std.Thread.spawn(.{}, Context.run, .{&contexts[1]});
    ready.wait();
    ready.wait();
    start.post();
    start.post();
    first_thread.join();
    second_thread.join();

    try std.testing.expectEqual(@as(usize, 0), errors.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 100), successes.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 100), try first_store.countMessages("bob@localhost"));

    // Two workers storing at once must still get one sequence per accepted
    // message, all distinct: a shared counter read and written without the
    // lock hands two rows the same sequence and one overwrites the other.
    const pointers = try first_store.getPointers("bob@localhost");
    defer first_store.freePointers(pointers);
    try std.testing.expectEqual(@as(usize, 100), pointers.len);

    var seen = try allocator.alloc(bool, 151);
    defer allocator.free(seen);
    @memset(seen, false);
    for (pointers) |ptr| {
        try std.testing.expect(ptr.sequence != 0);
        try std.testing.expect(ptr.sequence <= 100);
        try std.testing.expect(!seen[ptr.sequence]);
        seen[ptr.sequence] = true;
    }

    // Each worker's own messages must come back in the order it stored them,
    // interleaved with the other worker's but never reordered within a worker.
    for (0..2) |worker| {
        var expected_next: usize = 0;
        const accepted = contexts[worker].accepted[0..contexts[worker].accepted_len];
        var from_buf: [48]u8 = undefined;
        for (pointers) |ptr| {
            const prefix = std.fmt.bufPrint(&from_buf, "alice@localhost/worker-{d}-", .{worker}) catch unreachable;
            if (!std.mem.startsWith(u8, ptr.from_jid, prefix)) continue;
            const index = std.fmt.parseInt(usize, ptr.from_jid[prefix.len..], 10) catch unreachable;
            if (expected_next >= accepted.len) continue;
            try std.testing.expectEqual(accepted[expected_next], index);
            expected_next += 1;
        }
        try std.testing.expectEqual(accepted.len, expected_next);
    }
}

// S13: the writable handler must resume a stalled offline drain once the
// send buffer drops to the low-water mark. Without this the tail waits for
// the next presence stanza or a reconnect.
test "Server: S13 writable handler resumes the stalled offline drain" {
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

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();
    server.offline = &offline_store;
    server.archive = &arch_store;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    session.stream.state = .active;
    session.stream.authenticated = true;
    session.stream.authenticated_jid = .{ .local = "bob", .domain = "localhost" };
    session.stream.setBoundJid(.{ .local = "bob", .domain = "localhost", .resource = "res" });
    server.sessions[1] = session;
    server.free_count -= 1;
    // server.deinit() tears down every live session slot.

    // The offline tail bob never received.
    try arch_store.store("bob@localhost", "alice@localhost", "t1", 1001, "<message from='alice@localhost' to='bob@localhost' id='t1'><body>tail</body></message>");
    _ = try offline_store.storePointer("bob@localhost", "alice@localhost", "t1", 1001);
    session.offline_pending = true;

    // Backlog already in the send buffer, above the low-water mark, so the
    // first writable pass cannot yet resume the drain. Goes through the
    // blessed stanza path so the S15 raw-send ratchet is unaffected.
    var filler: [12000]u8 = undefined;
    @memset(&filler, 'f');
    try session.queueSendStanza(&filler);

    // Collect every byte that reaches the peer across all writable passes so
    // ordering can be checked at the end.
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    var buf: [65536]u8 = undefined;

    // Keep taking writable passes until the tail is actually on the wire: the
    // drain queues it, but flushing a full send buffer takes several rounds.
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        changes.reset();
        c2s_session.handleWritable(&server, 1, &changes);
        while (true) {
            const n = posix.read(fds[1], &buf) catch break;
            if (n == 0) break;
            try wire.appendSlice(allocator, buf[0..n]);
        }
        if (!session.offline_pending and !session.conn.hasPendingWrite()) break;
    }

    try std.testing.expect(!session.offline_pending);
    try std.testing.expectEqual(@as(usize, 0), try offline_store.countMessages("bob@localhost"));

    // The tail goes out behind the backlog, never ahead of it.
    const filler_at = std.mem.indexOf(u8, wire.items, "ffff");
    const tail_at = std.mem.indexOf(u8, wire.items, "<body>tail</body>");
    try std.testing.expect(filler_at != null);
    try std.testing.expect(tail_at != null);
    try std.testing.expect(filler_at.? < tail_at.?);
}

test "Server: R5 S2S cross-worker delivery drops are counted" {
    const allocator = std.testing.allocator;

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var delivery_sys = try DeliverySystem.init(allocator, 2);
    defer delivery_sys.deinit();

    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.delivery_system = &delivery_sys;

    _ = try sm.bind(1, Token.init(7, 1, token_kinds.session), "bob", "localhost", "mobile");
    sm.setPresenceAvailable("bob", "localhost", "mobile", true);

    // A full worker-1 ring is the drop trigger; one blob fills every slot.
    const fill_blob = try delivery_sys.produceBlob(0, "fill");
    for (0..delivery_queue_mod.QUEUE_SLOTS) |_| {
        try delivery_sys.getQueue(1).enqueue(Token.init(7, 1, token_kinds.session), fill_blob);
    }
    fill_blob.release();

    const stanza = "<message from='carol@example.com/res' to='bob@localhost' id='drop' type='chat'><body>x</body></message>";

    const drops_before = delivery_queue_mod.cross_worker_drops.load(.monotonic);
    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.dispatchS2sResponse(.{ .s2s_inbound = .{
        .from_jid = "carol@example.com/res",
        .to_jid = "bob@localhost",
        .stanza_xml = stanza,
    } }, &changes);
    try std.testing.expectEqual(drops_before + 1, delivery_queue_mod.cross_worker_drops.load(.monotonic));
}

// E6 (S11): only whitespace is allowed at the stream level between stanzas.
// Non-whitespace there is a stream error (RFC 6120 4.6.1).
// E6 (S11): an over-long token is a resource limit the peer hit, not malformed
// XML, so it maps to a policy-violation stream error (not not-well-formed).
// The scanner cap is 512 KiB, so the name is driven past it in chunks through
// the real parse path.
test "Server: S10 reconcile arms and disarms auth IPC write interest" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    server.ipc.fd = fds[0];
    server.ipc.connected = true;

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // Unix pairs buffer ~64 KiB: fill the send path, then the IPC send
    // cannot flush fully and a backlog remains.
    var fill_buf: [65536]u8 = undefined;
    @memset(&fill_buf, 'x');
    _ = posix.write(fds[0], &fill_buf) catch 0;
    const big_payload = "P" ** 3000;
    try server.ipc.send(.{ .auth_request = .{
        .conn_id = 7,
        .mechanism = .scram_sha_256,
        .client_ip = "127.0.0.1",
        .cb_type = 0,
        .cb_data = "",
        .username = "u",
        .payload = big_payload,
    } });
    try std.testing.expect(server.ipc.hasPendingSend());

    // Pending backlog: reconcile arms write interest exactly once.
    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expect(server.ipc_write_armed);
    try std.testing.expectEqual(@as(usize, 1), changes.slice().len);
    changes.reset();
    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expectEqual(@as(usize, 0), changes.slice().len);

    // Drain the peer and flush: reconcile disarms the idle link.
    var drain_buf: [8192]u8 = undefined;
    while (server.ipc.hasPendingSend()) {
        _ = posix.read(fds[1], &drain_buf) catch {};
        server.flushIpc(&changes);
    }
    try std.testing.expect(server.ipc.connected);
    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expect(!server.ipc_write_armed);
    try std.testing.expectEqual(@as(usize, 1), changes.slice().len);
    try std.testing.expectEqual(std.c.EV.DELETE, changes.slice()[0].flags);
}

test "S10: IPC write interest lives only in server.zig" {
    // Write interest on either IPC link is armed and disarmed in exactly one
    // place, reconcileIpcWriteInterest. A send site that arms it itself leaves
    // a persistent EVFILT_WRITE with the *_write_armed flag still false, so no
    // later reconcile removes it and the filter fires writable every kevent.
    // Send sites must not bypass the reconciler's armed-state tracking.
    // The patterns are split so this test does not match itself.
    const auth_needle = "IPC_AUTH_" ++ "UDATA";
    const s2s_needle = "IPC_S2S_" ++ "UDATA";
    const cases = .{
        .{ "iq/dispatch.zig", @embedFile("../iq/dispatch.zig") },
        .{ "iq/carbons.zig", @embedFile("../iq/carbons.zig") },
        .{ "routing/router.zig", @embedFile("../routing/router.zig") },
        .{ "c2s/lifecycle.zig", @embedFile("../c2s/lifecycle.zig") },
        .{ "presence/handler.zig", @embedFile("../presence/handler.zig") },
        .{ "presence/subscription.zig", @embedFile("../presence/subscription.zig") },
        .{ "presence/broadcast.zig", @embedFile("../presence/broadcast.zig") },
        .{ "muc/handler.zig", @embedFile("../muc/handler.zig") },
        .{ "muc/actor.zig", @embedFile("../muc/actor.zig") },
        .{ "xworker/envelope.zig", @embedFile("../xworker/envelope.zig") },
        .{ "muc/fanout.zig", @embedFile("../muc/fanout.zig") },
        .{ "caps.zig", @embedFile("../caps.zig") },
    };
    inline for (cases) |case| {
        const name = case[0];
        const src = case[1];
        var auth_hits: usize = 0;
        var s2s_hits: usize = 0;
        var pos: usize = 0;
        while (std.mem.indexOfPos(u8, src, pos, auth_needle)) |hit| {
            auth_hits += 1;
            pos = hit + auth_needle.len;
        }
        pos = 0;
        while (std.mem.indexOfPos(u8, src, pos, s2s_needle)) |hit| {
            s2s_hits += 1;
            pos = hit + s2s_needle.len;
        }
        if (auth_hits != 0 or s2s_hits != 0) {
            log.err("S10: {s} references IPC write-interest udata (auth {d}, s2s {d}); " ++
                "let reconcileIpcWriteInterest arm it", .{ name, auth_hits, s2s_hits });
            return error.IpcWriteInterestOutsideReconciler;
        }
    }
}

test "S10: server.zig arms IPC write interest in exactly one place" {
    // The ratchet above cannot cover this file, which legitimately names the
    // IPC udata constants for read arms and event dispatch. Arming write
    // interest anywhere but reconcileIpcWriteInterest leaves a persistent
    // EVFILT_WRITE with the *_write_armed flag false, so nothing ever removes
    // it and the filter fires writable every kevent. Counting the exact arm
    // expressions confines both write arms to the reconciler.
    // The patterns are split so this test does not match itself.
    const src = @embedFile("worker.zig");
    const cases = .{
        .{ "addWrite(self.ipc.fd, IPC_AUTH_" ++ "UDATA)", @as(usize, 1) },
        .{ "addWrite(self.s2s_ipc.fd, IPC_S2S_" ++ "UDATA)", @as(usize, 1) },
    };
    inline for (cases) |case| {
        const needle = case[0];
        const expected = case[1];
        var hits: usize = 0;
        var pos: usize = 0;
        while (std.mem.indexOfPos(u8, src, pos, needle)) |hit| {
            hits += 1;
            pos = hit + needle.len;
        }
        if (hits != expected) {
            log.err("S10: server.zig arms {s} {d} times, expected {d}; " ++
                "let reconcileIpcWriteInterest own it", .{ needle, hits, expected });
            return error.IpcWriteArmOutsideReconciler;
        }
    }
}

test "S10: the IPC reconnect timers are armed in exactly one place" {
    // The one-shot reconnect timer is the only thing that retries a dead IPC
    // link, so an arm staged outside the reconciler's reserved tail can be
    // lost to a batch that event handling filled, and the link stays down for
    // the worker's lifetime. Counting the arm sites keeps a second one out.
    // The patterns are split so this test does not match itself.
    const auth_needle = "addTimer(AUTH_RECONNECT_" ++ "TIMER_IDENT";
    const s2s_needle = "addTimer(S2S_RECONNECT_" ++ "TIMER_IDENT";
    const cases = .{
        .{ "worker/worker.zig", @embedFile("worker.zig"), @as(usize, 1), @as(usize, 1) },
        .{ "connection.zig", @embedFile("../connection.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "iq/dispatch.zig", @embedFile("../iq/dispatch.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "iq/carbons.zig", @embedFile("../iq/carbons.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "routing/router.zig", @embedFile("../routing/router.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "c2s/lifecycle.zig", @embedFile("../c2s/lifecycle.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "presence/handler.zig", @embedFile("../presence/handler.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "presence/subscription.zig", @embedFile("../presence/subscription.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "presence/broadcast.zig", @embedFile("../presence/broadcast.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "muc/handler.zig", @embedFile("../muc/handler.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "muc/actor.zig", @embedFile("../muc/actor.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "xworker/envelope.zig", @embedFile("../xworker/envelope.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "muc/fanout.zig", @embedFile("../muc/fanout.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "caps.zig", @embedFile("../caps.zig"), @as(usize, 0), @as(usize, 0) },
        .{ "worker/loop.zig", @embedFile("loop.zig"), @as(usize, 0), @as(usize, 0) },
    };
    inline for (cases) |case| {
        const name = case[0];
        const src = case[1];
        const auth_expected = case[2];
        const s2s_expected = case[3];
        var auth_hits: usize = 0;
        var s2s_hits: usize = 0;
        var pos: usize = 0;
        while (std.mem.indexOfPos(u8, src, pos, auth_needle)) |hit| {
            auth_hits += 1;
            pos = hit + auth_needle.len;
        }
        pos = 0;
        while (std.mem.indexOfPos(u8, src, pos, s2s_needle)) |hit| {
            s2s_hits += 1;
            pos = hit + s2s_needle.len;
        }
        if (auth_hits != auth_expected or s2s_hits != s2s_expected) {
            log.err("S10: {s} arms the reconnect timer {d}/{d} times, expected {d}/{d}; " ++
                "let stageReconnectTimers own it", .{ name, auth_hits, s2s_hits, auth_expected, s2s_expected });
            return error.ReconnectTimerArmOutsideReconciler;
        }
    }

    // An alias must not hide an additional timer arm from the exact-name
    // checks above: binding the method to a local and calling that through the
    // alias never spells the call form. Count the bare name instead. Split the
    // needle so this test does not count itself.
    const any_timer_needle = "add" ++ "Timer";
    const src = @embedFile("worker.zig");
    var total: usize = 0;
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, src, pos, any_timer_needle)) |hit| {
        total += 1;
        pos = hit + any_timer_needle.len;
    }
    if (total != 13) {
        log.err("S10: server.zig has {d} timer arms, expected 13", .{total});
        return error.ReconnectTimerAliasOutsideReconciler;
    }
}

test "Server: S10 failed reconnect timer staging keeps retries pending" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var change_buf: [1]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try changes.addRead(3, 1);
    server.auth_reconnect_pending = true;
    server.s2s_reconnect_pending = true;

    server.reconcileIpcWriteInterest(&changes);

    try std.testing.expectEqual(@as(usize, 1), changes.count());
    try std.testing.expect(server.auth_reconnect_pending);
    try std.testing.expect(server.s2s_reconnect_pending);
}

test "large stanza refusal: c2s early kernel timers re-arm and expire stalled discards" {
    const iterations = 60;
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, iterations + 1);
    defer server.deinit();
    var change_buf: [512]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    var peers: std.ArrayList(posix.fd_t) = .empty;
    defer peers.deinit(allocator);
    defer for (peers.items) |fd| posix.close(fd);
    try peers.ensureTotalCapacity(allocator, iterations);

    for (1..iterations + 1) |index| {
        const session = try allocator.create(Session);
        const fds = c2s_session.makeSocketPair() catch |err| {
            allocator.destroy(session);
            return err;
        };
        peers.appendAssumeCapacity(fds[1]);
        session.init(fds[0], @intCast(index), "localhost", false, allocator);
        try std.testing.expectEqual(index, server.free_ids[server.free_count - 1]);
        server.sessions[index] = session;
        server.free_count -= 1;
        const xml_input = "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>" ++
            "<message><body>";
        var pos: usize = 0;
        while (try session.reader.next(xml_input, &pos)) |_| {}
        try session.reader.beginDiscard(.{ .max_depth = xml.max_ns_depth, .timeout_ms = 250 });
        try c2s_session.armDiscardTimer(&server, session, &changes, 1);
    }

    const start = try std.time.Instant.now();
    const early = try server.loop.submitAndPoll(changes.slice(), 1000);
    changes.reset();
    try std.testing.expect(early.len > 0);
    server.dispatchEvents(early, &changes);
    try std.testing.expect(changes.count() > 0);

    for (0..iterations * 3) |_| {
        if (std.mem.allEqual(?*Session, server.sessions[1 .. iterations + 1], null)) break;
        if ((try std.time.Instant.now()).since(start) > 4 * std.time.ns_per_s)
            return error.DiscardTimerDidNotExpire;
        const events = try server.loop.submitAndPoll(changes.slice(), 500);
        changes.reset();
        server.dispatchEvents(events, &changes);
    }
    for (server.sessions[1 .. iterations + 1], peers.items) |session, fd| {
        try std.testing.expect(session == null);
        var reply: [1024]u8 = undefined;
        const count = try posix.read(fd, &reply);
        try std.testing.expect(std.mem.indexOf(u8, reply[0..count], "policy-violation") != null);
    }
}

test "Server: S10 a reconnect owed by a full batch still gets its timer" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    var sock_buf: [server.s2s_ipc_path_buf.len]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&sock_buf, ".zig-cache/tmp/{s}/absent.sock", .{&tmp.sub_path});
    @memcpy(server.s2s_ipc_path_buf[0..sock_path.len], sock_path);
    server.s2s_ipc_path_len = sock_path.len;

    // A batch already at its ordinary limit, built the way the event loop
    // builds it so the tail budget is production's. Two timers are all event
    // handling gets this iteration; the third slot below is reserved.
    var change_buf: [IPC_RECONCILE_RESERVED + 2]posix.Kevent = undefined;
    var changes = initLoopChangeList(&change_buf);
    try changes.addTimer(SM_EXPIRY_TIMER_IDENT, 1_000, false, SM_EXPIRY_TIMER_UDATA);
    try changes.addTimer(OFFLINE_RETRY_TIMER_IDENT, session_lifecycle.OFFLINE_RETRY_DELAY_MS, false, OFFLINE_RETRY_TIMER_UDATA);
    try std.testing.expectError(error.ChangeListFull, changes.addRead(3, 1));

    // The link dies while the batch is full: the drop stages nothing and owes
    // a retry, then the reconciler spends a reserved slot on the timer.
    server.armS2sReconnect();
    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expectEqual(@as(usize, 3), changes.count());
    try std.testing.expect(!server.s2s_reconnect_pending);

    var timer_found = false;
    for (changes.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER) continue;
        if (ev.ident != S2S_RECONNECT_TIMER_IDENT) continue;
        try std.testing.expectEqual(@as(i64, S2S_RECONNECT_MS), ev.data);
        try std.testing.expect(ev.flags & std.c.EV.ONESHOT != 0);
        timer_found = true;
    }
    try std.testing.expect(timer_found);
}

test "Server: S10 a reconnect that cannot arm reads drops the link and owes a retry" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    var sock_buf: [std.fs.max_path_bytes]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&sock_buf, ".zig-cache/tmp/{s}/s2s.sock", .{&tmp.sub_path});

    var listener = try TestIpcListener.init(sock_path);
    defer listener.deinit();
    try server.configureS2s(sock_path);
    try std.testing.expect(server.s2s_ipc.connected);

    // Take the link down so the retry below has something to reconnect.
    var drop_buf: [4]posix.Kevent = undefined;
    var drop_changes = ChangeList.init(&drop_buf);
    server.dropS2sIpc(&drop_changes);
    try std.testing.expect(!server.s2s_ipc.connected);
    server.s2s_reconnect_pending = false;

    // A changelist with no room left at all: connect() succeeds, so the link
    // looks up, but the read arm that would ever deliver a frame cannot be
    // staged. Leaving it connected strands federation silently, and the
    // one-shot timer that would have retried is already spent.
    var change_buf: [1]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try changes.addRead(3, 1);
    try std.testing.expectEqual(@as(usize, 1), changes.count());

    server.tryS2sReconnect(&changes);
    try std.testing.expect(!server.s2s_ipc.connected);
    try std.testing.expectEqual(@as(posix.fd_t, -1), server.s2s_ipc.fd);
    try std.testing.expect(!server.s2s_write_armed);
    try std.testing.expect(server.s2s_reconnect_pending);
}

test "Server: S10 an auth reconnect that cannot arm reads drops the link and owes a retry" {
    // tryAuthReconnect and tryS2sReconnect each carry their own copy of the
    // fail-closed handling, so the auth one needs its own gate: a revert that
    // only touches it would otherwise pass the suite.
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    var sock_buf: [std.fs.max_path_bytes]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&sock_buf, ".zig-cache/tmp/{s}/auth.sock", .{&tmp.sub_path});

    var listener = try TestIpcListener.init(sock_path);
    defer listener.deinit();
    try server.configureAuth(sock_path);
    try std.testing.expect(server.ipc.connected);

    var drop_buf: [4]posix.Kevent = undefined;
    var drop_changes = ChangeList.init(&drop_buf);
    server.dropIpcAuth(&drop_changes);
    try std.testing.expect(!server.ipc.connected);
    server.auth_reconnect_pending = false;

    var change_buf: [1]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try changes.addRead(3, 1);

    server.tryAuthReconnect(&changes);
    try std.testing.expect(!server.ipc.connected);
    try std.testing.expectEqual(@as(posix.fd_t, -1), server.ipc.fd);
    try std.testing.expect(!server.ipc_write_armed);
    try std.testing.expect(server.auth_reconnect_pending);
}

test "Server: S10 reconcile arms IPC write interest from a full batch" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    server.ipc.fd = fds[0];
    server.ipc.connected = true;

    // Force a send backlog so the reconcile takes the arm path.
    var fill_buf: [65536]u8 = undefined;
    @memset(&fill_buf, 'x');
    _ = posix.write(fds[0], &fill_buf) catch 0;
    try server.ipc.send(.{ .auth_request = .{
        .conn_id = 9,
        .mechanism = .scram_sha_256,
        .client_ip = "127.0.0.1",
        .cb_type = 0,
        .cb_data = "",
        .username = "u",
        .payload = "P" ** 3000,
    } });
    try std.testing.expect(server.ipc.hasPendingSend());

    // A batch already at its ordinary limit: the changelist is built the way
    // the event loop builds it, so its tail budget is production's, and the
    // two slots below are all event handling gets this iteration.
    var change_buf: [IPC_RECONCILE_RESERVED + 2]posix.Kevent = undefined;
    var changes = initLoopChangeList(&change_buf);
    try changes.addTimer(SM_EXPIRY_TIMER_IDENT, 1_000, false, SM_EXPIRY_TIMER_UDATA);
    try changes.addTimer(OFFLINE_RETRY_TIMER_IDENT, session_lifecycle.OFFLINE_RETRY_DELAY_MS, false, OFFLINE_RETRY_TIMER_UDATA);
    try std.testing.expectEqual(@as(usize, 2), changes.count());
    try std.testing.expectError(error.ChangeListFull, changes.addRead(fds[1], 1));

    // The reconcile still gets a reserved slot, so the arm is not lost and a
    // full batch cannot cost the link.
    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expect(server.ipc.connected);
    try std.testing.expect(server.ipc_write_armed);
    try std.testing.expectEqual(@as(usize, 3), changes.count());
    try std.testing.expectEqual(IPC_AUTH_UDATA, changes.slice()[2].udata);
}

test "Server: S10 a deferred IPC disarm keeps the armed flag set" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    server.ipc.fd = fds[0];
    server.ipc.connected = true;
    // Idle link with interest believed armed: the reconcile must disarm it.
    try std.testing.expect(!server.ipc.hasPendingSend());
    server.ipc_write_armed = true;

    // Every slot spent, reserved tail included, so the removal cannot stage.
    // The filler idents are never submitted, only used to exhaust the budget.
    var change_buf: [IPC_RECONCILE_RESERVED + 2]posix.Kevent = undefined;
    var changes = initLoopChangeList(&change_buf);
    for (0..IPC_RECONCILE_RESERVED + 2) |i| {
        // Spending the reserved tail too, which is the worst case: even the
        // reconcile's own budget is gone, so nothing can be staged at all.
        changes.beginReserved();
        changes.addTimer(SM_EXPIRY_TIMER_IDENT, @intCast(i), false, SM_EXPIRY_TIMER_UDATA) catch {};
        changes.endReserved();
    }
    try std.testing.expectEqual(change_buf.len, changes.count());

    server.reconcileIpcWriteInterest(&changes);

    // The filter is still live in the kernel, so the flag must stay set and the
    // next iteration must retry. Clearing it here would strand a persistent
    // writable filter that nothing ever removes.
    try std.testing.expect(server.ipc_write_armed);
    try std.testing.expectEqual(change_buf.len, changes.count());

    // With room available the retry lands and the flag clears.
    changes.reset();
    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expect(!server.ipc_write_armed);
    try std.testing.expectEqual(@as(usize, 1), changes.count());
    try std.testing.expectEqual(std.c.EV.DELETE, changes.slice()[0].flags);
}

/// Listening AF_UNIX socket, for exercising a real IPC reconnect.
pub const TestIpcListener = struct {
    fd: posix.fd_t = -1,
    path: []const u8,

    pub fn init(path: []const u8) !TestIpcListener {
        var self = TestIpcListener{ .path = path };
        std.fs.cwd().deleteFile(path) catch {};

        const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
        errdefer posix.close(fd);

        var addr: std.c.sockaddr.un = std.mem.zeroes(std.c.sockaddr.un);
        addr.family = posix.AF.UNIX;
        if (path.len >= addr.path.len) return error.PathTooLong;
        @memcpy(addr.path[0..path.len], path);

        posix.bind(fd, @ptrCast(&addr), @sizeOf(std.c.sockaddr.un)) catch |err| {
            posix.close(fd);
            return err;
        };
        errdefer posix.close(fd);
        try posix.listen(fd, 8);

        self.fd = fd;
        return self;
    }

    pub fn deinit(self: *TestIpcListener) void {
        if (self.fd >= 0) posix.close(self.fd);
        std.fs.cwd().deleteFile(self.path) catch {};
    }
};

fn expectS2sWorkerHello(fd: posix.fd_t, worker_id: u32) !void {
    var buf: [64]u8 = undefined;
    const n = try posix.read(fd, &buf);
    const frame = (try ipc_protocol.parseFrame(buf[0..n])) orelse return error.NoWorkerHello;
    const msg = try ipc_protocol.decode(frame.payload);
    try std.testing.expect(msg == .s2s_worker_hello);
    try std.testing.expectEqual(worker_id, msg.s2s_worker_hello.worker_id);
}

test "Server: S2S worker hello is sent on connect and reconnect" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();
    server.worker_id = 7;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    var sock_buf: [std.fs.max_path_bytes]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&sock_buf, ".zig-cache/tmp/{s}/s2s.sock", .{&tmp.sub_path});

    var listener = try TestIpcListener.init(sock_path);
    defer listener.deinit();

    try server.configureS2s(sock_path);
    const first_fd = try posix.accept(listener.fd, null, null, posix.SOCK.NONBLOCK);
    try expectS2sWorkerHello(first_fd, 7);
    posix.close(first_fd);

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.dropS2sIpc(&changes);
    server.tryS2sReconnect(&changes);
    try std.testing.expect(server.s2s_ipc.connected);

    const second_fd = try posix.accept(listener.fd, null, null, posix.SOCK.NONBLOCK);
    defer posix.close(second_fd);
    try expectS2sWorkerHello(second_fd, 7);
}

test "Server: S10 dropped S2S link arms a reconnect and recovers" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // A per-test directory: a fixed socket path under /tmp would collide if two
    // workers ran this suite at once.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    var sock_buf: [std.fs.max_path_bytes]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&sock_buf, ".zig-cache/tmp/{s}/s2s.sock", .{&tmp.sub_path});

    var listener = try TestIpcListener.init(sock_path);
    defer listener.deinit();

    // configureS2s retains the path, which is what makes a later retry possible.
    try server.configureS2s(sock_path);
    try std.testing.expect(server.s2s_ipc.connected);
    const retained = server.s2sIpcPath();
    try std.testing.expect(retained != null);
    try std.testing.expectEqualStrings(sock_path, retained.?);

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // Link dies: dropped, fd purged, and a retry owed. The timer is staged by
    // the reconciler out of its reserved tail, not at the drop site, so a drop
    // landing on an already-full batch cannot lose the only retry trigger.
    server.dropS2sIpc(&changes);
    try std.testing.expect(!server.s2s_ipc.connected);
    try std.testing.expectEqual(@as(posix.fd_t, -1), server.s2s_ipc.fd);
    try std.testing.expect(!server.s2s_write_armed);
    try std.testing.expect(server.s2s_reconnect_pending);
    try std.testing.expectEqual(@as(usize, 0), changes.count());

    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expect(!server.s2s_reconnect_pending);
    var timer_found = false;
    for (changes.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER) continue;
        if (ev.ident != S2S_RECONNECT_TIMER_IDENT) continue;
        try std.testing.expectEqual(@as(i64, S2S_RECONNECT_MS), ev.data);
        try std.testing.expect(ev.flags & std.c.EV.ONESHOT != 0);
        timer_found = true;
    }
    try std.testing.expect(timer_found);

    // A second drop is a no-op, not a second purge of a recycled fd number.
    changes.reset();
    server.dropS2sIpc(&changes);
    try std.testing.expectEqual(@as(usize, 0), changes.count());

    // The daemon is listening again: the retry reconnects and re-arms reads.
    changes.reset();
    server.tryS2sReconnect(&changes);
    try std.testing.expect(server.s2s_ipc.connected);
    try std.testing.expect(server.s2s_ipc.fd >= 0);

    var read_found = false;
    for (changes.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.READ) continue;
        if (ev.udata != IPC_S2S_UDATA) continue;
        read_found = true;
    }
    try std.testing.expect(read_found);
}

test "Server: S10 S2S reconnect with no daemon re-arms and stays down" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // Nothing listening: the retry must re-arm rather than give up, and must
    // not leave a half-open link that looks connected. The path is under a
    // private temp dir and no socket file is created there.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    var sock_buf: [server.s2s_ipc_path_buf.len]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&sock_buf, ".zig-cache/tmp/{s}/absent.sock", .{&tmp.sub_path});
    @memcpy(server.s2s_ipc_path_buf[0..sock_path.len], sock_path);
    server.s2s_ipc_path_len = sock_path.len;

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.tryS2sReconnect(&changes);

    // The attempt owes another one; the reconciler turns that into a timer.
    try std.testing.expect(!server.s2s_ipc.connected);
    try std.testing.expect(server.s2s_reconnect_pending);
    server.reconcileIpcWriteInterest(&changes);
    var timer_found = false;
    for (changes.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == S2S_RECONNECT_TIMER_IDENT) timer_found = true;
    }
    try std.testing.expect(timer_found);
    try std.testing.expect(!server.s2s_reconnect_pending);
}

// G6: the auth half of the reconnect-timer guarantee is gated on its own, so
// the S2S tests alone cannot cover a regression in auth staging or re-arm.
test "Server: G6 an auth reconnect owed by a full batch still gets its timer" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // A batch already at its ordinary limit, built the way the event loop
    // builds it so the tail budget is production's. The third slot is reserved.
    var change_buf: [IPC_RECONCILE_RESERVED + 2]posix.Kevent = undefined;
    var changes = initLoopChangeList(&change_buf);
    try changes.addTimer(SM_EXPIRY_TIMER_IDENT, 1_000, false, SM_EXPIRY_TIMER_UDATA);
    try changes.addTimer(OFFLINE_RETRY_TIMER_IDENT, session_lifecycle.OFFLINE_RETRY_DELAY_MS, false, OFFLINE_RETRY_TIMER_UDATA);
    try std.testing.expectError(error.ChangeListFull, changes.addRead(3, 1));

    server.armAuthReconnect();
    server.reconcileIpcWriteInterest(&changes);
    try std.testing.expectEqual(@as(usize, 3), changes.count());
    try std.testing.expect(!server.auth_reconnect_pending);

    var timer_found = false;
    for (changes.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER) continue;
        if (ev.ident != AUTH_RECONNECT_TIMER_IDENT) continue;
        try std.testing.expectEqual(@as(i64, AUTH_RECONNECT_MS), ev.data);
        try std.testing.expect(ev.flags & std.c.EV.ONESHOT != 0);
        timer_found = true;
    }
    try std.testing.expect(timer_found);
}

test "Server: G6 auth reconnect with no daemon re-arms and stays down" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    // Nothing listening: the retry must re-arm rather than give up, and must
    // not leave a half-open link that looks connected. No socket file exists.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Cwd-relative so the path fits sun_path however deep the checkout is.
    var sock_buf: [server.auth_ipc_path_buf.len]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&sock_buf, ".zig-cache/tmp/{s}/absent.sock", .{&tmp.sub_path});
    @memcpy(server.auth_ipc_path_buf[0..sock_path.len], sock_path);
    server.auth_ipc_path_len = sock_path.len;

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.tryAuthReconnect(&changes);

    // The failed connect owes another attempt; the reconciler makes it a timer.
    try std.testing.expect(!server.ipc.connected);
    try std.testing.expect(server.auth_reconnect_pending);
    server.reconcileIpcWriteInterest(&changes);
    var timer_found = false;
    for (changes.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.TIMER and ev.ident == AUTH_RECONNECT_TIMER_IDENT) timer_found = true;
    }
    try std.testing.expect(timer_found);
    try std.testing.expect(!server.auth_reconnect_pending);
}

test "Server: S10 auth IPC decode error drops the link" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    server.ipc.fd = fds[0];
    server.ipc.connected = true;

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // A well-formed frame whose tag does not decode.
    const garbage = [_]u8{ 1, 0, 0, 0, 0xFE };
    _ = try posix.write(fds[1], &garbage);
    server.handleIpcReadable(&changes);

    // The bad frame is never consumed; only dropping the link unwedges it.
    try std.testing.expect(!server.ipc.connected);
    try std.testing.expectEqual(@as(posix.fd_t, -1), server.ipc.fd);
}

test "Server: S10 s2s IPC decode error drops the link" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    server.s2s_ipc.fd = fds[0];
    server.s2s_ipc.connected = true;

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    // A well-formed frame whose tag does not decode.
    const garbage = [_]u8{ 1, 0, 0, 0, 0xFE };
    _ = try posix.write(fds[1], &garbage);
    server.handleS2sIpcReadable(&changes);

    try std.testing.expect(!server.s2s_ipc.connected);
    try std.testing.expectEqual(@as(posix.fd_t, -1), server.s2s_ipc.fd);
}

test "Server: S10 handshake write interest is one-shot" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    var client_ctx = try ssl.SslContext.initClient();
    defer client_ctx.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);

    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    // Small send buffer: the server's first handshake flight cannot go out
    // in one write, so the handshake parks in want_write.
    const sndbuf: c_int = 1024;
    try posix.setsockopt(fds[0], posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));

    var client_tls = try ssl.SslConn.initClient(client_ctx, fds[1], null);
    defer client_tls.deinit();
    _ = client_tls.doHandshake() catch .want_read;

    try session.conn.upgradeToTls(server.ssl_ctx.?);

    // Fill the server->client direction: the handshake flight cannot go
    // out, so the handshake parks in want_write. The filler only pollutes
    // the client's side, which this test never reads again.
    var fill_buf: [65536]u8 = undefined;
    @memset(&fill_buf, 'x');
    while (true) {
        _ = posix.write(fds[0], &fill_buf) catch break;
    }

    var change_buf: [8]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);

    c2s_session.continueTlsHandshake(&server, 1, session, &changes);
    try std.testing.expectEqual(connection_mod.TlsState.handshake_want_write, session.conn.tls_state.?);

    // The staged re-arm must be a bare EV_ENABLE on the accept-time
    // DISPATCH write knote: one delivery auto-disables it, so it cannot
    // fire on every kevent while the client's next flight is in flight
    // (S10). A fresh ADD|ENABLE would be a persistent filter.
    var found_enable = false;
    for (changes.slice()) |ev| {
        if (ev.filter == std.c.EVFILT.WRITE) {
            try std.testing.expectEqual(@as(u16, std.c.EV.ENABLE), ev.flags);
            found_enable = true;
        }
    }
    try std.testing.expect(found_enable);
}

test "S13: offline archive failure injection stays out of production" {
    const hook_name = "fail_next_offline" ++ "_archive_read";
    try std.testing.expect(std.mem.indexOf(u8, @embedFile("worker.zig"), hook_name) == null);
    try std.testing.expect(std.mem.indexOf(u8, @embedFile("../c2s/lifecycle.zig"), hook_name) == null);
}

// Force analysis of sibling files whose tests otherwise never run.
test {
    _ = iq_handler;
    _ = router;
    _ = muc_handler;
    _ = presence_handler;
    _ = session_lifecycle;
    _ = @import("../iq/carbons.zig");
}

test "Server: inline archiveStore failure increments archive_store_failed (S31)" {
    const allocator = std.testing.allocator;

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.makePath("archive");
    const path = try tmp.dir.realpathAlloc(allocator, "archive");
    defer allocator.free(path);

    var be = try ArchiveBackendType.open(path, .{});
    defer be.close();

    // An allocator that always fails makes ArchiveStore.store() return
    // OutOfMemory while building the key: the inline path must count it.
    var empty_buf: [0]u8 = .{};
    var fba = std.heap.FixedBufferAllocator.init(&empty_buf);
    var store = archive_store_mod.ArchiveStore(ArchiveBackendType).init(&be, fba.allocator());
    server.archive = &store;

    server.archiveStore("a@localhost", "b@localhost", "s1", 1, "<m/>");
    server.archiveStore("a@localhost", "b@localhost", "s2", 2, "<m/>");
    try std.testing.expectEqual(@as(u64, 2), server.archive_store_failed);
}

test "Server: H8 an inline offline archive failure on the c2s path is counted" {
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

    // A zero-capacity allocator makes every archive store fail with
    // OutOfMemory while building its key.
    var empty_buf: [0]u8 = .{};
    var fba = std.heap.FixedBufferAllocator.init(&empty_buf);
    var arch_store = archive_store_mod.ArchiveStore(ArchiveBackendType).init(&arch_db, fba.allocator());

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.offline = &offline_store;
    server.archive = &arch_store;

    const alice_fds = try makeSocketPair();
    defer posix.close(alice_fds[1]);
    var alice: Session = undefined;
    alice.init(alice_fds[0], 9, "localhost", false, allocator);
    defer alice.deinit();
    alice.stream.setBoundJid(xmpp.Jid.parse("alice@localhost/mobile") catch null);
    alice.stanza_kind = .message;
    alice.stanza_to = "bob@localhost";
    alice.stanza_type = "normal";
    alice.stanza_id = "n1";
    const body = "<body>not archivable</body>";
    @memcpy(alice.stanza_buf[0..body.len], body);
    alice.stanza_buf_len = body.len;

    var change_buf: [64]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    router.dispatchStanza(&server, &alice, &changes);

    // The failed inline store is counted once, and the message still reaches
    // the offline store with its payload.
    try std.testing.expectEqual(@as(u64, 1), server.archive_store_failed);
    try std.testing.expectEqual(@as(usize, 1), try offline_store.countMessages("bob@localhost"));
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    const held = try offline_store.getHeldStanza(ptrs[0]);
    defer if (held) |xml_bytes| allocator.free(xml_bytes);
    try std.testing.expect(held != null);
    try std.testing.expect(std.mem.indexOf(u8, held.?, "<body>not archivable</body>") != null);
}

test "Server: H8 an inline offline archive failure on the S2S path is counted" {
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

    var empty_buf: [0]u8 = .{};
    var fba = std.heap.FixedBufferAllocator.init(&empty_buf);
    var arch_store = archive_store_mod.ArchiveStore(ArchiveBackendType).init(&arch_db, fba.allocator());

    var sm = try SessionMap.init(allocator, 2, 0);
    defer sm.deinit();
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 64);
    defer server.deinit();
    server.worker_id = 0;
    try server.configureSessionMap(&sm);
    server.offline = &offline_store;
    server.archive = &arch_store;

    const inbound = "<message from='carol@example.com/res' to='bob@localhost' id='r9' type='chat'><body>hello</body></message>";
    var change_buf: [32]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.dispatchS2sResponse(.{ .s2s_inbound = .{
        .from_jid = "carol@example.com/res",
        .to_jid = "bob@localhost",
        .stanza_xml = inbound,
    } }, &changes);

    // Counted once, and the stanza is still held: the archive write is not a
    // precondition for the offline copy.
    try std.testing.expectEqual(@as(u64, 1), server.archive_store_failed);
    try std.testing.expectEqual(@as(usize, 1), try offline_store.countMessages("bob@localhost"));
    const ptrs = try offline_store.getPointers("bob@localhost");
    defer offline_store.freePointers(ptrs);
    const held = try offline_store.getHeldStanza(ptrs[0]);
    defer if (held) |xml_bytes| allocator.free(xml_bytes);
    try std.testing.expect(held != null);
    try std.testing.expectEqualStrings(inbound, held.?);
}

test "every store namespace constant is registered and every registry entry is owned" {
    // Owner constants bind through backend.registered, so one-sided
    // renames are compile errors; this pins the reverse side (a registry
    // entry no owner uses) across the whole set.
    const user_store = @import("user_store");
    const lock_store = @import("lock_store");
    const invite_store = @import("invite_store");
    const last_activity_store = @import("last_activity_store");
    const oidc_identity_store = @import("oidc_identity_store");
    const owners = [_][]const u8{
        user_store.NAMESPACE,
        generic_roster.NAMESPACE,
        vcard_store_mod.NAMESPACE,
        pep_store_mod.NAMESPACE,
        lock_store.NAMESPACE,
        last_activity_store.NAMESPACE,
        invite_store.NAMESPACE,
        block_store_mod.NAMESPACE,
        offline_store_mod.NS_OFFLINE,
        offline_store_mod.NS_OFFLINE_HOLD,
        offline_store_mod.NS_OFFLINE_V2,
        offline_store_mod.NS_OFFLINE_HOLD_V2,
        offline_store_mod.NS_OFFLINE_SEQ,
        offline_store_mod.NS_OFFLINE_HOLD_TOKEN,
        room_store_mod.NS_ROOMS,
        room_store_mod.NS_AFFILIATIONS,
        archive_store_mod.NS_MESSAGES,
        archive_store_mod.NS_BY_CONTACT,
        presence_handler.PENDING_SUB_NS,
        oidc_identity_store.NAMESPACE,
    };
    const registry = backend_mod.canonical_namespaces;
    try std.testing.expectEqual(registry.len, owners.len);
    for (owners) |owned| {
        var seen = false;
        for (registry) |entry| {
            if (std.mem.eql(u8, owned, entry)) seen = true;
        }
        try std.testing.expect(seen);
    }
    for (registry) |entry| {
        var seen = false;
        for (owners) |owned| {
            if (std.mem.eql(u8, owned, entry)) seen = true;
        }
        try std.testing.expect(seen);
    }
}

// A worker that restarts within the same wall second starts its stanza id
// counter from zero again, so without per-process entropy both incarnations
// mint the token the other already stored and the store answers a new message
// as already held.
test "hold token: a second incarnation in the same second mints a new token" {
    const allocator = std.testing.allocator;

    var first: Server = undefined;
    try first.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 8);
    defer first.deinit();
    var second: Server = undefined;
    try second.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 8);
    defer second.deinit();

    try std.testing.expectEqual(@as(u32, 0), first.stanza_id_counter);
    try std.testing.expectEqual(@as(u32, 0), second.stanza_id_counter);

    const a = first.mintHoldToken();
    const b = second.mintHoldToken();
    try std.testing.expect(a != b);
    try std.testing.expect(a != 0);
    try std.testing.expect(b != 0);
}

// ADR-4: a kevent or timer delivered for a slot that was freed and handed
// to a new session carries the old generation. The token must not resolve
// to the reused slot's session and the drop must be counted.
test "ADR-4: a stale token for a reused slot is dropped and counted" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;
    server.free_count -= 1;

    const stale = server.sessionToken(1);
    try std.testing.expectEqual(session, server.sessionForEventToken(stale).?);
    try std.testing.expectEqual(@as(u64, 0), server.stale_token_skips);

    // Free the slot, then reuse it: the LIFO hands slot 1 to a new
    // session, but events queued under the old generation stay dropped.
    session.deinit();
    allocator.destroy(session);
    server.sessions[1] = null;
    server.releaseSessionSlot(1);
    const fds2 = try makeSocketPair();
    defer posix.close(fds2[1]);
    const replacement = try allocator.create(Session);
    replacement.init(fds2[0], 1, "localhost", false, allocator);
    defer allocator.destroy(replacement);
    defer replacement.deinit();
    server.sessions[1] = replacement;
    server.free_count -= 1;

    try std.testing.expectEqual(@as(?*Session, null), server.sessionForEventToken(stale));
    try std.testing.expectEqual(@as(u64, 1), server.stale_token_skips);

    // The slot's current token still resolves, and a non-session kind is
    // dropped without matching by index alone.
    try std.testing.expectEqual(replacement, server.sessionForEventToken(server.sessionToken(1)).?);
    try std.testing.expectEqual(@as(?*Session, null), server.sessionForEventToken(.{
        .index = 1,
        .gen = server.slot_gen[1],
        .kind = token_kinds.ipc_auth,
    }));
    try std.testing.expectEqual(@as(u64, 2), server.stale_token_skips);

    // The replacement's teardown is owned by the defers above, not the
    // server table sweep.
    server.sessions[1] = null;
}

// A slot released at the u24 generation ceiling is retired rather than
// reissued under a generation an ancient token could hold. Retiring loses
// capacity permanently, so the M1 block counts it for the SIGUSR1 dump.
test "ADR-4: a slot at the u24 generation ceiling retires and is counted" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.initWithMaxSessions("localhost", "127.0.0.1", 0, allocator, 16);
    defer server.deinit();

    metrics.bind(0);
    defer metrics.current = null;
    const c = metrics.get().?;
    const base = c.slots_retired.load(.monotonic);

    // Claim slot 1 (tail of the reverse-filled free list) and drive it to
    // the last generation that still reissues.
    server.free_count -= 1;
    const free_at_claim = server.free_count;
    server.slot_gen[1] = std.math.maxInt(u24) - 1;
    server.releaseSessionSlot(1);
    try std.testing.expectEqual(std.math.maxInt(u24), server.slot_gen[1]);
    try std.testing.expectEqual(free_at_claim + 1, server.free_count);
    try std.testing.expectEqual(base, c.slots_retired.load(.monotonic));

    // Reissued under the max generation, the next release retires the slot:
    // no free_ids push, no generation wrap, and the counter moves.
    server.free_count -= 1;
    server.releaseSessionSlot(1);
    try std.testing.expectEqual(std.math.maxInt(u24), server.slot_gen[1]);
    try std.testing.expectEqual(free_at_claim, server.free_count);
    try std.testing.expectEqual(base + 1, c.slots_retired.load(.monotonic));
}

test "Server: scram_stale evicts the cached params and fails soft" {
    const allocator = std.testing.allocator;
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    metrics.bind(12);
    defer metrics.current = null;
    const c = metrics.get().?;
    const stale_before = c.scram_stale.load(.monotonic);

    server.growScramParamCache();
    var salt: [32]u8 = undefined;
    @memset(&salt, 0xAB);
    server.scramParamsStore("user", &salt, 4096);
    try std.testing.expect(server.scramParamsLookup("user") != null);

    const fds = try c2s_session.makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;
    session.auth_state = .awaiting_result;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    server.dispatchAuthResponse(.{ .scram_stale = .{
        .conn_id = session.ipcConnId(),
        .username = "user",
    } }, &changes);

    // The cache entry is gone so the next attempt re-fetches; this attempt
    // fails soft so the client retries instead of locking out.
    try std.testing.expect(server.scramParamsLookup("user") == null);
    try std.testing.expect(session.auth_state == .none);
    try std.testing.expectEqual(@as(u64, 1), c.scram_stale.load(.monotonic) - stale_before);

    _ = try session.conn.flushSend();
    var buf: [2048]u8 = undefined;
    const n = posix.read(fds[1], &buf) catch 0;
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "temporary-auth-failure") != null);
}

// C11: the expiry wheel's arm is a single one-shot timer at the earliest
// deadline: never a periodic sweep, never per-session timers.
test "Server: C11 SM expiry stages exactly one one-shot timer at the wheel deadline" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();

    const session = try std.testing.allocator.create(Session);
    session.init(-1, 0, "localhost", false, std.testing.allocator);
    defer {
        session.deinit();
        std.testing.allocator.destroy(session);
    }

    const now = sm_state.monotonicSeconds();
    server.sm_expiry.insert(session, now + sm_state.DEFAULT_RESUME_TIMEOUT);
    server.sm_expiry_pending = true;

    var change_buf: [IPC_RECONCILE_RESERVED + 4]posix.Kevent = undefined;
    var changes = initLoopChangeList(&change_buf);
    server.armSmExpiry(&changes);

    var timer_count: usize = 0;
    for (changes.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER or ev.ident != SM_EXPIRY_TIMER_IDENT) continue;
        timer_count += 1;
        try std.testing.expect(ev.flags & std.c.EV.ONESHOT != 0);
        try std.testing.expect(ev.data > 299_000 and ev.data <= 300_000);
    }
    try std.testing.expectEqual(@as(usize, 1), timer_count);
    try std.testing.expect(server.sm_expiry_armed);
    try std.testing.expect(!server.sm_expiry_pending);
    try std.testing.expectEqual(now + sm_state.DEFAULT_RESUME_TIMEOUT, server.sm_expiry_armed_deadline);

    // Settled state: a second pass stages nothing.
    changes.reset();
    server.armSmExpiry(&changes);
    try std.testing.expectEqual(@as(usize, 0), changes.count());

    // Emptying the wheel disarms the live knote (EV_DELETE), never re-arms.
    _ = server.sm_expiry.unlink(session);
    server.sm_expiry_pending = true;
    changes.reset();
    server.armSmExpiry(&changes);
    var delete_found = false;
    for (changes.slice()) |ev| {
        if (ev.filter != std.c.EVFILT.TIMER or ev.ident != SM_EXPIRY_TIMER_IDENT) continue;
        try std.testing.expect(ev.flags & std.c.EV.DELETE != 0);
        delete_found = true;
    }
    try std.testing.expect(delete_found);
    try std.testing.expect(!server.sm_expiry_armed);
    try std.testing.expect(!server.sm_expiry_pending);
}

fn destroyPoolTestCompletion(comp: *handshake_pool_mod.Completion) void {
    comp.tls.conn.deinit();
    if (comp.fd >= 0) posix.close(comp.fd);
    comp.fd = -1;
}

const PoolEndpointState = struct { len: usize, reserved: usize };

fn poolEndpointState(pool: *handshake_pool_mod.Pool, worker_id: u16) PoolEndpointState {
    const ep = &pool.endpoints[worker_id];
    ep.mutex.lock();
    defer ep.mutex.unlock();
    return .{ .len = ep.len, .reserved = ep.reserved };
}

fn waitPoolEndpointLen(pool: *handshake_pool_mod.Pool, worker_id: u16, want: usize) !void {
    const deadline = std.time.milliTimestamp() + 5_000;
    while (std.time.milliTimestamp() < deadline) {
        if (poolEndpointState(pool, worker_id).len == want) return;
        std.Thread.yield() catch {};
    }
    return error.TestUnexpectedResult;
}

fn waitPoolCompletion(pool: *handshake_pool_mod.Pool, worker_id: u16) !handshake_pool_mod.Completion {
    const deadline = std.time.milliTimestamp() + 5_000;
    while (std.time.milliTimestamp() < deadline) {
        if (pool.popCompletion(worker_id)) |comp| return comp;
        std.Thread.yield() catch {};
    }
    return error.TestUnexpectedResult;
}

fn waitLaneOccupancy(pool: *handshake_pool_mod.Pool, lane_index: usize, active: usize, queued: usize) !void {
    const deadline = std.time.milliTimestamp() + 5_000;
    while (std.time.milliTimestamp() < deadline) {
        const lane = &pool.lanes[lane_index];
        lane.mutex.lock();
        const got_active = lane.active_count.load(.acquire);
        const got_queued = lane.qlen;
        lane.mutex.unlock();
        if (got_active == active and got_queued == queued) return;
        std.Thread.yield() catch {};
    }
    return error.TestUnexpectedResult;
}

/// Submit a server-side Unix-socketpair half to the pool. On success the
/// pool owns fds[0] and the SSL object; the returned peer fd remains owned
/// by the caller, or is -1 when close_peer already closed it.
fn submitPoolServerHandshake(
    pool: *handshake_pool_mod.Pool,
    server_ctx: ssl.SslContext,
    token_index: usize,
    close_peer: bool,
) !posix.fd_t {
    const fds = try makeSocketPair();
    errdefer posix.close(fds[0]);
    var peer_open = true;
    errdefer if (peer_open) posix.close(fds[1]);

    var conn = try ssl.SslConn.init(server_ctx, fds[0]);
    errdefer conn.deinit();
    if (close_peer) {
        posix.close(fds[1]);
        peer_open = false;
    }
    try pool.submit(.{
        .worker_id = 0,
        .token_udata = Token.init(token_index, 1, token_kinds.session).toUdata(),
        .fd = fds[0],
        .tls = .{ .conn = conn },
    });
    return if (peer_open) fds[1] else -1;
}

fn failSecondLaneSpawn(lane_index: usize) bool {
    return lane_index == 1;
}

test "F7 handshake pool completion credit backpressures an undrained worker" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2_000,
    });
    defer pool.deinit();
    try pool.start();

    const peer1 = try submitPoolServerHandshake(&pool, server_ctx, 1, false);
    try waitLaneOccupancy(&pool, 0, 1, 0);
    const peer2 = try submitPoolServerHandshake(&pool, server_ctx, 2, false);
    posix.close(peer1);
    posix.close(peer2);
    try waitPoolEndpointLen(&pool, 0, 2);
    try std.testing.expectEqual(PoolEndpointState{ .len = 2, .reserved = 2 }, poolEndpointState(&pool, 0));

    // Both lane slots are free again, but both endpoint credits are still
    // held by undrained completions. Admission must therefore stay closed.
    try std.testing.expectError(error.PoolBusy, submitPoolServerHandshake(&pool, server_ctx, 3, true));

    for (0..2) |_| {
        var comp = try waitPoolCompletion(&pool, 0);
        try std.testing.expect(comp.status != .success);
        destroyPoolTestCompletion(&comp);
    }
    try std.testing.expectEqual(PoolEndpointState{ .len = 0, .reserved = 0 }, poolEndpointState(&pool, 0));

    // Consumption releases credit, so a later job is admitted and also gets
    // a terminal failure completion instead of being dropped at a full ring.
    _ = try submitPoolServerHandshake(&pool, server_ctx, 3, true);
    var comp = try waitPoolCompletion(&pool, 0);
    try std.testing.expect(comp.status != .success);
    try std.testing.expectEqual(Token.init(3, 1, token_kinds.session).toUdata(), comp.token_udata);
    destroyPoolTestCompletion(&comp);
    try std.testing.expectEqual(@as(u64, 0), pool.counters.completion_ring_full.load(.monotonic));
}

test "F7 handshake pool lane wait failure returns terminal failure completions" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2_000,
    });
    defer pool.deinit();
    try pool.start();

    const peer1 = try submitPoolServerHandshake(&pool, server_ctx, 1, false);
    defer posix.close(peer1);
    try waitLaneOccupancy(&pool, 0, 1, 0);
    const peer2 = try submitPoolServerHandshake(&pool, server_ctx, 2, false);
    defer posix.close(peer2);
    try waitLaneOccupancy(&pool, 0, 1, 1);

    pool.lanes[0].test_wait_error.store(true, .release);
    pool.lanes[0].loop.waker().notify() catch {};

    var saw1 = false;
    var saw2 = false;
    for (0..2) |_| {
        var comp = try waitPoolCompletion(&pool, 0);
        try std.testing.expect(comp.status == .local_failed);
        const token = Token.fromUdata(comp.token_udata);
        if (token.index == 1) saw1 = true;
        if (token.index == 2) saw2 = true;
        destroyPoolTestCompletion(&comp);
    }
    try std.testing.expect(saw1 and saw2);
    try std.testing.expect(pool.lanes[0].failed.load(.acquire));
    try std.testing.expect(pool.counters.failed.load(.monotonic) >= 2);
    try std.testing.expectEqual(PoolEndpointState{ .len = 0, .reserved = 0 }, poolEndpointState(&pool, 0));

    // The dead lane is removed from admission instead of accepting jobs it
    // can never drain.
    try std.testing.expectError(error.PoolStopped, submitPoolServerHandshake(&pool, server_ctx, 3, true));
}

test "F7 handshake pool queue time spends the admission deadline" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 50,
    });
    defer pool.deinit();
    try pool.start();

    const peer1 = try submitPoolServerHandshake(&pool, server_ctx, 1, false);
    defer posix.close(peer1);
    try waitLaneOccupancy(&pool, 0, 1, 0);
    const peer2 = try submitPoolServerHandshake(&pool, server_ctx, 2, true);
    _ = peer2;
    try waitLaneOccupancy(&pool, 0, 1, 1);
    pool.lanes[0].mutex.lock();
    pool.lanes[0].queue[pool.lanes[0].qhead].job.deadline_ms = 1;
    pool.lanes[0].mutex.unlock();

    // The active silent peer consumes its own deadline. When it finishes,
    // promotion sees the queued job's admission deadline already expired and
    // reports a timeout without ever running OpenSSL for that queued job.
    var saw1 = false;
    var saw2 = false;
    for (0..2) |_| {
        var comp = try waitPoolCompletion(&pool, 0);
        try std.testing.expect(comp.status == .timed_out);
        const token = Token.fromUdata(comp.token_udata);
        if (token.index == 1) saw1 = true;
        if (token.index == 2) saw2 = true;
        destroyPoolTestCompletion(&comp);
    }
    try std.testing.expect(saw1 and saw2);
    try std.testing.expect(pool.counters.timed_out.load(.monotonic) >= 2);
}

test "F7 handshake pool partial lane allocation rolls back the current lane" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 4 });
    var pool: handshake_pool_mod.Pool = undefined;
    try std.testing.expectError(error.OutOfMemory, pool.init(failing.allocator(), .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    }));
}

test "F7 handshake pool loop init failure is synchronous and clean" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(failing.allocator(), .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, pool.start());
    try std.testing.expectEqual(@as(usize, 0), pool.loops_initialized);
    pool.deinit();
}

test "F7 handshake pool partial spawn joins lanes before loop teardown" {
    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 2,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    handshake_pool_mod.test_hooks.spawn_hook = failSecondLaneSpawn;
    defer handshake_pool_mod.test_hooks.spawn_hook = null;
    try std.testing.expectError(error.SystemResources, pool.start());
    try std.testing.expectEqual(@as(usize, 0), pool.loops_initialized);
    for (pool.lanes) |lane| try std.testing.expect(lane.thread == null);
    pool.deinit();
}

test "Server: SCRAM cap follows the worker quota unless explicitly configured" {
    const cases = [_]struct { quota: usize, configured: usize, cap: usize }{
        .{ .quota = 600, .configured = 0, .cap = 600 },
        .{ .quota = 70_000, .configured = 0, .cap = 65_536 },
        .{ .quota = 600, .configured = 100, .cap = 100 },
        .{ .quota = 600, .configured = 256, .cap = 256 },
        .{ .quota = 600, .configured = 900, .cap = 900 },
        .{ .quota = 600, .configured = 70_000, .cap = 65_536 },
    };
    for (cases) |case| {
        var server: Server = undefined;
        try server.initWithMaxSessions(
            "localhost",
            "127.0.0.1",
            0,
            std.testing.allocator,
            case.quota,
        );
        defer server.deinit();
        server.scram_exchange_slots = case.configured;
        server.ensureScramPool();
        try std.testing.expectEqual(case.cap, server.scram_pool.hardCap());
        try std.testing.expectEqual(@min(case.cap, 256), server.scram_pool.freeCount());
    }
}

test "Server: SCRAM growth allocation failure counts a refusal and permits retry" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    server.ensureScramPool();
    for (0..256) |_| try std.testing.expect(server.scram_pool.acquire() != null);

    var counters: metrics.Counters = .{};
    metrics.current = &counters;
    defer metrics.current = null;
    var session: Session = undefined;
    session.init(-1, 1, "localhost", false, allocator);
    defer session.deinit();

    failing.fail_index = failing.alloc_index;
    try std.testing.expect(server.scramExchangeAcquire(&session) == null);
    try std.testing.expectEqual(scram_exchange.TOKEN_NONE, session.scram_ex);
    try std.testing.expectEqual(@as(u64, 1), counters.scram_exchange_full.load(.monotonic));

    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expect(server.scramExchangeAcquire(&session) != null);
    server.scramExchangeRelease(&session);
    try std.testing.expectEqual(@as(u64, 1), counters.scram_exchange_full.load(.monotonic));
}

test "Server: shared shutdown latch exits before the first event-loop wait" {
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, std.testing.allocator);
    defer server.deinit();
    var shutdown = std.atomic.Value(bool).init(true);
    server.shared_shutdown = &shutdown;
    try server.run();
}

test "F7 handshake pool completes a server handshake off the caller thread" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);

    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();
    var client_ctx = try ssl.SslContext.initClient();
    defer client_ctx.deinit();
    client_ctx.disableKtls();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 2,
        .queue_per_thread = 1,
        .timeout_ms = 2_000,
    });
    defer pool.deinit();
    try pool.start();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const server_conn = try ssl.SslConn.init(server_ctx, fds[0]);
    const token = Token.init(1, 1, token_kinds.session);
    try pool.submit(.{
        .worker_id = 0,
        .token_udata = token.toUdata(),
        .fd = fds[0],
        .tls = .{ .conn = server_conn },
    });

    var client = try ssl.SslConn.initClient(client_ctx, fds[1], null);
    defer client.deinit();
    var completion: ?handshake_pool_mod.Completion = null;
    var client_done = false;
    for (0..20_000) |_| {
        if (!client_done) {
            switch (try client.doHandshake()) {
                .complete => client_done = true,
                .want_read, .want_write => {},
            }
        }
        if (pool.popCompletion(0)) |comp| {
            completion = comp;
            break;
        }
        std.Thread.yield() catch {};
    }
    try std.testing.expect(client_done);
    var comp = completion orelse return error.TestUnexpectedResult;
    try std.testing.expect(comp.status == .success);
    try std.testing.expectEqual(fds[0], comp.fd);
    try std.testing.expectEqual(token.toUdata(), comp.token_udata);
    try std.testing.expect(comp.tls.conn.cipherName().len > 0);
    try std.testing.expect(pool.counters.completed.load(.monotonic) >= 1);
    destroyPoolTestCompletion(&comp);
}

test "F7 handshake pool admission is bounded" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2_000,
    });
    defer pool.deinit();
    try pool.start();

    const fds1 = try makeSocketPair();
    defer posix.close(fds1[1]);
    const conn1 = try ssl.SslConn.init(server_ctx, fds1[0]);
    try pool.submit(.{
        .worker_id = 0,
        .token_udata = Token.init(1, 1, token_kinds.session).toUdata(),
        .fd = fds1[0],
        .tls = .{ .conn = conn1 },
    });
    var activation_spins: usize = 0;
    while (pool.lanes[0].active_count.load(.acquire) == 0 and activation_spins < 100_000) : (activation_spins += 1) {
        std.Thread.yield() catch {};
    }
    try std.testing.expectEqual(@as(usize, 1), pool.lanes[0].active_count.load(.acquire));
    const fds2 = try makeSocketPair();
    defer posix.close(fds2[1]);
    const conn2 = try ssl.SslConn.init(server_ctx, fds2[0]);
    try pool.submit(.{
        .worker_id = 0,
        .token_udata = Token.init(2, 1, token_kinds.session).toUdata(),
        .fd = fds2[0],
        .tls = .{ .conn = conn2 },
    });

    const fds3 = try makeSocketPair();
    defer posix.close(fds3[0]);
    defer posix.close(fds3[1]);
    var conn3 = try ssl.SslConn.init(server_ctx, fds3[0]);
    try std.testing.expectError(error.PoolBusy, pool.submit(.{
        .worker_id = 0,
        .token_udata = Token.init(3, 1, token_kinds.session).toUdata(),
        .fd = fds3[0],
        .tls = .{ .conn = conn3 },
    }));
    conn3.deinit();
    try std.testing.expect(pool.counters.refused.load(.monotonic) >= 1);
}

const PoolWakeProbe = struct {
    comptime {
        std.debug.assert(@import("builtin").is_test);
    }

    const Mode = enum { drain, drain_then_fail, fail, overlap_then_fail, fail_lane };

    const Overlap = struct {
        pool: *handshake_pool_mod.Pool,
        server_ctx: ssl.SslContext,
        done: std.Thread.ResetEvent = .{},
        result: anyerror!posix.fd_t = undefined,
        thread: ?std.Thread = null,

        fn submit(self: *Overlap) void {
            self.result = submitPoolServerHandshake(self.pool, self.server_ctx, 3, true);
            self.done.set();
        }

        fn join(self: *Overlap) void {
            if (self.thread) |thread| thread.join();
        }
    };

    var current: ?*@This() = null;
    pool: *handshake_pool_mod.Pool,
    mode: Mode,
    overlap: ?*Overlap = null,
    calls: std.atomic.Value(usize) = .init(0),
    unlocked: bool = false,
    hook_error: ?anyerror = null,

    fn install(self: *@This()) void {
        current = self;
        handshake_pool_mod.test_hooks.notify_hook = notify;
    }

    fn uninstall() void {
        handshake_pool_mod.test_hooks.notify_hook = null;
        current = null;
    }

    fn notify(lane_mutex: *std.Thread.Mutex) bool {
        const self = current.?;
        if (self.calls.fetchAdd(1, .monotonic) != 0) return false;
        if (self.mode == .fail) {
            self.unlocked = lane_mutex.tryLock();
            if (!self.unlocked) return true;
            lane_mutex.unlock();
        }

        return self.onFirstNotify() catch |err| {
            self.hook_error = err;
            return true;
        };
    }

    fn onFirstNotify(self: *@This()) !bool {
        switch (self.mode) {
            .drain, .drain_then_fail => {
                // An earlier wake can drain the job before this notification returns.
                try self.pool.lanes[0].loop.waker().notify();
                try waitPoolEndpointLen(self.pool, 0, 1);
                return self.mode == .drain_then_fail;
            },
            .fail => return true,
            .overlap_then_fail => {
                // Publish another job to this lane while the first wake is outstanding.
                const overlap = self.overlap.?;
                overlap.thread = try std.Thread.spawn(.{}, Overlap.submit, .{overlap});
                try overlap.done.timedWait(5 * std.time.ns_per_s);
                _ = try overlap.result;
                return true;
            },
            .fail_lane => {
                self.pool.lanes[0].failed.store(true, .release);
                return false;
            },
        }
    }
};

test "F7 handshake pool notifies an idle lane at most once per accepted submit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    defer pool.deinit();
    try pool.start();

    var probe: PoolWakeProbe = .{ .pool = &pool, .mode = .drain };
    probe.install();
    defer PoolWakeProbe.uninstall();

    for (1..33) |index| {
        probe.calls.store(0, .monotonic);
        _ = try submitPoolServerHandshake(&pool, server_ctx, index, true);
        try std.testing.expect(probe.hook_error == null);
        try std.testing.expectEqual(@as(usize, 1), probe.calls.load(.monotonic));
        var comp = try waitPoolCompletion(&pool, 0);
        defer destroyPoolTestCompletion(&comp);
        try std.testing.expectEqual(index, Token.fromUdata(comp.token_udata).index);
    }
    try std.testing.expectEqual(@as(u64, 32), pool.counters.submitted.load(.monotonic));
}

test "F7 handshake pool wake runs outside lane mutex and rolls back on notify failure" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
        .timeout_ms = 2_000,
    });
    defer pool.deinit();
    try pool.start();

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    var conn = try ssl.SslConn.init(server_ctx, fds[0]);
    defer {
        conn.deinit();
        posix.close(fds[0]);
    }

    var probe: PoolWakeProbe = .{ .pool = &pool, .mode = .fail };
    probe.install();
    defer PoolWakeProbe.uninstall();

    try std.testing.expectError(error.PoolStopped, pool.submit(.{
        .worker_id = 0,
        .token_udata = Token.init(1, 1, token_kinds.session).toUdata(),
        .fd = fds[0],
        .tls = .{ .conn = conn },
    }));

    try std.testing.expect(probe.unlocked);
    try std.testing.expectEqual(@as(usize, 1), probe.calls.load(.monotonic));
    try std.testing.expect(std.c.fcntl(fds[0], std.c.F.GETFD) >= 0);
    try std.testing.expectEqual(
        PoolEndpointState{ .len = 0, .reserved = 0 },
        poolEndpointState(&pool, 0),
    );
    try std.testing.expectEqual(@as(usize, 0), pool.lanes[0].active_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), pool.lanes[0].qlen);
    try std.testing.expect(pool.popCompletion(0) == null);
    try std.testing.expectEqual(@as(u64, 1), pool.counters.refused.load(.monotonic));
}

test "F7 handshake pool keeps lane ownership when the wake fails after dequeue" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    defer pool.deinit();
    try pool.start();

    var probe: PoolWakeProbe = .{ .pool = &pool, .mode = .drain_then_fail };
    probe.install();
    defer PoolWakeProbe.uninstall();
    _ = try submitPoolServerHandshake(&pool, server_ctx, 1, true);
    try std.testing.expect(probe.hook_error == null);
    try std.testing.expectEqual(@as(usize, 1), probe.calls.load(.monotonic));
    try std.testing.expectEqual(
        PoolEndpointState{ .len = 1, .reserved = 1 },
        poolEndpointState(&pool, 0),
    );
    var comp = try waitPoolCompletion(&pool, 0);
    defer destroyPoolTestCompletion(&comp);
    try std.testing.expectEqual(@as(u32, 1), Token.fromUdata(comp.token_udata).index);
    try std.testing.expectEqual(
        PoolEndpointState{ .len = 0, .reserved = 0 },
        poolEndpointState(&pool, 0),
    );
    try std.testing.expectEqual(@as(u64, 0), pool.counters.refused.load(.monotonic));
}

test "F7 handshake pool failed wake removes only its job from a wrapped queue" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 1,
        .queue_per_thread = 2,
    });
    defer pool.deinit();
    try pool.start();

    const peer = try submitPoolServerHandshake(&pool, server_ctx, 1, false);
    var peer_open = true;
    defer if (peer_open) posix.close(peer);
    try waitLaneOccupancy(&pool, 0, 1, 0);
    var overlap: PoolWakeProbe.Overlap = .{ .pool = &pool, .server_ctx = server_ctx };
    var probe: PoolWakeProbe = .{ .pool = &pool, .mode = .overlap_then_fail, .overlap = &overlap };
    probe.install();
    defer PoolWakeProbe.uninstall();
    defer overlap.join();
    try std.testing.expectError(
        error.PoolStopped,
        submitPoolServerHandshake(&pool, server_ctx, 2, true),
    );
    try std.testing.expect(probe.hook_error == null);
    try std.testing.expectEqual(@as(usize, 2), probe.calls.load(.monotonic));
    try waitLaneOccupancy(&pool, 0, 1, 1);
    try std.testing.expectEqual(
        PoolEndpointState{ .len = 0, .reserved = 2 },
        poolEndpointState(&pool, 0),
    );

    posix.close(peer);
    peer_open = false;
    for ([_]u32{ 1, 3 }) |index| {
        var comp = try waitPoolCompletion(&pool, 0);
        defer destroyPoolTestCompletion(&comp);
        try std.testing.expectEqual(index, Token.fromUdata(comp.token_udata).index);
    }
    try std.testing.expectEqual(
        PoolEndpointState{ .len = 0, .reserved = 0 },
        poolEndpointState(&pool, 0),
    );
}

test "F7 handshake pool tries the next lane when the first fails during submit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(std.testing.allocator, tmp.dir);
    defer std.testing.allocator.free(pem_path);
    var server_ctx = try ssl.SslContext.initServer(pem_path, pem_path);
    defer server_ctx.deinit();

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(std.testing.allocator, .{
        .workers = 1,
        .threads = 2,
        .active_per_thread = 1,
        .queue_per_thread = 1,
    });
    defer pool.deinit();
    try pool.start();

    var probe: PoolWakeProbe = .{ .pool = &pool, .mode = .fail_lane };
    probe.install();
    defer PoolWakeProbe.uninstall();
    _ = try submitPoolServerHandshake(&pool, server_ctx, 1, true);
    try std.testing.expectEqual(@as(usize, 2), probe.calls.load(.monotonic));
    try waitLaneOccupancy(&pool, 0, 0, 0);
    var comp = try waitPoolCompletion(&pool, 0);
    defer destroyPoolTestCompletion(&comp);
    try std.testing.expectEqual(@as(u32, 1), Token.fromUdata(comp.token_udata).index);
    try std.testing.expectEqual(@as(u64, 1), pool.counters.submitted.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), pool.counters.refused.load(.monotonic));
    try std.testing.expectEqual(
        PoolEndpointState{ .len = 0, .reserved = 0 },
        poolEndpointState(&pool, 0),
    );
}

test "Server: pooled STARTTLS handoff removes fd and TLS ownership from the worker" {
    const allocator = std.testing.allocator;
    defer connection_mod.dirtyForWorker(0).* = .{};
    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pem_path = try connection_mod.makeTestPem(allocator, tmp.dir);
    defer allocator.free(pem_path);
    server.ssl_ctx = try ssl.SslContext.initServer(pem_path, pem_path);

    var pool: handshake_pool_mod.Pool = undefined;
    try pool.init(allocator, .{
        .workers = 1,
        .threads = 1,
        .active_per_thread = 2,
        .queue_per_thread = 1,
        .timeout_ms = 2_000,
    });
    defer pool.deinit();
    try pool.start();
    try server.configureHandshakePool(&pool);

    const fds = try makeSocketPair();
    defer posix.close(fds[1]);
    const session = try allocator.create(Session);
    session.init(fds[0], 1, "localhost", false, allocator);
    server.sessions[1] = session;

    var change_buf: [16]posix.Kevent = undefined;
    var changes = ChangeList.init(&change_buf);
    try std.testing.expect(c2s_session.startTlsUpgrade(&server, session, &changes));

    try std.testing.expect(session.conn.tls_pool_inflight);
    try std.testing.expect(session.conn.tls == null);
    try std.testing.expectEqual(@as(posix.fd_t, -1), session.conn.fd);
    try std.testing.expect(session.conn.isTlsHandshaking());
    var read_delete = false;
    var write_delete = false;
    for (changes.slice()) |ev| {
        if (ev.ident != @as(usize, @intCast(fds[0])) or (ev.flags & std.c.EV.DELETE) == 0) continue;
        if (ev.filter == std.c.EVFILT.READ) read_delete = true;
        if (ev.filter == std.c.EVFILT.WRITE) write_delete = true;
    }
    try std.testing.expect(read_delete);
    try std.testing.expect(write_delete);
}

test "account deletion empties the roster and leaves the stores that need the off-loop executor" {
    // Pins the current cascade scope (review 1064): the roster is removed
    // inline, while the offline queue, PEP nodes and block list stay until
    // a bounded off-loop executor owns the purge. When that executor
    // lands, invert the three equality checks below and rename the test.
    // Method: seed every operational store for alice and one row for bob,
    // run the cascade for alice, read all of it back.
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const op_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(op_path);
    var op_db = try OpBackendType.open(op_path, .{});
    defer op_db.close();

    var roster = GenericRosterStore.init(&op_db);
    var offline_store = GenericOfflineStore(OpBackendType).init(&op_db, allocator);
    var pep = GenericPepStore.init(&op_db);
    var blocks = GenericBlockStore.init(&op_db);

    var server: Server = undefined;
    try server.init("localhost", "127.0.0.1", 0, allocator);
    defer server.deinit();
    server.roster = &roster;
    server.offline = &offline_store;
    server.pep_store = &pep;
    server.block_store = &blocks;

    try roster.setItemWithGroups("alice@localhost", "bob@localhost", "Bob", .both, false, "\x00\x07Friends", 1);
    try roster.setItem("bob@localhost", "alice@localhost", "Alice", .both, false);
    try std.testing.expect(try offline_store.storeHeldPointer("alice@localhost", "bob@localhost/x", "m-1", 1000, "<message/>"));
    try std.testing.expect(try offline_store.storeHeldPointer("bob@localhost", "alice@localhost/x", "m-2", 1000, "<message/>"));
    try pep.publish("alice@localhost", "urn:xmpp:bookmarks:1", "room@conference.localhost", "<conference/>");
    try blocks.block("alice@localhost", "spam@example.org");

    server.cascadeAccountDelete("alice");

    try std.testing.expectEqual(@as(usize, 0), try roster.countForOwner("alice@localhost"));
    try std.testing.expectEqual(@as(usize, 1), try offline_store.countMessages("alice@localhost"));
    const pep_items = try pep.getItems(allocator, "alice@localhost", "urn:xmpp:bookmarks:1");
    defer GenericPepStore.freeItems(allocator, pep_items);
    try std.testing.expectEqual(@as(usize, 1), pep_items.len);
    const blocked = try blocks.getBlockList(allocator, "alice@localhost");
    defer GenericBlockStore.freeBlockList(allocator, blocked);
    try std.testing.expectEqual(@as(usize, 1), blocked.len);

    // Another account's rows are untouched.
    try std.testing.expectEqual(@as(usize, 1), try roster.countForOwner("bob@localhost"));
    try std.testing.expectEqual(@as(usize, 1), try offline_store.countMessages("bob@localhost"));
}
