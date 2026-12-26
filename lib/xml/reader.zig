const std = @import("std");
pub const scanner = @import("scanner.zig");
pub const writer = @import("writer.zig");

pub const Scanner = scanner.Scanner;
pub const Token = scanner.Token;
pub const TokenType = scanner.TokenType;
pub const StanzaWriter = writer.StanzaWriter;

/// XMPP namespace URIs
pub const ns = struct {
    pub const streams = "http://etherx.jabber.org/streams";
    pub const client = "jabber:client";
    pub const server = "jabber:server";
    pub const tls = "urn:ietf:params:xml:ns:xmpp-tls";
    pub const sasl = "urn:ietf:params:xml:ns:xmpp-sasl";
    pub const bind = "urn:ietf:params:xml:ns:xmpp-bind";
    pub const session = "urn:ietf:params:xml:ns:xmpp-session";
    pub const stanzas = "urn:ietf:params:xml:ns:xmpp-stanzas";
    pub const roster = "jabber:iq:roster";
    pub const disco_info = "http://jabber.org/protocol/disco#info";
    pub const disco_items = "http://jabber.org/protocol/disco#items";
    pub const muc = "http://jabber.org/protocol/muc";
    pub const muc_user = "http://jabber.org/protocol/muc#user";
    pub const muc_admin = "http://jabber.org/protocol/muc#admin";
    pub const muc_owner = "http://jabber.org/protocol/muc#owner";
    pub const ping = "urn:xmpp:ping";
    pub const carbons = "urn:xmpp:carbons:2";
    pub const mam = "urn:xmpp:mam:2";
    pub const sm = "urn:xmpp:sm:3";
    pub const vcard_temp = "vcard-temp";
    pub const version = "jabber:iq:version";
    pub const delay = "urn:xmpp:delay";
    pub const dialback = "jabber:server:dialback";
    pub const db = "urn:xmpp:features:dialback";
    pub const register = "jabber:iq:register";
    pub const register_feature = "http://jabber.org/features/iq-register";
    pub const blocking = "urn:xmpp:blocking";
    pub const pubsub = "http://jabber.org/protocol/pubsub";
    pub const pubsub_owner = "http://jabber.org/protocol/pubsub#owner";
    pub const pubsub_event = "http://jabber.org/protocol/pubsub#event";
    pub const last = "jabber:iq:last";
    pub const csi = "urn:xmpp:csi:0";
};

/// An XML element with its attributes and namespace context.
pub const Element = struct {
    name: []const u8,
    prefix: []const u8,
    local_name: []const u8,
    namespace_uri: []const u8,
    attributes: []const Attribute,
    self_closing: bool,
};

/// An attribute on an element.
pub const Attribute = struct {
    name: []const u8,
    value: []const u8,
    prefix: []const u8,
    local_name: []const u8,
};

/// Events emitted by the XMPP stream reader.
pub const Event = union(enum) {
    /// Stream opened (the `<stream:stream>` tag with its attributes)
    stream_open: Element,
    /// Stream closed (`</stream:stream>`)
    stream_close,
    /// An element has started (stanza or child element)
    element_start: Element,
    /// An element has ended
    element_end: []const u8,
    /// Text content within an element
    text: []const u8,
    /// XML declaration received
    xml_declaration,
};

/// Streaming XMPP XML reader.
///
/// Wraps the low-level scanner to produce higher-level events suitable
/// for XMPP stream processing. Tracks namespace context and element depth.
///
/// Event payload lifetime: `element_start`, `element_end` and `text` payloads
/// are borrowed from the stanza arena and stay valid until the next root or
/// top-level `element_open` resets it. Consumers must copy anything retained
/// across items; that includes the `stream_open` element, whose name and
/// attributes come from the same arena. Only the namespace context (the
/// tracked root element name and the prefix bindings) lives in `ns_arena`
/// and survives stanza resets until `reset()`.
/// Maximum number of namespace prefix bindings (XMPP uses very few)
pub const max_ns_bindings = 16;

/// Maximum element nesting the namespace tracking supports. Servers
/// enforce their own (smaller) stanza depth limit; the mark and default-ns
/// stacks are sized from this and fail with error.TooDeep as a backstop,
/// so push and pop can never desync (S12).
pub const max_ns_depth = 64;

/// Retained capacity limits for the two arenas after a reset, so one
/// oversized stanza (or stream header) cannot pin a large buffer for the
/// life of the connection (S26). Sized well above the server's stanza cap.
const max_arena_retain = 64 * 1024;
const max_ns_arena_retain = 4 * 1024;
const max_attributes_per_element = 64;

/// Reader memory per item is several times its source bytes: element names and
/// text runs are held by the scanner and again by the reader, and short
/// elements amplify worst. Measured on this reader: 4.0x for a 4 KiB text body
/// (3.3x at 16 KiB), 3.4x for 100-byte names, 3.9x for 400-byte names. A byte
/// cap alone therefore understates the footprint, which is how a 1 MiB item
/// cap held 4.14 MB per connection (H6).
pub const item_memory_allowance = 4;

/// Slack above the scaled byte cap for the fixed buffers and allocator
/// rounding, so an item that is legal by bytes is never rejected in memory.
const item_memory_slack = 64 * 1024;

/// Memory budget that goes with a byte cap. Callers set bytes and get the
/// matching memory bound, so neither can be loosened without the other.
pub fn memoryBudgetFor(max_item_bytes: usize) usize {
    return item_memory_allowance * max_item_bytes + item_memory_slack;
}

/// Errors that report a limit on the input rather than XML that cannot be
/// parsed: an over-long token, an item past its cap, too many attributes, or a
/// nesting/namespace-binding ceiling. A peer that hits one has sent too much,
/// not something unreadable, so the stream error is policy-violation.
pub fn isResourceLimit(err: anyerror) bool {
    return switch (err) {
        error.TokenTooLong,
        error.ItemTooLong,
        error.TooManyAttributes,
        error.TooDeep,
        error.TooManyNsBindings,
        => true,
        else => false,
    };
}

/// Largest item a peer may send before it has authenticated. Negotiation
/// elements (stream header, SASL blobs, dialback keys) are far smaller.
pub const max_item_bytes_pre_auth = 16 * 1024;

/// Largest item an authenticated peer (c2s client or federated server) may
/// send. The c2s path accumulates a stanza into a 16 KiB buffer before it is
/// relayed or stored, and the serialization banks are 20 KiB, so a larger item
/// could never be delivered: accepting it would only spend memory on a stanza
/// that is dropped later. Inbound s2s forwards raw bytes and needs no
/// accumulator. Sized just above the accumulator so a stanza that
/// fits today keeps fitting, while the item's memory stays bounded at
/// `memoryBudgetFor(20 KiB)` (H6).
pub const max_item_bytes_authenticated = 20 * 1024;

/// Default item byte cap inherited from the scanner, re-exported so callers
/// can compare their own cap against it without reaching into the scanner.
pub const default_max_item_bytes = scanner.default_max_item_bytes;

/// Per-item memory budget used until a caller sets one.
pub const default_max_item_memory = memoryBudgetFor(scanner.default_max_item_bytes);

const NsBinding = struct {
    prefix: []const u8,
    uri: []const u8,
};

/// A namespace prefix binding active in the reader's current scope.
pub const NamespaceBinding = struct {
    prefix: []const u8,
    uri: []const u8,
};

pub const StanzaHeader = struct {
    tag: []const u8,
    id: ?[]const u8 = null,
    to: ?[]const u8 = null,
    stanza_type: []const u8 = "",

    pub fn fromElement(elem: Element) ?StanzaHeader {
        const tag = elem.local_name;
        if (!(std.mem.eql(u8, tag, "message") or std.mem.eql(u8, tag, "presence") or
            std.mem.eql(u8, tag, "iq"))) return null;
        var header: StanzaHeader = .{ .tag = tag };
        for (elem.attributes) |attr| {
            if (attr.prefix.len != 0) continue;
            if (std.mem.eql(u8, attr.name, "id")) header.id = attr.value;
            if (std.mem.eql(u8, attr.name, "to")) header.to = attr.value;
            if (std.mem.eql(u8, attr.name, "type")) header.stanza_type = attr.value;
        }
        return header;
    }

    pub fn canReply(self: StanzaHeader) bool {
        return !std.mem.eql(u8, self.stanza_type, "error") and
            (!std.mem.eql(u8, self.tag, "iq") or !std.mem.eql(u8, self.stanza_type, "result"));
    }

    pub fn writeRefusal(
        self: StanzaHeader,
        w: *std.Io.Writer,
        from: []const u8,
        to: []const u8,
    ) !void {
        try w.print("<{s} type='error' from='", .{self.tag});
        try escapeWrite(w, from);
        try w.writeAll("' to='");
        try escapeWrite(w, to);
        if (self.id) |id| {
            try w.writeAll("' id='");
            try escapeWrite(w, id);
        }
        try w.writeAll("'><error type='modify'><policy-violation xmlns='" ++ ns.stanzas ++
            "'/><text xmlns='" ++ ns.stanzas ++
            "' xml:lang='en'>stanza exceeds the server size limit</text></error>");
        try w.print("</{s}>", .{self.tag});
    }
};

pub const DiscardResult = enum { done, need_more, limit };
pub const discard_timeout_ms = 30_000;

const DiscardNames = struct {
    bytes: [max_item_bytes_authenticated]u8 = undefined,
    marks: [max_ns_depth]usize = @splat(0),
    len: usize = 0,
    started_at: std.time.Instant,
    timeout_ms: u32,
};

pub const DiscardOptions = struct {
    max_depth: u32,
    timeout_ms: u32 = discard_timeout_ms,
};

pub const Reader = struct {
    scan: Scanner,
    /// Current element depth (0 = outside stream, 1 = inside stream, 2+ = inside stanza)
    depth: u32 = 0,
    /// Accumulated attributes for the current element being opened
    attrs: std.ArrayList(Attribute) = .empty,
    attribute_count: u32 = 0,
    /// Namespace prefix-to-URI bindings for the current scope
    ns_bindings: [max_ns_bindings]NsBinding = undefined,
    ns_binding_count: u32 = 0,
    /// Element-scoped marks: element_open pushes the current binding count;
    /// the matching close restores it. A redeclared prefix on a nested
    /// stanza then shadows the outer one only for that element's lifetime
    /// (T232); `resolveNamespace` always prefers the newest binding.
    ns_marks: [max_ns_depth]u32 = undefined,
    ns_mark_depth: u32 = 0,
    /// A self-closing element's namespace scope outlives its event: the pop
    /// waits for the next next() call, so the consumer can resolve prefixes
    /// the element declared on itself while handling it.
    pending_scope_pop: bool = false,
    /// Default namespace URI
    default_ns: []const u8 = "",
    /// Namespace stack — saves default_ns on element_open, restores on element_close.
    /// Sized to max_ns_depth so any depth a consumer allows stays synced (S12).
    ns_stack: [max_ns_depth][]const u8 = undefined,
    ns_stack_depth: u32 = 0,
    /// Open-element name stack: element_open_end pushes, element_close pops
    /// and must match. A close with no match is stray or mismatched and a
    /// not-well-formed error (S11).
    elem_names: [max_ns_depth][]const u8 = undefined,
    elem_depth: u32 = 0,
    /// Whether we're inside the stream element
    stream_opened: bool = false,
    /// Arena for element/attribute data; reset at every top-level stanza
    /// open so a long-lived stream does not accumulate tokens (S11).
    arena: std.heap.ArenaAllocator,
    /// Arena for stream-level (depth 0) namespace declarations; these must
    /// survive the per-stanza reset for the life of the stream.
    ns_arena: std.heap.ArenaAllocator,
    /// Allocator for dynamic collections
    allocator: std.mem.Allocator,
    /// Live bytes held for the item being parsed. Set on item start to the
    /// capacity the arenas retained from the previous item, so reuse is not
    /// charged to this one; the cap applies to the growth above it (H6).
    item_memory_base: usize = 0,
    max_item_memory: usize = default_max_item_memory,
    /// Name of the element currently being assembled
    current_element_name: []const u8 = "",
    current_element_prefix: []const u8 = "",
    current_element_local: []const u8 = "",
    discard_names: ?*DiscardNames = null,

    pub fn init(allocator: std.mem.Allocator) Reader {
        return .{
            .scan = Scanner.init(allocator),
            .arena = std.heap.ArenaAllocator.init(allocator),
            .ns_arena = std.heap.ArenaAllocator.init(allocator),
            .allocator = allocator,
        };
    }

    /// Set the byte ceiling for one stream header or top-level stanza, and the
    /// matching memory ceiling. The reader holds each name and text run twice
    /// (scanner token, then reader arena), so a byte cap alone understates
    /// memory by up to 4x; both are set here so they cannot diverge (H6).
    pub fn setMaxItemBytes(self: *Reader, max_bytes: usize) void {
        self.scan.setMaxItemBytes(max_bytes);
        self.setMaxItemMemory(memoryBudgetFor(max_bytes));
    }

    pub fn setMaxItemMemory(self: *Reader, max_bytes: usize) void {
        self.max_item_memory = max_bytes;
    }

    /// Enable byte-for-byte capture of complete top-level stream children.
    pub fn setRawItemCapture(self: *Reader, enabled: bool) void {
        self.scan.setRawItemCapture(enabled);
    }

    /// Exact bytes of the most recently completed top-level stream child.
    /// The slice is borrowed scanner storage and is valid only until the next
    /// top-level item starts or the reader resets.
    pub fn lastRawItem(self: *const Reader) ?[]const u8 {
        return self.scan.lastRawItem();
    }

    /// Copy the active prefix bindings, newest binding first, with shadowed
    /// duplicates omitted. The slices borrow reader namespace storage and are
    /// valid only for the current scope.
    pub fn activeNamespaceBindings(self: *const Reader, out: *[max_ns_bindings]NamespaceBinding) usize {
        var count: usize = 0;
        var i = self.ns_binding_count;
        while (i > 0) {
            i -= 1;
            const binding = self.ns_bindings[i];
            var seen = false;
            for (out[0..count]) |existing| {
                if (std.mem.eql(u8, existing.prefix, binding.prefix)) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                out[count] = .{ .prefix = binding.prefix, .uri = binding.uri };
                count += 1;
            }
        }
        return count;
    }

    /// Bytes currently held for the open item: reader arena, stream-level
    /// namespace arena, the scanner's token arena, and its token buffers.
    /// An arena that shrank below the item's baseline contributes nothing
    /// rather than wrapping.
    pub fn itemMemory(self: *const Reader) usize {
        return self.memoryBytes() -| self.item_memory_base;
    }

    fn memoryBytes(self: *const Reader) usize {
        return self.arena.queryCapacity() +
            self.ns_arena.queryCapacity() +
            self.attrs.capacity * @sizeOf(Attribute) +
            self.scan.memoryBytes();
    }

    pub fn deinit(self: *Reader) void {
        self.freeDiscardNames();
        self.scan.deinit();
        self.attrs.deinit(self.allocator);
        self.arena.deinit();
        self.ns_arena.deinit();
    }

    pub fn beginDiscard(self: *Reader, options: DiscardOptions) !void {
        if (self.depth > options.max_depth) return error.TooDeep;
        std.debug.assert(self.depth >= 2);
        const started_at = try std.time.Instant.now();
        try self.scan.beginDiscard();
        self.discard_names = try self.allocator.create(DiscardNames);
        self.discard_names.?.marks = @splat(0);
        self.discard_names.?.len = 0;
        self.discard_names.?.started_at = started_at;
        self.discard_names.?.timeout_ms = options.timeout_ms;
        if (self.pending_scope_pop) {
            self.pending_scope_pop = false;
            self.popScope();
        }
    }

    pub fn discard(self: *Reader, input: []const u8, pos: *usize, max_depth: u32) !DiscardResult {
        if (self.discardRemainingMs().? == 0) return .limit;
        while (self.depth > 1) {
            const token = (self.scan.discardToken(input, pos) catch |err| switch (err) {
                error.DiscardLimit => return .limit,
                else => return err,
            }) orelse return .need_more;
            try self.discardToken(token, max_depth);
        }
        self.scan.finishDiscard();
        self.freeDiscardNames();
        self.item_memory_base = self.memoryBytes();
        return .done;
    }

    /// Null when inactive, zero when expired, otherwise the rounded-up time to re-arm.
    pub fn discardRemainingMs(self: *const Reader) ?u32 {
        const names = self.discard_names orelse return null;
        const now = std.time.Instant.now() catch return 0;
        const timeout_ns = @as(u64, names.timeout_ms) * std.time.ns_per_ms;
        const remaining_ns = timeout_ns -| now.since(names.started_at);
        return @intCast((remaining_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms);
    }

    fn discardToken(self: *Reader, token: Token, max_depth: u32) !void {
        const names = self.discard_names.?;
        switch (token.type) {
            .element_open => {
                if (self.depth >= @min(max_depth, max_ns_depth)) return error.TooDeep;
                if (token.name.len > names.bytes.len - names.len) return error.TokenTooLong;
                names.marks[self.depth] = names.len;
                const dest = names.bytes[names.len..][0..token.name.len];
                @memcpy(dest, token.name);
                names.len += dest.len;
                self.current_element_name = dest;
                self.attribute_count = 0;
                self.ns_marks[self.ns_mark_depth] = self.ns_binding_count;
                self.ns_mark_depth += 1;
            },
            .attribute => try self.accountAttribute(),
            .namespace_decl => {
                try self.accountAttribute();
                if (token.prefix.len == 0) return;
                if (self.ns_binding_count == max_ns_bindings) return error.TooManyNsBindings;
                self.ns_binding_count += 1;
            },
            .element_open_end => {
                self.elem_names[self.depth] = self.current_element_name;
                self.depth += 1;
            },
            .element_self_close => self.discardScope(names),
            .element_close => {
                self.depth -= 1;
                if (!std.mem.eql(u8, self.elem_names[self.depth], token.name))
                    return error.MismatchedCloseTag;
                self.discardScope(names);
            },
            .xml_declaration => return error.ForbiddenXmlConstruct,
            else => {},
        }
    }

    fn discardScope(self: *Reader, names: *DiscardNames) void {
        names.len = names.marks[self.depth];
        self.ns_mark_depth -= 1;
        self.ns_binding_count = self.ns_marks[self.ns_mark_depth];
        if (self.depth != 1) return;
        self.elem_depth = 1;
        self.ns_stack_depth = 1;
        self.default_ns = self.ns_stack[1];
    }

    fn freeDiscardNames(self: *Reader) void {
        if (self.discard_names) |names| self.allocator.destroy(names);
        self.discard_names = null;
    }

    /// Feed input data and get the next XMPP stream event.
    /// Returns null if more data is needed.
    pub fn next(self: *Reader, input: []const u8, pos: *usize) !?Event {
        // Retire the previous self-closing element's scope before any new
        // token is scanned: its bindings never leak into a sibling.
        if (self.pending_scope_pop) {
            self.pending_scope_pop = false;
            self.popScope();
        }
        while (true) {
            const token = try self.scan.nextToken(input, pos, false) orelse return null;
            // Charge the item for what the previous token added and stop
            // before the next one: names and text are held by the scanner and
            // again by the reader, up to 4x the source bytes (H6).
            if (self.itemMemory() > self.max_item_memory) {
                try self.scan.pending.insert(self.allocator, 0, token);
                return error.ItemTooLong;
            }
            self.scan.advance(token);

            switch (token.type) {
                .xml_declaration => {
                    return Event.xml_declaration;
                },
                .element_open => {
                    if (self.depth <= 1) {
                        // Every root or top-level stanza starts a new item.
                        // Reset by depth even for a rejected root; the stream
                        // root name and namespace context remain in ns_arena.
                        // Bound retained capacity independently of stanza size.
                        _ = self.arena.reset(.{ .retain_with_limit = max_arena_retain });
                        // Charge the new item only for what it adds: retained
                        // arena capacity is reuse, not this item's footprint.
                        self.item_memory_base = self.memoryBytes();
                    }
                    self.current_element_name = try self.arenaDupe(token.name);
                    self.current_element_prefix = try self.arenaDupe(token.prefix);
                    self.current_element_local = try self.arenaDupe(token.local_name);
                    self.attrs.clearRetainingCapacity();
                    self.attribute_count = 0;
                    // Scope mark: the matching close restores this many bindings.
                    // Both stacks advance in lockstep; full is a hard error,
                    // never a silent skip (S12).
                    if (self.ns_mark_depth >= self.ns_marks.len or
                        self.ns_stack_depth >= self.ns_stack.len) return error.TooDeep;
                    self.ns_marks[self.ns_mark_depth] = self.ns_binding_count;
                    self.ns_mark_depth += 1;
                    // Push current default namespace before this element's xmlns decls modify it
                    self.ns_stack[self.ns_stack_depth] = self.default_ns;
                    self.ns_stack_depth += 1;
                },
                .namespace_decl => {
                    try self.accountAttribute();
                    const uri = try self.nsDupe(token.value);
                    if (token.prefix.len == 0) {
                        // Default namespace
                        self.default_ns = uri;
                    } else {
                        const prefix = try self.nsDupe(token.prefix);
                        if (self.ns_binding_count >= max_ns_bindings) return error.TooManyNsBindings;
                        self.ns_bindings[self.ns_binding_count] = .{
                            .prefix = prefix,
                            .uri = uri,
                        };
                        self.ns_binding_count += 1;
                    }
                },
                .attribute => {
                    try self.accountAttribute();
                    try self.attrs.append(self.allocator, .{
                        .name = try self.arenaDupe(token.name),
                        .value = try self.arenaDupe(token.value),
                        .prefix = try self.arenaDupe(token.prefix),
                        .local_name = try self.arenaDupe(token.local_name),
                    });
                },
                .element_open_end => {
                    const elem = self.buildElement(false);
                    const is_stream_elem = std.mem.eql(u8, elem.namespace_uri, "http://etherx.jabber.org/streams") and
                        std.mem.eql(u8, self.current_element_local, "stream");
                    // A root must be an open stream element: a non-stream
                    // root, or a stream root whose prefix is unbound, is not
                    // an XMPP stream and is a stream error (E1).
                    if (self.depth == 0 and !is_stream_elem) return error.InvalidStreamRoot;
                    self.depth += 1;
                    if (self.elem_depth >= self.elem_names.len) return error.TooDeep;
                    // The root name is matched again at its close, which comes
                    // after every per-stanza reset. The stanza arena reuses that
                    // slot for the next stanza's first token, so the root goes to
                    // ns_arena, which lives until reset() (S11).
                    self.elem_names[self.elem_depth] = if (self.elem_depth == 0)
                        try self.ns_arena.allocator().dupe(u8, self.current_element_name)
                    else
                        self.current_element_name;
                    self.elem_depth += 1;
                    // For non-self-closing elements, namespace is restored on element_close

                    // The stream root is matched by namespace + local name, not
                    // by the literal "stream" prefix, so a differently-prefixed
                    // stream element is still recognized and any nested one is
                    // rejected (S27).
                    if (is_stream_elem) {
                        if (self.depth != 1) {
                            // Nested inside an open stream: protocol
                            // violation (S27).
                            return error.NestedStreamElement;
                        }
                        self.stream_opened = true;
                        return Event{ .stream_open = elem };
                    }

                    return Event{ .element_start = elem };
                },
                .element_self_close => {
                    // A self-closing root is never a valid stream open (E1).
                    if (self.depth == 0) return error.InvalidStreamRoot;
                    self.depth += 1;
                    const elem = self.buildElement(true);

                    // Only a streams-namespace <stream:stream> is a stream
                    // open; any other stream-prefixed child (a legal empty
                    // <stream:features/>) is an ordinary element (S27).
                    if (std.mem.eql(u8, elem.namespace_uri, "http://etherx.jabber.org/streams") and
                        std.mem.eql(u8, self.current_element_local, "stream"))
                    {
                        // Nested inside an open stream: protocol violation (S27).
                        return error.NestedStreamElement;
                    }

                    self.depth -= 1;
                    // The element's namespace scope stays live until the
                    // next next() call: the consumer resolves the prefixes
                    // the element declared on itself while handling this
                    // event. The deferred pop restores the parent scope
                    // before any later token is scanned.
                    self.pending_scope_pop = true;
                    return Event{ .element_start = elem };
                },
                .element_close => return try self.closeElement(token.name),
                .text => {
                    if (token.name.len > 0) {
                        if (self.depth >= 2) {
                            return Event{ .text = try self.arenaDupe(token.name) };
                        }
                        // The scanner drops depth-1 whitespace. Any text token
                        // emitted here contains non-whitespace, which RFC 6120
                        // 4.6.1 forbids at stream level.
                        return error.StreamLevelText;
                    }
                },
                .eof => return null,
            }
        }
    }

    fn closeElement(self: *Reader, name: []const u8) !Event {
        if (self.elem_depth == 0 or !std.mem.eql(u8, self.elem_names[self.elem_depth - 1], name))
            return error.MismatchedCloseTag;
        self.elem_depth -= 1;
        self.depth -= 1;
        self.popScope();
        if (self.elem_depth == 0 and self.stream_opened) {
            self.stream_opened = false;
            return .stream_close;
        }
        return .{ .element_end = try self.arenaDupe(name) };
    }

    /// Get the current stanza depth (0 = stream level, 1 = stanza level, 2+ = inside stanza)
    pub fn stanzaDepth(self: *const Reader) u32 {
        if (self.depth == 0) return 0;
        return self.depth - 1;
    }

    /// Resolve a namespace prefix to its URI. Newest binding wins: a
    /// redeclared prefix on a nested element correctly shadows the outer
    /// one until its scope closes (T232).
    pub fn resolveNamespace(self: *const Reader, prefix: []const u8) []const u8 {
        if (prefix.len == 0) return self.default_ns;
        var i = self.ns_binding_count;
        while (i > 0) {
            i -= 1;
            if (std.mem.eql(u8, self.ns_bindings[i].prefix, prefix)) {
                return self.ns_bindings[i].uri;
            }
        }
        return "";
    }

    /// Restore the enclosing element's namespace scope: the bindings and
    /// default namespace declared on the closed element end with it.
    fn popScope(self: *Reader) void {
        if (self.ns_mark_depth > 0) {
            self.ns_mark_depth -= 1;
            self.ns_binding_count = self.ns_marks[self.ns_mark_depth];
        }
        if (self.ns_stack_depth > 0) {
            self.ns_stack_depth -= 1;
            self.default_ns = self.ns_stack[self.ns_stack_depth];
        }
    }

    fn buildElement(self: *Reader, self_closing: bool) Element {
        const namespace_uri = self.resolveNamespace(self.current_element_prefix);
        return Element{
            .name = self.current_element_name,
            .prefix = self.current_element_prefix,
            .local_name = self.current_element_local,
            .namespace_uri = namespace_uri,
            .attributes = self.attrs.items,
            .self_closing = self_closing,
        };
    }

    fn arenaDupe(self: *Reader, s: []const u8) ![]const u8 {
        return try self.arena.allocator().dupe(u8, s);
    }

    /// Dupe namespace strings: declarations on the stream element (depth 0)
    /// go to the long-lived ns_arena so they survive the per-stanza reset;
    /// stanza-level declarations die with the stanza.
    fn nsDupe(self: *Reader, s: []const u8) ![]const u8 {
        const a = if (self.depth == 0) self.ns_arena.allocator() else self.arena.allocator();
        return try a.dupe(u8, s);
    }

    fn accountAttribute(self: *Reader) !void {
        if (self.attribute_count >= max_attributes_per_element) return error.TooManyAttributes;
        self.attribute_count += 1;
    }

    /// Reset the reader for a new stream (e.g., after STARTTLS or SASL reset).
    /// Clears both the Reader state and the underlying Scanner so a fresh
    /// XML stream can be parsed from scratch.
    pub fn reset(self: *Reader) void {
        self.freeDiscardNames();
        self.depth = 0;
        self.elem_depth = 0;
        self.stream_opened = false;
        self.default_ns = "";
        self.ns_stack_depth = 0;
        self.ns_binding_count = 0;
        self.ns_mark_depth = 0;
        self.pending_scope_pop = false;
        self.current_element_name = "";
        self.current_element_prefix = "";
        self.current_element_local = "";
        self.attrs.clearRetainingCapacity();
        self.attribute_count = 0;
        _ = self.arena.reset(.{ .retain_with_limit = max_arena_retain });
        _ = self.ns_arena.reset(.{ .retain_with_limit = max_ns_arena_retain });
        self.item_memory_base = self.memoryBytes();
        self.scan.reset();
    }
};

// --- Tests ---

/// Write `value` XML-escaped, suitable for attribute values (quoted with
/// either quote style) and character data: & < > ' " are entity-encoded.
/// The scanner decodes entities on read, so parsed content must be
/// re-encoded when re-emitted; writing decoded values raw enables stanza
/// injection via quote breakout (S1).
pub fn escapeWrite(out: anytype, value: []const u8) !void {
    for (value) |c| {
        switch (c) {
            '&' => try out.writeAll("&amp;"),
            '<' => try out.writeAll("&lt;"),
            '>' => try out.writeAll("&gt;"),
            '\'' => try out.writeAll("&apos;"),
            '"' => try out.writeAll("&quot;"),
            else => try out.writeByte(c),
        }
    }
}

/// Decode the five predefined entities and numeric character references,
/// writing the decoded bytes. The inverse of escapeWrite, for content that
/// was captured from escaped XML text (for example an accumulated stanza
/// buffer) and must be stored decoded. Malformed or unknown references and
/// code points outside the XML Char production are rejected.
pub fn decodeWrite(out: anytype, value: []const u8) !void {
    var i: usize = 0;
    while (i < value.len) {
        const c = value[i];
        if (c != '&') {
            try out.writeByte(c);
            i += 1;
            continue;
        }
        const semi = std.mem.indexOfScalarPos(u8, value, i, ';') orelse return error.InvalidEntityReference;
        const name = value[i + 1 .. semi];
        if (std.mem.eql(u8, name, "amp")) {
            try out.writeByte('&');
        } else if (std.mem.eql(u8, name, "lt")) {
            try out.writeByte('<');
        } else if (std.mem.eql(u8, name, "gt")) {
            try out.writeByte('>');
        } else if (std.mem.eql(u8, name, "apos")) {
            try out.writeByte('\'');
        } else if (std.mem.eql(u8, name, "quot")) {
            try out.writeByte('"');
        } else if (name.len > 1 and name[0] == '#') {
            const cp: u21 = if (name.len > 2 and (name[1] == 'x' or name[1] == 'X'))
                std.fmt.parseInt(u21, name[2..], 16) catch return error.InvalidEntityReference
            else
                std.fmt.parseInt(u21, name[1..], 10) catch return error.InvalidEntityReference;
            if (!scanner.isXmlChar(cp)) return error.InvalidEntityReference;
            var buf: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(cp, &buf) catch return error.InvalidEntityReference;
            try out.writeAll(buf[0..n]);
        } else {
            return error.InvalidEntityReference;
        }
        i = semi + 1;
    }
}

test "reader: stream restart mid-buffer after reset" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    // SUCCESS + post-auth stream open in ONE input buffer — what lands on the
    // wire when a server batches them. The XMPP flow is: stream open, success
    // parsed, reset() called (stream restart), scan continues from the cursor.
    const input =
        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' id='s1' version='1.0'>" ++
        "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>" ++
        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='localhost' id='s2' version='1.0'>" ++
        "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>";
    var pos: usize = 0;

    const e0 = (try reader.next(input, &pos)).?; // <stream:stream>
    try std.testing.expect(e0 == .stream_open);
    const e1 = (try reader.next(input, &pos)).?; // <success/>
    try std.testing.expect(e1 == .element_start);
    // reset() models the XMPP stream-restart the Session performs right after
    // consuming the success: depth, scope and stream_opened all start over.
    reader.reset();
    const pos_after_success = pos;

    const e2 = (try reader.next(input, &pos)) orelse return error.LostAfterReset;
    try std.testing.expect(e2 == .stream_open);
    try std.testing.expect(pos > pos_after_success);

    const e3 = (try reader.next(input, &pos)) orelse return error.LostFeatures;
    try std.testing.expect(e3 == .element_start); // <stream:features>
}

test "reader: namespace prefix bindings are element-scoped (T232)" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    // The same prefix redeclared on a later stanza must resolve to the NEW
    // URI — and a redeclaration nested inside an element must not leak past
    // that element's close.
    const input =
        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>" ++
        "<message xmlns:x='urn:first'><x:a/></message>" ++
        "<message xmlns:x='urn:second'><x:a/></message>" ++
        "<message><outer xmlns:y='urn:inner'><y:b/></outer><c/></message>";
    var pos: usize = 0;

    var uris: std.ArrayList([]const u8) = .empty;
    defer {
        for (uris.items) |u| allocator.free(u);
        uris.deinit(allocator);
    }
    while (true) {
        const ev = (try reader.next(input, &pos)) orelse break;
        switch (ev) {
            .element_start => |el| {
                if (std.mem.eql(u8, el.prefix, "x") or std.mem.eql(u8, el.prefix, "y")) {
                    // The uri borrows the stanza arena, which dies at the next
                    // stanza's open, so copy it.
                    try uris.append(allocator, try allocator.dupe(u8, el.namespace_uri));
                }
            },
            else => {},
        }
    }
    try std.testing.expectEqual(@as(usize, 3), uris.items.len);
    try std.testing.expectEqualStrings("urn:first", uris.items[0]);
    try std.testing.expectEqualStrings("urn:second", uris.items[1]);
    try std.testing.expectEqualStrings("urn:inner", uris.items[2]);
}

test "reader: a self-closing element's binding is retired before the next sibling is scanned" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    // <p:a/> redeclares p on itself. Its scope pop is deferred to the next
    // next() call: the element's own event still resolves its own binding,
    // and the sibling's tokens are scanned after the pop, so the sibling
    // resolves p to the outer URI again.
    const input =
        "<stream:stream xmlns='jabber:client' " ++
        "xmlns:stream='http://etherx.jabber.org/streams'>" ++
        "<r xmlns:p='urn:outer'><p:a xmlns:p='urn:inner'/><p:b/></r>";
    var pos: usize = 0;

    const stream = (try reader.next(input, &pos)).?;
    try std.testing.expect(stream == .stream_open);
    _ = (try reader.next(input, &pos)).?; // <r>
    const a = (try reader.next(input, &pos)).?; // <p:a/> self-closing
    try std.testing.expect(a == .element_start);
    try std.testing.expectEqualStrings("urn:inner", a.element_start.namespace_uri);
    try std.testing.expectEqualStrings("urn:inner", reader.resolveNamespace("p"));

    const b = (try reader.next(input, &pos)).?; // <p:b/> self-closing
    try std.testing.expect(b == .element_start);
    try std.testing.expectEqualStrings("urn:outer", b.element_start.namespace_uri);
    try std.testing.expectEqualStrings("urn:outer", reader.resolveNamespace("p"));
}

test "namespace resolution on master stream: redeclared prefix resolves newest-first" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>" ++
        "<a xmlns:p='urn:one'><p:b xmlns:p='urn:two'/></a>";
    var pos: usize = 0;
    _ = (try reader.next(input, &pos)).?; // <stream:stream>
    _ = (try reader.next(input, &pos)).?; // <a ...>
    const b = (try reader.next(input, &pos)).?; // <p:b/> self-closing
    try std.testing.expect(b == .element_start);
    try std.testing.expectEqualStrings("urn:two", b.element_start.namespace_uri);
    _ = (try reader.next(input, &pos)).?; // </a>

    // Stack unwound: post-scope the prefix is gone, so it resolves to no
    // namespace again. The root's own bindings stay for the life of the stream.
    try std.testing.expectEqualStrings("", reader.resolveNamespace("p"));
    try std.testing.expectEqual(@as(u32, 1), reader.ns_binding_count);
}

test "reader: parse stream opening" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='example.com' version='1.0'>";
    var pos: usize = 0;

    const ev1 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev1 == .xml_declaration);

    const ev2 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev2 == .stream_open);
    try std.testing.expectEqualStrings("stream:stream", ev2.stream_open.name);
    try std.testing.expectEqualStrings("http://etherx.jabber.org/streams", ev2.stream_open.namespace_uri);
    try std.testing.expect(reader.stream_opened);
    try std.testing.expectEqualStrings("jabber:client", reader.default_ns);
}

test "reader: S27 nested stream:stream is a protocol error" {
    const allocator = std.testing.allocator;
    const stream = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";

    // Non-self-closing nested form.
    {
        var reader = Reader.init(allocator);
        defer reader.deinit();
        var pos: usize = 0;
        _ = try reader.next(stream, &pos);
        const nested = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
        pos = 0;
        try std.testing.expectError(error.NestedStreamElement, reader.next(nested, &pos));
    }

    // Self-closing nested form.
    {
        var reader = Reader.init(allocator);
        defer reader.deinit();
        var pos: usize = 0;
        _ = try reader.next(stream, &pos);
        const nested = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'/>";
        pos = 0;
        try std.testing.expectError(error.NestedStreamElement, reader.next(nested, &pos));
    }

    // Nested inside a stanza.
    {
        var reader = Reader.init(allocator);
        defer reader.deinit();
        var pos: usize = 0;
        _ = try reader.next(stream, &pos);
        const nested = "<message><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'/></message>";
        pos = 0;
        _ = (try reader.next(nested, &pos)).?; // <message>
        try std.testing.expectError(error.NestedStreamElement, reader.next(nested, &pos));
    }
}

test "reader: S27 nested stream element with a foreign prefix is rejected" {
    const allocator = std.testing.allocator;
    const stream = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";

    // Non-self-closing nested form with a different prefix bound to the streams namespace.
    {
        var reader = Reader.init(allocator);
        defer reader.deinit();
        var pos: usize = 0;
        _ = try reader.next(stream, &pos);
        const nested = "<x:stream xmlns:x='http://etherx.jabber.org/streams'>";
        pos = 0;
        try std.testing.expectError(error.NestedStreamElement, reader.next(nested, &pos));
    }

    // Self-closing nested form with a different prefix.
    {
        var reader = Reader.init(allocator);
        defer reader.deinit();
        var pos: usize = 0;
        _ = try reader.next(stream, &pos);
        const nested = "<x:stream xmlns:x='http://etherx.jabber.org/streams'/>";
        pos = 0;
        try std.testing.expectError(error.NestedStreamElement, reader.next(nested, &pos));
    }
}

test "reader: S27 stream root with a foreign prefix opens and closes cleanly" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<x:stream xmlns='jabber:client' xmlns:x='http://etherx.jabber.org/streams'>" ++
        "<presence/>" ++
        "</x:stream>";
    var pos: usize = 0;

    const ev1 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev1 == .stream_open);
    try std.testing.expectEqualStrings("stream", ev1.stream_open.local_name);
    try std.testing.expectEqualStrings("http://etherx.jabber.org/streams", ev1.stream_open.namespace_uri);
    try std.testing.expect(reader.stream_opened);

    const ev2 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev2 == .element_start);
    try std.testing.expectEqualStrings("presence", ev2.element_start.local_name);

    // The foreign-prefixed root close is still a stream close, not an element end.
    const ev3 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev3 == .stream_close);
    try std.testing.expect(!reader.stream_opened);
}

test "reader: S27 self-closing stream child is an ordinary element" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>" ++
        "<stream:features/>" ++
        "<presence/>";
    var pos: usize = 0;

    const ev1 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev1 == .stream_open);

    // A legal empty stream child: element event, not a second stream_open,
    // and depth is popped so the stanza arena reset still fires.
    const ev2 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev2 == .element_start);
    try std.testing.expectEqualStrings("features", ev2.element_start.local_name);
    try std.testing.expect(ev2.element_start.self_closing);
    try std.testing.expectEqual(@as(usize, 1), reader.depth);

    const ev3 = (try reader.next(input, &pos)).?;
    try std.testing.expect(ev3 == .element_start);
    try std.testing.expectEqualStrings("presence", ev3.element_start.local_name);
    try std.testing.expectEqual(@as(usize, 1), reader.depth);
}

test "reader: S27 a self-closing stream in another namespace is an ordinary element" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>" ++
        "<x:stream xmlns:x='urn:other'/>" ++
        "<presence/>";
    var pos: usize = 0;
    try std.testing.expect((try reader.next(input, &pos)).? == .stream_open);

    const foreign = (try reader.next(input, &pos)).?;
    try std.testing.expect(foreign == .element_start);
    try std.testing.expectEqualStrings("stream", foreign.element_start.local_name);
    try std.testing.expectEqualStrings("urn:other", foreign.element_start.namespace_uri);
    try std.testing.expect(foreign.element_start.self_closing);
    try std.testing.expectEqual(@as(usize, 1), reader.depth);

    const next = (try reader.next(input, &pos)).?;
    try std.testing.expect(next == .element_start);
    try std.testing.expectEqualStrings("presence", next.element_start.local_name);
}

test "reader: E1 a self-closing stream header is a stream error" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    // A stream element cannot be empty: it wraps every stanza. Treating it as
    // an ordinary element leaves the reader at depth 0 with the rest of the
    // feed accumulating in the arena (E1).
    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'/>";
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidStreamRoot, reader.next(input, &pos));
}

test "reader: E1 a stream root with an unbound prefix is a stream error" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    // The prefix resolves to no namespace, so the root is not the streams
    // root and must not open the stream (E1).
    const input = "<stream:stream xmlns='jabber:client'>";
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidStreamRoot, reader.next(input, &pos));
    try std.testing.expect(!reader.stream_opened);
}

test "reader: E1 a non-stream root is a stream error" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<foo xmlns='jabber:client'><bar/></foo>";
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidStreamRoot, reader.next(input, &pos));
    try std.testing.expect(!reader.stream_opened);
}

test "reader: G5 ignored root errors cannot grow the stanza arena" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    // Keep parsing after every invalid root. Depth alone must bound each item.
    const input = "<presence/>";
    for (0..20_000) |_| {
        var pos: usize = 0;
        _ = reader.next(input, &pos) catch {};
    }
    try std.testing.expect(reader.arena.queryCapacity() <= max_arena_retain);
}

test "reader: G5 attributes per element are capped" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    var pos: usize = 0;
    _ = try reader.next("<foo", &pos);
    for (0..100_000) |i| {
        var buf: [64]u8 = undefined;
        const attr = try std.fmt.bufPrint(&buf, " a{d}='v'", .{i});
        pos = 0;
        _ = reader.next(attr, &pos) catch |err| {
            try std.testing.expectEqual(error.TooManyAttributes, err);
            try std.testing.expect(reader.arena.queryCapacity() <= max_arena_retain);
            return;
        };
    }
    return error.ExpectedTooManyAttributes;
}

test "reader: G5 namespace declarations count toward the attribute cap" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    var pos: usize = 0;
    _ = try reader.next("<foo", &pos);
    for (0..100_000) |_| {
        pos = 0;
        _ = reader.next(" xmlns='urn:example'", &pos) catch |err| {
            try std.testing.expectEqual(error.TooManyAttributes, err);
            try std.testing.expect(reader.ns_arena.queryCapacity() <= max_ns_arena_retain);
            return;
        };
    }
    return error.ExpectedTooManyAttributes;
}

test "reader: G5 an unterminated item has a whole-item byte cap" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    try drainAll(&reader, "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams'>");
    try drainAll(&reader, "<iq>");
    for (0..300_000) |_| {
        var pos: usize = 0;
        _ = reader.next("<a/>", &pos) catch |err| {
            try std.testing.expectEqual(error.ItemTooLong, err);
            return;
        };
    }
    return error.ExpectedItemTooLong;
}

test "H6: memory budget scales with the byte cap" {
    // 4x measured amplification plus slack; both caps move together.
    try std.testing.expectEqual(@as(usize, 4 * 20 * 1024 + 64 * 1024), memoryBudgetFor(20 * 1024));
    try std.testing.expectEqual(memoryBudgetFor(16 * 1024), memoryBudgetFor(max_item_bytes_pre_auth));
    // A byte cap can never be loosened without its memory cap following.
    try std.testing.expect(memoryBudgetFor(20 * 1024) > memoryBudgetFor(16 * 1024));
}

test "H6: setMaxItemBytes sets the matching memory budget" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    reader.setMaxItemBytes(max_item_bytes_authenticated);
    try std.testing.expectEqual(memoryBudgetFor(max_item_bytes_authenticated), reader.max_item_memory);
    // Memory may be pinned independently downward, but setMaxItemBytes always
    // re-derives it from the byte cap rather than leaving a stale value.
    reader.setMaxItemMemory(1);
    try std.testing.expectEqual(@as(usize, 1), reader.max_item_memory);
    reader.setMaxItemBytes(max_item_bytes_pre_auth);
    try std.testing.expectEqual(memoryBudgetFor(max_item_bytes_pre_auth), reader.max_item_memory);
}

test "H6: the memory cap rejects an item the byte cap would allow" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    reader.setMaxItemBytes(max_item_bytes_authenticated);
    // Force the memory bound below what this item costs. The byte cap is left
    // as shipped, so a rejection here can only come from the memory check.
    reader.setMaxItemMemory(8 * 1024);

    try drainAll(&reader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");
    try drainAll(&reader, "<iq>");

    var rejected = false;
    for (0..200_000) |_| {
        var pos: usize = 0;
        _ = reader.next("<a/>", &pos) catch |err| {
            try std.testing.expectEqual(error.ItemTooLong, err);
            rejected = true;
            break;
        };
    }
    try std.testing.expect(rejected);
    // Rejection happens before the overrun is grown any further.
    try std.testing.expect(reader.itemMemory() < 16 * 1024);
}

test "H6: an item at the byte cap stays inside its memory budget" {
    try expectPeakWithinBudget(.names);
    try expectPeakWithinBudget(.text);
}

/// The two shapes measured for memory per source byte: many short element
/// names, and one long text run.
const ItemShape = enum { names, text };

fn expectPeakWithinBudget(shape: ItemShape) !void {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    reader.setMaxItemBytes(max_item_bytes_authenticated);

    try drainAll(&reader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");
    try drainAll(&reader, "<iq>");

    // Drive the item to its byte cap in the measured shape: names amplify 3.5x
    // at 20 bytes and 3.9x at 400, a text run 4.0x at 4 KiB. The peak this run
    // reaches is the one the budget has to cover.
    var chunk: [512]u8 = undefined;
    @memset(&chunk, 't');
    const unit: []const u8 = switch (shape) {
        .names => "<aaaaaaaaaaaaaaaaaaaa/>",
        .text => &chunk,
    };
    var peak: usize = 0;
    var src: usize = 0;
    while (true) {
        var pos: usize = 0;
        _ = reader.next(unit, &pos) catch |err| {
            try std.testing.expectEqual(error.ItemTooLong, err);
            break;
        };
        src += unit.len;
        peak = @max(peak, reader.itemMemory());
    }
    // The byte cap, not the memory cap, is what stops this item.
    try std.testing.expect(src >= max_item_bytes_authenticated - unit.len);
    try std.testing.expect(peak > 0);
    try std.testing.expect(peak <= reader.max_item_memory);
}

test "H6: a new item starts from a fresh memory baseline" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    reader.setMaxItemBytes(max_item_bytes_authenticated);

    try drainAll(&reader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");

    // An item that is legal by bytes but large enough to grow the arenas.
    var big: [8192]u8 = undefined;
    @memset(&big, 'A');
    try drainAll(&reader, "<message><body>");
    try drainAll(&reader, &big);
    try drainAll(&reader, "</body></message>");
    const retained = reader.arena.queryCapacity();
    try std.testing.expect(retained > 4096);

    // Retained capacity is reuse, not the next item's footprint. A small
    // stanza after it must be charged for its own bytes only: charging the
    // retained arenas too would reject legal stanzas on a busy connection.
    try drainAll(&reader, "<presence/>");
    try std.testing.expect(reader.itemMemory() < 1024);
    try std.testing.expect(reader.arena.queryCapacity() <= max_arena_retain);
}

test "H6: a stream restart rebases the memory baseline" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    reader.setMaxItemBytes(max_item_bytes_authenticated);

    try drainAll(&reader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");

    // Grow both arenas well past the token-arena retain floor, as a large
    // pre-auth or first stanza does.
    var big: [8192]u8 = undefined;
    @memset(&big, 'A');
    try drainAll(&reader, "<message><body>");
    try drainAll(&reader, &big);
    try drainAll(&reader, "</body></message>");

    // Restart the stream (STARTTLS, SASL success). Both arenas are reset to
    // their retain limits but stay allocated; that retained capacity is not
    // the next item's footprint.
    reader.reset();

    // A tiny budget is now the whole allowance. If the restart had left the
    // baseline at the old item's start, the retained arenas would be charged
    // to the new item and the next stream header would be rejected.
    reader.setMaxItemMemory(4 * 1024);
    try drainAll(&reader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");
    try drainAll(&reader, "<presence/>");
    try std.testing.expect(reader.itemMemory() <= 4 * 1024);
}

test "reader: parse message stanza" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    // Simulate already inside a stream
    const stream = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream, &pos);

    const stanza = "<message to='bob@example.com' from='alice@example.com' type='chat'><body>Hello!</body></message>";
    pos = 0;

    const ev1 = (try reader.next(stanza, &pos)).?;
    try std.testing.expect(ev1 == .element_start);
    try std.testing.expectEqualStrings("message", ev1.element_start.name);
    try std.testing.expect(ev1.element_start.attributes.len == 3);

    const ev2 = (try reader.next(stanza, &pos)).?;
    try std.testing.expect(ev2 == .element_start);
    try std.testing.expectEqualStrings("body", ev2.element_start.name);

    const ev3 = (try reader.next(stanza, &pos)).?;
    try std.testing.expect(ev3 == .text);
    try std.testing.expectEqualStrings("Hello!", ev3.text);

    const ev4 = (try reader.next(stanza, &pos)).?;
    try std.testing.expect(ev4 == .element_end);

    const ev5 = (try reader.next(stanza, &pos)).?;
    try std.testing.expect(ev5 == .element_end);
}

test "reader: self-closing presence" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const stream = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream, &pos);

    const stanza = "<presence/>";
    pos = 0;

    const ev1 = (try reader.next(stanza, &pos)).?;
    try std.testing.expect(ev1 == .element_start);
    try std.testing.expectEqualStrings("presence", ev1.element_start.name);
    try std.testing.expect(ev1.element_start.self_closing);
}

test "reader: namespace resolution" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(input, &pos);

    try std.testing.expectEqualStrings("jabber:client", reader.resolveNamespace(""));
    try std.testing.expectEqualStrings("http://etherx.jabber.org/streams", reader.resolveNamespace("stream"));
}

test "reader: arena stays bounded over 200k stanzas on a long-lived stream (S11)" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream_open, &pos);

    const stanza = "<message id='m1' from='a@b/c' to='d@e' xmlns:x='urn:stanza-scoped'><body>payload</body><x:a/></message>";
    // Warmup: one full stanza so the arena retains its steady-state capacity.
    pos = 0;
    while (try reader.next(stanza, &pos)) |_| {}
    const cap_after_first = reader.arena.queryCapacity();
    try std.testing.expect(cap_after_first > 0);

    // 200k stanzas later the capacity must be exactly the same: the
    // per-stanza reset keeps a long-lived stream flat (S11 regression test).
    for (0..200_000) |_| {
        pos = 0;
        while (try reader.next(stanza, &pos)) |_| {}
    }
    try std.testing.expectEqual(cap_after_first, reader.arena.queryCapacity());
    // The stanza-scoped x binding was unwound by the element close; only the
    // stream-level bindings (default ns, stream prefix) survive the resets.
    try std.testing.expectEqual(@as(u32, 1), reader.ns_binding_count);
    try std.testing.expectEqualStrings("jabber:client", reader.default_ns);
    try std.testing.expectEqualStrings("http://etherx.jabber.org/streams", reader.resolveNamespace("stream"));
    try std.testing.expectEqualStrings("", reader.resolveNamespace("x"));
}

/// Drains every event in `input`.
fn drainAll(reader: *Reader, input: []const u8) !void {
    var pos: usize = 0;
    while (try reader.next(input, &pos)) |_| {}
}

test "large stanza refusal: a text run over the token cap leaves the next raw item intact" {
    const alloc = std.testing.allocator;
    var reader = Reader.init(alloc);
    defer reader.deinit();
    reader.setRawItemCapture(true);
    try drainAll(&reader, "<s:stream xmlns:s='http://etherx.jabber.org/streams'>");
    reader.setMaxItemBytes(64);
    try drainAll(&reader, "<message id='big'><body>");
    const bytes: [512]u8 = @splat('a');
    var pos: usize = 0;
    try std.testing.expectError(error.ItemTooLong, reader.next(&bytes, &pos));
    try std.testing.expectEqual(@as(usize, 64 - "<message id='big'><body>".len), pos);
    try reader.beginDiscard(.{ .max_depth = max_ns_depth });
    try std.testing.expectEqual(.need_more, try reader.discard(&bytes, &pos, max_ns_depth));
    const memory = reader.scan.memoryBytes();
    for (0..1100) |_| {
        pos = 0;
        try std.testing.expectEqual(.need_more, try reader.discard(&bytes, &pos, max_ns_depth));
        try std.testing.expectEqual(memory, reader.scan.memoryBytes());
    }
    const suffix = "</body><extra a='&amp;'/></message><presence id=\"next\"/>";
    for (suffix, 0..) |byte, i| {
        pos = 0;
        const result = try reader.discard(&.{byte}, &pos, max_ns_depth);
        if (result == .done) {
            try std.testing.expectEqualStrings("<presence id=\"next\"/>", suffix[i + 1 ..]);
            try std.testing.expect(reader.lastRawItem() == null);
            try drainAll(&reader, suffix[i + 1 ..]);
            try std.testing.expectEqualStrings(suffix[i + 1 ..], reader.lastRawItem().?);
            return;
        }
        try std.testing.expectEqual(DiscardResult.need_more, result);
    }
    return error.DiscardDidNotFinish;
}

test "large stanza refusal: memory-cap transition replays a structural token" {
    var reader = Reader.init(std.testing.allocator);
    defer reader.deinit();
    try drainAll(&reader, "<s:stream xmlns:s='http://etherx.jabber.org/streams'><iq><a>");
    reader.item_memory_base = 0;
    reader.setMaxItemMemory(0);
    const wire = "</a></iq>";
    var pos: usize = 0;
    try std.testing.expectError(error.ItemTooLong, reader.next(wire, &pos));
    try reader.beginDiscard(.{ .max_depth = max_ns_depth });
    try std.testing.expectEqual(.done, try reader.discard(wire, &pos, max_ns_depth));
    try std.testing.expectEqual(wire.len, pos);
    reader.setMaxItemBytes(max_item_bytes_authenticated);
    try drainAll(&reader, "<presence/>");
}

test "large stanza refusal: discard restores the default stream namespace" {
    var reader = Reader.init(std.testing.allocator);
    defer reader.deinit();
    try drainAll(&reader, "<s:stream xmlns:s='http://etherx.jabber.org/streams' " ++
        "xmlns='jabber:client'><message xmlns='urn:stanza'><body xmlns='urn:body'>");
    try reader.beginDiscard(.{ .max_depth = max_ns_depth });
    const wire = "</body></message><presence/>";
    var pos: usize = 0;
    try std.testing.expectEqual(.done, try reader.discard(wire, &pos, max_ns_depth));
    const event = (try reader.next(wire, &pos)).?;
    try std.testing.expectEqualStrings(ns.client, event.element_start.namespace_uri);
}

test "large stanza refusal: discard distinguishes malformed, resource and byte limits" {
    for ([_][]const u8{ "</wrong>", "<a key=no>", "<a><b>" }) |wire| {
        var reader = Reader.init(std.testing.allocator);
        defer reader.deinit();
        try drainAll(&reader, "<s:stream xmlns:s='http://etherx.jabber.org/streams'><iq>");
        try reader.beginDiscard(.{ .max_depth = 3 });
        const err: anyerror = if (wire[1] == '/') error.MismatchedCloseTag else if (wire[2] == ' ')
            error.InvalidName
        else
            error.TooDeep;
        var pos: usize = 0;
        try std.testing.expectError(err, reader.discard(wire, &pos, 3));
    }
    var reader = Reader.init(std.testing.allocator);
    defer reader.deinit();
    try drainAll(&reader, "<s:stream xmlns:s='http://etherx.jabber.org/streams'><iq>");
    try reader.beginDiscard(.{ .max_depth = max_ns_depth });
    const bytes: [8192]u8 = @splat('x');
    for (0..scanner.max_discard_bytes / bytes.len) |_| {
        var pos: usize = 0;
        try std.testing.expectEqual(.need_more, try reader.discard(&bytes, &pos, max_ns_depth));
    }
    var pos: usize = 0;
    try std.testing.expectEqual(.limit, try reader.discard("x", &pos, max_ns_depth));
    try std.testing.expectEqual(@as(usize, 0), pos);
}

test "reader: c2s stream close after stanzas still matches the root name (S11)" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    try drainAll(&reader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");
    try std.testing.expect(reader.stream_opened);

    // Each stanza resets the per-stanza arena, which hands the root name's
    // slot to the next stanza's first token. "message" is shorter than
    // "stream:stream", so a root read from that arena comes back corrupted
    // and the clean close below is rejected as mismatched.
    for (0..3) |_| {
        try drainAll(&reader, "<message to='b@x'><body>hi</body></message>");
    }

    var close_pos: usize = 0;
    const close = try reader.next("</stream:stream>", &close_pos);
    try std.testing.expect(close.? == .stream_close);
    try std.testing.expect(!reader.stream_opened);
    try std.testing.expectEqual(@as(u32, 0), reader.elem_depth);
}

test "reader: s2s stream close after stanzas still matches the root name (S11)" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    try drainAll(&reader, "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams'>");
    try std.testing.expect(reader.stream_opened);

    for (0..3) |_| {
        try drainAll(&reader, "<message from='a@x' to='b@y'><body>hi</body></message>");
    }

    var close_pos: usize = 0;
    const close = try reader.next("</stream:stream>", &close_pos);
    try std.testing.expect(close.? == .stream_close);
    try std.testing.expect(!reader.stream_opened);
}

test "reader: root name survives an arena reset past the retain limit (S11)" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    try drainAll(&reader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>");

    // A stanza past max_arena_retain makes the next reset free the backing
    // buffer instead of reusing it, so the root name in elem_names[0] dangles
    // unless it was copied into ns_arena.
    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(allocator);
    try big.appendSlice(allocator, "<message><body>");
    try big.appendNTimes(allocator, 'x', 96 * 1024);
    try big.appendSlice(allocator, "</body></message>");
    try drainAll(&reader, big.items);

    // A small stanza so the freed buffer is not immediately reclaimed.
    try drainAll(&reader, "<presence/>");

    var close_pos: usize = 0;
    const close = try reader.next("</stream:stream>", &close_pos);
    try std.testing.expect(close.? == .stream_close);
}

test "reader: deep nesting within the stacks keeps ns context synced (S12)" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream_open, &pos);

    // 40 nested elements, each redeclaring the default ns: within the
    // 64-entry stacks and the server's 50-depth limit.
    var buf: [4096]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();
    w.writeAll("<message>") catch unreachable;
    for (0..40) |i| {
        w.print("<e{d} xmlns='urn:deep-{d}'>", .{ i, i }) catch unreachable;
    }
    for (0..40) |i| {
        w.print("</e{d}>", .{39 - i}) catch unreachable;
    }
    w.writeAll("</message><presence/>") catch unreachable;
    const input = fbs.getWritten();

    pos = 0;
    var saw_presence = false;
    while (try reader.next(input, &pos)) |ev| {
        if (ev == .element_start and std.mem.eql(u8, ev.element_start.local_name, "presence")) {
            saw_presence = true;
            // The stream's default ns must be intact after 40 push/pop pairs.
            try std.testing.expectEqualStrings("jabber:client", ev.element_start.namespace_uri);
        }
    }
    try std.testing.expect(saw_presence);
    try std.testing.expectEqual(@as(u32, 1), reader.ns_stack_depth); // stream level only
    try std.testing.expectEqual(@as(u32, 1), reader.ns_mark_depth);
    try std.testing.expectEqualStrings("jabber:client", reader.default_ns);
}

test "reader: the resource-limit errors are classified, syntax errors are not" {
    // The stream error a peer gets depends on this split: limits are
    // policy-violation, malformed XML is not-well-formed.
    try std.testing.expect(isResourceLimit(error.TokenTooLong));
    try std.testing.expect(isResourceLimit(error.ItemTooLong));
    try std.testing.expect(isResourceLimit(error.TooManyAttributes));
    try std.testing.expect(isResourceLimit(error.TooDeep));
    try std.testing.expect(isResourceLimit(error.TooManyNsBindings));
    try std.testing.expect(!isResourceLimit(error.MismatchedCloseTag));
    try std.testing.expect(!isResourceLimit(error.InvalidName));
    try std.testing.expect(!isResourceLimit(error.InvalidStreamRoot));
}

test "reader: nesting past the stacks is a hard TooDeep error (S12)" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream_open, &pos);

    var buf: [8192]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const w = fbs.writer();
    w.writeAll("<message>") catch unreachable;
    for (0..max_ns_depth + 1) |i| {
        w.print("<e{d}>", .{i}) catch unreachable;
    }
    const input = fbs.getWritten();

    pos = 0;
    var got_too_deep = false;
    while (true) {
        const ev = reader.next(input, &pos) catch |err| switch (err) {
            error.TooDeep => {
                got_too_deep = true;
                break;
            },
            else => return err,
        } orelse break;
        _ = ev;
    }
    try std.testing.expect(got_too_deep);
}

test "escapeWrite encodes the five escapables (S1)" {
    var buf: [128]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try escapeWrite(fbs.writer(), "a&b<c>d'e\"f");
    try std.testing.expectEqualStrings("a&amp;b&lt;c&gt;d&apos;e&quot;f", fbs.getWritten());
}

test "scanner tests" {
    _ = scanner;
}

test "reader: S11 mismatched close tag is not-well-formed" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>" ++
        "<message to='a@b'><body>hi</body></iq>";
    var pos: usize = 0;
    while (true) {
        const ev = reader.next(input, &pos) catch |err| {
            try std.testing.expectEqual(error.MismatchedCloseTag, err);
            return;
        };
        if (ev == null) return error.ExpectedError;
    }
}

test "reader: S11 stray close tag at stream level is not-well-formed" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>" ++
        "</junk>";
    var pos: usize = 0;
    while (true) {
        const ev = reader.next(input, &pos) catch |err| {
            try std.testing.expectEqual(error.MismatchedCloseTag, err);
            return;
        };
        if (ev == null) return error.ExpectedError;
    }
}

test "reader: S11 inter-stanza whitespace is skipped, not accumulated" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const padding = " " ** (128 * 1024);
    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>" ++
        "<presence/>" ++ padding ++ "<presence/>";
    var pos: usize = 0;
    var presences: usize = 0;
    // Whitespace between stanzas never becomes a token, so neither the reader
    // arena nor the scanner's own token buffers grow with its length (S11).
    while (reader.next(input, &pos) catch return error.UnexpectedError) |ev| {
        switch (ev) {
            .text => return error.ExpectedNoWhitespaceText,
            .element_start => |el| {
                if (std.mem.eql(u8, el.local_name, "presence")) presences += 1;
            },
            else => {},
        }
    }
    try std.testing.expectEqual(@as(usize, 2), presences);
    try std.testing.expect(reader.arena.queryCapacity() <= max_arena_retain);
    try std.testing.expect(reader.scan.buf.capacity <= scanner.max_token_retain);
    try std.testing.expect(reader.scan.token_arena.queryCapacity() <= scanner.max_token_arena_retain);
}

test "reader: S11 an overlong text run is a hard error, not unbounded growth" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream_open, &pos);

    const head = "<message><body>";
    const run = try allocator.alloc(u8, scanner.max_token_bytes + 1);
    defer allocator.free(run);
    @memset(run, 'a');
    const input = try std.mem.concat(allocator, u8, &.{ head, run });
    defer allocator.free(input);

    pos = 0;
    while (true) {
        _ = reader.next(input, &pos) catch |err| {
            try std.testing.expectEqual(error.TokenTooLong, err);
            // Nothing above the cap was ever retained for the stream.
            try std.testing.expect(reader.scan.buf.capacity <= scanner.max_token_retain);
            return;
        };
        if (pos >= input.len) break;
    }
    return error.ExpectedTokenTooLong;
}

test "reader: S11 2 MiB of inter-stanza whitespace pins no buffer" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream_open, &pos);
    try drainAll(&reader, "<presence/>");

    // Without a following '<', no stanza boundary arrives. Buffered
    // inter-stanza whitespace must remain bounded for the connection lifetime.
    const ws = try allocator.alloc(u8, 2 * 1024 * 1024);
    defer allocator.free(ws);
    @memset(ws, ' ');
    pos = 0;
    while (pos < ws.len) {
        if (try reader.next(ws, &pos)) |ev| switch (ev) {
            .text => return error.ExpectedNoWhitespaceText,
            else => return error.ExpectedNoEvent,
        };
    }
    try std.testing.expect(reader.scan.buf.capacity <= scanner.max_token_retain);
    try std.testing.expect(reader.scan.token_arena.queryCapacity() <= scanner.max_token_arena_retain);
    try std.testing.expect(reader.arena.queryCapacity() <= max_arena_retain);
}

test "reader: S11 the scanner token arena stays flat over a long stream" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const stream_open = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    var pos: usize = 0;
    _ = try reader.next(stream_open, &pos);

    const stanza = "<message id='m1' from='a@b/c'><body>payload</body></message>";
    pos = 0;
    while (try reader.next(stanza, &pos)) |_| {}
    const cap_after_first = reader.scan.token_arena.queryCapacity();
    try std.testing.expect(cap_after_first > 0);

    for (0..20_000) |_| {
        pos = 0;
        while (try reader.next(stanza, &pos)) |_| {}
    }
    // The reader arena already stays flat; the scanner arena behind it must too.
    try std.testing.expectEqual(cap_after_first, reader.scan.token_arena.queryCapacity());
    try std.testing.expect(cap_after_first <= scanner.max_token_arena_retain);
}

test "reader: S26 one giant stanza does not inflate the arena for the stream" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const body = "x" ** (256 * 1024);
    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>" ++
        "<message to='a@b'><body>" ++ body ++ "</body></message>" ++
        "<presence/>";
    var pos: usize = 0;
    var saw_small_capacity = false;
    while (true) {
        const ev = reader.next(input, &pos) catch return error.UnexpectedError;
        if (ev == null) return error.ExpectedPresence;
        if (ev.? == .element_start and std.mem.eql(u8, ev.?.element_start.name, "presence")) {
            // The giant message is gone; retained arena capacity must be
            // bounded, not sized for the biggest stanza ever seen.
            saw_small_capacity = reader.arena.queryCapacity() <= max_arena_retain;
            break;
        }
    }
    try std.testing.expect(saw_small_capacity);
}

test "reader: S11 comments are rejected as restricted XML" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();

    const input = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>" ++
        "<!-- hello --><presence/>";
    var pos: usize = 0;
    while (true) {
        const ev = reader.next(input, &pos) catch |err| {
            try std.testing.expectEqual(error.ForbiddenXmlConstruct, err);
            return;
        };
        if (ev == null) return error.ExpectedError;
    }
}

test "reader: event spans never overshoot the segment end under adversarial splits" {
    const allocator = std.testing.allocator;
    const doc = "<?xml version='1.0'?>" ++
        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>" ++
        "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>" ++
        "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>r&amp;x</resource></bind></iq>" ++
        "<message to='a@b' from='c@d'><body>hello &lt;world&gt;</body></message>" ++
        "<presence/>";

    // A payload slice that starts inside the segment must also end inside
    // it: a span may borrow from the input or from the arena, never
    // overshoot the input end.
    const SpanChecker = struct {
        fn check(s: []const u8, input: []const u8) !void {
            if (s.len == 0) return;
            const base = @intFromPtr(input.ptr);
            const p = @intFromPtr(s.ptr);
            if (p >= base and p < base + input.len) {
                try std.testing.expect(p + s.len <= base + input.len);
            }
        }
        fn event(ev: Event, input: []const u8) !void {
            switch (ev) {
                .stream_open, .element_start => |el| {
                    try check(el.name, input);
                    try check(el.namespace_uri, input);
                    for (el.attributes) |attr| {
                        try check(attr.name, input);
                        try check(attr.value, input);
                    }
                },
                .element_end => |name| try check(name, input),
                .text => |txt| try check(txt, input),
                else => {},
            }
        }
    };

    // Replay the server's consume pattern byte by byte (the most
    // adversarial segmentation): accumulate one more byte per step,
    // parse with pos = 0, then consume the parsed prefix. pos must
    // never pass the segment end.
    var reader = Reader.init(allocator);
    defer reader.deinit();

    var consumed: usize = 0;
    var step: usize = 1;
    while (step <= doc.len) : (step += 1) {
        const input = doc[consumed..step];
        var pos: usize = 0;
        while (true) {
            const ev = try reader.next(input, &pos);
            try std.testing.expect(pos <= input.len);
            if (ev == null) break;
            try SpanChecker.event(ev.?, input);
        }
        consumed += pos;
    }
    try std.testing.expectEqual(doc.len, consumed);
}

// ---------------------------------------------------------------------------
// R7: fuzz target and split-feed coverage
// ---------------------------------------------------------------------------

fn fuzzXmlReader(_: void, input: []const u8) !void {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    // Split the input at a byte it supplies so one pass exercises both
    // the whole-buffer path and the carry-the-tail incremental path.
    const split = if (input.len == 0) 0 else input[0] % (input.len + 1);
    var consumed: usize = 0;
    for ([_]usize{ split, input.len }) |end| {
        const segment = input[consumed..end];
        var pos: usize = 0;
        while (true) {
            const ev: ?Event = if (reader.next(segment, &pos)) |opt| opt else |_| return;
            if (ev == null) break;
        }
        consumed += pos;
    }
}

test "fuzz: XML reader accepts arbitrary bytes without crashing" {
    try std.testing.fuzz({}, fuzzXmlReader, .{ .corpus = &.{
        "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'><message to='a' from='b'><body>hi</body></message></stream:stream>",
        "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>",
        "<a xmlns:p='u' p:x='1'><p:b>t &amp; u</p:b></a>",
        "\x00\xff\x80 <unclosed xmlns='",
    } });
}

fn appendSpanKey(trace: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(s.len), .little);
    try trace.appendSlice(allocator, &len_buf);
    try trace.appendSlice(allocator, s);
}

fn appendEventKey(trace: *std.ArrayList(u8), allocator: std.mem.Allocator, ev: Event) !void {
    switch (ev) {
        .xml_declaration => try trace.append(allocator, 'X'),
        .stream_close => try trace.append(allocator, 'S'),
        .stream_open, .element_start => |el| {
            try trace.append(allocator, if (ev == .stream_open) 'O' else 'E');
            try appendSpanKey(trace, allocator, el.name);
            try appendSpanKey(trace, allocator, el.namespace_uri);
            for (el.attributes) |attr| {
                try appendSpanKey(trace, allocator, attr.name);
                try appendSpanKey(trace, allocator, attr.value);
            }
            try trace.append(allocator, if (el.self_closing) '/' else '>');
        },
        .element_end => |name| {
            try trace.append(allocator, 'C');
            try appendSpanKey(trace, allocator, name);
        },
        .text => |txt| {
            try trace.append(allocator, 'T');
            try appendSpanKey(trace, allocator, txt);
        },
    }
}

/// Feed `doc` in two segments split at `split` and return a canonical
/// fingerprint of the emitted events. The unconsumed tail of the first
/// segment is carried into the second feed, as a stream consumer does.
fn collectEventTrace(
    allocator: std.mem.Allocator,
    doc: []const u8,
    split: usize,
) !std.ArrayList(u8) {
    var reader = Reader.init(allocator);
    defer reader.deinit();
    var trace: std.ArrayList(u8) = .empty;
    errdefer trace.deinit(allocator);
    var consumed: usize = 0;
    for ([_]usize{ split, doc.len }) |end| {
        const input = doc[consumed..end];
        var pos: usize = 0;
        while (true) {
            const ev = try reader.next(input, &pos);
            if (ev == null) break;
            try appendEventKey(&trace, allocator, ev.?);
        }
        consumed += pos;
    }
    try std.testing.expectEqual(doc.len, consumed);
    return trace;
}

test "reader: a two-part feed split at every byte boundary emits the one-shot trace" {
    const allocator = std.testing.allocator;
    const doc = "<?xml version='1.0'?>" ++
        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>" ++
        "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>" ++
        "<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>r&amp;x</resource></bind></iq>" ++
        "<message to='a@b' from='c@d'><body>hello &lt;world&gt;</body></message>" ++
        "<presence/>" ++
        "</stream:stream>";

    var want = try collectEventTrace(allocator, doc, doc.len);
    defer want.deinit(allocator);
    for (0..doc.len + 1) |split| {
        var got = try collectEventTrace(allocator, doc, split);
        defer got.deinit(allocator);
        try std.testing.expectEqualStrings(want.items, got.items);
    }
}

fn driveCompleteInput(reader: *Reader, input: []const u8) !void {
    var pos: usize = 0;
    var idle: usize = 0;
    while (idle < 8) {
        const ev = try reader.next(input, &pos);
        if (ev == null and pos >= input.len) {
            idle += 1;
        } else {
            idle = 0;
        }
    }
}

test "reader: raw capture preserves exact stanza bytes across split input" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    reader.setRawItemCapture(true);

    const stanza = "<message custom=\"q\" from='romeo@them.example' to='juliet@us.example'><body xml:space='preserve'> a &amp; b </body><ext:child xmlns:ext='urn:ext' ext:a='1'/></message>";
    const input = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:ext='urn:ext' version='1.0'> \n" ++ stanza ++ "\n";
    for (input) |byte| {
        const one = [_]u8{byte};
        var pos: usize = 0;
        while (true) {
            _ = try reader.next(&one, &pos) orelse break;
        }
        try std.testing.expectEqual(@as(usize, 1), pos);
    }
    try std.testing.expectEqualStrings(stanza, reader.lastRawItem().?);
    try std.testing.expect(reader.scan.memoryBytes() >= stanza.len);
}

test "reader: raw capture covers a self-closing top-level stanza" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    reader.setRawItemCapture(true);

    const stanza = "<presence from='romeo@them.example' to='juliet@us.example'/>";
    const input = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" ++ stanza;
    var pos: usize = 0;
    var guard: usize = 0;
    while (reader.lastRawItem() == null and guard < 512) : (guard += 1) {
        _ = try reader.next(input, &pos);
    }
    try std.testing.expectEqualStrings(stanza, reader.lastRawItem().?);
}

test "reader: stream close is not a captured raw item" {
    const allocator = std.testing.allocator;
    var reader = Reader.init(allocator);
    defer reader.deinit();
    reader.setRawItemCapture(true);

    const input = "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" ++
        "<presence/>" ++
        "</stream:stream>";
    try driveCompleteInput(&reader, input);
    try std.testing.expect(reader.lastRawItem() == null);
}
