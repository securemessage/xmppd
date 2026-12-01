//! Stanza fact extraction: XML-aware tag/kind/attribute parsing for serialized stanzas.
//! Extracted from server.zig (ADR-12).

const std = @import("std");
const xml = @import("xml");

// ============================================================================
// S2S stanza parsing helpers
// ============================================================================

pub const AttrValue = struct {
    value: []const u8 = "",
    owned: ?[]u8 = null,

    pub fn deinit(self: *AttrValue, allocator: std.mem.Allocator) void {
        if (self.owned) |buf| allocator.free(buf);
        self.owned = null;
        self.value = "";
    }
};

pub const StanzaParts = struct {
    is_message: bool,
    is_iq: bool,
    /// Semantic attribute values: entity references are decoded. When a value
    /// needed decoding it lives in owned_type/owned_id until deinit.
    msg_type: []const u8,
    msg_id: []const u8,
    inner_xml: []const u8,
    owned_type: ?[]u8 = null,
    owned_id: ?[]u8 = null,

    pub fn deinit(self: *StanzaParts, allocator: std.mem.Allocator) void {
        if (self.owned_type) |buf| allocator.free(buf);
        if (self.owned_id) |buf| allocator.free(buf);
        self.owned_type = null;
        self.owned_id = null;
        self.msg_type = "";
        self.msg_id = "";
    }
};

const OpenAttr = struct {
    name: []const u8,
    value: []const u8,
};

const OpenTagScan = struct {
    name: []const u8 = "",
    end: usize = 0,
    self_closing: bool = false,
    attrs: [64]OpenAttr = undefined,
    attr_count: usize = 0,

    fn findAttr(self: *const OpenTagScan, name: []const u8) ?OpenAttr {
        var found: ?OpenAttr = null;
        for (self.attrs[0..self.attr_count]) |attr| {
            if (std.mem.eql(u8, attr.name, name)) found = attr;
        }
        return found;
    }

    fn findXmlns(self: *const OpenTagScan, prefix: []const u8) ?OpenAttr {
        var found: ?OpenAttr = null;
        for (self.attrs[0..self.attr_count]) |attr| {
            if (std.mem.startsWith(u8, attr.name, "xmlns:") and std.mem.eql(u8, attr.name[6..], prefix)) found = attr;
        }
        return found;
    }
};

fn isXmlSpace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r';
}

/// Scan one XML opening or empty-element tag. The input has already been
/// validated by the stream reader; malformed scans are internal invariant
/// failures and simply produce no routing facts at the public boundary.
fn scanOpenTag(input: []const u8) !OpenTagScan {
    var scan: OpenTagScan = .{};
    if (input.len < 3 or input[0] != '<' or input[1] == '/' or input[1] == '?' or input[1] == '!') return error.InvalidXml;

    var i: usize = 1;
    while (i < input.len and !isXmlSpace(input[i]) and input[i] != '/' and input[i] != '>') : (i += 1) {}
    if (i == 1 or i == input.len) return error.InvalidXml;
    scan.name = input[1..i];

    while (true) {
        while (i < input.len and isXmlSpace(input[i])) : (i += 1) {}
        if (i >= input.len) return error.InvalidXml;
        if (input[i] == '>') {
            scan.end = i + 1;
            scan.self_closing = false;
            return scan;
        }
        if (input[i] == '/') {
            if (i + 1 >= input.len or input[i + 1] != '>') return error.InvalidXml;
            scan.end = i + 2;
            scan.self_closing = true;
            return scan;
        }

        const name_start = i;
        while (i < input.len and input[i] != '=' and !isXmlSpace(input[i]) and input[i] != '/' and input[i] != '>') : (i += 1) {}
        const name_end = i;
        while (i < input.len and isXmlSpace(input[i])) : (i += 1) {}
        if (i >= input.len or input[i] != '=' or name_end == name_start) return error.InvalidXml;
        i += 1;
        while (i < input.len and isXmlSpace(input[i])) : (i += 1) {}
        if (i >= input.len or (input[i] != '\'' and input[i] != '"')) return error.InvalidXml;
        const quote = input[i];
        i += 1;
        const value_start = i;
        while (i < input.len and input[i] != quote) : (i += 1) {}
        if (i >= input.len) return error.InvalidXml;
        if (scan.attr_count >= scan.attrs.len) return error.InvalidXml;
        scan.attrs[scan.attr_count] = .{
            .name = input[name_start..name_end],
            .value = input[value_start..i],
        };
        scan.attr_count += 1;
        i += 1;
    }
}

fn decodeXmlAttribute(allocator: std.mem.Allocator, raw: []const u8) !AttrValue {
    if (raw.len == 0 or std.mem.indexOfScalar(u8, raw, '&') == null) {
        return .{ .value = raw };
    }

    // Every XML entity and character reference decodes to no more bytes than
    // its spelling, so the raw length is an exact allocation upper bound.
    const owned = try allocator.alloc(u8, raw.len);
    errdefer allocator.free(owned);
    var fbs = std.io.fixedBufferStream(owned);
    try xml.decodeWrite(fbs.writer(), raw);
    return .{
        .value = owned[0..fbs.getWritten().len],
        .owned = owned,
    };
}

fn splitPrefixLocal(name: []const u8) struct { prefix: []const u8, local: []const u8 } {
    if (std.mem.indexOfScalar(u8, name, ':')) |colon| {
        return .{ .prefix = name[0..colon], .local = name[colon + 1 ..] };
    }
    return .{ .prefix = "", .local = name };
}

fn attrIsStanzaNamespace(allocator: std.mem.Allocator, attr: OpenAttr) !bool {
    var decoded = try decodeXmlAttribute(allocator, attr.value);
    defer decoded.deinit(allocator);
    return std.mem.eql(u8, decoded.value, xml.ns.server) or std.mem.eql(u8, decoded.value, xml.ns.client);
}

/// A forwarded stanza fragment inherits its stream stanza namespace even when
/// that declaration is not present on the fragment. A root with an explicit
/// declaration is recognized only in jabber:client or jabber:server; inherited
/// prefixed S2S bindings are injected before the fragment reaches core.
fn rootInStanzaNamespace(allocator: std.mem.Allocator, scan: *const OpenTagScan) !bool {
    const parsed = splitPrefixLocal(scan.name);
    if (parsed.prefix.len == 0) {
        if (scan.findAttr("xmlns")) |decl| return attrIsStanzaNamespace(allocator, decl);
        return true;
    }
    const decl = scan.findXmlns(parsed.prefix) orelse return false;
    return attrIsStanzaNamespace(allocator, decl);
}

/// Extract the inner XML content, semantic type attribute, and semantic id
/// attribute from a complete stanza XML string. Whitespace inside the tag,
/// either quote style, entity references, and root namespace prefixes are
/// interpreted as XML rather than as one serialized spelling.
pub fn extractStanzaParts(allocator: std.mem.Allocator, stanza: []const u8) !StanzaParts {
    var result = StanzaParts{
        .is_message = false,
        .is_iq = false,
        .msg_type = "",
        .msg_id = "",
        .inner_xml = "",
    };

    const scan = scanOpenTag(stanza) catch return result;
    const in_server_ns = try rootInStanzaNamespace(allocator, &scan);
    const parsed_name = splitPrefixLocal(scan.name);
    result.is_message = in_server_ns and std.mem.eql(u8, parsed_name.local, "message");
    result.is_iq = in_server_ns and std.mem.eql(u8, parsed_name.local, "iq");

    var type_value: AttrValue = .{};
    errdefer type_value.deinit(allocator);
    if (scan.findAttr("type")) |attr| type_value = try decodeXmlAttribute(allocator, attr.value);

    var id_value: AttrValue = .{};
    errdefer id_value.deinit(allocator);
    if (scan.findAttr("id")) |attr| id_value = try decodeXmlAttribute(allocator, attr.value);

    result.msg_type = type_value.value;
    result.owned_type = type_value.owned;
    type_value.owned = null;
    result.msg_id = id_value.value;
    result.owned_id = id_value.owned;
    id_value.owned = null;

    if (scan.self_closing) {
        result.inner_xml = "";
        return result;
    }

    const inner_start = scan.end;
    var k: usize = stanza.len;
    while (k > inner_start + 1) {
        k -= 1;
        if (stanza[k] == '/' and k > 0 and stanza[k - 1] == '<') {
            result.inner_xml = stanza[inner_start .. k - 1];
            return result;
        }
    }

    result.inner_xml = stanza[inner_start..];
    return result;
}

/// Extract the semantic value of an attribute from an XML opening tag or
/// complete stanza. Returns an empty slice if the attribute is not found.
pub fn extractAttrValue(allocator: std.mem.Allocator, tag: []const u8, attr_name: []const u8) !AttrValue {
    const scan = scanOpenTag(tag) catch return .{};
    const attr = scan.findAttr(attr_name) orelse return .{};
    return decodeXmlAttribute(allocator, attr.value);
}

test "extractStanzaParts: message with body" {
    const stanza = "<message from='alice@remote.test' to='bob@local.test' type='chat' id='msg1'><body>hello</body></message>";
    var parts = try extractStanzaParts(std.testing.allocator, stanza);
    defer parts.deinit(std.testing.allocator);
    try std.testing.expect(parts.is_message);
    try std.testing.expectEqualStrings("chat", parts.msg_type);
    try std.testing.expectEqualStrings("msg1", parts.msg_id);
    try std.testing.expectEqualStrings("<body>hello</body>", parts.inner_xml);
}

test "extractStanzaParts: self-closing presence" {
    const stanza = "<presence from='alice@remote.test' to='bob@local.test' type='subscribe'/>";
    var parts = try extractStanzaParts(std.testing.allocator, stanza);
    defer parts.deinit(std.testing.allocator);
    try std.testing.expect(!parts.is_message);
    try std.testing.expectEqualStrings("subscribe", parts.msg_type);
    try std.testing.expectEqualStrings("", parts.inner_xml);
}

test "extractStanzaParts: message with no type" {
    const stanza = "<message from='a@b' to='c@d'><body>hi</body></message>";
    var parts = try extractStanzaParts(std.testing.allocator, stanza);
    defer parts.deinit(std.testing.allocator);
    try std.testing.expect(parts.is_message);
    try std.testing.expectEqualStrings("", parts.msg_type);
    try std.testing.expectEqualStrings("<body>hi</body>", parts.inner_xml);
}

test "extractAttrValue: finds attribute" {
    var ty = try extractAttrValue(std.testing.allocator, "<message type='chat'>", "type");
    defer ty.deinit(std.testing.allocator);
    var id = try extractAttrValue(std.testing.allocator, "<message from='a' id='msg1' to='b'>", "id");
    defer id.deinit(std.testing.allocator);
    var missing = try extractAttrValue(std.testing.allocator, "<message from='a'>", "type");
    defer missing.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("chat", ty.value);
    try std.testing.expectEqualStrings("msg1", id.value);
    try std.testing.expectEqualStrings("", missing.value);
}

test "extractStanzaParts: legal non-canonical root syntax" {
    const stanza = "<message\nfrom='alice@remote.test' to='bob@local.test' type = \"groupchat\" id = 'm&amp;1'><body>hello</body></message>";
    var parts = try extractStanzaParts(std.testing.allocator, stanza);
    defer parts.deinit(std.testing.allocator);
    try std.testing.expect(parts.is_message);
    try std.testing.expectEqualStrings("groupchat", parts.msg_type);
    try std.testing.expectEqualStrings("m&1", parts.msg_id);
    try std.testing.expectEqualStrings("<body>hello</body>", parts.inner_xml);
}

test "extractStanzaParts: prefixed server namespace root" {
    const stanza = "<s:message xmlns:s='jabber:server' type='chat' id='p1'><body>hello</body></s:message>";
    var parts = try extractStanzaParts(std.testing.allocator, stanza);
    defer parts.deinit(std.testing.allocator);
    try std.testing.expect(parts.is_message);
    try std.testing.expectEqualStrings("chat", parts.msg_type);
    try std.testing.expectEqualStrings("p1", parts.msg_id);
}

test "extractStanzaParts: explicit client namespace root" {
    const stanza = "<message xmlns='jabber:client' type='chat' id='c1'><body>hello</body></message>";
    var parts = try extractStanzaParts(std.testing.allocator, stanza);
    defer parts.deinit(std.testing.allocator);
    try std.testing.expect(parts.is_message);
    try std.testing.expectEqualStrings("c1", parts.msg_id);
}

test "extractStanzaParts: extension namespace root is not a server stanza" {
    const stanza = "<s:message xmlns:s='urn:extension' type='chat' id='p1'/>";
    var parts = try extractStanzaParts(std.testing.allocator, stanza);
    defer parts.deinit(std.testing.allocator);
    try std.testing.expect(!parts.is_message);
}
