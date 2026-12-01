//! Internal cross-worker framing for stanzas whose routing facts were
//! validated before serialization. The frame never appears on a client or
//! federated link: the consumer strips it before holding, replaying or
//! delivering the stanza bytes.

const std = @import("std");

/// Versioned frame magic. A valid XML stanza cannot begin with these bytes.
pub const magic = "XMPPRF01";

/// magic + six u32 big-endian lengths.
pub const header_len = 8 + 6 * 4;

/// header, six metadata byte strings, then the stanza bytes.
pub const part_count = 8;

pub const Facts = struct {
    stanza_tag: []const u8,
    stanza_namespace: []const u8,
    stanza_type: []const u8,
    stanza_id: []const u8,
    from_jid: []const u8,
    to_jid: []const u8,
};

pub const RoutedPayload = struct {
    stanza_tag: []const u8,
    stanza_namespace: []const u8,
    stanza_type: []const u8,
    stanza_id: []const u8,
    from_jid: []const u8,
    to_jid: []const u8,
    stanza_xml: []const u8,
};

fn writeU32(dst: []u8, value: usize) void {
    const v: u32 = @intCast(value);
    dst[0] = @intCast(v >> 24);
    dst[1] = @intCast((v >> 16) & 0xff);
    dst[2] = @intCast((v >> 8) & 0xff);
    dst[3] = @intCast(v & 0xff);
}

fn readU32(src: []const u8) usize {
    return (@as(usize, src[0]) << 24) |
        (@as(usize, src[1]) << 16) |
        (@as(usize, src[2]) << 8) |
        @as(usize, src[3]);
}

/// Write the fixed-size length header. Metadata strings come from IPC fields
/// bounded far below u32, so the casts cannot fail in a correct caller.
pub fn writeHeader(header: *[header_len]u8, facts: Facts) void {
    @memcpy(header[0..magic.len], magic);
    writeU32(header[8..12], facts.stanza_tag.len);
    writeU32(header[12..16], facts.stanza_namespace.len);
    writeU32(header[16..20], facts.stanza_type.len);
    writeU32(header[20..24], facts.stanza_id.len);
    writeU32(header[24..28], facts.from_jid.len);
    writeU32(header[28..32], facts.to_jid.len);
}

/// Fill the scatter list consumed by DeliverySystem.produceBlobParts. The
/// output slices borrow the caller's header, metadata and stanza only until
/// the synchronous blob copy completes.
pub fn fillParts(
    parts: *[part_count][]const u8,
    header: []const u8,
    facts: Facts,
    stanza_xml: []const u8,
) void {
    std.debug.assert(header.len == header_len);
    parts.* = .{
        header,
        facts.stanza_tag,
        facts.stanza_namespace,
        facts.stanza_type,
        facts.stanza_id,
        facts.from_jid,
        facts.to_jid,
        stanza_xml,
    };
}

fn take(payload: []const u8, pos: *usize, len: usize) ?[]const u8 {
    if (len > payload.len - pos.*) return null;
    const out = payload[pos.* .. pos.* + len];
    pos.* += len;
    return out;
}

/// Decode a routed payload frame. Returns null for an ordinary stanza and
/// for a malformed internal frame; both are handled by the caller without
/// exposing frame bytes to a session.
pub fn decode(payload: []const u8) ?RoutedPayload {
    if (payload.len < header_len) return null;
    if (!std.mem.eql(u8, payload[0..magic.len], magic)) return null;

    const tag_len = readU32(payload[8..12]);
    const namespace_len = readU32(payload[12..16]);
    const type_len = readU32(payload[16..20]);
    const id_len = readU32(payload[20..24]);
    const from_len = readU32(payload[24..28]);
    const to_len = readU32(payload[28..32]);

    var pos: usize = header_len;
    const tag = take(payload, &pos, tag_len) orelse return null;
    const namespace = take(payload, &pos, namespace_len) orelse return null;
    const ty = take(payload, &pos, type_len) orelse return null;
    const id = take(payload, &pos, id_len) orelse return null;
    const from = take(payload, &pos, from_len) orelse return null;
    const to = take(payload, &pos, to_len) orelse return null;
    if (pos >= payload.len) return null;
    const stanza_xml = payload[pos..];
    if (stanza_xml[0] != '<') return null;

    return .{
        .stanza_tag = tag,
        .stanza_namespace = namespace,
        .stanza_type = ty,
        .stanza_id = id,
        .from_jid = from,
        .to_jid = to,
        .stanza_xml = stanza_xml,
    };
}

test "routed payload frame roundtrip" {
    const facts: Facts = .{
        .stanza_tag = "message",
        .stanza_namespace = "jabber:server",
        .stanza_type = "chat",
        .stanza_id = "id&1",
        .from_jid = "carol@example.com/res",
        .to_jid = "bob@localhost",
    };
    var header: [header_len]u8 = undefined;
    writeHeader(&header, facts);
    var parts: [part_count][]const u8 = undefined;
    fillParts(&parts, &header, facts, "<message><body>x</body></message>");

    var total: usize = 0;
    for (parts) |part| total += part.len;
    var buf: [256]u8 = undefined;
    var pos: usize = 0;
    for (parts) |part| {
        @memcpy(buf[pos .. pos + part.len], part);
        pos += part.len;
    }

    const decoded = decode(buf[0..total]).?;
    try std.testing.expectEqualStrings(facts.stanza_tag, decoded.stanza_tag);
    try std.testing.expectEqualStrings(facts.stanza_namespace, decoded.stanza_namespace);
    try std.testing.expectEqualStrings(facts.stanza_type, decoded.stanza_type);
    try std.testing.expectEqualStrings(facts.stanza_id, decoded.stanza_id);
    try std.testing.expectEqualStrings(facts.from_jid, decoded.from_jid);
    try std.testing.expectEqualStrings(facts.to_jid, decoded.to_jid);
    try std.testing.expectEqualStrings("<message><body>x</body></message>", decoded.stanza_xml);
}

test "routed payload decoder rejects ordinary stanzas and truncation" {
    try std.testing.expect(decode("<message/>") == null);
    try std.testing.expect(decode("XMPPRF01") == null);
    try std.testing.expect(decode("XMPPRF01" ++ [_]u8{0} ** 24) == null);
}
