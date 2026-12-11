//! Gate half of the readability report: turns measurements into findings
//! and decides which ones a change triggers.
//!
//! A finding triggers when the change makes it worse than the base tree: a
//! function, file or long-line count that crosses a limit it was under
//! (`new`), or one already over that limit that grows (`grown`). Findings that
//! did not get worse are `existing` debt and never trigger. A soft breach
//! with a `quality: allow` waiver is `waived`; waivers never accept a hard
//! breach. A moved function is matched by its body before its path and name,
//! and long lines are compared as tree-wide totals, so moving code does not
//! trigger. Files marked `quality: exempt` are not measured; a newly exempted
//! file is itself a soft finding, so an exemption is never quiet.

const std = @import("std");
const Allocator = std.mem.Allocator;
const analyze = @import("analyze.zig");

pub const Metric = enum {
    fn_lines,
    depth,
    locals,
    columns,
    file_lines,
    exempt,

    pub fn label(self: Metric) []const u8 {
        return switch (self) {
            .fn_lines => "function length",
            .depth => "block nesting",
            .locals => "locals",
            .columns => "lines over width",
            .file_lines => "file size",
            .exempt => "file exempted",
        };
    }
};

pub const Level = enum { soft, hard };

pub const Status = enum { new, grown, existing, waived };

pub const Finding = struct {
    metric: Metric,
    level: Level,
    status: Status,
    path: []const u8,
    name: []const u8 = "",
    line: u32 = 0,
    value: u32,
    base_value: ?u32,
    limit: u32,
    /// Waiver reason; on a hard finding it is recorded but not honored.
    reason: ?[]const u8 = null,

    pub fn triggers(self: Finding) bool {
        return self.status == .new or self.status == .grown;
    }
};

/// What a change triggered: `hard` blocks, `soft` is loud.
pub const Verdict = struct {
    hard: u32 = 0,
    soft: u32 = 0,
};

pub fn verdict(findings: []const Finding) Verdict {
    var v: Verdict = .{};
    for (findings) |f| {
        if (!f.triggers()) continue;
        switch (f.level) {
            .hard => v.hard += 1,
            .soft => v.soft += 1,
        }
    }
    return v;
}

/// Findings for `head`, classified against `base` (null: nothing triggers).
pub fn compare(
    arena: Allocator,
    head: analyze.Tree,
    base: ?analyze.Tree,
    limits: analyze.Limits,
    gates: []const analyze.FileGate,
) ![]const Finding {
    var out: std.ArrayList(Finding) = .empty;
    const base_index = if (base) |b| try FnIndex.init(arena, b.fns) else null;
    for (head.fns) |f| {
        if (isExempt(head.files, f.path)) continue;
        const base_fn = if (base_index) |idx| idx.match(f) else null;
        try fnFindings(arena, &out, f, base_fn, base != null, limits);
    }
    for (head.files) |file| {
        if (file.generated or file.parse_errors > 0) continue;
        const base_file = if (base) |b| findFile(b.files, file.path) else null;
        if (file.exempt) |reason| {
            try exemptFinding(arena, &out, file.path, reason, base_file, base != null);
            continue;
        }
        const limit = fileLimit(file.path, limits, gates);
        try fileFinding(arena, &out, file, base_file, base != null, limit);
    }
    try widthFindings(arena, &out, head, base, limits.columns);
    return out.items;
}

fn fileLimit(
    path: []const u8,
    limits: analyze.Limits,
    gates: []const analyze.FileGate,
) analyze.Pair {
    for (gates) |g| {
        if (std.mem.startsWith(u8, path, g.prefix)) return g.limit;
    }
    return limits.file_lines;
}

fn isExempt(files: []const analyze.FileStat, path: []const u8) bool {
    const file = findFile(files, path) orelse return false;
    return file.exempt != null;
}

/// An exempt file is listed every run; becoming exempt is a soft trigger.
fn exemptFinding(
    arena: Allocator,
    out: *std.ArrayList(Finding),
    path: []const u8,
    reason: []const u8,
    base_file: ?analyze.FileStat,
    have_base: bool,
) !void {
    const was_exempt = if (base_file) |b| b.exempt != null else false;
    try out.append(arena, .{
        .metric = .exempt,
        .level = .soft,
        .status = if (have_base and !was_exempt) .new else .existing,
        .path = path,
        .value = 0,
        .base_value = null,
        .limit = 0,
        .reason = reason,
    });
}

fn findFile(files: []const analyze.FileStat, path: []const u8) ?analyze.FileStat {
    for (files) |f| {
        if (std.mem.eql(u8, f.path, path)) return f;
    }
    return null;
}

/// Base functions, matched in order: by body (a moved function, even into a
/// file that already defines the same name), by path and name (an edited
/// function), then by name when it is unique in the base tree (a function
/// moved and edited). Bodies and names that occur more than once in the base
/// are not used for matching.
const FnIndex = struct {
    by_body: std.AutoHashMapUnmanaged(u64, ?analyze.FnStat),
    by_path: std.StringHashMapUnmanaged(analyze.FnStat),
    by_name: std.StringHashMapUnmanaged(?analyze.FnStat),

    fn init(arena: Allocator, fns: []const analyze.FnStat) !FnIndex {
        var idx: FnIndex = .{ .by_body = .empty, .by_path = .empty, .by_name = .empty };
        for (fns) |f| {
            try idx.by_path.put(arena, try key(arena, f), f);
            const name_slot = try idx.by_name.getOrPut(arena, f.name);
            name_slot.value_ptr.* = if (name_slot.found_existing) null else f;
            const body_slot = try idx.by_body.getOrPut(arena, f.body_hash);
            body_slot.value_ptr.* = if (body_slot.found_existing) null else f;
        }
        return idx;
    }

    fn match(self: FnIndex, f: analyze.FnStat) ?analyze.FnStat {
        if (self.by_body.get(f.body_hash)) |hit| {
            if (hit) |same_body| return same_body;
        }
        var buf: [1024]u8 = undefined;
        const k = std.fmt.bufPrint(&buf, "{s}\x00{s}", .{ f.path, f.name }) catch return null;
        if (self.by_path.get(k)) |hit| return hit;
        const by_name = self.by_name.get(f.name) orelse return null;
        return by_name;
    }

    fn key(arena: Allocator, f: analyze.FnStat) ![]const u8 {
        return std.fmt.allocPrint(arena, "{s}\x00{s}", .{ f.path, f.name });
    }
};

fn fnFindings(
    arena: Allocator,
    out: *std.ArrayList(Finding),
    f: analyze.FnStat,
    base_fn: ?analyze.FnStat,
    have_base: bool,
    limits: analyze.Limits,
) !void {
    const Row = struct { m: Metric, v: u32, b: ?u32, lim: analyze.Pair, w: ?[]const u8 };
    const metrics = [_]Row{
        .{
            .m = .fn_lines,
            .v = f.lines,
            .b = if (base_fn) |b| b.lines else null,
            .lim = limits.fn_lines,
            .w = f.waivers.fn_lines,
        },
        .{
            .m = .depth,
            .v = f.depth,
            .b = if (base_fn) |b| b.depth else null,
            .lim = limits.depth,
            .w = f.waivers.depth,
        },
        .{
            .m = .locals,
            .v = f.locals,
            .b = if (base_fn) |b| b.locals else null,
            .lim = limits.locals,
            .w = f.waivers.locals,
        },
    };
    for (metrics) |m| {
        const finding = classify(m.v, m.b, have_base, m.lim, m.w) orelse continue;
        var full = finding;
        full.metric = m.m;
        full.path = f.path;
        full.name = f.name;
        full.line = f.line;
        try out.append(arena, full);
    }
}

fn fileFinding(
    arena: Allocator,
    out: *std.ArrayList(Finding),
    file: analyze.FileStat,
    base_file: ?analyze.FileStat,
    have_base: bool,
    limit: analyze.Pair,
) !void {
    const base_value = if (base_file) |b| b.attributed_lines else null;
    const value = file.attributed_lines;
    var finding = classify(value, base_value, have_base, limit, file.file_waiver) orelse return;
    finding.metric = .file_lines;
    finding.path = file.path;
    try out.append(arena, finding);
}

/// Classify one measured value against its soft and hard limits. Returns
/// null when the value is within the soft limit. The metric and location are
/// filled in by the caller.
fn classify(
    value: u32,
    base_value: ?u32,
    have_base: bool,
    limit: analyze.Pair,
    waiver: ?[]const u8,
) ?Finding {
    if (value <= limit.soft) return null;
    const level: Level = if (value > limit.hard) .hard else .soft;
    const bound = if (level == .hard) limit.hard else limit.soft;
    var status: Status = .existing;
    if (have_base) {
        if (base_value == null or base_value.? <= bound) {
            status = .new;
        } else if (value > base_value.?) {
            status = .grown;
        }
    }
    if (level == .soft and waiver != null) status = .waived;
    return .{
        .metric = .fn_lines,
        .level = level,
        .status = status,
        .path = "",
        .value = value,
        .base_value = base_value,
        .limit = bound,
        .reason = waiver,
    };
}

/// Long lines compared as tree-wide totals per level.
fn widthFindings(
    arena: Allocator,
    out: *std.ArrayList(Finding),
    head: analyze.Tree,
    base: ?analyze.Tree,
    width: analyze.Pair,
) !void {
    for ([_]Level{ .soft, .hard }) |level| {
        const head_total = widthTotal(head.files, level);
        if (head_total == 0) continue;
        const base_total: ?u32 = if (base) |b| widthTotal(b.files, level) else null;
        var status: Status = .existing;
        if (base_total) |b| {
            if (head_total > b) status = if (b == 0) .new else .grown;
        }
        try out.append(arena, .{
            .metric = .columns,
            .level = level,
            .status = status,
            .path = "(all files)",
            .value = head_total,
            .base_value = base_total,
            .limit = if (level == .hard) width.hard else width.soft,
        });
    }
}

pub fn widthTotal(files: []const analyze.FileStat, level: Level) u32 {
    var total: u32 = 0;
    for (files) |f| {
        if (f.exempt != null) continue;
        total += @intCast(switch (level) {
            .soft => f.over_soft_width.len,
            .hard => f.over_hard_width.len,
        });
    }
    return total;
}

/// Per-file long-line counts that grew against the base tree, for the
/// report detail under a triggered width finding.
pub const WidthGrowth = struct {
    path: []const u8,
    lines: []const u32,
    base_count: u32,
};

pub fn widthGrowth(
    arena: Allocator,
    head: analyze.Tree,
    base: analyze.Tree,
    level: Level,
) ![]const WidthGrowth {
    var out: std.ArrayList(WidthGrowth) = .empty;
    for (head.files) |f| {
        const lines = switch (level) {
            .soft => f.over_soft_width,
            .hard => f.over_hard_width,
        };
        const base_file = findFile(base.files, f.path);
        const base_count: u32 = if (base_file) |b| @intCast(switch (level) {
            .soft => b.over_soft_width.len,
            .hard => b.over_hard_width.len,
        }) else 0;
        if (lines.len > base_count) {
            try out.append(arena, .{ .path = f.path, .lines = lines, .base_count = base_count });
        }
    }
    return out.items;
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

const lim: analyze.Pair = .{ .soft = 70, .hard = 100 };

test "classify: within the soft limit is not a finding" {
    try testing.expect(classify(70, 200, true, lim, null) == null);
}

test "classify: without a base nothing triggers" {
    const f = classify(150, null, false, lim, null).?;
    try testing.expectEqual(Level.hard, f.level);
    try testing.expectEqual(Status.existing, f.status);
    try testing.expect(!f.triggers());
}

test "classify: crossing a limit is new, growing past it is grown, unchanged is existing" {
    try testing.expectEqual(Status.new, classify(80, null, true, lim, null).?.status);
    try testing.expectEqual(Status.new, classify(80, 60, true, lim, null).?.status);
    try testing.expectEqual(Status.grown, classify(85, 80, true, lim, null).?.status);
    try testing.expectEqual(Status.existing, classify(80, 80, true, lim, null).?.status);
    try testing.expectEqual(Status.existing, classify(75, 80, true, lim, null).?.status);
}

test "classify: crossing the hard limit from soft debt is a new hard finding" {
    const f = classify(110, 90, true, lim, null).?;
    try testing.expectEqual(Level.hard, f.level);
    try testing.expectEqual(Status.new, f.status);
    try testing.expectEqual(@as(u32, 100), f.limit);
}

test "classify: a waiver accepts a soft breach but never a hard one" {
    const soft = classify(80, null, true, lim, "flat dispatch").?;
    try testing.expectEqual(Status.waived, soft.status);
    try testing.expect(!soft.triggers());
    const hard = classify(120, null, true, lim, "flat dispatch").?;
    try testing.expectEqual(Status.new, hard.status);
    try testing.expect(hard.triggers());
    try testing.expectEqualStrings("flat dispatch", hard.reason.?);
}

test "compare: a move into a file that already defines the name matches by body" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // The reviewer's probe: a long deinit moves from a.zig into b.zig, which
    // already has a short deinit of its own.
    var base_fns = [_]analyze.FnStat{
        .{ .path = "a.zig", .name = "deinit", .line = 1, .lines = 122, .depth = 1, .locals = 120, .body_hash = 0xA },
        .{ .path = "b.zig", .name = "deinit", .line = 1, .lines = 3, .depth = 0, .locals = 1, .body_hash = 0xB },
    };
    var head_fns = [_]analyze.FnStat{
        .{ .path = "b.zig", .name = "deinit", .line = 1, .lines = 122, .depth = 1, .locals = 120, .body_hash = 0xA },
    };
    var files = [_]analyze.FileStat{ .{ .path = "a.zig" }, .{ .path = "b.zig" } };
    const base: analyze.Tree = .{ .files = &files, .fns = &base_fns };
    const head: analyze.Tree = .{ .files = &files, .fns = &head_fns };
    const findings = try compare(arena, head, base, .{}, &.{});
    for (findings) |f| try testing.expectEqual(Status.existing, f.status);
    try testing.expectEqual(Verdict{ .hard = 0, .soft = 0 }, verdict(findings));
}

test "compare: a newly exempt file is a soft finding and is not measured" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var base_files = [_]analyze.FileStat{.{ .path = "m.zig", .attributed_lines = 10 }};
    var head_files = [_]analyze.FileStat{.{ .path = "m.zig", .attributed_lines = 5000, .exempt = "one-off" }};
    var head_fns = [_]analyze.FnStat{
        .{ .path = "m.zig", .name = "plan", .line = 1, .lines = 300, .depth = 9, .locals = 50 },
    };
    const base: analyze.Tree = .{ .files = &base_files, .fns = &.{} };
    const head: analyze.Tree = .{ .files = &head_files, .fns = &head_fns };
    const findings = try compare(arena, head, base, .{}, &.{});
    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(Metric.exempt, findings[0].metric);
    try testing.expectEqual(Status.new, findings[0].status);
    try testing.expectEqual(Verdict{ .hard = 0, .soft = 1 }, verdict(findings));
}

test "compare: moved functions match by unique name; width compares totals" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var base_fns = [_]analyze.FnStat{
        .{ .path = "src/main.zig", .name = "loopPass", .line = 10, .lines = 90, .depth = 2, .locals = 3 },
        .{ .path = "src/main.zig", .name = "init", .line = 200, .lines = 20, .depth = 1, .locals = 2 },
    };
    var base_files = [_]analyze.FileStat{
        .{ .path = "src/main.zig", .over_soft_width = &.{ 3, 4 } },
    };
    var head_fns = [_]analyze.FnStat{
        .{ .path = "src/loop.zig", .name = "loopPass", .line = 5, .lines = 90, .depth = 2, .locals = 3 },
        .{ .path = "src/new.zig", .name = "fresh", .line = 1, .lines = 75, .depth = 1, .locals = 1 },
    };
    var head_files = [_]analyze.FileStat{
        .{ .path = "src/main.zig", .over_soft_width = &.{3} },
        .{ .path = "src/loop.zig", .over_soft_width = &.{9} },
    };
    const base: analyze.Tree = .{ .files = &base_files, .fns = &base_fns };
    const head: analyze.Tree = .{ .files = &head_files, .fns = &head_fns };
    const findings = try compare(arena, head, base, .{}, &.{});

    var moved: ?Finding = null;
    var fresh: ?Finding = null;
    var width: ?Finding = null;
    for (findings) |f| {
        if (std.mem.eql(u8, f.name, "loopPass")) moved = f;
        if (std.mem.eql(u8, f.name, "fresh")) fresh = f;
        if (f.metric == .columns) width = f;
    }
    try testing.expectEqual(Status.existing, moved.?.status);
    try testing.expectEqual(Status.new, fresh.?.status);
    try testing.expectEqual(Status.existing, width.?.status);
    try testing.expectEqual(Verdict{ .hard = 0, .soft = 1 }, verdict(findings));
}
