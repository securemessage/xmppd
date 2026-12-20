//! Output half of the readability report: the console report and the
//! Markdown body for the pull request comment, both rendered from the same
//! findings.

const std = @import("std");
const Allocator = std.mem.Allocator;
const analyze = @import("analyze.zig");
const compare = @import("compare.zig");

const Finding = compare.Finding;

pub const Context = struct {
    head: analyze.Tree,
    base: ?analyze.Tree,
    findings: []const Finding,
    limits: analyze.Limits,
    top: u32,
    all: bool,
};

const rule = "=" ** 78;

/// The console report: a loud banner per triggered level, the triggered
/// findings, waivers in force, then the existing debt and the tree summary.
pub fn text(w: *std.Io.Writer, arena: Allocator, ctx: Context) !void {
    const v = compare.verdict(ctx.findings);
    try banner(w, v, unparsedCount(ctx));
    try unparsedText(w, ctx);
    try triggeredText(w, arena, ctx);
    try waiversText(w, ctx.findings);
    try exemptText(w, ctx.findings);
    try generatedText(w, ctx.findings);
    try unprovenText(w, ctx.findings);
    try summaryText(w, arena, ctx);
    try debtText(w, arena, ctx);
}

fn banner(w: *std.Io.Writer, v: compare.Verdict, unparsed: u32) !void {
    if (v.hard > 0) {
        try w.print("{s}\nREADABILITY HARD LIMIT CROSSED: {d} finding(s). This blocks the merge.\n", .{ rule, v.hard });
        try w.print("Split the code; a waiver cannot accept a hard breach.\n{s}\n", .{rule});
    }
    if (v.soft > 0) {
        try w.print("{s}\nREADABILITY SOFT LIMIT CROSSED: {d} finding(s).\n", .{ rule, v.soft });
        try w.print("Split the code, or add `// quality: allow <metric> <reason>` above the function.\n{s}\n", .{rule});
    }
    if (v.hard > 0 or v.soft > 0) return;
    if (unparsed > 0) {
        try w.print("readability: NOT MEASURED: {d} file(s) do not parse\n", .{unparsed});
    } else {
        try w.print("readability: no limit crossed by this change\n", .{});
    }
}

/// Files that did not parse, in either tree. Nothing about them was
/// measured, so the run cannot vouch for them.
pub fn unparsedCount(ctx: Context) u32 {
    var n: u32 = 0;
    for (ctx.head.files) |f| n += @intFromBool(f.parse_errors > 0);
    if (ctx.base) |b| {
        for (b.files) |f| n += @intFromBool(f.parse_errors > 0);
    }
    return n;
}

fn unparsedText(w: *std.Io.Writer, ctx: Context) !void {
    if (unparsedCount(ctx) == 0) return;
    try w.print("{s}\nREADABILITY: FILES THAT DO NOT PARSE WERE NOT MEASURED\n", .{rule});
    for (ctx.head.files) |f| {
        if (f.parse_errors > 0) try w.print("  head: {s} ({d} parse errors)\n", .{ f.path, f.parse_errors });
    }
    if (ctx.base) |b| {
        for (b.files) |f| {
            if (f.parse_errors > 0) try w.print("  base: {s} ({d} parse errors)\n", .{ f.path, f.parse_errors });
        }
    }
    try w.print("{s}\n", .{rule});
}

fn exemptText(w: *std.Io.Writer, findings: []const Finding) !void {
    var any = false;
    for (findings) |f| {
        if (f.metric != .exempt) continue;
        if (!any) try w.print("\nExempt files (`quality: exempt`, not measured):\n", .{});
        any = true;
        const note = if (f.status == .new) "  NEW" else "";
        try w.print("  {s}: {s}{s}\n", .{ f.path, f.reason orelse "", note });
    }
}

fn generatedText(w: *std.Io.Writer, findings: []const Finding) !void {
    var any = false;
    for (findings) |f| {
        if (f.metric != .generated) continue;
        if (!any) try w.print("\nGenerated files (a repository tool's output, not measured):\n", .{});
        any = true;
        const note = if (f.status == .new) "  NEW" else "";
        try w.print("  {s}{s}\n", .{ f.path, note });
    }
}

fn unprovenText(w: *std.Io.Writer, findings: []const Finding) !void {
    var any = false;
    for (findings) |f| {
        if (f.metric != .unproven) continue;
        if (!any) try w.print("\nUnproven declaration identities (matched by exact content only, listed every run):\n", .{});
        any = true;
        const note = if (f.status == .new) "  NEW" else "";
        try w.print("  {s}:{d} {s}", .{ f.path, f.line, f.name });
        try countNote(w, f);
        try w.print(": {s}{s}\n", .{ f.reason orelse "", note });
    }
}

/// ` (2 declarations, was 1)` for an unproven-identity group, when the
/// count is not simply one in each tree.
fn countNote(w: *std.Io.Writer, f: Finding) !void {
    const was = f.base_value orelse f.value;
    if (f.value == 1 and was == 1) return;
    try w.print(" ({d} declaration{s}", .{ f.value, if (f.value == 1) "" else "s" });
    if (was != f.value) try w.print(", was {d}", .{was});
    try w.print(")", .{});
}

fn triggeredText(w: *std.Io.Writer, arena: Allocator, ctx: Context) !void {
    var any = false;
    for (ctx.findings) |f| {
        if (!f.triggers()) continue;
        if (!any) try w.print("\nTriggered by this change:\n", .{});
        any = true;
        if (f.metric == .exempt) {
            try w.print("  [soft] new file exempted: {s}: {s}\n", .{ f.path, f.reason orelse "" });
            continue;
        }
        if (f.metric == .generated) {
            try w.print("  [soft] new generated file skipped: {s}\n", .{f.path});
            continue;
        }
        if (f.metric == .unproven) {
            try w.print("  [soft] {s} unproven identity: {s}:{d} {s}", .{ @tagName(f.status), f.path, f.line, f.name });
            try countNote(w, f);
            try w.print(": {s}\n", .{f.reason orelse ""});
            continue;
        }
        try w.print("  [{s}] {s} {s}: {s}", .{ @tagName(f.level), @tagName(f.status), f.metric.label(), f.path });
        if (f.line > 0) try w.print(":{d} {s}", .{ f.line, f.name });
        try w.print(" is {d} (limit {d}", .{ f.value, f.limit });
        if (f.base_value) |b| try w.print(", was {d}", .{b});
        try w.print(")\n", .{});
        if (f.metric == .columns) try widthDetail(w, arena, ctx, f.level);
    }
}

fn widthDetail(w: *std.Io.Writer, arena: Allocator, ctx: Context, level: compare.Level) !void {
    const base = ctx.base orelse return;
    for (try compare.widthGrowth(arena, ctx.head, base, level)) |g| {
        try w.print("      {s}: {d} long line(s), was {d}; lines", .{ g.path, g.lines.len, g.base_count });
        for (g.lines[0..@min(g.lines.len, 20)]) |line| try w.print(" {d}", .{line});
        if (g.lines.len > 20) try w.print(" ...", .{});
        try w.print("\n", .{});
    }
}

fn waiversText(w: *std.Io.Writer, findings: []const Finding) !void {
    var any = false;
    for (findings) |f| {
        if (f.metric == .exempt or f.metric == .unproven) continue;
        const reason = f.reason orelse continue;
        if (!any) try w.print("\nWaivers (`quality: allow`):\n", .{});
        any = true;
        const note = if (f.level == .hard) "  REJECTED, hard limit" else "";
        try w.print("  {s}:{d} {s} {s} {d}: {s}{s}\n", .{
            f.path, f.line, f.name, f.metric.label(), f.value, reason, note,
        });
    }
}

fn summaryText(w: *std.Io.Writer, arena: Allocator, ctx: Context) !void {
    var files: u32 = 0;
    var generated: u32 = 0;
    var code: u64 = 0;
    var tests: u64 = 0;
    var strings: u64 = 0;
    for (ctx.head.files) |f| {
        if (f.generated) {
            generated += 1;
            continue;
        }
        files += 1;
        code += f.code_lines;
        tests += f.test_lines;
        strings += f.long_string_lines;
    }
    try w.print("\nTree: {d} files ({d} generated skipped, {d} not parsed), {d} code lines, {d} test lines\n", .{
        files, generated, unparsedCount(ctx), code, tests,
    });
    try w.print("Long lines: {d} over {d} columns, {d} over {d}; {d} more hold a string literal (exempt)\n", .{
        compare.widthTotal(ctx.head.files, .soft), ctx.limits.columns.soft,
        compare.widthTotal(ctx.head.files, .hard), ctx.limits.columns.hard,
        strings,
    });
    if (ctx.head.fns.len == 0) return;
    const lens = try arena.alloc(u32, ctx.head.fns.len);
    for (ctx.head.fns, lens) |f, *len| len.* = f.lines;
    std.mem.sort(u32, lens, {}, std.sort.asc(u32));
    try w.print("Functions: {d}; length median {d}, p90 {d}, p99 {d}, max {d}\n", .{
        lens.len,
        percentile(lens, 50),
        percentile(lens, 90),
        percentile(lens, 99),
        lens[lens.len - 1],
    });
}

fn percentile(sorted: []const u32, p: u32) u32 {
    return sorted[(sorted.len - 1) * p / 100];
}

/// Findings that did not get worse, largest first, per metric.
fn debtText(w: *std.Io.Writer, arena: Allocator, ctx: Context) !void {
    for ([_]compare.Metric{ .fn_lines, .depth, .locals, .file_lines }) |metric| {
        var list: std.ArrayList(Finding) = .empty;
        var hard: u32 = 0;
        for (ctx.findings) |f| {
            if (f.metric != metric or f.triggers()) continue;
            try list.append(arena, f);
            hard += @intFromBool(f.level == .hard);
        }
        try w.print("\nExisting debt, {s}: {d} over the soft limit, {d} of them over the hard limit\n", .{
            metric.label(), list.items.len, hard,
        });
        std.mem.sort(Finding, list.items, {}, moreValue);
        const shown = if (ctx.all) list.items.len else @min(list.items.len, ctx.top);
        for (list.items[0..shown]) |f| {
            try w.print("  {d:>5}  [{s}] {s}", .{ f.value, @tagName(f.level), f.path });
            if (f.line > 0) try w.print(":{d} {s}", .{ f.line, f.name });
            try w.print("\n", .{});
        }
        if (shown < list.items.len) {
            try w.print("  ... {d} more (--all lists every one)\n", .{list.items.len - shown});
        }
    }
}

fn moreValue(_: void, a: Finding, b: Finding) bool {
    if (a.value != b.value) return a.value > b.value;
    const order = std.mem.order(u8, a.path, b.path);
    if (order != .eq) return order == .lt;
    return a.line < b.line;
}

pub const comment_marker = "<!-- readability-report -->";

/// Markdown body for the pull request comment. `run_url` links the job log.
pub fn markdown(w: *std.Io.Writer, arena: Allocator, ctx: Context, run_url: []const u8) !void {
    const v = compare.verdict(ctx.findings);
    try w.print("{s}\n", .{comment_marker});
    if (unparsedCount(ctx) > 0) {
        try w.print("## :no_entry: Readability: {d} file(s) do not parse and were not measured\n\n", .{
            unparsedCount(ctx),
        });
        try w.print("See the job log for the paths.\n", .{});
        if (run_url.len > 0) try w.print("\nFull report: {s}\n", .{run_url});
        return;
    }
    if (v.hard > 0) {
        try w.print("## :no_entry: Readability: {d} hard limit(s) crossed (blocks merge)\n\n", .{v.hard});
    } else if (v.soft > 0) {
        try w.print("## :warning: Readability: {d} soft limit(s) crossed\n\n", .{v.soft});
    } else {
        try w.print("## :white_check_mark: Readability: no limit crossed\n\n", .{});
        try w.print("The findings reported earlier on this pull request are resolved.\n", .{});
        return;
    }
    try w.print("| Level | Change | Measure | Where | Value | Limit | Base |\n", .{});
    try w.print("|---|---|---|---|---|---|---|\n", .{});
    for (ctx.findings) |f| {
        if (!f.triggers()) continue;
        if (f.metric == .exempt) {
            try w.print("| soft | new | file exempted | `{s}` | {s} | | |\n", .{ f.path, f.reason orelse "" });
            continue;
        }
        if (f.metric == .generated) {
            try w.print("| soft | new | generated file skipped | `{s}` | | | |\n", .{f.path});
            continue;
        }
        if (f.metric == .unproven) {
            try w.print("| soft | {s} | unproven identity | `{s}:{d}` `{s}`", .{ @tagName(f.status), f.path, f.line, f.name });
            try countNote(w, f);
            try w.print(" | {s} | | |\n", .{f.reason orelse ""});
            continue;
        }
        try w.print("| {s} | {s} | {s} | `{s}", .{ @tagName(f.level), @tagName(f.status), f.metric.label(), f.path });
        if (f.line > 0) try w.print(":{d}` `{s}`", .{ f.line, f.name }) else try w.print("`", .{});
        try w.print(" | {d} | {d} | ", .{ f.value, f.limit });
        if (f.base_value) |b| try w.print("{d} |\n", .{b}) else try w.print("new |\n", .{});
    }
    try waiversMarkdown(w, ctx.findings);
    try w.print("\nHard limits block the merge and cannot be waived. A soft breach needs the code ", .{});
    try w.print("split or a `// quality: allow <metric> <reason>` comment above the function ", .{});
    try w.print("(`//! quality: allow file-lines <reason>` for a file). Standard: `doc/CODING_STYLE.md`.\n", .{});
    _ = arena;
    if (run_url.len > 0) try w.print("\nFull report: {s}\n", .{run_url});
}

fn waiversMarkdown(w: *std.Io.Writer, findings: []const Finding) !void {
    var any = false;
    for (findings) |f| {
        if (f.metric == .exempt or f.metric == .unproven) continue;
        const reason = f.reason orelse continue;
        if (!any) try w.print("\n**Waivers in force**\n\n", .{});
        any = true;
        const note = if (f.level == .hard) " (rejected: hard limit)" else "";
        try w.print("- `{s}:{d}` `{s}` {s} {d}: {s}{s}\n", .{
            f.path, f.line, f.name, f.metric.label(), f.value, reason, note,
        });
    }
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

test "markdown: a triggered hard finding is a blocking heading and a table row" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const findings = [_]Finding{
        .{
            .metric = .fn_lines,
            .level = .hard,
            .status = .new,
            .path = "src/a.zig",
            .name = "big",
            .line = 7,
            .value = 130,
            .base_value = null,
            .limit = 100,
        },
        .{
            .metric = .fn_lines,
            .level = .soft,
            .status = .existing,
            .path = "src/b.zig",
            .name = "old",
            .line = 3,
            .value = 80,
            .base_value = 80,
            .limit = 70,
        },
    };
    var out: std.Io.Writer.Allocating = .init(arena);
    const ctx: Context = .{
        .head = .{ .files = &.{}, .fns = &.{} },
        .base = null,
        .findings = &findings,
        .limits = .{},
        .top = 25,
        .all = false,
    };
    try markdown(&out.writer, arena, ctx, "https://example.invalid/run/1");
    const body = out.written();
    try testing.expect(std.mem.startsWith(u8, body, comment_marker));
    try testing.expect(std.mem.indexOf(u8, body, "1 hard limit(s) crossed") != null);
    try testing.expect(std.mem.indexOf(u8, body, "`src/a.zig:7` `big`") != null);
    try testing.expect(std.mem.indexOf(u8, body, "src/b.zig") == null);
}
