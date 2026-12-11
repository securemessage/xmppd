//! Readability report and gate for the Zig sources (doc/CODING_STYLE.md).
//!
//! `zig build quality-report` prints the report for src/ and lib/. With
//! `--base DIR` (a checkout of the target branch) it classifies every finding
//! against that tree, and `--fail-on soft|hard` turns the findings the change
//! made worse into a nonzero exit. CI runs it through
//! test/quality/readability.sh: the hard job blocks the merge, the soft job
//! goes red without blocking and posts the Markdown body (`--markdown FILE`)
//! as a pull request comment.
//!
//! Exit status: 0 when nothing selected by `--fail-on` triggered, 1 when it
//! did or a file did not parse, 2 for bad arguments. A root or file that
//! cannot be read is an error: the run stops instead of comparing against a
//! partial tree.

const std = @import("std");
const Allocator = std.mem.Allocator;
const analyze = @import("quality/analyze.zig");
const compare = @import("quality/compare.zig");
const render = @import("quality/render.zig");

const FailOn = enum { none, soft, hard };

/// The lib/xmppc file gate (doc/T197_QUALITY_SWEEP.md section 5.9), used
/// unless `--file-gate` replaces it.
const default_gates = [_]analyze.FileGate{
    .{ .prefix = "lib/xmppc/", .limit = .{ .soft = 600, .hard = 800 } },
};

const Options = struct {
    limits: analyze.Limits = .{},
    top: u32 = 25,
    all: bool = false,
    roots: []const []const u8 = &.{},
    gates: []const analyze.FileGate = &.{},
    base: ?[]const u8 = null,
    fail_on: FailOn = .none,
    markdown: ?[]const u8 = null,
    run_url: []const u8 = "",
};

pub fn main() !void {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const args = try std.process.argsAlloc(arena);
    const opts = parseArgs(arena, args[1..]) catch |err| {
        std.debug.print("quality-report: {s}\n{s}", .{ @errorName(err), usage });
        std.process.exit(2);
    };
    // Every failure below a read was printed with its path where it happened.
    const ctx = measure(arena, opts) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => std.process.exit(1),
    };
    try report(arena, opts, ctx);
    if (failed(opts.fail_on, ctx)) std.process.exit(1);
}

fn measure(arena: Allocator, opts: Options) !render.Context {
    const head = try analyze.analyzeTree(arena, "", opts.roots, opts.limits);
    const base = if (opts.base) |dir|
        try analyze.analyzeTree(arena, dir, opts.roots, opts.limits)
    else
        null;
    return .{
        .head = head,
        .base = base,
        .findings = try compare.compare(arena, head, base, opts.limits, opts.gates),
        .limits = opts.limits,
        .top = opts.top,
        .all = opts.all,
    };
}

fn report(arena: Allocator, opts: Options, ctx: render.Context) !void {
    var buf: [8192]u8 = undefined;
    // Streaming, not positional: a positional writer on a redirected stdout
    // would write from offset 0 over output already in the file.
    var stdout = std.fs.File.stdout().writerStreaming(&buf);
    try render.text(&stdout.interface, arena, ctx);
    try stdout.interface.flush();
    if (opts.markdown) |path| try writeMarkdown(arena, path, ctx, opts.run_url);
}

/// A file that does not parse was not measured, so a gating run cannot vouch
/// for the tree: it fails at either level.
fn failed(fail_on: FailOn, ctx: render.Context) bool {
    const v = compare.verdict(ctx.findings);
    const unparsed = render.unparsedCount(ctx) > 0;
    return switch (fail_on) {
        .none => false,
        .hard => v.hard > 0 or unparsed,
        .soft => v.hard + v.soft > 0 or unparsed,
    };
}

fn writeMarkdown(
    arena: Allocator,
    path: []const u8,
    ctx: render.Context,
    run_url: []const u8,
) !void {
    var file = try std.fs.cwd().createFile(path, .{});
    defer file.close();
    var buf: [8192]u8 = undefined;
    var fw = file.writer(&buf);
    try render.markdown(&fw.interface, arena, ctx, run_url);
    try fw.interface.flush();
}

const usage =
    \\usage: quality-report [options] <dir-or-file>...
    \\  --base DIR            compare against the same roots under DIR (target branch)
    \\  --fail-on soft|hard   exit 1 when the change crossed a limit at that level
    \\                        (soft includes hard)
    \\  --markdown FILE       write the pull request comment body to FILE
    \\  --run-url URL         link the job log from the comment
    \\  --fn-lines S:H        function length limits (default 70:100)
    \\  --depth S:H           block nesting limits (default 4:6)
    \\  --locals S:H          locals per function limits (default 10:20)
    \\  --columns S:H         line width limits (default 100:120)
    \\  --file-lines S:H      file size limits in code lines (default 2000:3000)
    \\  --file-gate P=S:H     file size limits for files under prefix P (replaces
    \\                        the default lib/xmppc/=600:800 gate)
    \\  --top N               entries per list (default 25)
    \\  --all                 list every finding instead of the top N
    \\
;

fn parseArgs(arena: Allocator, args: []const []const u8) !Options {
    var opts: Options = .{};
    var roots: std.ArrayList([]const u8) = .empty;
    var gates: std.ArrayList(analyze.FileGate) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--all")) {
            opts.all = true;
            continue;
        }
        if (!std.mem.startsWith(u8, arg, "--")) {
            try roots.append(arena, arg);
            continue;
        }
        i += 1;
        if (i == args.len) return error.MissingValue;
        try applyOption(arena, &opts, &gates, arg, args[i]);
    }
    if (roots.items.len == 0) return error.NoPaths;
    opts.roots = roots.items;
    opts.gates = if (gates.items.len > 0) gates.items else &default_gates;
    return opts;
}

fn applyOption(
    arena: Allocator,
    opts: *Options,
    gates: *std.ArrayList(analyze.FileGate),
    name: []const u8,
    value: []const u8,
) !void {
    const eql = std.mem.eql;
    if (eql(u8, name, "--base")) {
        opts.base = value;
    } else if (eql(u8, name, "--fail-on")) {
        opts.fail_on = std.meta.stringToEnum(FailOn, value) orelse return error.BadFailOn;
    } else if (eql(u8, name, "--markdown")) {
        opts.markdown = value;
    } else if (eql(u8, name, "--run-url")) {
        opts.run_url = value;
    } else if (eql(u8, name, "--fn-lines")) {
        opts.limits.fn_lines = try parsePair(value);
    } else if (eql(u8, name, "--depth")) {
        opts.limits.depth = try parsePair(value);
    } else if (eql(u8, name, "--locals")) {
        opts.limits.locals = try parsePair(value);
    } else if (eql(u8, name, "--columns")) {
        opts.limits.columns = try parsePair(value);
    } else if (eql(u8, name, "--file-lines")) {
        opts.limits.file_lines = try parsePair(value);
    } else if (eql(u8, name, "--file-gate")) {
        try gates.append(arena, try parseGate(value));
    } else if (eql(u8, name, "--top")) {
        opts.top = try std.fmt.parseInt(u32, value, 10);
    } else {
        return error.UnknownOption;
    }
}

/// `S:H`, a soft limit no greater than the hard limit.
fn parsePair(value: []const u8) !analyze.Pair {
    const colon = std.mem.indexOfScalar(u8, value, ':') orelse return error.BadLimitPair;
    const pair: analyze.Pair = .{
        .soft = try std.fmt.parseInt(u32, value[0..colon], 10),
        .hard = try std.fmt.parseInt(u32, value[colon + 1 ..], 10),
    };
    if (pair.soft > pair.hard) return error.BadLimitPair;
    return pair;
}

fn parseGate(value: []const u8) !analyze.FileGate {
    const eq = std.mem.lastIndexOfScalar(u8, value, '=') orelse return error.BadFileGate;
    if (eq == 0) return error.BadFileGate;
    return .{ .prefix = value[0..eq], .limit = try parsePair(value[eq + 1 ..]) };
}

test {
    _ = analyze;
    _ = compare;
    _ = render;
}

test "arguments: limit pairs, gates, base and fail-on" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const opts = try parseArgs(arena, &.{
        "src",    "--fn-lines", "60:90",     "--file-gate", "lib/xmppc/=600:800",
        "--base", "../base",    "--fail-on", "hard",        "--all",
        "lib",
    });
    try std.testing.expectEqual(analyze.Pair{ .soft = 60, .hard = 90 }, opts.limits.fn_lines);
    try std.testing.expectEqualStrings("lib/xmppc/", opts.gates[0].prefix);
    try std.testing.expectEqual(@as(u32, 800), opts.gates[0].limit.hard);
    try std.testing.expectEqualStrings("../base", opts.base.?);
    try std.testing.expectEqual(FailOn.hard, opts.fail_on);
    try std.testing.expect(opts.all);
    try std.testing.expectEqual(@as(usize, 2), opts.roots.len);

    try std.testing.expectError(error.NoPaths, parseArgs(arena, &.{"--all"}));
    try std.testing.expectError(error.MissingValue, parseArgs(arena, &.{ "src", "--top" }));
    try std.testing.expectError(error.UnknownOption, parseArgs(arena, &.{ "src", "--bogus", "1" }));
    try std.testing.expectError(error.BadLimitPair, parsePair("100:70"));
    try std.testing.expectError(error.BadFailOn, parseArgs(arena, &.{ "src", "--fail-on", "loud" }));
}
