//! Advisory readability report for the Zig sources (doc/CODING_STYLE.md).
//!
//! `zig build quality-report` runs it over src/ and lib/. Each file is parsed
//! with std.zig.Ast and measured against the limits in doc/CODING_STYLE.md:
//! function length, block nesting, locals per function, line width, per-file
//! code and test volume, and per-prefix file gates (the lib/xmppc gate).
//!
//! Lengths count lines that hold code. Comments, doc comments, blank lines
//! and test blocks are not counted. A function that returns `type` is a type
//! constructor, so its methods are measured instead of the whole body. Files
//! whose header says "do not edit" are generated and skipped. Nesting counts
//! block braces only; struct, array and container literals are not blocks.
//!
//! Findings never change the exit status. Only bad arguments exit nonzero.

const std = @import("std");
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;

pub const Limits = struct {
    fn_lines: u32 = 70,
    columns: u32 = 100,
    depth: u32 = 4,
    locals: u32 = 10,
};

pub const FileGate = struct {
    prefix: []const u8,
    max_code_lines: u32,
};

pub const FnStat = struct {
    path: []const u8,
    name: []const u8,
    line: u32,
    lines: u32,
    depth: u32,
    locals: u32,
};

pub const FileStat = struct {
    path: []const u8,
    total_lines: u32 = 0,
    code_lines: u32 = 0,
    test_lines: u32 = 0,
    /// Lines over the column limit that hold no string literal.
    long_lines: u32 = 0,
    /// Lines over the column limit that hold a string literal: log and
    /// error text is never split (it must stay searchable), so these are
    /// reported apart.
    long_string_lines: u32 = 0,
    generated: bool = false,
    parse_errors: u32 = 0,
};

const Options = struct {
    limits: Limits = .{},
    top: u32 = 25,
    all: bool = false,
    roots: []const []const u8 = &.{},
    gates: []const FileGate = &.{},
};

const TokenRange = struct {
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
};

/// Per-line facts for one source file, indexed by zero-based line number.
const LineMap = struct {
    starts: []const u32,
    code: []bool,
    in_test: []bool,
    string: []bool,

    fn init(arena: Allocator, source: []const u8) !LineMap {
        var starts: std.ArrayList(u32) = .empty;
        try starts.append(arena, 0);
        for (source, 0..) |c, i| {
            if (c == '\n' and i + 1 < source.len) try starts.append(arena, @intCast(i + 1));
        }
        const n = starts.items.len;
        const map: LineMap = .{
            .starts = starts.items,
            .code = try arena.alloc(bool, n),
            .in_test = try arena.alloc(bool, n),
            .string = try arena.alloc(bool, n),
        };
        @memset(map.code, false);
        @memset(map.in_test, false);
        @memset(map.string, false);
        return map;
    }

    /// Zero-based line holding byte `offset`.
    fn lineOf(self: LineMap, offset: u32) u32 {
        var lo: usize = 0;
        var hi: usize = self.starts.len;
        while (hi - lo > 1) {
            const mid = lo + (hi - lo) / 2;
            if (self.starts[mid] <= offset) lo = mid else hi = mid;
        }
        return @intCast(lo);
    }

    /// Text of line `i` without its newline.
    fn text(self: LineMap, source: []const u8, i: usize) []const u8 {
        const start = self.starts[i];
        var end: usize = if (i + 1 < self.starts.len) self.starts[i + 1] - 1 else source.len;
        if (end > start and source[end - 1] == '\n') end -= 1;
        return source[start..end];
    }
};

/// Everything the per-function measurement needs about one parsed file.
const FileCtx = struct {
    tree: *const Ast,
    map: LineMap,
    path: []const u8,
    tests: []const TokenRange,
    /// Main tokens of every local or nested var/const declaration, sorted.
    locals: []const Ast.TokenIndex,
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

    var files: std.ArrayList(FileStat) = .empty;
    var fns: std.ArrayList(FnStat) = .empty;
    for (try collectPaths(arena, opts.roots)) |path| {
        const stat = analyzeFile(arena, path, &fns, opts.limits) catch |err| {
            std.debug.print("quality-report: cannot read {s}: {s}\n", .{ path, @errorName(err) });
            continue;
        };
        try files.append(arena, stat);
    }

    var buf: [8192]u8 = undefined;
    var stdout = std.fs.File.stdout().writer(&buf);
    try printReport(&stdout.interface, arena, opts, files.items, fns.items);
    try stdout.interface.flush();
}

const usage =
    \\usage: quality-report [options] <dir-or-file>...
    \\  --fn-lines N     function length limit (default 70)
    \\  --columns N      line width limit (default 100)
    \\  --depth N        block nesting limit inside a function (default 4)
    \\  --locals N       locals per function limit (default 10)
    \\  --top N          entries per list (default 25)
    \\  --all            list every finding instead of the top N
    \\  --file-gate P=N  report files under prefix P with more than N code lines
    \\
;

fn parseArgs(arena: Allocator, args: []const []const u8) !Options {
    var opts: Options = .{};
    var roots: std.ArrayList([]const u8) = .empty;
    var gates: std.ArrayList(FileGate) = .empty;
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
        const value = args[i];
        if (std.mem.eql(u8, arg, "--fn-lines")) {
            opts.limits.fn_lines = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, arg, "--columns")) {
            opts.limits.columns = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, arg, "--depth")) {
            opts.limits.depth = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, arg, "--locals")) {
            opts.limits.locals = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, arg, "--top")) {
            opts.top = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, arg, "--file-gate")) {
            try gates.append(arena, try parseGate(value));
        } else {
            return error.UnknownOption;
        }
    }
    if (roots.items.len == 0) return error.NoPaths;
    opts.roots = roots.items;
    opts.gates = gates.items;
    return opts;
}

fn parseGate(value: []const u8) !FileGate {
    const eq = std.mem.lastIndexOfScalar(u8, value, '=') orelse return error.BadFileGate;
    if (eq == 0) return error.BadFileGate;
    return .{
        .prefix = value[0..eq],
        .max_code_lines = try std.fmt.parseInt(u32, value[eq + 1 ..], 10),
    };
}

/// Every .zig file under the roots, sorted, skipping build output.
fn collectPaths(arena: Allocator, roots: []const []const u8) ![]const []const u8 {
    var paths: std.ArrayList([]const u8) = .empty;
    for (roots) |root| {
        const stat = try std.fs.cwd().statFile(root);
        if (stat.kind != .directory) {
            try paths.append(arena, root);
            continue;
        }
        var dir = try std.fs.cwd().openDir(root, .{ .iterate = true });
        defer dir.close();
        var walker = try dir.walk(arena);
        defer walker.deinit();
        while (try walker.next()) |entry| {
            if (entry.kind != .file or !std.mem.endsWith(u8, entry.path, ".zig")) continue;
            if (isBuildOutput(entry.path)) continue;
            try paths.append(arena, try std.fs.path.join(arena, &.{ root, entry.path }));
        }
    }
    std.mem.sort([]const u8, paths.items, {}, lessPath);
    return paths.items;
}

fn isBuildOutput(path: []const u8) bool {
    var it = std.mem.splitScalar(u8, path, std.fs.path.sep);
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, ".zig-cache") or std.mem.eql(u8, part, "zig-out")) return true;
    }
    return false;
}

fn lessPath(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn analyzeFile(
    arena: Allocator,
    path: []const u8,
    fns: *std.ArrayList(FnStat),
    limits: Limits,
) !FileStat {
    const max_bytes = 64 * 1024 * 1024;
    const source = try std.fs.cwd().readFileAllocOptions(
        arena,
        path,
        max_bytes,
        null,
        std.mem.Alignment.of(u8),
        0,
    );
    return analyzeSource(arena, path, source, fns, limits);
}

/// Measure one file: appends its functions to `fns`, returns the file totals.
pub fn analyzeSource(
    arena: Allocator,
    path: []const u8,
    source: [:0]const u8,
    fns: *std.ArrayList(FnStat),
    limits: Limits,
) !FileStat {
    var stat: FileStat = .{ .path = path };
    if (isGenerated(source)) {
        stat.generated = true;
        return stat;
    }
    const tree = try Ast.parse(arena, source, .zig);
    stat.parse_errors = @intCast(tree.errors.len);
    if (stat.parse_errors > 0) return stat;

    const map = try LineMap.init(arena, source);
    markTokens(&tree, map);
    const ctx: FileCtx = .{
        .tree = &tree,
        .map = map,
        .path = path,
        .tests = try collectTests(arena, &tree, map),
        .locals = try collectLocals(arena, &tree),
    };
    try collectFns(arena, &ctx, fns);
    countLines(&stat, map, source, limits.columns);
    return stat;
}

/// A generated file says so in its header ("do not edit").
fn isGenerated(source: []const u8) bool {
    const head = source[0..@min(source.len, 600)];
    return std.ascii.indexOfIgnoreCase(head, "do not edit") != null;
}

fn markTokens(tree: *const Ast, map: LineMap) void {
    const tags = tree.tokens.items(.tag);
    const starts = tree.tokens.items(.start);
    for (tags, starts) |tag, start| {
        switch (tag) {
            .doc_comment, .container_doc_comment, .eof => continue,
            else => {},
        }
        const line = map.lineOf(start);
        map.code[line] = true;
        switch (tag) {
            .string_literal, .multiline_string_literal_line => map.string[line] = true,
            else => {},
        }
    }
}

fn collectTests(arena: Allocator, tree: *const Ast, map: LineMap) ![]const TokenRange {
    var ranges: std.ArrayList(TokenRange) = .empty;
    for (0..tree.nodes.len) |i| {
        const node: Ast.Node.Index = @enumFromInt(i);
        if (tree.nodeTag(node) != .test_decl) continue;
        const range: TokenRange = .{ .first = tree.firstToken(node), .last = tree.lastToken(node) };
        try ranges.append(arena, range);
        const first_line = map.lineOf(tree.tokenStart(range.first));
        const last_line = map.lineOf(tree.tokenStart(range.last));
        @memset(map.in_test[first_line .. last_line + 1], true);
    }
    return ranges.items;
}

fn collectLocals(arena: Allocator, tree: *const Ast) ![]const Ast.TokenIndex {
    var tokens: std.ArrayList(Ast.TokenIndex) = .empty;
    for (0..tree.nodes.len) |i| {
        const node: Ast.Node.Index = @enumFromInt(i);
        switch (tree.nodeTag(node)) {
            .local_var_decl, .simple_var_decl, .aligned_var_decl => {
                try tokens.append(arena, tree.nodeMainToken(node));
            },
            else => {},
        }
    }
    std.mem.sort(Ast.TokenIndex, tokens.items, {}, std.sort.asc(Ast.TokenIndex));
    return tokens.items;
}

fn collectFns(arena: Allocator, ctx: *const FileCtx, fns: *std.ArrayList(FnStat)) !void {
    for (0..ctx.tree.nodes.len) |i| {
        const node: Ast.Node.Index = @enumFromInt(i);
        if (ctx.tree.nodeTag(node) != .fn_decl) continue;
        if (measureFn(ctx, node)) |stat| try fns.append(arena, stat);
    }
}

fn measureFn(ctx: *const FileCtx, node: Ast.Node.Index) ?FnStat {
    const tree = ctx.tree;
    var buf: [1]Ast.Node.Index = undefined;
    const proto = tree.fullFnProto(&buf, node) orelse return null;
    if (returnsType(tree, proto)) return null;
    const first = tree.firstToken(node);
    if (inRanges(ctx.tests, first)) return null;

    const body = tree.nodeData(node).node_and_node[1];
    const body_first = tree.firstToken(body);
    const last = tree.lastToken(node);
    const first_line = ctx.map.lineOf(tree.tokenStart(first));
    const last_line = ctx.map.lineOf(tree.tokenStart(last));
    return .{
        .path = ctx.path,
        .name = if (proto.name_token) |t| tree.tokenSlice(t) else "(anonymous)",
        .line = first_line + 1,
        .lines = countTrue(ctx.map.code[first_line .. last_line + 1]),
        .depth = blockDepth(tree, body_first, last),
        .locals = countBetween(ctx.locals, body_first, last),
    };
}

fn returnsType(tree: *const Ast, proto: Ast.full.FnProto) bool {
    const ret = proto.ast.return_type.unwrap() orelse return false;
    if (tree.nodeTag(ret) != .identifier) return false;
    return std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(ret)), "type");
}

fn inRanges(ranges: []const TokenRange, token: Ast.TokenIndex) bool {
    for (ranges) |r| {
        if (token >= r.first and token <= r.last) return true;
    }
    return false;
}

fn countTrue(flags: []const bool) u32 {
    var n: u32 = 0;
    for (flags) |f| n += @intFromBool(f);
    return n;
}

/// Sorted `tokens` that lie in [first, last].
fn countBetween(tokens: []const Ast.TokenIndex, first: Ast.TokenIndex, last: Ast.TokenIndex) u32 {
    return @intCast(firstAtLeast(tokens, last + 1) - firstAtLeast(tokens, first));
}

fn firstAtLeast(tokens: []const Ast.TokenIndex, value: Ast.TokenIndex) usize {
    var lo: usize = 0;
    var hi: usize = tokens.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (tokens[mid] < value) lo = mid + 1 else hi = mid;
    }
    return lo;
}

/// Deepest block nesting inside a function body; the body itself is level 0.
/// A brace after `.`, a name, `]` or a container keyword opens a literal or
/// a type, not a block, so it does not add a level.
fn blockDepth(tree: *const Ast, body_first: Ast.TokenIndex, last: Ast.TokenIndex) u32 {
    const max_tracked = 128;
    var is_block: [max_tracked]bool = undefined;
    var open: u32 = 0;
    var depth: u32 = 0;
    var max: u32 = 0;
    var tok = body_first + 1;
    while (tok < last) : (tok += 1) {
        switch (tree.tokenTag(tok)) {
            .l_brace => {
                const block = opensBlock(tree.tokenTag(tok - 1));
                if (open < max_tracked) is_block[open] = block;
                open += 1;
                if (block) {
                    depth += 1;
                    max = @max(max, depth);
                }
            },
            .r_brace => {
                if (open == 0) continue;
                open -= 1;
                if (open < max_tracked and is_block[open]) depth -|= 1;
            },
            else => {},
        }
    }
    return max;
}

fn opensBlock(prev: std.zig.Token.Tag) bool {
    return switch (prev) {
        .period,
        .identifier,
        .r_bracket,
        .keyword_struct,
        .keyword_union,
        .keyword_enum,
        .keyword_opaque,
        .keyword_error,
        => false,
        else => true,
    };
}

fn countLines(stat: *FileStat, map: LineMap, source: []const u8, columns: u32) void {
    stat.total_lines = @intCast(map.starts.len);
    for (0..map.starts.len) |i| {
        if (map.code[i]) {
            if (map.in_test[i]) stat.test_lines += 1 else stat.code_lines += 1;
        }
        const line = map.text(source, i);
        const width = std.unicode.utf8CountCodepoints(line) catch line.len;
        if (width <= columns) continue;
        if (map.string[i]) stat.long_string_lines += 1 else stat.long_lines += 1;
    }
}

const Summary = struct {
    analyzed: u32 = 0,
    generated: u32 = 0,
    parse_failed: u32 = 0,
    total_lines: u64 = 0,
    code_lines: u64 = 0,
    test_lines: u64 = 0,
    long_lines: u64 = 0,
    long_string_lines: u64 = 0,
};

fn summarize(files: []const FileStat) Summary {
    var s: Summary = .{};
    for (files) |f| {
        if (f.generated) {
            s.generated += 1;
            continue;
        }
        if (f.parse_errors > 0) {
            s.parse_failed += 1;
            continue;
        }
        s.analyzed += 1;
        s.total_lines += f.total_lines;
        s.code_lines += f.code_lines;
        s.test_lines += f.test_lines;
        s.long_lines += f.long_lines;
        s.long_string_lines += f.long_string_lines;
    }
    return s;
}

fn printReport(
    w: *std.Io.Writer,
    arena: Allocator,
    opts: Options,
    files: []const FileStat,
    fns: []const FnStat,
) !void {
    const lim = opts.limits;
    try printSummary(w, arena, lim, files, fns);

    const by_lines = try sortedFns(arena, fns, .lines);
    try w.print("\nFunctions over {d} lines:\n", .{lim.fn_lines});
    try printFns(w, opts, by_lines, .lines, lim.fn_lines);

    const by_depth = try sortedFns(arena, fns, .depth);
    try w.print("\nFunctions nested deeper than {d} blocks:\n", .{lim.depth});
    try printFns(w, opts, by_depth, .depth, lim.depth);

    const by_locals = try sortedFns(arena, fns, .locals);
    try w.print("\nFunctions with more than {d} locals:\n", .{lim.locals});
    try printFns(w, opts, by_locals, .locals, lim.locals);

    try printFiles(w, arena, opts, files);
    try printGates(w, opts.gates, files);
    for (files) |f| {
        if (f.parse_errors == 0) continue;
        try w.print("parse errors: {s} ({d})\n", .{ f.path, f.parse_errors });
    }
}

fn printSummary(
    w: *std.Io.Writer,
    arena: Allocator,
    lim: Limits,
    files: []const FileStat,
    fns: []const FnStat,
) !void {
    const s = summarize(files);
    try w.print("quality report (advisory; limits from doc/CODING_STYLE.md)\n", .{});
    try w.print("files: {d} analyzed, {d} generated skipped, {d} with parse errors\n", .{
        s.analyzed, s.generated, s.parse_failed,
    });
    try w.print("lines: {d} total, {d} code, {d} test\n", .{
        s.total_lines, s.code_lines, s.test_lines,
    });
    try w.print("lines over {d} columns: {d} ({d} more hold a string literal and are exempt)\n", .{
        lim.columns, s.long_lines, s.long_string_lines,
    });
    if (fns.len == 0) return;

    const lens = try arena.alloc(u32, fns.len);
    var over: [3]u32 = .{ 0, 0, 0 };
    for (fns, lens) |f, *len| {
        len.* = f.lines;
        over[0] += @intFromBool(f.lines > lim.fn_lines);
        over[1] += @intFromBool(f.depth > lim.depth);
        over[2] += @intFromBool(f.locals > lim.locals);
    }
    std.mem.sort(u32, lens, {}, std.sort.asc(u32));
    try w.print("functions: {d}; length median {d}, p90 {d}, p99 {d}, max {d}\n", .{
        lens.len,
        percentile(lens, 50),
        percentile(lens, 90),
        percentile(lens, 99),
        lens[lens.len - 1],
    });
    const over_fmt = "  over {d} lines: {d}; deeper than {d} blocks: {d}; more than {d} locals: {d}\n";
    try w.print(over_fmt, .{
        lim.fn_lines, over[0], lim.depth, over[1], lim.locals, over[2],
    });
}

fn percentile(sorted: []const u32, p: u32) u32 {
    return sorted[(sorted.len - 1) * p / 100];
}

const FnKey = enum { lines, depth, locals };

fn fnValue(f: FnStat, key: FnKey) u32 {
    return switch (key) {
        .lines => f.lines,
        .depth => f.depth,
        .locals => f.locals,
    };
}

fn sortedFns(arena: Allocator, fns: []const FnStat, key: FnKey) ![]FnStat {
    const copy = try arena.dupe(FnStat, fns);
    const Cmp = struct {
        fn more(k: FnKey, a: FnStat, b: FnStat) bool {
            const va = fnValue(a, k);
            const vb = fnValue(b, k);
            if (va != vb) return va > vb;
            const order = std.mem.order(u8, a.path, b.path);
            if (order != .eq) return order == .lt;
            return a.line < b.line;
        }
    };
    std.mem.sort(FnStat, copy, key, Cmp.more);
    return copy;
}

/// `sorted` is in descending order of `key`; list the entries over `limit`.
fn printFns(
    w: *std.Io.Writer,
    opts: Options,
    sorted: []const FnStat,
    key: FnKey,
    limit: u32,
) !void {
    var over: u32 = 0;
    for (sorted) |f| {
        if (fnValue(f, key) > limit) over += 1 else break;
    }
    const shown = if (opts.all) over else @min(over, opts.top);
    for (sorted[0..shown]) |f| {
        try w.print("  {d:>5}  {s}:{d} {s} (lines {d}, depth {d}, locals {d})\n", .{
            fnValue(f, key), f.path, f.line, f.name, f.lines, f.depth, f.locals,
        });
    }
    if (shown < over) try w.print("  ... {d} more (--all lists every one)\n", .{over - shown});
    if (over == 0) try w.print("  none\n", .{});
}

fn printFiles(w: *std.Io.Writer, arena: Allocator, opts: Options, files: []const FileStat) !void {
    const copy = try arena.dupe(FileStat, files);
    const Cmp = struct {
        fn more(_: void, a: FileStat, b: FileStat) bool {
            if (a.code_lines != b.code_lines) return a.code_lines > b.code_lines;
            return std.mem.lessThan(u8, a.path, b.path);
        }
        fn moreLong(_: void, a: FileStat, b: FileStat) bool {
            if (a.long_lines != b.long_lines) return a.long_lines > b.long_lines;
            return std.mem.lessThan(u8, a.path, b.path);
        }
    };
    std.mem.sort(FileStat, copy, {}, Cmp.more);
    const shown = if (opts.all) copy.len else @min(copy.len, opts.top);
    try w.print("\nFiles by code lines (code / test / total):\n", .{});
    for (copy[0..shown]) |f| {
        if (f.generated or f.parse_errors > 0) continue;
        try w.print("  {d:>6} / {d:>6} / {d:>6}  {s}\n", .{
            f.code_lines, f.test_lines, f.total_lines, f.path,
        });
    }

    std.mem.sort(FileStat, copy, {}, Cmp.moreLong);
    try w.print("\nFiles with lines over {d} columns (string-literal lines excluded):\n", .{
        opts.limits.columns,
    });
    var listed: u32 = 0;
    for (copy) |f| {
        if (f.long_lines == 0) break;
        if (!opts.all and listed == opts.top) break;
        try w.print("  {d:>5}  {s}\n", .{ f.long_lines, f.path });
        listed += 1;
    }
    if (listed == 0) try w.print("  none\n", .{});
}

fn printGates(w: *std.Io.Writer, gates: []const FileGate, files: []const FileStat) !void {
    for (gates) |gate| {
        try w.print("\nFile gate {s} (at most {d} code lines per file):\n", .{
            gate.prefix, gate.max_code_lines,
        });
        var over: u32 = 0;
        for (files) |f| {
            if (!std.mem.startsWith(u8, f.path, gate.prefix)) continue;
            if (f.code_lines <= gate.max_code_lines) continue;
            try w.print("  {d:>6}  {s}\n", .{ f.code_lines, f.path });
            over += 1;
        }
        if (over == 0) try w.print("  none\n", .{});
    }
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

fn analyzeForTest(arena: Allocator, source: [:0]const u8, fns: *std.ArrayList(FnStat)) !FileStat {
    return analyzeSource(arena, "fixture.zig", source, fns, .{});
}

test "function length counts code lines only; tests and type constructors are skipped" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\const std = @import("std");
        \\/// Doc comment, not counted.
        \\pub fn add(a: u32, b: u32) u32 {
        \\    // A comment, not counted.
        \\
        \\    const sum = a + b;
        \\    return sum;
        \\}
        \\fn Box(comptime T: type) type {
        \\    return struct {
        \\        value: T,
        \\        fn get(self: @This()) T {
        \\            return self.value;
        \\        }
        \\    };
        \\}
        \\test "helpers inside tests are not measured" {
        \\    const helper = struct {
        \\        fn twice(x: u32) u32 {
        \\            return x * 2;
        \\        }
        \\    };
        \\    _ = helper.twice(1);
        \\}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    const stat = try analyzeForTest(arena, source, &fns);

    try testing.expectEqual(@as(usize, 2), fns.items.len);
    const add = fns.items[0];
    try testing.expectEqualStrings("add", add.name);
    try testing.expectEqual(@as(u32, 3), add.line);
    try testing.expectEqual(@as(u32, 4), add.lines);
    try testing.expectEqual(@as(u32, 1), add.locals);
    try testing.expectEqual(@as(u32, 0), add.depth);
    const get = fns.items[1];
    try testing.expectEqualStrings("get", get.name);
    try testing.expectEqual(@as(u32, 3), get.lines);

    try testing.expectEqual(@as(u32, 13), stat.code_lines);
    try testing.expectEqual(@as(u32, 8), stat.test_lines);
    try testing.expectEqual(@as(u32, 24), stat.total_lines);
}

test "block depth ignores struct and array literals" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\fn deep(x: u32) u32 {
        \\    var p: Point = .{ .x = x };
        \\    const table = [_]u8{ 1, 2 };
        \\    if (x > 0) {
        \\        if (x > 1) {
        \\            if (x > 2) {
        \\                p = Point{ .x = table[0] };
        \\            }
        \\        }
        \\    }
        \\    return p.x;
        \\}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    _ = try analyzeForTest(arena, source, &fns);
    try testing.expectEqual(@as(usize, 1), fns.items.len);
    try testing.expectEqual(@as(u32, 3), fns.items[0].depth);
    try testing.expectEqual(@as(u32, 2), fns.items[0].locals);
    try testing.expectEqual(@as(u32, 12), fns.items[0].lines);
}

test "long lines are split into plain and string-literal lines" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const pad = "x" ** 100;
    const source = "const a = " ++ pad ++ ";\n" ++
        "const b = \"" ++ pad ++ "\";\n" ++
        "const c = 1;\n";
    var fns: std.ArrayList(FnStat) = .empty;
    const stat = try analyzeForTest(arena, source, &fns);
    try testing.expectEqual(@as(u32, 1), stat.long_lines);
    try testing.expectEqual(@as(u32, 1), stat.long_string_lines);
    try testing.expectEqual(@as(u32, 3), stat.total_lines);
}

test "a generated file is skipped" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\//! Lookup tables, GENERATED FILE - do not edit.
        \\pub fn lookup(x: u32) u32 {
        \\    return x;
        \\}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    const stat = try analyzeForTest(arena, source, &fns);
    try testing.expect(stat.generated);
    try testing.expectEqual(@as(usize, 0), fns.items.len);
}

test "arguments: limits, gates and roots" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const opts = try parseArgs(arena, &.{
        "src",            "--fn-lines", "60",  "--file-gate",
        "lib/xmppc/=600", "--all",      "lib",
    });
    try testing.expectEqual(@as(u32, 60), opts.limits.fn_lines);
    try testing.expect(opts.all);
    try testing.expectEqual(@as(usize, 2), opts.roots.len);
    try testing.expectEqualStrings("lib/xmppc/", opts.gates[0].prefix);
    try testing.expectEqual(@as(u32, 600), opts.gates[0].max_code_lines);

    try testing.expectError(error.NoPaths, parseArgs(arena, &.{"--all"}));
    try testing.expectError(error.MissingValue, parseArgs(arena, &.{ "src", "--top" }));
    try testing.expectError(error.UnknownOption, parseArgs(arena, &.{ "src", "--bogus", "1" }));
    try testing.expectError(error.BadFileGate, parseGate("600"));
}
