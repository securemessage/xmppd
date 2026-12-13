//! Measurement half of the readability report: parses Zig sources with
//! std.zig.Ast and records per-function and per-file facts.
//!
//! Lengths count lines that hold code: comments, doc comments, blank lines
//! and test blocks do not count. A function that returns `type` is a type
//! constructor, so its methods are measured instead. A method's name is
//! qualified by its container chain (`A.step`, `Outer.Inner.m`), so
//! same-named methods in different containers never share an identity.
//! Generated files are skipped by explicit path (`generated_paths`); no
//! header text turns measurement off, so a skip is always a reviewable edit
//! to the list. Nesting counts block braces only; struct, array and
//! container literals are not blocks. Code in `foo_test.zig` counts toward
//! the file size of `foo.zig` when that file exists, so moving tests and
//! their helpers out of a file does not shrink it. A file whose header says
//! `//! quality: exempt <reason>` is listed but not measured.
//!
//! A root or file that cannot be read is an error, never a silent gap: a
//! comparison against a partly read base would report false findings.

const std = @import("std");
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;

/// A soft limit (loud, not blocking) and a hard limit (blocking).
pub const Pair = struct {
    soft: u32,
    hard: u32,
};

pub const Limits = struct {
    fn_lines: Pair = .{ .soft = 70, .hard = 100 },
    depth: Pair = .{ .soft = 4, .hard = 6 },
    locals: Pair = .{ .soft = 10, .hard = 20 },
    columns: Pair = .{ .soft = 100, .hard = 120 },
    file_lines: Pair = .{ .soft = 2000, .hard = 3000 },
};

/// File-size limits for every file under `prefix`, replacing `file_lines`.
pub const FileGate = struct {
    prefix: []const u8,
    limit: Pair,
};

/// Reasons from `// quality: allow <metric> <reason>` comments above a
/// function. A waiver only accepts a soft breach.
pub const Waivers = struct {
    fn_lines: ?[]const u8 = null,
    depth: ?[]const u8 = null,
    locals: ?[]const u8 = null,
};

/// Files built by a repository tool (`tools/gen_precis_tables.py`,
/// `tools/gen_nfc_tables.py`). They are skipped by path alone: the list is
/// the only thing that turns measurement off, so every skip is a reviewable
/// edit here. No header text skips a file.
pub const generated_paths = [_][]const u8{
    "lib/precis/precis_tables.zig",
    "lib/unicode/nfc_tables.zig",
};

pub const FnStat = struct {
    path: []const u8,
    /// Container-qualified where the function sits in one (`A.step`,
    /// `Outer.Inner.m`); a file-root function keeps its bare name.
    name: []const u8,
    line: u32,
    lines: u32,
    depth: u32,
    locals: u32,
    waivers: Waivers = .{},
    /// Hash of the body's token text: identifies a function moved to another
    /// file even when the destination already defines the same name.
    body_hash: u64 = 0,
    /// The qualified name contains a token-order ordinal component: sound
    /// for measuring within one snapshot, never cross-tree identity.
    positional: bool = false,
};

pub const FileStat = struct {
    path: []const u8,
    total_lines: u32 = 0,
    code_lines: u32 = 0,
    test_lines: u32 = 0,
    /// Code lines plus those of a `_test.zig` sibling attributed to it.
    attributed_lines: u32 = 0,
    /// Lines with no string literal that exceed the soft or hard width.
    over_soft_width: []const u32 = &.{},
    over_hard_width: []const u32 = &.{},
    /// Long lines that hold a string literal: log and error text is never
    /// split, so these are reported apart and never trigger.
    long_string_lines: u32 = 0,
    generated: bool = false,
    parse_errors: u32 = 0,
    /// `//! quality: allow file-lines <reason>` in the module header.
    file_waiver: ?[]const u8 = null,
    /// `//! quality: exempt <reason>` in the module header: listed, not
    /// measured (one-off tooling such as a completed migration).
    exempt: ?[]const u8 = null,
};

pub const Tree = struct {
    files: []FileStat,
    fns: []FnStat,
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

/// A named scope that can hold functions: a container assigned to a
/// declaration (`const A = struct { ... }`, parenthesized initializers
/// unwrapped), or a function whose body holds local types (a type
/// constructor). Spans are token ranges. `positional` marks a scope that
/// was told apart from same-named siblings by a token-order ordinal: its
/// name disambiguates within this snapshot but is not stable identity
/// across insertion or reordering.
const Scope = struct {
    name: []const u8,
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
    positional: bool = false,
};

/// Everything the per-function measurement needs about one parsed file.
const FileCtx = struct {
    tree: *const Ast,
    map: LineMap,
    source: []const u8,
    path: []const u8,
    tests: []const TokenRange,
    /// Main tokens of every local or nested var/const declaration, sorted.
    locals: []const Ast.TokenIndex,
    /// Named scopes anywhere in the file, for method qualification.
    scopes: []const Scope,
};

/// Measure every .zig file under `roots`. Paths are read below `prefix`
/// ("" for the current directory) and recorded relative to it, so a base
/// checkout and the head checkout produce comparable paths.
pub fn analyzeTree(
    arena: Allocator,
    prefix: []const u8,
    roots: []const []const u8,
    limits: Limits,
) !Tree {
    var files: std.ArrayList(FileStat) = .empty;
    var fns: std.ArrayList(FnStat) = .empty;
    for (try collectPaths(arena, prefix, roots)) |path| {
        const full = if (prefix.len == 0) path else try std.fs.path.join(arena, &.{ prefix, path });
        const stat = analyzeFile(arena, full, path, &fns, limits) catch |err| {
            std.debug.print("quality-report: cannot read {s}: {s}\n", .{ full, @errorName(err) });
            return err;
        };
        try files.append(arena, stat);
    }
    attributeTests(files.items);
    return .{ .files = files.items, .fns = fns.items };
}

/// Every .zig file under the roots, sorted, skipping build output.
fn collectPaths(
    arena: Allocator,
    prefix: []const u8,
    roots: []const []const u8,
) ![]const []const u8 {
    var base_dir = std.fs.cwd();
    if (prefix.len != 0) {
        base_dir = std.fs.cwd().openDir(prefix, .{}) catch |err| {
            std.debug.print("quality-report: cannot open {s}: {s}\n", .{ prefix, @errorName(err) });
            return err;
        };
    }
    defer if (prefix.len != 0) base_dir.close();
    var paths: std.ArrayList([]const u8) = .empty;
    for (roots) |root| {
        const stat = base_dir.statFile(root) catch |err| {
            const where = if (prefix.len == 0) "." else prefix;
            std.debug.print("quality-report: cannot read root {s} under {s}: {s}\n", .{ root, where, @errorName(err) });
            return err;
        };
        if (stat.kind != .directory) {
            try paths.append(arena, root);
            continue;
        }
        walkRoot(arena, base_dir, root, &paths) catch |err| {
            std.debug.print("quality-report: cannot walk {s}: {s}\n", .{ root, @errorName(err) });
            return err;
        };
    }
    std.mem.sort([]const u8, paths.items, {}, lessPath);
    return paths.items;
}

fn walkRoot(
    arena: Allocator,
    base_dir: std.fs.Dir,
    root: []const u8,
    paths: *std.ArrayList([]const u8),
) !void {
    var dir = try base_dir.openDir(root, .{ .iterate = true });
    defer dir.close();
    var walker = try dir.walk(arena);
    defer walker.deinit();
    while (try walker.next()) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.path, ".zig")) continue;
        if (isBuildOutput(entry.path)) continue;
        try paths.append(arena, try std.fs.path.join(arena, &.{ root, entry.path }));
    }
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
    full_path: []const u8,
    path: []const u8,
    fns: *std.ArrayList(FnStat),
    limits: Limits,
) !FileStat {
    const max_bytes = 64 * 1024 * 1024;
    const source = try std.fs.cwd().readFileAllocOptions(
        arena,
        full_path,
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
    if (isGenerated(path)) {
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
        .source = source,
        .path = path,
        .tests = try collectTests(arena, &tree, map),
        .locals = try collectLocals(arena, &tree),
        .scopes = try collectScopes(arena, &tree),
    };
    try collectFns(arena, &ctx, fns);
    try countLines(arena, &stat, map, source, limits.columns);
    stat.attributed_lines = stat.code_lines;
    stat.file_waiver = headerMarker(source, waiver_marker ++ "file-lines ");
    stat.exempt = headerMarker(source, exempt_marker);
    return stat;
}

/// A generated file is one of the explicit `generated_paths`; nothing in
/// the file's text can make it generated.
fn isGenerated(path: []const u8) bool {
    for (generated_paths) |known| {
        if (std.mem.eql(u8, path, known)) return true;
    }
    return false;
}

/// Every named scope in the file: containers assigned to a declaration, and
/// functions (a type constructor's methods qualify through it). Containment
/// is decided by token spans, so nesting depth does not matter.
fn collectScopes(arena: Allocator, tree: *const Ast) ![]const Scope {
    var scopes: std.ArrayList(Scope) = .empty;
    for (0..tree.nodes.len) |i| {
        const node: Ast.Node.Index = @enumFromInt(i);
        switch (tree.nodeTag(node)) {
            .fn_decl => {
                var buf: [1]Ast.Node.Index = undefined;
                const proto = tree.fullFnProto(&buf, node) orelse continue;
                const name_token = proto.name_token orelse continue;
                try scopes.append(arena, .{
                    .name = tree.tokenSlice(name_token),
                    .first = tree.firstToken(node),
                    .last = tree.lastToken(node),
                });
            },
            .global_var_decl, .local_var_decl, .simple_var_decl, .aligned_var_decl => {
                const decl = tree.fullVarDecl(node) orelse continue;
                var init = decl.ast.init_node.unwrap() orelse continue;
                // A parenthesized initializer is a grouped expression
                // wrapping the container; unwrap nesting to reach it.
                while (tree.nodeTag(init) == .grouped_expression) {
                    init = tree.nodeData(init).node_and_token[0];
                }
                if (!isContainerTag(tree.nodeTag(init))) continue;
                const name_token = decl.ast.mut_token + 1;
                if (tree.tokenTag(name_token) != .identifier) continue;
                try scopes.append(arena, .{
                    .name = tree.tokenSlice(name_token),
                    .first = tree.firstToken(init),
                    .last = tree.lastToken(init),
                });
            },
            else => {},
        }
    }
    try assignOrdinals(arena, scopes.items);
    return scopes.items;
}

/// Sibling scopes that declare the same name under the same immediately
/// enclosing scope are told apart by a 1-based ordinal in token order
/// (`Local#1`, `Local#2`). Two sibling blocks in one function can each
/// declare a local type of the same name, and without the ordinal both
/// would qualify their methods to the same identity and share a baseline.
/// Container-level declarations cannot collide in valid Zig, so they keep
/// their bare names; the rule is generic so unparsable edge cases still
/// produce distinct identities.
fn assignOrdinals(arena: Allocator, scopes: []Scope) !void {
    const parents = try arena.alloc(?usize, scopes.len);
    for (scopes, 0..) |s, i| {
        var best: ?usize = null;
        for (scopes, 0..) |o, j| {
            if (i == j) continue;
            if (!(o.first < s.first and o.last > s.last)) continue;
            if (best) |b| {
                const best_span = scopes[b].last - scopes[b].first;
                if (o.last - o.first < best_span) best = j;
            } else best = j;
        }
        parents[i] = best;
    }
    const ordinals = try arena.alloc(usize, scopes.len);
    @memset(ordinals, 0);
    for (scopes, 0..) |s, i| {
        var siblings: usize = 0;
        var ordinal: usize = 1;
        for (scopes, 0..) |o, j| {
            if (i == j) continue;
            if (!std.mem.eql(u8, o.name, s.name)) continue;
            if (parents[j] != parents[i]) continue;
            siblings += 1;
            if (o.first < s.first) ordinal += 1;
        }
        if (siblings > 0) ordinals[i] = ordinal;
    }
    for (scopes, 0..) |*s, i| {
        if (ordinals[i] > 0) {
            s.name = try std.fmt.allocPrint(arena, "{s}#{d}", .{ s.name, ordinals[i] });
            s.positional = true;
        }
    }
}

fn isContainerTag(tag: Ast.Node.Tag) bool {
    return switch (tag) {
        .container_decl,
        .container_decl_trailing,
        .container_decl_two,
        .container_decl_two_trailing,
        .container_decl_arg,
        .container_decl_arg_trailing,
        => true,
        else => false,
    };
}

const QualName = struct {
    name: []const u8,
    positional: bool,
};

/// The declaration identity of the fn at `node`: the enclosing scope chain
/// outermost first, then the function name (`Outer.Inner.m`). A file-root
/// function keeps its bare name. Anonymous containers contribute nothing to
/// the chain: methods of the struct a type constructor returns qualify
/// through the constructor (`Ring.push`), and when several anonymous or
/// same-named sibling scopes make that ambiguous, the duplicate or ordinal
/// keys that result are refused as cross-tree identity downstream.
fn qualifiedName(
    arena: Allocator,
    ctx: *const FileCtx,
    node: Ast.Node.Index,
    proto: Ast.full.FnProto,
) !QualName {
    const tree = ctx.tree;
    const bare = if (proto.name_token) |t| tree.tokenSlice(t) else "(anonymous)";
    const first = tree.firstToken(node);
    const last = tree.lastToken(node);
    var chain: std.ArrayList(Scope) = .empty;
    for (ctx.scopes) |scope| {
        if (scope.first < first and scope.last > last) try chain.append(arena, scope);
    }
    if (chain.items.len == 0) return .{ .name = bare, .positional = false };
    std.mem.sort(Scope, chain.items, {}, widerFirst);
    var positional = false;
    var name: std.ArrayList(u8) = .empty;
    for (chain.items) |scope| {
        try name.appendSlice(arena, scope.name);
        try name.append(arena, '.');
        positional = positional or scope.positional;
    }
    try name.appendSlice(arena, bare);
    return .{ .name = name.items, .positional = positional };
}

/// Outermost scope first: a wider token span encloses a narrower one.
fn widerFirst(_: void, a: Scope, b: Scope) bool {
    return a.last - a.first > b.last - b.first;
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
        if (try measureFn(arena, ctx, node)) |stat| try fns.append(arena, stat);
    }
}

fn measureFn(arena: Allocator, ctx: *const FileCtx, node: Ast.Node.Index) !?FnStat {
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
    const qual = try qualifiedName(arena, ctx, node, proto);
    return .{
        .path = ctx.path,
        .name = qual.name,
        .line = first_line + 1,
        .lines = countTrue(ctx.map.code[first_line .. last_line + 1]),
        .depth = blockDepth(tree, body_first, last),
        .locals = countBetween(ctx.locals, body_first, last),
        .waivers = fnWaivers(ctx.map, ctx.source, first_line),
        .body_hash = bodyHash(tree, body_first, last),
        .positional = qual.positional,
    };
}

fn bodyHash(tree: *const Ast, body_first: Ast.TokenIndex, last: Ast.TokenIndex) u64 {
    var hasher = std.hash.Wyhash.init(0);
    var tok = body_first;
    while (tok <= last) : (tok += 1) {
        hasher.update(tree.tokenSlice(tok));
        hasher.update(" ");
    }
    return hasher.final();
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

const waiver_marker = "quality: allow ";
const exempt_marker = "quality: exempt ";

/// Waivers in the comment lines directly above a function (a blank line or
/// code ends the search). The marker must open the comment's text, so prose
/// about the mechanism is not a waiver; a waiver without a reason is ignored.
fn fnWaivers(map: LineMap, source: []const u8, fn_line: u32) Waivers {
    var waivers: Waivers = .{};
    var i = fn_line;
    while (i > 0) {
        i -= 1;
        const line = std.mem.trim(u8, map.text(source, i), " \t");
        if (!std.mem.startsWith(u8, line, "//")) break;
        const slashes: usize = if (std.mem.startsWith(u8, line, "//!")) 3 else 2;
        const text = std.mem.trimLeft(u8, line[slashes..], " \t");
        if (!std.mem.startsWith(u8, text, waiver_marker)) continue;
        const rest = text[waiver_marker.len..];
        const space = std.mem.indexOfScalar(u8, rest, ' ') orelse continue;
        const reason = std.mem.trim(u8, rest[space + 1 ..], " \t");
        if (reason.len == 0) continue;
        const metric = rest[0..space];
        if (std.mem.eql(u8, metric, "fn-lines")) waivers.fn_lines = reason;
        if (std.mem.eql(u8, metric, "depth")) waivers.depth = reason;
        if (std.mem.eql(u8, metric, "locals")) waivers.locals = reason;
    }
    return waivers;
}

/// The reason after `marker` in a leading `//!` header line, or null. The
/// marker must open the line's text: a header line that only mentions the
/// marker in prose is documentation, not a directive.
fn headerMarker(source: []const u8, comptime marker: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, source, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (!std.mem.startsWith(u8, line, "//!")) return null;
        const text = std.mem.trimLeft(u8, line[3..], " \t");
        if (!std.mem.startsWith(u8, text, marker)) continue;
        const reason = std.mem.trim(u8, text[marker.len..], " \t");
        if (reason.len > 0) return reason;
    }
    return null;
}

fn countLines(
    arena: Allocator,
    stat: *FileStat,
    map: LineMap,
    source: []const u8,
    width: Pair,
) !void {
    var soft: std.ArrayList(u32) = .empty;
    var hard: std.ArrayList(u32) = .empty;
    stat.total_lines = @intCast(map.starts.len);
    for (0..map.starts.len) |i| {
        if (map.code[i]) {
            if (map.in_test[i]) stat.test_lines += 1 else stat.code_lines += 1;
        }
        const line = map.text(source, i);
        const columns = std.unicode.utf8CountCodepoints(line) catch line.len;
        if (columns <= width.soft) continue;
        if (map.string[i]) {
            stat.long_string_lines += 1;
            continue;
        }
        try soft.append(arena, @intCast(i + 1));
        if (columns > width.hard) try hard.append(arena, @intCast(i + 1));
    }
    stat.over_soft_width = soft.items;
    stat.over_hard_width = hard.items;
}

/// Add each `foo_test.zig` file's code lines to `foo.zig` in the same
/// directory, when that file was measured. The sibling of an exempt file is
/// exempt with it.
fn attributeTests(files: []FileStat) void {
    for (files) |*f| {
        const stem = withoutSuffix(f.path, "_test.zig") orelse continue;
        for (files) |*subject| {
            if (subject == f) continue;
            const subject_stem = withoutSuffix(subject.path, ".zig") orelse continue;
            if (!std.mem.eql(u8, subject_stem, stem)) continue;
            subject.attributed_lines += f.code_lines;
            f.attributed_lines = 0;
            if (subject.exempt) |reason| f.exempt = reason;
            break;
        }
    }
}

fn withoutSuffix(path: []const u8, suffix: []const u8) ?[]const u8 {
    if (!std.mem.endsWith(u8, path, suffix)) return null;
    return path[0 .. path.len - suffix.len];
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
    try testing.expectEqualStrings("Box.get", get.name);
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

test "long lines: soft and hard width, string-literal lines apart" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source = "const a = " ++ ("x" ** 100) ++ ";\n" ++
        "const b = " ++ ("y" ** 120) ++ ";\n" ++
        "const c = \"" ++ ("z" ** 120) ++ "\";\n" ++
        "const d = 1;\n";
    var fns: std.ArrayList(FnStat) = .empty;
    const stat = try analyzeForTest(arena, source, &fns);
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, stat.over_soft_width);
    try testing.expectEqualSlices(u32, &.{2}, stat.over_hard_width);
    try testing.expectEqual(@as(u32, 1), stat.long_string_lines);
}

test "generated files are skipped by explicit path only" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\pub fn lookup(x: u32) u32 {
        \\    return x;
        \\}
        \\
    ;
    for (generated_paths) |path| {
        var fns: std.ArrayList(FnStat) = .empty;
        const stat = try analyzeSource(arena, path, source, &fns, .{});
        try testing.expect(stat.generated);
        try testing.expectEqual(@as(usize, 0), fns.items.len);
    }
}

test "a hand-written do-not-edit comment does not skip the file" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // The reviewer's probe: prose in a module header is not a generator
    // marker, and the file is measured in full.
    const source =
        \\//! Do not edit these protocol constants by hand.
        \\pub fn lookup(x: u32) u32 {
        \\    return x;
        \\}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    const stat = try analyzeForTest(arena, source, &fns);
    try testing.expect(!stat.generated);
    try testing.expectEqual(@as(usize, 1), fns.items.len);
}

fn steppedContainerSource(arena: Allocator, order: enum { ab, ba }) ![:0]const u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    const a =
        \\const A = struct {
        \\    pub fn step() void {
        \\        _ = @as(u32, 0);
        \\    }
        \\};
        \\
    ;
    const b =
        \\const B = struct {
        \\    pub fn step() void {
        \\        _ = @as(u32, 0);
        \\    }
        \\};
        \\
    ;
    if (order == .ab) {
        try out.writer.writeAll(a);
        try out.writer.writeAll(b);
    } else {
        try out.writer.writeAll(b);
        try out.writer.writeAll(a);
    }
    const bytes = try arena.allocSentinel(u8, out.written().len, 0);
    @memcpy(bytes, out.written());
    return bytes;
}

test "methods are qualified by their container, in both declaration orders" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    inline for (.{ .ab, .ba }) |order| {
        const source = try steppedContainerSource(arena, order);
        var fns: std.ArrayList(FnStat) = .empty;
        _ = try analyzeForTest(arena, source, &fns);
        try testing.expectEqual(@as(usize, 2), fns.items.len);
        var names: [2][]const u8 = undefined;
        for (fns.items, 0..) |f, i| names[i] = f.name;
        std.mem.sort([]const u8, &names, {}, lessPath);
        try testing.expectEqualStrings("A.step", names[0]);
        try testing.expectEqualStrings("B.step", names[1]);
    }
}

test "qualification chains nested containers and type constructors; root fns stay plain" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\const Outer = struct {
        \\    const Inner = struct {
        \\        fn m() void {}
        \\    };
        \\};
        \\fn Ring(comptime T: type) type {
        \\    return struct {
        \\        fn push(x: T) void {
        \\            _ = x;
        \\        }
        \\    };
        \\}
        \\fn plain() void {}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    _ = try analyzeForTest(arena, source, &fns);
    var names: std.ArrayList([]const u8) = .empty;
    for (fns.items) |f| try names.append(arena, f.name);
    std.mem.sort([]const u8, names.items, {}, lessPath);
    try testing.expectEqualDeep(&[_][]const u8{ "Outer.Inner.m", "Ring.push", "plain" }, names.items);
}

test "grouped container expressions qualify their methods" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // zed's review 1224 probe: a parenthesized initializer is a grouped
    // expression wrapping the container, not a bare container node.
    const source =
        \\const A = (struct {
        \\    pub fn step() void {
        \\        _ = @as(u32, 0);
        \\    }
        \\});
        \\const B = ((struct {
        \\    pub fn other() void {}
        \\}));
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    _ = try analyzeForTest(arena, source, &fns);
    try testing.expectEqual(@as(usize, 2), fns.items.len);
    var names: [2][]const u8 = undefined;
    for (fns.items, 0..) |f, i| names[i] = f.name;
    std.mem.sort([]const u8, &names, {}, lessPath);
    try testing.expectEqualStrings("A.step", names[0]);
    try testing.expectEqualStrings("B.other", names[1]);
}

test "sibling scopes with the same name are distinguished by ordinal" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // zed's review 1222 probe: two sibling blocks in a type constructor
    // each declare a local struct named Local with a method step. Without
    // ordinals both methods are parent.Local.step and share one baseline.
    const source =
        \\fn parent() type {
        \\    if (true) {
        \\        const Local = struct {
        \\            pub fn step() void {
        \\                _ = @as(u32, 0);
        \\            }
        \\        };
        \\        return Local;
        \\    } else {
        \\        const Local = struct {
        \\            pub fn step() void {
        \\                _ = @as(u32, 1);
        \\            }
        \\        };
        \\        return Local;
        \\    }
        \\}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    _ = try analyzeForTest(arena, source, &fns);
    try testing.expectEqual(@as(usize, 2), fns.items.len);
    var names: [2][]const u8 = undefined;
    for (fns.items, 0..) |f, i| names[i] = f.name;
    std.mem.sort([]const u8, &names, {}, lessPath);
    try testing.expectEqualStrings("parent.Local#1.step", names[0]);
    try testing.expectEqualStrings("parent.Local#2.step", names[1]);
}

test "a single local scope keeps its bare name" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\fn parent() type {
        \\    const Local = struct {
        \\        pub fn step() void {
        \\            _ = @as(u32, 0);
        \\        }
        \\    };
        \\    return Local;
        \\}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    _ = try analyzeForTest(arena, source, &fns);
    try testing.expectEqual(@as(usize, 1), fns.items.len);
    try testing.expectEqualStrings("parent.Local.step", fns.items[0].name);
}

test "waivers: the comment block above a function, a reason required" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\//! Module header.
        \\//! quality: allow file-lines one protocol state machine
        \\
        \\// quality: allow fn-lines flat dispatch over every IQ namespace
        \\/// Dispatch one IQ.
        \\fn dispatch() void {}
        \\
        \\// quality: allow depth
        \\// quality: allow locals
        \\fn noReason() void {}
        \\
        \\// quality: allow fn-lines too far above: a blank line ends the block
        \\
        \\fn detached() void {}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    const stat = try analyzeForTest(arena, source, &fns);
    try testing.expectEqualStrings("one protocol state machine", stat.file_waiver.?);
    try testing.expectEqual(@as(usize, 3), fns.items.len);
    try testing.expectEqualStrings("flat dispatch over every IQ namespace", fns.items[0].waivers.fn_lines.?);
    try testing.expect(fns.items[1].waivers.depth == null);
    try testing.expect(fns.items[1].waivers.locals == null);
    try testing.expect(fns.items[2].waivers.fn_lines == null);
}

test "an exempt marker in the header, and a body hash that ignores name and layout" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const source =
        \\//! One-off migration.
        \\//! quality: exempt removed after the v0.9.1 migration window
        \\fn first(x: u32) u32 {
        \\    return x + 1;
        \\}
        \\fn second(x: u32) u32 {
        \\    // A comment does not change the body.
        \\    return x  +  1;
        \\}
        \\fn third(x: u32) u32 {
        \\    return x + 2;
        \\}
        \\
    ;
    var fns: std.ArrayList(FnStat) = .empty;
    const stat = try analyzeForTest(arena, source, &fns);
    try testing.expectEqualStrings("removed after the v0.9.1 migration window", stat.exempt.?);
    try testing.expectEqual(fns.items[0].body_hash, fns.items[1].body_hash);
    try testing.expect(fns.items[0].body_hash != fns.items[2].body_hash);
}

test "a _test.zig sibling counts toward its subject's file size" {
    var files = [_]FileStat{
        .{ .path = "src/a.zig", .code_lines = 100, .attributed_lines = 100 },
        .{ .path = "src/a_test.zig", .code_lines = 40, .attributed_lines = 40 },
        .{ .path = "src/orphan_test.zig", .code_lines = 7, .attributed_lines = 7 },
        .{ .path = "src/m.zig", .code_lines = 9, .attributed_lines = 9, .exempt = "one-off" },
        .{ .path = "src/m_test.zig", .code_lines = 3, .attributed_lines = 3 },
    };
    attributeTests(&files);
    try testing.expectEqual(@as(u32, 140), files[0].attributed_lines);
    try testing.expectEqual(@as(u32, 0), files[1].attributed_lines);
    try testing.expectEqual(@as(u32, 7), files[2].attributed_lines);
    try testing.expectEqualStrings("one-off", files[4].exempt.?);
    try testing.expect(files[2].exempt == null);
}
