# Coding style: readability and maintainability

This is the readability standard for the Zig sources in xmppd (`src/`, `lib/`,
`tools/`). It covers the shape of functions, lines and files, how tests are laid
out, and how refactors are done. Safety, error handling, allocation and event-loop
rules live in their own documents and are summarized in "Rules that already
apply" below.

The standard is **advisory**. `zig build quality-report` measures the code
against it and never fails the build; reviewers use the report and the rules
below. Issue #120 records the decision and the cleanup order.

## Sources

The limits come from published guidance for low-level systems code, not from a
line-count rule of thumb:

| Source | What it limits |
|---|---|
| [TigerStyle](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md) (TigerBeetle, Zig) | Hard limit of 70 lines per function and 100 columns per line; no file-size limit. Keep control flow and state changes in the parent function ("push ifs up and fors down"); declare variables in the smallest scope; put the important things first in a file |
| [NASA/JPL Power of Ten](http://spinroot.com/p10/rule4.html), rule 4 | About 60 lines per function (50 to 100), counted after stripping comments and blank lines |
| [Linux kernel coding style](https://www.kernel.org/doc/html/latest/process/coding-style.html), sections 1, 2 and 6 | Functions of one or two screens that do one thing; a long but simple `switch` is acceptable; 5 to 10 local variables; more than 3 levels of indentation means the function needs restructuring; user-visible strings are never split |
| [matklad, "Size Matters"](https://matklad.github.io/2025/11/28/size-matters.html) (2025-11-28) | File size is not the measure. Split by cohesion: a module should be large relative to its interface. Function length is bounded by what fits on one screen, about 60 to 70 lines |
| [Zig style guide](https://ziglang.org/documentation/master/#Style-Guide) | Naming: no `Value`, `Data`, `Context`, `Manager`, `State`, `utils` or `misc` in names; no redundant segments in fully qualified names |

The estate `zig-systems` skill already adopts TigerStyle for Zig systems code
(function shape, naming, comments, assertions, allocation). This document adds
the xmppd specifics and the measurements.

## Functions

- **Length: at most 70 code lines.** Code lines are lines that hold code:
  comments, doc comments and blank lines do not count, and test blocks are
  measured separately. A function that returns `type` is a type constructor, so
  its methods are measured, not the whole body.
- **Exception:** a flat dispatch `switch` or table whose prongs are each a call
  or a single statement may run longer. Say so in a one-line comment above it.
- **Shape:** few parameters, a simple return type, and the work in the body. The
  parent function keeps the `if`/`switch` decisions and the mutable state;
  helpers compute and return what should change. A function that mostly passes
  its arguments to another function is a sign the split is in the wrong place.
- **Nesting: at most 4 block levels inside the body.** Use early returns and
  `orelse`/`catch` handling at the point of failure instead of nested
  `if`/`else` ladders. Struct, array and container literals are not blocks.
- **Locals: about 10 declarations per function.** A function that needs more is
  usually doing two jobs.
- Two or more arguments of the same type, or a nullable argument whose meaning is
  unclear at the call site, become an `options` struct (`zig-systems` section 4).

## Lines

- **At most 100 columns.** Let `zig fmt` wrap: add a trailing comma to an
  argument list or initializer and it breaks one item per line.
- **Never split a log or error message** to meet the limit; the full text must
  stay searchable. The report lists lines with a string literal separately.

## Files and modules

- **No line cap on files.** Split a file when it holds more than one subsystem,
  not when it reaches a number. Signs that a file holds more than one:
  - unrelated changes keep editing the same file;
  - one part cannot be tested without constructing the rest (for example, an
    event-loop body that lives inside `main()`);
  - the file's public surface is large compared with what it does.
- A file over about 2,000 code lines gets a cohesion review the next time it is
  changed substantially.
- **Exception, `lib/xmppc`:** at most about 600 lines per file. This gate was
  set by `doc/T197_QUALITY_SWEEP.md` section 5.9 for the public client library
  and stays in force; the report checks it.
- Order within a file: the module's `//!` header, the main type or entry point
  first, then helpers. Within a struct: fields, then types, then methods.
- One primary type per file. A file that holds a single type is named after it.
- Generated files say "do not edit" in their header and are exempt
  (`lib/precis/precis_tables.zig`, `lib/unicode/nfc_tables.zig`).

## Tests

- Unit tests live in the file they test, after the code.
- When a file's test blocks outgrow its code by more than about 1.5 times, move
  the large integration-style tests and fixtures to a sibling `*_test.zig` file
  or to `test/`, and keep the small unit tests inline.
- A behaviour change comes with a test that would fail without it. If that is
  not possible, the pull request says why and how the change was checked.
- Event-loop behaviour is tested by driving the loop, not only by testing a
  helper. Code that cannot be driven from a test (a loop body in `main()`) is a
  reason to restructure it.
- Tests never write to `/tmp`. Use `std.testing.tmpDir` and cwd-relative paths
  under `.zig-cache/tmp/<sub_path>`, which also keeps unix socket paths inside
  the 104-byte `sun_path`.

## Rules that already apply

These are recorded elsewhere and are part of the same standard:

- **Errors are handled, never swallowed** (`zig-systems` section 3). The silent
  catch ratchet (`test/quality/catch_ratchet.sh`) counts `catch {}`,
  `catch return`, `catch continue` and `catch false`. Handle the error or let
  the ratchet count it; never reshape a swallow into a form the ratchet does not
  see.
- **No `src/core` stack frame over 16 KiB** (`doc/T197_QUALITY_SWEEP.md`
  section 8; `test/quality/stack_frames.sh`).
- **Structs over 4 KiB are initialized in place** through an out pointer, never
  returned by value (section 8; `zig-systems` section 5).
- **Event loops never block** and use kqueue, not `select`, `poll` or timer-driven
  I/O (the `event-driven-systems` skill).
- **kTLS** rules are in `AGENTS.md`.

## Naming and comments

- Follow the Zig style guide and `zig-systems` section 7: `TitleCase` types,
  `camelCase` functions, `snake_case` variables, constants and files; units last
  (`timeout_ms`, `frame_len_max`).
- Comments describe current behavior and why, in sentences. No history and no
  narration of how the code got here.
- No em dashes in code, comments or documentation.

## Refactoring

- A refactor pull request only moves or restructures code. It does not fix bugs
  or change behaviour; fixes go in their own commits or pull requests, so a
  reviewer can check that the refactor changed nothing.
- One subsystem per pull request.
- `zig build test` passes in Debug and ReleaseSafe, and the quality lane passes.
- Hot paths (the XML scanner, the router, the outbox, the event loops) get a
  benchmark before and after, using the method in `zig-systems` section 6.

## The report

```sh
zig build quality-report            # top 25 per list
zig build quality-report -- --all   # every finding
```

`tools/quality_report.zig` parses each file with `std.zig.Ast` and prints:

- a summary of files, lines and function-length percentiles;
- functions over the length, nesting and locals limits;
- files by code and test lines;
- files with lines over 100 columns, not counting string-literal lines;
- the `lib/xmppc` file gate.

Limits can be changed for a run (`--fn-lines`, `--columns`, `--depth`,
`--locals`, `--top`, `--file-gate PREFIX=N`). Nesting is counted from block
braces, so it is a close approximation, not an exact control-flow depth. Locals
are counted as `var` and `const` declarations anywhere in the function body.

## Baseline

Master `6e38b98`, measured by `zig build quality-report`:

- 3,417 functions; length median 9, p90 36, p99 114 code lines; 90 over 70
  lines, 53 nested deeper than 4 blocks, 132 with more than 10 locals.
- 1,526 lines over 100 columns that hold no string literal, plus 2,138 that do.
- Largest functions: `src/ctl/main.zig` `main` (417), `dispatchIq` (378),
  `routing/router.zig` `dispatchStanza` (373), s2s `processOutboundEvent` (298),
  `src/core/main.zig` and `src/master/main.zig` `main` (272 each).
- Largest files by code lines: `src/s2s/main.zig` (4,101 code, 4,620 test,
  11,568 total), `lib/dns/async.zig` (3,056 code), `src/core/muc/handler.zig`
  (2,479 code).
- `lib/xmppc` gate: `engine.zig` (1,410), `session.zig` (955) and `parser.zig`
  (679) are over 600.

The cleanup order (the `src/s2s/main.zig` split first) is in issue #120.
