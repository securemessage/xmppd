# Coding style: readability and maintainability

This is the readability standard for the Zig sources in xmppd (`src/`, `lib/`,
`tools/`). It covers the shape of functions, lines and files, how tests are laid
out, and how refactors are done. Safety, error handling, allocation and event-loop
rules live in their own documents and are summarized in "Rules that already
apply" below.

Every limit has a **soft** and a **hard** value, and CI enforces both on what
a change makes worse (see "Enforcement"): crossing a hard limit blocks the
merge, crossing a soft limit turns a job red and posts a comment on the pull
request. Existing debt never fails a build. Issue #120 records the decision and
the cleanup order.

| Measure | Soft | Hard |
|---|---|---|
| Function length (code lines) | 70 | 100 |
| Block nesting inside a function | 4 | 6 |
| Locals per function | 10 | 20 |
| Line width (lines with a string literal are exempt) | 100 | 120 |
| File size (code lines) | 2,000 | 3,000 |
| File size under `lib/xmppc/` (code lines) | 600 | 800 |

## Sources

The limits come from published guidance for low-level systems code, not from a
line-count rule of thumb:

| Source | What it limits |
|---|---|
| [TigerStyle](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md) (TigerBeetle, Zig) | Hard limit of 70 lines per function and 100 columns per line; no file-size limit. Keep control flow and state changes in the parent function ("push ifs up and fors down"); declare variables in the smallest scope; put the important things first in a file |
| [NASA/JPL Power of Ten](http://spinroot.com/p10/rule4.html), rule 4 | About 60 lines per function (50 to 100), counted after stripping comments and blank lines |
| [Linux kernel coding style](https://www.kernel.org/doc/html/latest/process/coding-style.html), sections 1, 2 and 6 | Functions of one or two screens that do one thing; 5 to 10 local variables; more than 3 levels of indentation means the function needs restructuring; user-visible strings are never split. (Its "a long but simple `switch` is acceptable" is not adopted here: every measured function is graded the same) |
| [matklad, "Size Matters"](https://matklad.github.io/2025/11/28/size-matters.html) (2025-11-28) | File size is not the measure. Split by cohesion: a module should be large relative to its interface. Function length is bounded by what fits on one screen, about 60 to 70 lines |
| [Zig style guide](https://ziglang.org/documentation/master/#Style-Guide) | Naming: no `Value`, `Data`, `Context`, `Manager`, `State`, `utils` or `misc` in names; no redundant segments in fully qualified names |

The estate `zig-systems` skill already adopts TigerStyle for Zig systems code
(function shape, naming, comments, assertions, allocation). This document adds
the xmppd specifics and the measurements.

## Functions

- **Length: at most 70 code lines.** Code lines are lines that hold code:
  comments, doc comments and blank lines do not count, and test blocks are
  measured separately. A function that returns `type` is a type constructor, so
  its methods are measured, not the whole body, and a function declared inside
  a test block is not measured at all.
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
- The file-size limits (2,000 soft, 3,000 hard) are prompts for that cohesion
  review, not targets: split along a real seam, never at a line number.
- **`lib/xmppc`:** 600 soft, 800 hard. The 600-line gate was set by
  `doc/T197_QUALITY_SWEEP.md` section 5.9 for the public client library.
- Order within a file: the module's `//!` header, the main type or entry point
  first, then helpers. Within a struct: fields, then types, then methods.
- One primary type per file. A file that holds a single type is named after it.
- Generated files are skipped by explicit path in the report tool
  (`lib/precis/precis_tables.zig`, `lib/unicode/nfc_tables.zig`). No header
  text skips a file: adding a path to the tool's list is the only way, and a
  file newly skipped is itself a soft finding, so a skip is a reviewed
  decision.

## Tests

- Tests live in the file they test, after the code. Test blocks never count
  toward a file's size, so moving them out gains nothing; code in a
  `foo_test.zig` file (helpers, fixtures) counts toward `foo.zig`. A separate
  harness belongs under `test/` as its own build target.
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

## Enforcement

`.forgejo/workflows/readability.yml` runs `test/quality/readability.sh` in two
jobs on every push and pull request. Each compares the change with the target
branch (the merge base) and reacts only to what the change made worse:

- **new**: a function, file or long-line total crosses a limit it was under;
- **grown**: one already over that limit gets bigger.

Findings that did not get worse are existing debt and never fail. Long lines
are compared as a tree-wide total. The gate covers `src/`, `lib/` and
`tools/`. A function within every limit produces no length, depth or locals
finding at all, so wherever the sections below state what a case reads, the
reading presumes the copy measures over the limit the reading is graded at.
The unproven listing below reports every unproven declaration whatever it
measures.

A function's identity is its path plus its name qualified by its container
chain (`Outer.Inner.step`). The identity is **proven** only when the
analyzer reaches the function from the file root through these steps:

1. `const NAME = <container>`, as a container member or as a top-level
   statement of a function body, where the container is any `struct`,
   `enum`, `union` (tagged or not) or `opaque`, inside any number of
   parentheses. It adds `NAME`.
2. A function declaration `fn NAME`. It adds `NAME`.
3. The single top-level `return <container>` of a function body. It adds
   nothing, so a type constructor's methods qualify through it
   (`Ring.push`).

Everything else is opaque by default: `if` and `switch` expressions,
`comptime`, labeled and nested blocks, calls and their arguments (a
comparator struct passed to `std.mem.sort`), `struct { ... }.member`, field
types, a second top-level return, and any shape not listed above. A
function beneath an opaque step has an **unproven** identity, and so does
a proven key that occurs more than once in a tree. An unproven name is a
display name only: it never lends or borrows a baseline by identity or by
name, however unique it is. Display names tell same-named sibling scopes
apart with a token-order ordinal (`parent.Local#1.step`).

A head function is matched to its baseline by the first channel that fires:

1. **Exact identity**: the key is proven in both trees. That baseline is
   absolute; replacing a function with a donor's body and deleting the
   donor is an edit of the function, not a move.
2. **Exact content**: among the head functions channel 1 did not match and
   the base functions it did not claim, byte-identical bodies (same token
   stream) pair one to one, as long as the unmatched measured head copies
   of a body do not outnumber the unclaimed base copies of it. When they
   outnumber, no copy of that body pairs. Files marked `//! quality:
   exempt` weigh asymmetrically in the whole comparison, not just in the
   measurement: a head copy inside an exempt file takes no part in any
   channel, so it never claims a baseline by identity, never pairs by
   content and never counts in the pool, while a base copy inside an
   exempt file behaves like any other base copy and can lend its
   baseline to a measured head copy. The one place an exempt head copy
   still counts is the tree multiplicities: it adds to the head tree's
   name, body and key counts, and those multiplicities gate channel 3's
   tests at every step (the name occurring once in each tree, the source
   key being gone from the head tree and the source's bytes surviving in
   no more than one head copy) and the relocation-needed marking, so an
   exempt copy can block a relocation the measured tree alone would allow.
   Within one body the pairing is by measurement, never by position:
   copies over the
   same number of code lines pair first, so an unchanged multiset of
   lengths is unchanged debt wherever the copies sit, and what remains
   pairs in length order on both sides. The copies a relocation can still
   use are consumed last, within one length in the exact pairing and
   across all lengths in the residue pairing, and when every copy at the
   claim's exact length is one a relocation needs while an interchangeable
   copy remains anywhere in the pool, the exact pairing leaves the claim
   unanswered entirely, so the residue pairing places it against a copy
   of another length and the relocation keeps its source: where the
   content claims and the relocation claims together fit in the pool, no
   copy consumed here can block channel 3. Where they genuinely
   outnumber the pool, continuity is contested and some claim must go
   unanswered; which one is decided by the pass that consumes the copy,
   ordering by relocation need, then affinity to the head copy or
   measured length, then the base key, deterministic in the tree content
   but otherwise arbitrary, and the losing relocation is new. Keys play
   no part in the pairing itself, so this is the one channel that reaches
   unproven declarations.
3. **Relocation by unique name**: proven on both sides, the name occurs
   once in each tree counting every declaration, measured or exempt, the
   source was not claimed and its key is gone from the head tree, and the
   source's exact bytes do not survive in more than one head copy. Covers
   a move with edits in transit.
4. Anything else is **new**, with no baseline.

Every unproven declaration in a measured file is listed on every run as an
**unproven identity** soft finding, one per file and display name, with
the count in each tree, measured declarations in the head tree against
all declarations in the base, and the source text of the construct that
blocked the proof; for a key declared more than once the finding carries
that declaration count in place of the source text. A change that raises
the count is a soft trigger. Declarations inside exempt files are not
listed, because they are not measured.

The rule for this document's gate behaviour: every sentence in these
enforcement sections that states what the gate measures, pairs or reports
is backed by a regression test in the comparison tool, a construction
recorded against it, a measurement, or a reference to the implementation,
and a sentence the tool contradicts is a defect here, never a behavior to
rely on. A claim about the environment the gate runs in is marked as one,
with its verification state. The prescriptive rules in the style sections
above are outside this rule: the gate enforces the ones that state its
own measurements, `test/quality/catch_ratchet.sh` and
`test/quality/stack_frames.sh` enforce their own rules, and review
enforces the rest, including the measurable rules no tool checks.

What the hard gate guarantees:

- A function at a proven identity is compared with the baseline at that
  identity and nothing else.
- No baseline is lent by key or by name to or from an unproven
  declaration.
- Copies of one body pair one to one while the measured head copies
  channel 1 did not match do not outnumber the base copies it did not
  claim; when they outnumber, no copy of that body pairs. The count is
  over measured copies only: a head copy inside a `//! quality: exempt`
  file is not measured and takes no part in it, though it still counts
  toward the tree multiplicities as channel 2 describes, while a base
  copy inside an exempt file still lends its baseline. A copy whose
  token stream did not change then pairs wherever it sits: moves,
  inserted siblings, reordering, renumbered ordinals and duplicated
  bodies included. The continuity is positional only. What the pairing
  reports follows the measured lengths of the paired copies.
- Where the copies of one body pair, channel 2 places them by measured
  length: while no relocation intervenes, an unchanged multiset of
  lengths is unchanged debt wherever the copies sit, and only a change
  in the length multiset itself can report growth there. Channel 1 is
  stricter than the multiset rule: it compares the measured length at
  the identity directly, so when two proven identities trade layouts
  over one token stream each reports exactly what it measures, although
  the length multiset did not change.
- One exception to the multiset rule is deliberate: when every copy at
  the claim's exact length is one a relocation needs, and an
  interchangeable copy remains anywhere in the pool, the exact pairing
  leaves the claim unanswered entirely, so the residue pairing places it
  against a copy of another length and the relocation keeps its source.
  What the report then shows depends on the copy the claim lands on and
  on the claim's own measured length, although the base multiset still
  contains the claim's exact length: shorter and over the limit the
  reading is graded at, the claim reads grown; at or under it, new, and
  at the hard level that new blocks the merge; longer, it reads existing
  and stays silent. Each of these readings exists only when the claim
  itself measures over the limit it is graded at: a claim within the
  level's limit produces no finding at that level whatever copy it lands
  on, so the same landing is a soft new when the claim crosses the soft
  limit alone and nothing at all when it crosses none.
  Each is a reading of an unchanged body rather than new debt, and it is
  deliberate: the alternative would consume the relocation source and
  block the move although the claims fit the pool. When the claims
  genuinely outnumber the copies no interchangeable copy remains, the
  claim does not yield, continuity is contested, and what goes
  unanswered is a relocation: the losing relocation is new, decided by
  the pass that consumes the copy.
- When the lengths do not line up one to one, say base [112, 132]
  against head [122], the pairing cannot say which copy changed: growth
  plus deletion and shrink plus deletion read the same, so the
  shortest-prefix pairing is conservative but arbitrary about
  attribution and does not minimize displacement.
- Declaration order in either tree decides nothing the hard verdict can
  observe: ties that measurement and relocation need leave open break on
  the base key, which is tree content, and copies identical in every
  structural property are interchangeable by construction. The soft
  verdict has one exception: when two same-body, same-length head claims
  differ only in a `quality: allow` waiver, which one pairs with which
  baseline is positional, because both content passes consume head
  copies in declaration order, so the soft count can flip either way. A
  waiver never accepts a hard breach, so the hard verdict is unaffected.

What it does not guarantee; each bullet states the reading its case
produces for a copy over the limit the reading is graded at (within every
limit there is no length, depth or locals finding, as the introduction
states), and a case that pairs can read existing and stay out of the
verdict entirely:

- An edited function with an unproven identity keeps no continuity of
  its own: nothing lends it a baseline by key or by name, so over a
  limit after the edit it is new even if it shrank, unless its resulting
  body is one the content pairing can still place. The pairing is by
  content and does not know what was edited: adopt another function's
  body wholesale while that body's own copy goes unclaimed, and the
  edited function pairs against that copy under the pool rule. Pairing
  does not make the reading existing: what it reads follows the measured
  lengths of the paired copies, so an adoption that spreads the same
  token stream over more lines reads new or grown against the shorter
  baseline. To edit such debt, first move it unchanged into a proven
  scope (channel 2 carries it), or split it.
- Restructuring and editing in one change keeps no continuity of its own
  either: a rename with edits, or a move with edits whose name is not
  unique, is new under the same rule and pairs under the same exception,
  with the same measured-length reading.
- Reformatting is not free: the measurement counts physical lines but
  the pairing ignores layout, so spreading one token stream over more
  lines reads exactly like growth through an edit, at a proven identity
  and in the content pairing alike, and it reads new where the baseline
  measured under the limit.
- A token-identical copy displaced off its exact-length baseline by a
  relocation reads against another interchangeable copy instead: grown
  when that copy is shorter and carries debt at the reading's level, new
  when it carries none, existing and silent when it is longer, although
  the base multiset still contains the claim's exact length. Each
  reading exists only when the claim itself measures over the limit it
  is graded at, so the same landing is a soft new when the claim crosses
  the soft limit alone and nothing at all when it crosses none. The pairing
  keeps the move's continuity rather than the claim's exact baseline.
  All three are readings of an unchanged body, not new debt, and the new
  reading at the hard level blocks the merge.
- Editing a proven function off a body other copies still share drains
  the pool they pair from when the edited function is measured: channel
  1 claims the base copy at that identity whatever the edit makes of it,
  so the copies left to pair by content can outnumber the copies the
  base still offers, and then none of them pair: over a limit they read
  new with no baseline although the tree holds as many copies of the
  body as before. An edit that lands in an exempt file does not drain
  the pool: the exempt copy never claims its baseline, so the base copy
  stays in the pool and still offers its baseline, and the copies left
  behind pair against the pool as long as they still fit it; copies the
  same change adds count against that fit like any other.
- Adding a copy of an over-limit body's token stream, in whatever
  layout, leaves every copy that would pair through the content channel
  without a content baseline when the addition pushes the unmatched measured
  copies beyond what the unclaimed base copies offer, because nothing
  says which one is the copy: over a limit all of them read new with no
  baseline, except a copy that is itself a relocation channel 3 can
  still place under the conditions its entry lists, which reads against
  the baseline channel 3 lends it instead; when they fail, as they do
  when the source's bytes survive in more than one head copy, the copy
  reads new with the rest. A deletion of
  another copy of the same body inside the same change compensates in
  the pool arithmetic, and the added copy then pairs, reading whatever
  the measured lengths of the paired copies make it: existing when they
  measure alike, new or grown when the addition spreads the token
  stream wider. Copies at proven identities still answer to their own
  baselines, so when the base holds only the proven original the
  addition is the only copy reported; when unproven copies of the same
  body already exist, the addition leaves them outnumbering what the
  pool offers and they read new with it.

In practice: a move without edits keeps the function's continuity through
channel 2 wherever it lands as a measured copy (a copy landing inside an
exempt file, a test declaration or a generated path is never measured, so
channel 2 never runs for it), as long as the unmatched measured copies of its body
do not outnumber the unclaimed base copies; when they outnumber, because a
measured edit claimed base copies of the body, an addition swelled them or
the base copy was never measured inside a test declaration or a generated
path, the move reads new like any addition. A move with edits keeps it
through channel 3 under the conditions listed there, or through channel 2
when the edited body is one the pool can still place. Moving it into an
occupied identity is instead an edit of that identity and is compared
against it. The file the code lands in is still measured as a file, so a
move can cross a file size limit even when every function in it keeps its
baseline.

A file that does not parse fails both jobs, because nothing in it was
measured. A root or file that cannot be read stops the run instead of
comparing against a partial tree.

| Job | Fails on | Branch protection | Signal |
|---|---|---|---|
| `readability-hard` | a hard limit crossed | required: blocks the merge | red check |
| `readability-soft` | any limit crossed, soft or hard | not required | red check and one pull request comment, updated on every push |

Forgejo renders neither warning annotations nor a "passed with warnings" state
(an observation about the environment, stated from usage and not verified
against the tool), so the red jobs and the comment are the signals. The comment
is posted with the `READABILITY_BOT_TOKEN` Actions secret when it is set,
otherwise with the job's automatic token. A clean run updates an existing
comment to say the findings are resolved.

### Waivers

A soft breach can be accepted deliberately, in the diff, with a reason:

```zig
// quality: allow fn-lines one flat switch over every IQ namespace
fn dispatchIq(...) void {
```

The metric is `fn-lines`, `depth` or `locals`, in a comment directly above the
function (doc comments may sit between). For a file, put
`//! quality: allow file-lines <reason>` in the module header. A waiver without
a reason is ignored. **No waiver accepts a hard breach**: the code has to be
split. Every run lists every waiver in force, so reviewers see them accumulate.

### Exempt files

One-off tooling that is not maintained as daemon code can be left out of the
measurement with `//! quality: exempt <reason>` in its module header (today:
`src/ctl/migrate_precis.zig`). Its `_test.zig` sibling is exempt with it.
The exemption reaches the whole comparison, not just the measurement:
nothing inside an exempt file is measured in the head tree, so its
copies never claim a baseline by identity, never pair by content, take
no part in the content pool's count, and its unproven declarations are
not listed, while a copy inside an exempt file in the base tree still
lends its baseline to a measured head copy, as channel 2 describes. The
head copies still count toward the head tree's name, body and key
multiplicities, and those multiplicities gate channel 3's relocation
test and the relocation-needed marking, so an exempt copy can block a
relocation the measured tree alone would allow and, through the marking,
change what a measured copy of the same body reads. Every run lists
the exempt files, and making a file exempt is itself a soft finding: the
soft job goes red and the comment names the file, so an exemption is a
reviewed decision, never a quiet one.

### Running it locally

```sh
zig build quality-report                       # report only, top 25 per list
zig build quality-report -- --all              # every finding
READABILITY_BASE=master sh test/quality/readability.sh hard   # the CI check
```

`tools/quality_report.zig` parses each file with `std.zig.Ast`. Lengths count
code lines only. Nesting is counted from block braces, so it is a close
approximation of control-flow depth. Locals are `var` and `const` declarations
anywhere in the function body. Limits can be changed for a run (`--fn-lines
S:H`, `--depth`, `--locals`, `--columns`, `--file-lines`, `--file-gate P=S:H`).

## Baseline

A snapshot of master `6e38b98`, measured by `zig build quality-report` with
the roots `src lib` (the default now includes `tools`, which yields 3,444
functions on the same base instead of 3,417). It records the starting point
and is not updated after merges; run the report for current numbers.

- 3,417 functions; length median 9, p90 36, p99 114 code lines. Over the soft
  and hard limits: length 90 and 45, nesting 53 and 4, locals 132 and 31.
- 1,526 lines over 100 columns and 490 over 120 that hold no string literal,
  plus 2,138 that do.
- Largest functions: `src/ctl/main.zig` `main` (417), `dispatchIq` (378),
  `routing/router.zig` `dispatchStanza` (373), s2s `processOutboundEvent` (298),
  `src/core/main.zig` and `src/master/main.zig` `main` (272 each).
- Largest files by code lines: `src/s2s/main.zig` (4,101 code, 4,620 test,
  11,568 total), `lib/dns/async.zig` (3,056 code), `src/core/muc/handler.zig`
  (2,479 code).
- `lib/xmppc` gate: `engine.zig` (1,410), `session.zig` (955) and `parser.zig`
  (679) are over 600.

The cleanup order (the `src/s2s/main.zig` split first) is in issue #120.
