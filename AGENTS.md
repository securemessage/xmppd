# xmppd agent notes

xmppd is an XMPP server in Zig 0.15.2 for FreeBSD: a master supervisor with
core, auth and s2s daemons, plus shared libraries under `lib/`. These notes are
the rules agents get wrong most often. Read them before changing code.

## Verify every change

Run these at the exact head you report, and quote their summary lines:

- `zig build test --summary all` (Debug)
- `zig build test -Doptimize=ReleaseSafe --summary all`
- `zig build -Doptimize=ReleaseFast` (the build only; it has caught errors the
  other two missed)
- `sh test/quality/catch_ratchet.sh`
- `sh test/consistency/check_xep_matrix.sh`
- `zig build docs-config-check` (after any change to `src/config/schema.zig`,
  regenerate with `zig build docs-config`)
- `zig fmt --check src lib test tools build.zig` (the generated
  `lib/precis/precis_tables.zig` is known not to pass)
- `READABILITY_BASE=master sh test/quality/readability.sh hard` (the blocking
  readability check; `soft` for the loud one)

Do not claim a result you did not run. If a command cannot run in your
environment, say so and say which one.

## Coding standard

The full standard, its sources and the baseline are in `doc/CODING_STYLE.md`.
The rules that matter most:

- Every limit has a soft and a hard value: functions 70/100 code lines, block
  nesting 4/6, locals 10/20, line width 100/120 (log and error strings exempt),
  files 2000/3000 code lines, `lib/xmppc` files 600/800.
- CI fails `readability-hard` (blocks the merge) when your change crosses a
  hard limit, and `readability-soft` (red, plus a pull request comment) when it
  crosses any limit. Only what your change makes worse counts; existing debt
  does not.
- A soft breach may be accepted with `// quality: allow <metric> <reason>`
  above the function. Nothing accepts a hard breach: split the code.
- Do not game the metric. Moving tests or helpers into `*_test.zig` does not
  shrink a file (they count toward it), cramming statements onto one line or
  splitting along no real seam will be rejected in review.
- If your environment provides them, follow the `zig`, `zig-systems` and
  `event-driven-systems` skills for Zig 0.15 APIs, error handling, allocation
  and event loops, and `dane-first-tls` for certificate validation.

## Pull requests

- Every behaviour change comes with a test that would fail without it. If that
  is not possible, say why in the pull request and how the change was checked.
- Refactors only move or restructure code. Bug fixes go in separate commits or
  pull requests.
- Tests never write to `/tmp`: use `std.testing.tmpDir` with cwd-relative paths.
- Never swallow an error, and never reshape a `catch` so the catch ratchet does
  not count it. Handle the error, or log or count it with context.
- Comments describe current behavior, not history. No em dashes.
- Keep a change to its task: do not rewrite comments or code it does not need.
  Comment and naming clean-ups are their own pull requests.

## Releases

Read `.agents/skills/xmppd-release/SKILL.md` before you prepare, test, tag or package a release, or
say that a version is ready. It holds the release steps and the pass criteria. In short:

- Every release passes all of these on one frozen commit and the package built from it: the checks
  above and CI, integration suites, interop, fuzzing, performance against the previous release,
  two-host kTLS, upgrade and rollback, a 12-hour soak, the chaos test and the security suite.
- Any code, build or dependency change makes a new candidate, and the tests run again.
- The owner approves the live upgrade, the tag, the port commit and any announcement, each one
  separately. Only the owner waives a test. A pushed tag is public.

## kTLS on FreeBSD (mandatory rules)

This repository uses FreeBSD kernel TLS. Before changing any TLS, OpenSSL or socket I/O code, read
the `freebsd-ktls` skill (`SKILL.md`, then `reference/`), and obey these rules. Each one comes from a
real failure or a measurement on FreeBSD 15.1:

- `SSL_OP_ENABLE_KTLS` is correct on FreeBSD. Never remove it to fix `bad record mac`; run
  `~/.agents/skills/freebsd-ktls/tools/ktls-selftest.sh` on the same network path first.
- kTLS on both ends over `127.0.0.1`, between VNET jails, or host to jail fails on affected kernels
  (FreeBSD PR 296498). That is a kernel bug, not a code bug. Test with one userland-TLS end or two hosts.
- After the handshake, check `BIO_get_ktls_send` and `BIO_get_ktls_recv` and log both. Fallback is silent.
- Never `read()`/`recv()` a kTLS-RX socket; use `SSL_read`. Raw `send()` is fine when TX is kTLS.
- Socket BIO only (`SSL_set_fd`), never memory-BIO pairs, on the kTLS path.
- After `WANT_WRITE`, retry `SSL_write` with an identical pointer and length. Do not rely on
  `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER` (silent corruption below OpenSSL 3.5.7).
- Never call `SSL_key_update()`; a KeyUpdate in either direction kills the connection.
- Kernel TLS code is event-driven (kqueue). No `select`, `poll` or timers on the data path.
- Prove any claim about kTLS behavior with a command and its output. If you cannot run one, say so.

## Local environment

Maintainers: environment-specific hosts, paths and commands live in
`AGENTS.local.md` (not tracked). Read it if present.
