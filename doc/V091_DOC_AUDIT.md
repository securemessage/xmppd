# v0.9.1 documentation audit

Audit base: master `0d4cc3eb9add7d26de7579b3c11513b259e53152`.
Scope: root documentation and `doc/` against the implementation merged for
v0.9.1. Evidence was taken from source reads and the merge history for PRs
#95, #98, #102-#105 and #107-#109.

## Corrected in this branch

- `CHANGELOG.md`: added the late v0.9.1 lanes missing after the 2026-11-22
  changelog pass: A5 stateless SCRAM, C6 SessionMap v2, C11 SM completion,
  OIDC readiness-backed dispatch, WS8 xmppc ownership work, SQLite test
  isolation and the F7 TLS handshake pool.
- `doc/ARCHITECTURE.md`: documented merged SessionMap v2, XEP-0198 retention,
  replay, expiry-wheel and drain-executor behavior, the F7 handshake pool,
  OIDC readiness-backed dispatch and lib/xmppc ownership/admission rules.
- `doc/UPGRADING.md`: added operator-visible SCRAM secret, SM retention and
  TLS pool notes.
- `doc/STORAGE_DESIGN.md`: added `{db}/auth/scram_secret`.
- `doc/TESTING.md`: removed a stale fixed unit-step count and documented the
  xmppc test/build surface plus SQLite test isolation.
- `doc/OIDC_TECH_DEBT.md`: replaced the closed Phase 11 debt list with the
  current operational constraints. Source now contains binding, validation,
  JWKS, replay, timeout, cancellation, readiness and unix-socket IPC fixtures.
- `README.md`: corrected storage/auth backend claims, the XEP-0198 footnote,
  the library layout and removed an exact test count that had become stale.
- `doc/A5-SCRAM-V2.md`: corrected the replay-cache overload statement. The
  merged implementation refuses a verify when the probe window is full of
  live tags; it does not evict live nonces.
- `ROADMAP.md` and `doc/T197_QUALITY_SWEEP.md`: marked their non-current
  status explicitly instead of rewriting their archival phase history.

## Verified as current enough not to require a rewrite

- `doc/C6-SESSIONMAP-DESIGN.md`: normalized keys, sharded locks, single-entry
  full/bare indexing, copy-out fan-out and cached bound-JID strings match
  `src/core/session_map.zig`.
- `doc/C11-SM-DESIGN.md`: refcounted unacked blobs, byte/count bounds,
  replay-through-Outbox, expiry wheel and bounded drain executor match the
  merged implementation in `src/core/c2s/` and `src/core/worker/`.
- `doc/F7-HANDSHAKE-POOL.md`: matches the merged pool architecture in
  `lib/net/handshake_pool.zig`, `src/core/main.zig`, `src/core/worker/` and
  `src/core/connection.zig`.
- `doc/CONFIGURATION.md`: generated from `src/config/schema.zig`; F7 and
  other v0.9.1 keys are present. It must continue to be regenerated, not
  edited by hand.
- `doc/DEPLOYMENT.md`: operational flow remains valid. No deployment-only
  migration beyond the UPGRADING entries was found.

## Wrong-but-large material intentionally not half-fixed

- `doc/T197_QUALITY_SWEEP.md` remains a 2026-10-04 planning snapshot. Many
  defect rows are now fixed or superseded. It is marked historical because
  row-by-row conversion into a current defect tracker would be a separate
  audit, not a documentation refresh.
- `ROADMAP.md` remains an archival implementation-plan document below its
  corrected status header. Its detailed phase tables and next-up plan do not
  represent a live release dashboard.
- `doc/C2-OUTBOX-DESIGN.md` and `doc/C4-ENVELOPES-DESIGN.md` are design
  records whose forward-looking statements have partly been superseded by
  C11/F7. They were not rewritten as current architecture because
  `doc/ARCHITECTURE.md` now carries the current behavior.
- `doc/www/index.html` is generated presentation content and was not treated
  as an independent source of truth in this audit.
