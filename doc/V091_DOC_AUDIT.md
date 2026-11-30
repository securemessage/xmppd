# v0.9.1 documentation audit

Audit base: master `0d4cc3eb9add7d26de7579b3c11513b259e53152`.
Scope: root documentation and `doc/` against the implementation merged for
v0.9.1. Evidence was taken from source reads and the merge history for PRs
#88, #90, #95, #98, #102-#105 and #107-#109. The source line anchors below
are stable for this docs-only branch because it does not modify source
files.

## Corrected in this branch

- `CHANGELOG.md`: added the late v0.9.1 lanes missing after the 2026-11-22
  changelog pass: A5 stateless SCRAM, C6 SessionMap v2, C11 SM completion,
  OIDC readiness-backed dispatch, WS8 xmppc ownership work, SQLite test
  isolation and the F7 TLS handshake pool. Corrected the SCRAM nonce and
  cache-miss claims, scoped F7 to core C2S STARTTLS, and added the merged
  A8 IdP transport and JWKS changes.
- `doc/ARCHITECTURE.md`: documented merged SessionMap v2, XEP-0198 retention,
  replay, expiry-wheel and drain-executor behavior, the F7 handshake pool,
  OIDC readiness-backed dispatch and lib/xmppc ownership/admission rules.
  Corrected the federation trust description to distinguish DANE, the
  unusable-RRset PKIX path, absent-TLSA dialback with `SSL_VERIFY_NONE`,
  and lookup failure.
- `doc/UPGRADING.md`: added operator-visible SCRAM secret, SM retention and
  TLS pool notes. Corrected the SCRAM secret and round-trip claims and
  scoped the handshake-pool keys to `xmppd-core`.
- `doc/STORAGE_DESIGN.md`: added `{db}/auth/scram_secret` and corrected its
  purpose: replay-detection tags and deterministic unknown-user credentials,
  not server-nonce MACs.
- `doc/DEPLOYMENT.md`: corrected the OIDC note. The interactive-MFA limit is
  the PLAIN/ROPC path, OAUTHBEARER remains available for clients that can
  obtain bearer tokens, and operators are directed to the `(iss, sub)`
  binding migration instead of being told to disable MFA.
- `doc/TESTING.md`: removed a stale fixed unit-step count and documented the
  xmppc test/build surface plus SQLite test isolation.
- `doc/OIDC_TECH_DEBT.md`: replaced the closed Phase 11 debt list with the
  current operational constraints. Source now contains binding, validation,
  JWKS, replay, timeout, cancellation, readiness and unix-socket IPC fixtures.
- `README.md`: corrected storage/auth backend claims, the XEP-0198 footnote,
  the library layout and removed an exact test count that had become stale.
- `doc/A5-SCRAM-V2.md`: corrected the replay-cache overload statement and
  the secret-lifecycle description. The merged implementation refuses a
  verify when the probe window is full of live tags; it does not evict live
  nonces. The persisted secret is used when available, with a random
  per-boot fallback only on load or creation failure.
- `ROADMAP.md` and `doc/T197_QUALITY_SWEEP.md`: marked their non-current
  status explicitly instead of rewriting their archival phase history.

## Claim-level security and deployment anchors

1. SCRAM nonce, replay secret and IPC cost.
   - `lib/sasl/scram.zig:543-560` mints a base64 value containing an
     eight-byte issue timestamp plus 18 random bytes. There is no MAC in
     the server nonce.
   - `src/core/c2s/session.zig:1843-1858` places that nonce in
     server-first, so the SCRAM client proof covers the timestamp through
     the AuthMessage. `src/core/c2s/session.zig:1822-1840` sends a
     `scram_params_request` only when the core cache misses; a cache hit
     goes straight to the challenge and then one `scram_verify`.
   - `src/auth/mech/scram.zig:367-404` enforces the timestamp freshness
     window and restart cutoff, rejects replays and stores a truncated
     HMAC tag for each consumed nonce. `src/auth/mech/scram.zig:133-154`
     shows that the HMAC covers replay tags, not the nonce minted by the
     core.
   - `src/auth/main.zig:178-205` loads `{db}/auth/scram_secret` when
     possible and falls back to a random per-boot key on open/create
     failure; corrupt published contents refuse startup.
2. Federation trust.
   - `src/s2s/main.zig:2961-2976` maps TLSA lookup status. `.absent`
     returns `.none`, `.lookup_failed` is temporary, and `.present` builds
     DANE state.
   - `src/s2s/main.zig:2854-2864` uses the ordinary client context for
     `.none`; `lib/tls/ssl.zig:344-350` sets `SSL_VERIFY_NONE` on that
     context. `src/s2s/stream.zig:270-279` then chooses dialback when
     DANE is not verified. Therefore TLSA absence is not CA validation in
     the merged implementation.
   - `src/s2s/main.zig:2998-3009` is the separate case of a published
     RRset whose records are all unusable: it returns `.pkix`.
     `src/s2s/main.zig:2901-2914` applies the system-store PKIX fallback
     and drops the DANE state, so SASL EXTERNAL is not used and dialback
     still authenticates the XMPP peer.
   - `src/s2s/main.zig:3374-3410` records the inbound outcome; absent or
     failed DANE leaves dialback only.
3. OIDC and MFA deployment guidance.
   - `src/auth/oidc_main.zig:60-66` advertises OAUTHBEARER and PLAIN, and
     `src/auth/oidc_main.zig:489-495` queues both mechanisms to the IdP
     worker pool.
   - `src/auth/oidc.zig:520-545` is the PLAIN/ROPC token-endpoint path;
     `src/auth/oidc.zig:633-670` validates OAUTHBEARER JWTs against JWKS.
     The interactive-MFA limitation belongs to ROPC, not to every XMPP
     authentication path.
   - `doc/UPGRADING.md` carries the `(iss, sub)` discovery, linking and
     first-login provisioning procedure that operators must follow.
4. F7 scope.
   - `src/config/schema.zig:188-195` marks `handshake_threads`,
     `handshake_concurrency`, `handshake_queue` and `handshake_timeout_ms`
     as `used_by = "core"`.
   - `src/core/c2s/session.zig:2313-2374` admits core C2S STARTTLS work to
     the pool. In contrast, `src/s2s/main.zig:1483-1486` and
     `src/s2s/main.zig:3012-3015` continue inbound and outbound s2s TLS
     handshakes inline in this release.
5. A8 IdP transport and JWKS behavior.
   - `lib/http/client.zig:595-620` resolves through the shared async
     resolver on the request kqueue; `lib/http/client.zig:746-749` selects
     DANE or PKIX verification; `lib/http/client.zig:373-462` owns the
     per-worker endpoint keep-alive pool.
   - `src/auth/oidc.zig:966-1014` implements JWKS kid lookup, rotation
     refetch and negative-window suppression; `src/auth/oidc.zig:1052-1113`
     caches parsed `EVP_PKEY` objects and replaces the key set on refresh.

## Verified as current enough not to require a rewrite

- `doc/C6-SESSIONMAP-DESIGN.md`: normalized keys, sharded locks, single-entry
  full/bare indexing, copy-out fan-out and cached bound-JID strings match
  `src/core/session_map.zig`.
- `doc/C11-SM-DESIGN.md`: refcounted unacked blobs, byte/count bounds,
  replay-through-Outbox, expiry wheel and bounded drain executor match the
  merged implementation in `src/core/c2s/` and `src/core/worker/`.
- `doc/F7-HANDSHAKE-POOL.md`: matches the merged pool architecture in
  `lib/net/handshake_pool.zig`, `src/core/main.zig`, `src/core/worker/` and
  `src/core/connection.zig`, and already scopes adoption to core C2S.
- `doc/CONFIGURATION.md`: generated from `src/config/schema.zig`; F7 and
  other v0.9.1 keys are present. It must continue to be regenerated, not
  edited by hand.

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
