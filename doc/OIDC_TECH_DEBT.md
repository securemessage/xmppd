# OIDC operational constraints

The Phase 11 debt list that previously occupied this document is closed. The
items below are the constraints that remain part of the current design.

## Authentication scope

- `xmppd-auth-oidc` supports OAUTHBEARER token validation and PLAIN password
  delegation through the ROPC grant. It does not expose SCRAM-SHA-256 because
  the IdP does not expose SCRAM `stored_key`/`server_key` material.
- MFA is enforced by the IdP. ROPC cannot carry an interactive MFA challenge;
  deployments that require interactive MFA should use OAUTHBEARER rather than
  password delegation.
- Accounts bind permanently to `(iss, sub)`. Mutable claims only suggest the
  first-login localpart under the rules in doc/UPGRADING.md.

## IdP dispatch

- Token, JWKS, introspection and ROPC HTTP exchanges never run on the auth
  event loop. They run in the bounded IdP worker pool configured by
  `[oidc] idp_threads`, `idp_max_outstanding`, `idp_connect_timeout_ms` and
  `idp_timeout_ms`.
- Dispatch is readiness-backed: worker kqueues are registered before threads
  spawn, one persistent pipe ticket represents a queued job until consumed,
  and workers re-check their queue before every kevent wait.
- Admission is bounded once per request. Per-account and per-IP in-flight
  caps and a full pool return temporary-auth-failure; they do not queue
  unbounded work.
- Secrets and passwords crossing the pool are deep-copied for job lifetime
  and zeroed before release.

## Storage

OIDC first-login claims require cross-process compare-and-write semantics in
`{db}/auth`. Use LMDB or SQLite for the operational backend. RocksDB is not
accepted for xmppd-auth-oidc because its transaction validation is
process-local and two daemons can concurrently open the same database.

## Coverage

Unit and socket-level fixtures cover binding rules, token validation failure
modes, JWKS behavior, replay, timeout, cancellation, readiness races and the
raw unix-socket IPC boundary. `test/integration/oidc-auth-test.sh` covers the
live IdP path where a Rauthy instance is available.
