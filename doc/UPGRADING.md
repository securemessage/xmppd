# Upgrading

## 0.9.0 -> 0.9.1: stateless SCRAM, SM drain and core TLS handshakes

No operator migration is required for these changes, with two exceptions
listed at the end of this section.

- SCRAM-SHA-256 authentication is now a stateless exchange. On a core
  cache hit the core sends one `scram_verify` IPC request to `xmppd-auth`;
  on a miss it first requests the public `(salt, iteration count)` with
  `scram_params_request`. `xmppd-auth` creates `{db}/auth/scram_secret`
  on first start if the file does not exist. Protect that file with the
  same permissions and backup policy as the auth database: it keys
  replay-detection tags and deterministic unknown-user credentials. It
  does not key or MAC server nonces. The core mints each server nonce as
  an issue timestamp plus random bytes, and the client proof covers that
  timestamp because the nonce is inside server-first. If the file cannot
  be loaded or created the daemon logs the error and uses a random
  per-boot key; a corrupt published file refuses startup. Existing user
  credentials remain valid.
- Stream management now enforces `[core] sm_max_unacked_bytes` (default
  4 MiB per session) in addition to the 256-entry count bound. On teardown
  or the 300 second detached-session expiry, eligible messages are offered
  to offline storage and other unacked stanzas are bounced or counted
  according to type instead of silently disappearing.
- Core C2S STARTTLS handshakes and outbound s2s handshakes run in the
  bounded pool governed by `[tls] handshake_threads`,
  `handshake_concurrency`, `handshake_queue` and
  `handshake_timeout_ms`. `xmppd-s2s` drives inbound handshakes inline on
  its own loop. The defaults require no configuration. Raising the queue
  or concurrency increases worst-case handshake memory and CPU. When
  C2S admission is full (`PoolBusy`), sessions are no longer closed:
  they are deferred in a per-worker FIFO and admitted as capacity frees
  (see "STARTTLS handshake admission deferral" below). Lowering
  concurrency or queue capacity makes bursts queue longer instead of
  causing immediate admission refusals, though a deferred session that
  reaches its `handshake_timeout_ms` deadline still times out.

- **Federation now requires a TLS context.** `xmppd-s2s` refuses to start
  when `[tls] enabled` is false or `[tls] cert`/`[tls] key` are empty, and
  the master checks the same before it spawns children, so an installation
  that ran c2s only while federation was enabled without certificates now
  fails at startup with an error that names the keys. Either configure
  `[tls] cert` and `[tls] key`, or disable federation with
  `[s2s] enabled = false` (or `--no-s2s`).
- **IPC sockets carry a liveness token.** Each daemon now holds an
  exclusive `flock` on `<socket>.lock` next to its IPC socket, and a
  starting daemon replaces a socket file only when that token is free. A
  daemon from before this release holds no token, so during a mixed-version
  upgrade a new daemon that starts while an old one is still listening on
  the same path treats that socket as stale and replaces it. The master
  restarts every child together, so this only matters if a new daemon is
  started by hand next to an old one.

## 0.9.0 -> 0.9.1: OIDC account binding

v0.9.1 changes how `xmppd-auth-oidc` maps IdP identities to XMPP
accounts. Accounts now bind permanently to the `(iss, sub)` pair; the
first login of a new subject only *suggests* a localpart and is refused
whenever the localpart is already bound to another subject, has a
provisioned `users` row, or already owns account data (roster, offline
queue, vCard, PEP, blocklist, pending subscriptions, MUC affiliations,
MAM archive).

**This matters on any install where accounts already exist.** A first
login that would previously have walked into an existing account is now
refused instead of claimed, and the log says so:

```
oidc: refusing auto-claim of 'alice': existing account data found; use xmppctl oidc-link
```

### Migration procedure

1. Stop `xmppd-auth-oidc` (the rest of the stack may stay up).
2. Install the v0.9.1 binaries.
3. Run discovery: `xmppctl oidc-unclaimed` lists every localpart that
   owns data but has no OIDC binding yet.
4. For each localpart, either
   - link it to the right subject: `xmppctl oidc-link <localpart> <iss> <sub>`, or
   - prepare a file of `localpart <iss> <sub>` lines and run
     `xmppctl oidc-link-import <file>`.
5. Start `xmppd-auth-oidc`. New subjects self-provision on first login;
   linked subjects land on their existing accounts.
6. `xmppctl oidc-links` lists all bindings;
   `xmppctl oidc-unlink <localpart>` removes one.

### Config keys

- `localpart_claim` (default `preferred_username`): which claim suggests
  the localpart on first login. `sub` is valid (e.g. identity-oidc while
  its subject IDs are handle-form, with `localpart_claim_prefix =
  user:`). Empty string disables auto-provisioning entirely.
- `localpart_claim_prefix`: prefix stripped from the suggestion before
  preparation. The suggestion is prepared with the same RFC 7622
  localpart function as account names, so spellings that fold together
  collide and lose.
- `localpart_auto_suffix` (default `false`): `true` allows `lp-2` ..
  `lp-99` when the suggestion is taken.
- `email` is accepted only when the IdP reports `email_verified = true`
  and is the weakest suggestion source.

If you previously relied on `username_claim`, it no longer exists;
`localpart_claim` is the replacement.

### Storage backend

First-login binding claims a localpart through a conditional write that
must hold across every process on `{db}/auth`. RocksDB serializes that
check inside the process only, so `xmppd-auth-oidc` now refuses to start
when the operational storage backend is RocksDB. OIDC requires
`-Dop-storage=lmdb` (the default) or `-Dop-storage=sqlite`.

## 0.9.0 -> 0.9.1: strict master configuration

The master (`xmppd`) now parses the configuration file through the shared
strict loader before it starts children. A file that started v0.9.0 can
fail v0.9.1:

- an unknown section or key, a bad value or a malformed line is a startup
  error printed as `conf:LINE: [section] key 'name': ...` and the master
  exits non-zero (v0.9.0 ignored these or silently defaulted them);
- `[s2s] enabled = false` in the file now suppresses the s2s child
  (v0.9.0 read only the `--no-s2s` flag; the file key was ignored); and
- `[core] workers` accepts a number or `auto`; any other value is a
  startup error (v0.9.0 treated it as `auto`).

Pre-flight check before restarting:

    xmppd -c /path/to/xmppd.conf --help

Exit status 0 with the generated option list on stdout means the file
parses and every key is known. Exit status 1 with a `file:line`
diagnostic on stderr names the first problem; fix it and rerun. `--help`
prints and exits before any child is spawned, so the check is safe
against a running install.

## 0.9.0 -> 0.9.1: shared loader for core, s2s and xmppctl

`xmppd-core`, `xmppd-s2s` and `xmppctl` now load configuration through
the same strict loader as the master. Supervised core and s2s children
no longer receive resolved values on their argv: the master serializes
the resolved configuration once into a sealed in-memory fd passed as
`--conf-fd N`, so file keys and master CLI overrides reach a child
exactly once. Their argv now carries only what the file grammar cannot
express: the inherited listen-fd remap slots and the conf-fd slot
itself. On SIGHUP the master rebuilds the fd before forwarding the
signal; children never re-read the file. A core or s2s started by hand
without `--conf-fd` reads its `--config` file directly, with precedence
default < file < CLI, exactly as a supervised child does with the
forwarded values in between.

Behavior changes that ride along:

- `xmppd-core` honors `[tls] cert` and `[tls] key` from the file;
  v0.9.0's core ignored the file's TLS keys and only `--cert`/`--key`
  reached it.
- `xmppd-s2s --config PATH` is honored; v0.9.0 consumed the flag and
  ignored the file. Unknown s2s arguments changed from a logged warning
  to a startup error.
- `xmppctl` accepts `-c`/`--config` and reads the shared file, so
  `[server] db_path` and `[auth] socket` apply to it. Unknown options are startup errors (v0.9.0 treated an
  unrecognized argument as the command name), `--max-uses` and
  `--expires` are ordinary options accepted in any position instead of
  only after `invite create`, unknown arguments to `invite create` are
  errors instead of being ignored, and `--help` prints usage and exits
  0. Without `--db` or a config file, the storage directory default is the
  shared `[server] db_path` default `/var/db/xmppd`.

## 0.9.0 -> 0.9.1: strict auth daemon configuration

`xmppd-auth` and `xmppd-auth-oidc` now use the shared typed loader and
receive the master's sealed configuration fd as `--conf-fd N`. The master
no longer passes resolved database, socket or other file values on their
argv. Precedence is default < file < forwarded < CLI for both daemons.
Standalone runs still accept `--config`; standalone OIDC retains its
default `/usr/local/etc/xmppd/xmppd.conf` path.

**Bad auth values are now startup errors.** Non-numeric values, integers
outside their target type, rate maxima above 65535, a zero rate window,
invalid IdP pool bounds, and lockouts that are not whole seconds refuse
startup instead of silently falling back to a default or being clamped.
File errors include `file:line` and the key. Unknown arguments and unknown
file keys are errors too. Existing `[oidc] rate_max_per_account` and
`rate_max_per_ip` spellings remain accepted as aliases.

Both `--help` outputs are generated from the schema and include every
accepted CLI spelling and the actual defaults. The shared storage default
stays `/var/db/xmppd`, and `auth.crypto_threads` defaults to `4` (`0`
derives passwords inline and rejects account mutations). An unset
`[oidc] socket` inherits `[auth] socket`;
an explicit OIDC socket or child `--socket` overrides it.

## 0.9.0 -> 0.9.1: SCRAM exchange slots and alias lockout

- `[core] scram_exchange_slots` changes its default from `256` to `0`
  (automatic, PR #142). With `0` (or the key unset), each worker's SCRAM
  exchange pool starts at up to 256 slots and grows in 64-slot chunks up
  to the per-worker session quota (clamped to 65536). An explicit
  positive value sets a fixed cap instead (also clamped to 65536).
  Operators who have `scram_exchange_slots = 256` written in their
  configuration keep the 256 limit; remove the line or set it to `0`
  to get automatic growth. Logins receive `temporary-auth-failure`
  only at the hard cap or on allocation failure. There is no auth or
  idle timeout on a parked SCRAM exchange: a client that starts SCRAM
  and stays silent holds its slot until it disconnects, bounded only
  by the hard cap or session quota.
- IdP PLAIN authentication now checks the typed account's rate window
  before password validation and in the OIDC daemon dispatcher, so a
  full window gives right and wrong passwords the same answer without
  spending an IdP exchange (PR #139). When the resolved identity's
  window is full and the login used an alias, a right password gets
  the same `not-authorized` answer as a wrong one and counts as a
  failure against the typed name and client address. In plain words:
  when an account has used up its login window, right passwords given
  through an alias count as failures; with the defaults, 10 lock the
  alias and 20 lock the client address for 300 seconds, including
  others behind the same address. Sites behind shared NAT or proxies
  that use aliases heavily should review `[auth] ip_lockout_threshold`
  and `[auth] max_per_ip` before upgrading.

## 0.9.0 -> 0.9.1: oversized stanza refusal

No configuration change is required; size limits themselves do not
increase in 0.9.1 (PR #141).

- Authenticated stanzas above the existing 16384-byte serialized inner
  accumulator or the 20 KiB XML reader item cap are refused individually
  with an RFC 6120 8.3.3.12 `type='modify'` `policy-violation` stanza
  error (where a stanza error is applicable). The sender's session stays
  open, presence, MUC occupancy and stream-management (SM) state stay
  intact (the refused stanza still counts once in `h`), and no cut or
  empty body is delivered. Pre-authentication size limits and close
  behavior are unchanged.
- Skipping the remainder of a refused stanza stores no payload and is
  bounded to 1 MiB of additional raw XML plus a 30 second lifecycle
  deadline. Exceeding either bound or hitting malformed XML closes the
  stream, as before. Refused PEP avatar updates leave the previously
  stored avatar item intact and release the refused payload.
- Inbound s2s keeps the federation link open and routes the refusal
  error through normal outbound federation to the validated sender
  domain, bounded by a per-domain refusal-error quota. Migrating
  same-stream s2s `service-unavailable` bounces to this behavior
  remains 0.9.2 work, and full large-stanza support (configurable
  `max_stanza_bytes`) is planned for 0.9.2 rather than 0.9.1.

## 0.9.0 -> 0.9.1: STARTTLS handshake admission deferral

Core C2S STARTTLS sessions whose handshake submission returns `PoolBusy`
are deferred in a per-worker FIFO instead of closed (PR #143). Each entry
carries a deadline stamped from its first attempt (`handshake_timeout_ms`),
is admitted in FIFO order as lane capacity frees (woken via pool
completion pipes), and cannot be bypassed by newer arrivals. Expired
entries follow the existing handshake timeout path; terminal pool errors
still close the session. No operator migration is required.
