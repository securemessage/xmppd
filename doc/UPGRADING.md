# Upgrading

## 0.9.0 -> 0.9.1: backup and rollback

Back up the xmppd data before upgrading to 0.9.1. Stop xmppd and confirm
that all its processes have exited before copying, or take one atomic
snapshot that covers the whole db directory: copying a running LMDB or
RocksDB store can produce an inconsistent copy, and this backup is the
only way back. At minimum back up `{db}/auth`, `{db}/op` and
`{db}/archive`, or the whole db directory (default `/var/db/xmppd`), and
include the configuration file: 0.9.1 rejects files that v0.9.0 accepted,
so it may need edits during the upgrade. Back up all three stores from the
same moment, with xmppd stopped: offline messages in `{db}/op` point at
archive rows in `{db}/archive`, so restoring an older archive beside a newer
`op` store leaves offline entries whose archived copies are missing from MAM
history.

Once 0.9.1 has opened a RocksDB archive, v0.9.0 cannot open that
archive. 0.9.1 creates 20 canonical column families plus `default` (21
total), while v0.9.0 has `MAX_COLUMN_FAMILIES = 16`. Direct testing
confirms v0.9.0 fails to open it with:

```
Column families not opened: oidc_identities, room_affiliations, pending_sub, by_contact, messages
```

Going back to 0.9.0 requires stopping 0.9.1, restoring the pre-upgrade
backup and starting 0.9.0. Restoring the backup is the way back on every
archive backend, not only RocksDB: the migrations in this release also
change stored data, and the direct test above covers RocksDB only.
Messages, archive rows and other data written since the upgrade are
lost. A package downgrade alone is not enough.

### A damaged archive refuses startup

A RocksDB archive directory that holds store files but no `CURRENT` is damaged,
not empty. 0.9.1 will not create a fresh store over it: the core logs
`failed to open archive DB at {db}/archive: error.RocksDbDamaged` and exits with
`error.StorageOpenFailed`.

Stop xmppd, move the damaged directory aside (for example to
`{db}/archive.damaged`), restore the backup above into a new, empty
`{db}/archive`, and start xmppd. Copying the backup over the damaged directory
is not a restore: leftover log or table files can mix with the backup and
replay newer rows over it. Keep the moved directory until you no longer need
it; its table files may still hold rows a restore can read.

The same state can also mean there was never any archive data. A crash during
the very first archive creation can leave a `MANIFEST-*` with no `CURRENT`. On a
fresh install, where no messages were ever archived, move the half-created
directory aside, confirm against the backup that no archive existed, and start
again; no directory has to be deleted.

## 0.9.0 -> 0.9.1: data migrations

Two offline migrations change stored data. Do the backup above first, keep
every xmppd daemon stopped, and run both before starting 0.9.1.

xmppd serves one domain, the `[server] hostname` value. Pass it to both
commands as `--hosted-domain`, spelled exactly as in the configuration; the
examples use `example.org`. Without `--apply` the commands only print what
they would change. `migrate-precis` prints stored names in hexadecimal.

To keep the output, use `| tee FILE`. With `> FILE`, `xmppctl` 0.9.1 can
overwrite its own earlier lines in the file.

Run `xmppctl` as a user that can write the database files. After running it
as root, check that the files still belong to the account xmppd runs as.

### Account names

Accounts are now stored under their prepared name (RFC 7622), which is lower
case: `NaplesTB` becomes `naplestb`. `xmppd-auth` refuses to start while an
unprepared name remains.

1. See the planned renames:

       xmppctl migrate-precis --hosted-domain example.org

2. Resolve every collision it reports, for example two accounts that differ
   only in case. Rename one of them, which keeps its data and locks:

       xmppctl migrate-precis --hosted-domain example.org --rename OLD NEW --apply

   While any collision remains, `--apply` changes nothing.
3. Apply the plan:

       xmppctl migrate-precis --hosted-domain example.org --apply

4. Run the command from step 1 again. It must list no renames.

If `--apply` is interrupted, run the command from step 3 again, without
`--rename`: it finishes the stored plan. The daemons refuse to start until it
has. Do not delete `migrate-precis.pending` or the resume file by hand.

### Archive contact index

The archive index used to find messages with one contact has a new key format.
0.9.0 could drop an index row when two messages arrived in the same second;
the messages were kept, but searches by contact missed them. Rebuilding the
index brings them back:

    xmppctl migrate-archive --hosted-domain example.org
    xmppctl migrate-archive --hosted-domain example.org --apply

An interrupted run is finished by repeating the `--apply` command.

The CHANGELOG entry for 0.9.1 describes collisions, merged rows and account
deletion in detail.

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
  credentials remain valid. Immediately after `xmppd-auth` or the whole
  service restarts, a SCRAM login that arrives in the restarted auth
  daemon's boot wall second can receive `temporary-auth-failure`; it is
  not a password failure, does not count toward lockout, and a retry
  succeeds. That boot-second cutoff applies only for the first
  `scram_nonce_window_seconds + scram_nonce_skew_seconds` of auth uptime,
  so a backward clock step cannot block logins indefinitely.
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
  the C2S handshake pool is full, new STARTTLS sessions wait in order in
  a per-worker FIFO (bounded by the worker's session quota, without read
  or write interest while waiting) until there is room or
  `handshake_timeout_ms` passes, and are admitted as capacity frees.
  Lowering concurrency or queue capacity therefore makes bursts wait
  longer rather than being refused immediately. Outbound s2s submissions
  that find the pool full keep their domain queue and retry on the normal
  reconnect backoff.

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

- `[core] scram_exchange_slots` is a new setting in 0.9.1 for parked
  SCRAM exchanges per worker (PR #142). Its default is `0` (automatic):
  each worker's exchange pool starts at up to 256 slots and grows by up
  to 64 slots at a time up to the worker's session quota (at most 65536).
  A positive value sets a fixed cap instead (also at most 65536). SCRAM
  slots cause `temporary-auth-failure` only at the hard cap or on
  allocation failure. There is no auth or idle timeout on a parked SCRAM
  exchange: a client that starts SCRAM and stays silent holds its slot
  until it disconnects, bounded by the hard cap or session quota.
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

No configuration change is required (PR #141). v0.9.0 silently dropped
the part of a stanza that did not fit in 16384 bytes, so a message could
arrive without its text; its XML reader had no size limit.

- 0.9.1 refuses an authenticated stanza that does not fit in 16384
  bytes, and any stanza above the new 20 KiB XML reader item limit, with
  an RFC 6120 8.3.3.12 `type='modify'` `policy-violation` stanza error
  (where a stanza error is applicable). The sender's session stays open,
  presence, MUC occupancy and stream-management (SM) state stay intact
  (the refused stanza still counts once in `h`), and no cut or empty
  body is delivered. Before authentication, 0.9.1 closes a stream whose
  XML item exceeds 16 KiB; this limit is also new.
- Skipping the remainder of a refused stanza stores no payload and is
  bounded to 1 MiB of additional raw XML plus 30 seconds. Exceeding
  either bound or hitting malformed XML closes the stream. Refused PEP
  avatar updates leave the previously stored avatar item intact and
  release the refused payload.
- Inbound s2s keeps the federation link open and routes the refusal
  error through normal outbound federation to the validated sender
  domain, bounded by a per-domain refusal-error quota. Migrating
  same-stream s2s `service-unavailable` bounces to this behavior
  remains 0.9.2 work, and full large-stanza support (configurable
  `max_stanza_bytes`) is planned for 0.9.2 rather than 0.9.1.
