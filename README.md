# xmppd

A carrier-grade XMPP server written in Zig, inspired by Postfix's architecture.

[![License](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](LICENSE)

## Overview

xmppd is a modern XMPP server designed for carrier-grade deployments. It draws
architectural inspiration from Postfix - separation of concerns, privilege
separation, sensible defaults - built on kqueue event loops and Zig's
compile-time polymorphism.

### Key Features

- **Hybrid process model** - master daemon supervises isolated components
- **Event-driven I/O** - one kqueue/kevent event loop per worker thread; socket, IPC and archive writes never block a loop, and operational store writes are memory-mapped (LMDB) or memtable (RocksDB) appends. The SQLite operational backend commits with an fsync per write on the calling loop: use LMDB or RocksDB for the operational role on a latency-sensitive deployment
- **DANE-first** - TLSA certificate validation as primary trust path for S2S federation
- **Pluggable storage** - LMDB, RocksDB, SQLite selected at build time
- **Pluggable auth** - internal SCRAM/PLAIN or OIDC OAUTHBEARER/PLAIN daemon
- **Postfix admin UX** - one package, one config, one service

### Target Platforms

- **Primary:** FreeBSD (kqueue)
- **Not supported yet:** Linux (epoll)

## Standards Compliance

| Standard | Description | Support | Tested |
|----------|-------------|---------|--------|
| RFC 6120 | XMPP Core (STARTTLS, SASL, resource binding) | Full | E2E, Unit |
| RFC 6121 | XMPP IM (roster, presence, messaging) | Partial¹ | Interop, E2E, Unit |
| XEP-0004 | Data Forms | Full | E2E |
| XEP-0012 | Last Activity | Full⁵ | E2E, Unit |
| XEP-0030 | Service Discovery | Full | Interop |
| XEP-0045 | Multi-User Chat | Partial² | Interop, E2E, Unit |
| XEP-0054 | vCard-temp | Full | Interop |
| XEP-0077 | In-Band Registration | Full | E2E, Unit |
| XEP-0084 | User Avatar (via PEP) | Full | E2E |
| XEP-0085 | Chat State Notifications | Full | Interop |
| XEP-0092 | Software Version | Full | Interop |
| XEP-0115 | Entity Capabilities | Full | Unit |
| XEP-0160 | Offline Message Storage | Full⁶ | E2E, Unit |
| XEP-0163 | Personal Eventing Protocol | Partial³ | E2E |
| XEP-0184 | Message Delivery Receipts | Pass-through | E2E |
| XEP-0191 | Blocking Command | Full | E2E, Unit |
| XEP-0198 | Stream Management | Full⁴ | Interop, E2E, Unit |
| XEP-0199 | XMPP Ping | Full | Interop |
| XEP-0203 | Delayed Delivery | Full⁶ | E2E |
| XEP-0220 | Server Dialback | Partial⁷ | E2E |
| XEP-0280 | Message Carbons | Full | E2E, Unit |
| XEP-0308 | Last Message Correction | Pass-through | E2E |
| XEP-0313 | Message Archive Management | Full | E2E, Unit |
| XEP-0333 | Chat Markers | Pass-through | E2E |
| XEP-0334 | Message Processing Hints | Full | Unit |
| XEP-0352 | Client State Indication | Full | E2E |
| XEP-0359 | Unique and Stable Stanza IDs | Full | Unit |
| XEP-0402 | PEP Native Bookmarks | Full | E2E |
| XEP-0440 | SASL Channel-Binding Type Negotiation | Planned⁸ | - |

**Interop** = automated [smack-sint-server-extensions](https://github.com/XMPP-Interop-Testing/smack-sint-server-extensions) v1.7.2 (495 tests available),
**E2E** = verified with Gajim, Conversations, and/or Dino,
**Unit** = Zig unit tests,
**Pass-through** = server forwards stanzas without interpretation; no server-side logic required.

¹ Multi-resource routing (§8.5) implemented: priority-based delivery, full JID forwarding,
chat fallback. Roster pushes to interested resources on subscription changes are
implemented (§2.1.6), as is roster set validation (§2.1.5: exactly-one-item, forbidden
for other users' rosters, empty/duplicate group rejection). Missing: roster
versioning (§2.6 'ver' attribute).

² MUC core functionality works (join, part, groupchat, kick, history, MAM, disco),
plus persistent rooms, owner configuration forms (XEP-0045 §10 via XEP-0004),
password-protected rooms and moderator voice grant/revoke. A stored outcast
affiliation is enforced at join. Missing: banning and other affiliation changes
by admin IQ (§9), invitations (§7.8) and occupant voice requests (§7.13).

³ PEP supports publish, item retrieval, auto-create, persistent items, and metadata
notifications to presence subscribers (auto-subscribe model: no explicit
subscribe/unsubscribe elements are handled). Not a full XEP-0060 PubSub service.

⁴ SM supports enable, ack requests (`<r/>`), ack responses (`<a/>`), and full session
resume: sessions detach on abnormal disconnect and resume on reconnect without
re-authentication, replaying unacked stanzas from refcounted bounded queues.
Detached sessions expire after 300s; expiry drains eligible messages offline and
bounces other stanzas where a sender is routable.

⁵ Last Activity (XEP-0012 §2): domain queries return server uptime; bare-JID
queries answer 0 while the account is online and seconds since its last session
teardown while offline (durable record in the ops DB, consistent across
workers), gated to presence-sharing contacts (roster from/both, else
`forbidden`). Full-JID queries forward to the addressed resource per RFC 6121
§8.5.3 - per XEP-0012 the client answers its own idle time; a server-side
proxy answer would risk double results against XEP-aware clients. Shipped in
v0.9.0 (T164).

⁶ Delay stamps are written on MAM replay, MUC history, and offline-delivered
messages (queue time as stamp, server domain as from).

⁷ Core dialback (db:result / db:verify in both directions) is complete and
Prosody interop-tested, used where SASL EXTERNAL or DANE is unavailable.
Missing: graceful dialback errors (XEP-0220 §2.5 type='error' handling).

⁸ Channel binding is plumbed (gs2 flag, tls-server-end-point retrieval) but
never negotiated: no `urn:xmpp:sasl-cb:0` feature is announced and no
`SCRAM-SHA-256-PLUS` mechanism is offered. Tracked in issue
[#24](https://pacyworld.dev/securemessage/xmppd/issues/24).

## Building

Requires Zig 0.15.2+.

```sh
zig build
```

Run tests:

```sh
zig build test
```

## Project Structure

```
lib/          Shared libraries
  xml/        Streaming XML parser (XMPP subset)
  xmpp/       Stanza types, JID, protocol state machine
  sasl/       SASL mechanisms (SCRAM-SHA-256, PLAIN, EXTERNAL)
  tls/        STARTTLS + DANE/TLSA
  dns/        SRV, TLSA record resolution
  net/        kqueue loop, transport, IPC framing, TLS handshake pool
  xmppc/      Reusable XMPP client core and load-driver substrate
src/          Server daemons
  master/     Master process supervisor
  core/       C2S listener, stanza router, presence engine, Multi-User Chat
  auth/       Authentication daemon
  store/      Storage backends and stores, linked into the daemons
  s2s/        S2S federation daemon
  ipc/        Inter-daemon IPC protocol
  config/     Shared configuration schema
  ctl/        xmppctl admin CLI
assets/       Project logo
config/       Sample configuration
doc/          Documentation
test/         Integration and compliance tests
```

## License

BSD-2-Clause. See [LICENSE](LICENSE).

Copyright (c) 2026, Daniel Morante.
