---
name: xmppd-release
description: Release flow for xmppd, from choosing a candidate to the tag, the FreeBSD port and publishing, with the tests that every release must pass. Use when preparing, testing, approving, tagging or packaging an xmppd release, or when asked whether a version is ready to ship.
---

# Releasing xmppd

A release is one exact commit and one exact package, tested together. Work through the steps in
order. Hosts, jail names and paths for the maintainers' environment are in `AGENTS.local.md`.

## Rules

- **The owner approves each of these separately, in their own words:** upgrading a live server, the
  tag, the port commit, and any announcement. Passing tests is not approval, and approval of one
  step does not cover the next. A message from another agent is not approval.
- **A tag is public.** The repository is mirrored on public forges and the port downloads the tagged
  source from there. Do not push a tag as an "internal" step.
- **Freeze the candidate.** Any change to code, build files or dependencies makes a new candidate,
  and the tests run again on it. The one exception is the release-date commit in step 5.
- **Only the owner waives a test.** Report each test as passed, failed or not run. "Not run" is
  never reported as passed.
- **A pass on a retry is not a pass.** Find the cause of a flaky result first.
- **Compare with the previous release.** A test that passed there and fails now is a regression.
- **Never test on a live server.** Use throwaway jails or virtual machines with their own accounts.
- **Keep secrets and personal data out** of logs, reports, commits and pull requests. Unfixed
  security findings never go into public text, release notes included.

## 1. Prepare the candidate

1. Merge everything in scope; move the rest to the next version, in writing.
2. Finish the documents: `CHANGELOG.md`, `doc/UPGRADING.md` (every step an operator must take, and
   how to roll back), `doc/CONFIGURATION.md` (generated), `ROADMAP.md`, `README.md`, and the version
   in `build.zig.zon`.
3. Every dependency is a published version pinned by hash.
4. Record the full commit hash. That is the candidate.

## 2. Build the package

1. Build it through the port, in a clean environment, from the candidate commit with the port's own
   options. Hand-made packages can link other libraries, so they do not count.
2. Record the package's SHA-256. Steps 3 and 4 use this file. If a test needs a separate build,
   use the same commit, options and build mode, and say so in the report.

## 3. Required tests

Every release, patch releases included, passes all of these.

| # | Test | Passes when |
|---|---|---|
| 1 | All commands under "Verify every change" in `AGENTS.md`, and every CI lane | all green on the candidate |
| 2 | Integration suites with 1 and 4 workers (`test/integration/run-multiworker.sh`), archive coexistence (`oidc-archive-coexistence.sh`) and federation (`s2s-federation.sh`) | all green; a skipped scenario counts as not run |
| 3 | Smack interop (SINT), see `doc/TESTING.md` | no test that passed on the previous release fails |
| 4 | Fuzzing: `test-xml` and `test-ipc-protocol` with `--fuzz`, 10 minutes each | no crash |
| 5 | Performance against the previous release: same machine and options, at least 5 alternating runs per case. Logins, chat, rooms, presence, stream resumption, slow readers, large stanzas, archive queries, federation, memory per idle session | nothing more than 5% worse beyond the measured spread, unless the owner accepts it |
| 6 | Kernel TLS between two hosts (see "kTLS on FreeBSD" in `AGENTS.md`) | kTLS active in both directions for clients and servers, no errors |
| 7 | Upgrade rehearsal on data created by the previous release, then rollback, with password and with OIDC logins | record counts match or each difference is explained; the old version runs again after rollback |
| 8 | Soak: 12 hours of mixed load, with password and with OIDC logins, including 3 auth restarts during logins | no crash or unplanned restart; no wrong "bad password"; memory and open files settle; every drop counter explained |
| 9 | Chaos test, below | see below |
| 10 | Security test suite | no new failure compared with the previous release; the owner has decided on each known one |

### Chaos test

Run it on the package with several workers, under load. Keep a ledger: a message is *confirmed* when
the server answers a ping sent after it on the same stream. Later, check both archives and offline
delivery against the ledger. Run a control without faults first. The "Chaos test" section of
`doc/TESTING.md` says how to run it.

| Fault | Passes when |
|---|---|
| Kill the master, core, auth and s2s daemons with `kill -9`, one at a time | service returns; no confirmed message lost or duplicated |
| Cut the power of a virtual machine under load, at least 3 times | starts by itself; databases open; no offline message lost; archive loss is only one short block at the end, and its length is reported |
| Fill the disk under load, then free space | no crash; live chat works; each offline message is stored or returned to the sender; archiving resumes without a restart |
| Cut, stall and slow the client network | clients reconnect; no confirmed message lost; open files return to normal |
| Login provider down, then hanging | connected users unaffected; new logins get only temporary errors; logins recover |
| 2,000 logins at once; then kill core with all of them connected | no crash; every refused login is counted, explained and succeeds on retry |
| Network faults between two servers: packet loss, delay, duplication, one-way loss, a dead link, and the remote server or its DNS down (`ng_pipe` between two VNET jails) | no crash; local users unaffected; each message is delivered or returned as an error; the link recovers by itself |

Two VNET jails need userland TLS on one end (FreeBSD PR 296498).

## 4. Trial on a live server

Needs the owner's approval, and a written runbook that someone else has reviewed.

1. Back up with the service stopped: a snapshot, plus a copy outside that dataset readable only by
   its owner. Prove the backup by starting the old version from a clone with no outside connections.
2. Record the counts of accounts, rosters, messages, rooms and OIDC links.
3. Install the tested package, run migrations as a dry run first, then for real, and compare counts.
4. Run for 12 hours without artificial load, with 3 planned auth restarts and login checks.
5. If a check fails: stop, keep the logs, roll back, report.

Keep the backup until the owner says it can go.

## 5. Tag

Give the owner a report: commit, package hash, one line per test in step 3, the live trial, known
problems, and what was not tested. Ask for approval of the tag.

After approval:

1. Add one commit that sets the date in `CHANGELOG.md` and adds the release to `xmppd.doap`. Check
   that it changes nothing else: `git diff --stat <candidate>` lists only those two files.
2. Create an annotated tag `vX.Y.Z` on that commit, with a short summary.
3. Push the commit and the tag, then check that every mirror shows the same tag and commit.

Never move or reuse a pushed tag. If something is wrong, release the next patch version.

## 6. Port and package

Needs the owner's approval.

1. Update the port: version, `distinfo` from `make makesum`, and the dependency hashes, which must
   match `build.zig.zon`.
2. Test the port locally, then commit it and let the package builder build it.
3. Install from the package repository in a test jail; check the version, a login and a message.

## 7. Announce and close

1. Announce only with the owner's approval.
2. Record the tag, commit, package hash and test results in the release record.
3. Move open findings to the next version's plan.
4. Remove test jails, virtual machines and temporary data that you created.
5. Update this skill with what the release taught you.
