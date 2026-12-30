#!/usr/bin/env python3
"""Send marked messages while something breaks, then check what survived.

  send    Log in accounts BASE (sender) and BASE+1 (online recipient) and send
          numbered messages, some of them to BASE+2, which stays offline.
          Reconnect after every interruption. Write the result to a JSON file.
  verify  Read both archives and the offline messages back and compare them
          with that file.
  wait    Try to log in BASE until it works; exit 1 after --seconds.

A message counts as confirmed once the server answered a ping sent after it on
the same stream: the server had then processed the message. A message without
that answer is listed as unconfirmed and may be lost.

"send" exits 1 if the sender could not log in again before the end. "verify"
exits 1 if a confirmed message is missing or duplicated.

Test accounts on a throwaway server only. Needs slixmpp.
"""
import argparse
import asyncio
import datetime
import json
import logging
import re
import ssl
import sys
import time

import slixmpp

BATCH = 10
LOGIN_TIMEOUT_S = 8
PING_TIMEOUT_S = 6


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("mode", choices=["send", "verify", "wait"])
    parser.add_argument("--ledger", help="JSON file to write (send) or check (verify)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5222)
    parser.add_argument("--domain", default="localhost")
    parser.add_argument("--prefix", default="chaos-", help="accounts are PREFIX followed by a number")
    parser.add_argument("--password", default="chaospass", help="{user} is replaced by the account name")
    parser.add_argument("--base", type=int, default=0, help="first of the three accounts")
    parser.add_argument("--seconds", type=float, default=20)
    parser.add_argument("--rate", type=float, default=100, help="messages per second")
    parser.add_argument("--offline-every", type=int, default=50,
                        help="every Nth message goes to the offline account")
    parser.add_argument("--allow-archive-loss", action="store_true",
                        help="report missing archive rows without failing (full disk, power cut)")
    args = parser.parse_args()
    if args.mode != "wait" and args.ledger is None:
        parser.error("--ledger is required")
    return args


class Client(slixmpp.ClientXMPP):
    """One test account with events for "logged in" and "connection gone"."""

    def __init__(self, args, number, resource):
        user = "%s%d" % (args.prefix, number)
        super().__init__("%s@%s/%s" % (user, args.domain, resource),
                         args.password.replace("{user}", user))
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self.ssl_context = context
        self.enable_direct_tls = False
        self.enable_plaintext = False
        for plugin in ("xep_0030", "xep_0199", "xep_0313"):
            self.register_plugin(plugin)
        self.address = (args.host, args.port)
        self.ready = asyncio.Event()
        self.gone = asyncio.Event()
        self.refused = 0
        self.add_event_handler("session_start", lambda _: self.ready.set())
        self.add_event_handler("disconnected", lambda _: self.gone.set())
        self.add_event_handler("connection_failed", lambda _: self.gone.set())
        self.add_event_handler("failed_auth", self.on_refused)

    def on_refused(self, _):
        self.refused += 1
        self.gone.set()

    async def login(self):
        """Connect and send presence; False if the login did not finish in time."""
        self.connect(*self.address)
        waits = [asyncio.ensure_future(event.wait()) for event in (self.ready, self.gone)]
        await asyncio.wait(waits, timeout=LOGIN_TIMEOUT_S, return_when=asyncio.FIRST_COMPLETED)
        for wait in waits:
            wait.cancel()
        if not self.ready.is_set() or self.gone.is_set():
            return False
        self.send_presence()
        return True

    async def logout(self):
        try:
            await asyncio.wait_for(asyncio.ensure_future(self.disconnect()), 2)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            self.abort()


class Sender:
    """The sending half: one sender, one online recipient, one offline account."""

    def __init__(self, args):
        self.args = args
        self.end = time.monotonic() + args.seconds
        self.tag = "L%d" % int(time.time())
        self.sequence = 0
        self.received = {}
        self.outages = []
        self.offline_since = None
        self.ledger = {"started": time.time(), "confirmed": [], "confirmed_offline": [],
                       "unconfirmed": [], "bounced": [], "confirmed_at": {}, "refused_logins": 0}

    def on_message(self, message):
        if message["type"] != "error":
            body = message["body"]
            self.received[body] = self.received.get(body, 0) + 1

    async def receive(self):
        stop = self.end + 2
        while time.monotonic() < stop:
            client = Client(self.args, self.args.base + 1, "recv")
            client.add_event_handler("message", self.on_message)
            if await client.login():
                try:
                    await asyncio.wait_for(client.gone.wait(), max(0.1, stop - time.monotonic()))
                except asyncio.TimeoutError:
                    pass
            self.ledger["refused_logins"] += client.refused
            await client.logout()
            await asyncio.sleep(0.4)

    def send_batch(self, client):
        batch = []
        for _ in range(BATCH):
            self.sequence += 1
            marker = "%s-%d" % (self.tag, self.sequence)
            offline = self.sequence % self.args.offline_every == 0
            number = self.args.base + (2 if offline else 1)
            target = "%s%d@%s" % (self.args.prefix, number, self.args.domain)
            message = client.make_message(mto=target, mbody=marker, mtype="chat")
            message["id"] = marker
            message.send()
            batch.append((marker, offline))
        return batch

    async def confirm(self, client, batch):
        """True once the server answered a ping that followed the batch."""
        try:
            await client.plugin["xep_0199"].send_ping(self.args.domain, timeout=PING_TIMEOUT_S)
        except (slixmpp.exceptions.IqError, slixmpp.exceptions.IqTimeout, asyncio.CancelledError):
            return False
        for marker, offline in batch:
            self.ledger["confirmed_offline" if offline else "confirmed"].append(marker)
            self.ledger["confirmed_at"][marker] = round(time.time(), 2)
        return True

    async def session(self, client):
        """Send batches until the connection fails or the time is up."""
        interval = BATCH / self.args.rate
        while time.monotonic() < self.end and not client.gone.is_set():
            started = time.monotonic()
            batch = self.send_batch(client)
            if not await self.confirm(client, batch):
                self.ledger["unconfirmed"] += [marker for marker, _ in batch]
                return
            await asyncio.sleep(max(0, interval - (time.monotonic() - started)))

    async def run(self):
        receiver = asyncio.ensure_future(self.receive())
        await asyncio.sleep(1.5)
        while time.monotonic() < self.end:
            client = Client(self.args, self.args.base, "send")
            client.add_event_handler("message_error",
                                     lambda message: self.ledger["bounced"].append(message["id"]))
            if await client.login():
                if self.offline_since is not None:
                    self.outages.append(round(time.monotonic() - self.offline_since, 2))
                    self.offline_since = None
                await self.session(client)
                if time.monotonic() < self.end:
                    self.offline_since = time.monotonic()
            elif self.offline_since is None:
                self.offline_since = time.monotonic()
            self.ledger["refused_logins"] += client.refused
            await client.logout()
            await asyncio.sleep(0.4)
        await receiver
        return self.report()

    def report(self):
        ledger = self.ledger
        with open(self.args.ledger, "w") as handle:
            json.dump(ledger, handle)
        not_live = sum(marker not in self.received for marker in ledger["confirmed"])
        print("SEND confirmed=%d confirmed_offline=%d unconfirmed=%d bounced=%d not_delivered_live=%d "
              "duplicates_live=%d refused_logins=%d outages_s=%s online_at_end=%s" %
              (len(ledger["confirmed"]), len(ledger["confirmed_offline"]),
               len(ledger["unconfirmed"]), len(set(ledger["bounced"])), not_live,
               sum(count > 1 for count in self.received.values()), ledger["refused_logins"],
               self.outages, self.offline_since is None))
        return 0 if ledger["confirmed"] and self.offline_since is None else 1


async def read_archive(args, number, started):
    """Count every message body in one account's archive since `started`."""
    client = Client(args, number, "check")
    if not await client.login():
        return None
    since = datetime.datetime.fromtimestamp(started - 5, datetime.timezone.utc)
    found = {}
    async for result in client.plugin["xep_0313"].iterate(start=since, rsm={"max": 200}):
        for body in re.findall(r"<body>([^<]*)</body>", str(result)):
            found[body] = found.get(body, 0) + 1
    await client.logout()
    return found


async def read_offline(args, number):
    """Log in the offline account and count what the server delivers to it."""
    client = Client(args, number, "check")
    found = {}
    client.add_event_handler(
        "message", lambda message: found.__setitem__(message["body"], found.get(message["body"], 0) + 1))
    if not await client.login():
        return None
    await asyncio.sleep(3)
    await client.logout()
    return found


def describe_loss(ledger, lost):
    """Say whether the missing archive rows are only the newest ones."""
    confirmed = ledger["confirmed"]
    missing = set(lost)
    at_end = all(marker in missing for marker in confirmed[len(confirmed) - len(lost):])
    newest = max(ledger["confirmed_at"][marker] for marker in confirmed)
    oldest = min(ledger["confirmed_at"][marker] for marker in lost)
    print("  missing archive rows: one block at the end=%s, oldest confirmed %.1f s before the last" %
          (at_end, newest - oldest))


async def verify(args):
    with open(args.ledger) as handle:
        ledger = json.load(handle)
    sent = await read_archive(args, args.base, ledger["started"])
    kept = await read_archive(args, args.base + 1, ledger["started"])
    offline = await read_offline(args, args.base + 2)
    if sent is None or kept is None or offline is None:
        print("VERIFY login failed")
        return 1
    bounced = set(ledger["bounced"])
    lost = [marker for marker in ledger["confirmed"] if marker not in sent or marker not in kept]
    lost_offline = [marker for marker in ledger["confirmed_offline"]
                    if marker not in offline and marker not in bounced]
    duplicates = sum(count > 1 for found in (sent, kept, offline) for count in found.values())
    print("VERIFY confirmed=%d missing_archive=%d confirmed_offline=%d missing_offline=%d duplicates=%d" %
          (len(ledger["confirmed"]), len(lost), len(ledger["confirmed_offline"]),
           len(lost_offline), duplicates))
    if lost:
        describe_loss(ledger, lost)
    failed = lost_offline or duplicates or (lost and not args.allow_archive_loss)
    return 1 if failed else 0


async def wait_login(args):
    started = time.monotonic()
    attempts = 0
    while time.monotonic() - started < args.seconds:
        attempts += 1
        client = Client(args, args.base, "wait")
        ok = await client.login()
        await client.logout()
        if ok:
            print("WAIT first login after %.1f s, attempts=%d" % (time.monotonic() - started, attempts))
            return 0
        await asyncio.sleep(0.5)
    print("WAIT no login in %.0f s" % args.seconds)
    return 1


async def main():
    args = parse_args()
    logging.disable(logging.CRITICAL)
    if args.mode == "send":
        return await Sender(args).run()
    if args.mode == "wait":
        return await wait_login(args)
    return await verify(args)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
