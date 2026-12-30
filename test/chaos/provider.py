#!/usr/bin/env python3
"""Mock login provider and a password-login loop for the login-provider scenario.

  serve  Run the mock OIDC provider of test/integration/oidc-login-helper.py.
  login  Log accounts in again and again with SASL PLAIN, so that xmppd has to
         ask the provider each time, and count the outcomes.

"login" exits 1 if an attempt ends in anything except success or a temporary
error, or if an account's last attempts did not succeed again.
"""
import argparse
import base64
import collections
import importlib.util
import os
import re
import sys
import threading
import time

HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir,
                      "integration", "oidc-login-helper.py")
ANSWER_TIMEOUT_S = 15
TEMPORARY = ("temporary-auth-failure", "no-answer", "no-connection")


def load_helper():
    spec = importlib.util.spec_from_file_location("oidc_login_helper", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def attempt(helper, port, user):
    """One PLAIN login; the outcome as a word."""
    try:
        client = helper.XmppClient(port)
    except OSError:
        return "no-connection"
    try:
        client.open_stream()
        response = base64.b64encode(("\0%s\0pw-%s" % (user, user)).encode()).decode()
        client.send("<auth xmlns='%s' mechanism='PLAIN'>%s</auth>" % (helper.SASL_NS, response))
        marker = client.wait_any(["<success", "</failure>"], ANSWER_TIMEOUT_S)
        if marker is None:
            return "no-answer"
        if marker == "<success":
            return "success"
        return re.search(r"<failure[^>]*>\s*<([a-z-]+)", client.buf).group(1)
    except (helper.ScenarioFail, OSError):
        return "no-connection"
    finally:
        client.close()


def login(helper, args):
    end = time.monotonic() + args.seconds
    outcomes = {user: [] for user in args.users}

    def repeat(user):
        while True:
            outcomes[user].append(attempt(helper, args.port, user))
            if time.monotonic() + args.interval > end:
                return
            time.sleep(args.interval)

    threads = [threading.Thread(target=repeat, args=(user,)) for user in args.users]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    failed = False
    for user, results in outcomes.items():
        counts = dict(collections.Counter(results))
        wrong = [result for result in results if result != "success" and result not in TEMPORARY]
        recovered = results[-1] == "success"
        failed = failed or bool(wrong) or not recovered
        print("LOGIN %s attempts=%d outcomes=%s recovered=%s" % (user, len(results), counts, recovered))
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--state", required=True, help="directory written by the helper's configure")
    serve.add_argument("--port", type=int, required=True)
    serve.add_argument("--issuer-port", type=int, required=True,
                       help="port xmppd uses, when a relay sits in front of --port")
    logins = commands.add_parser("login")
    logins.add_argument("--port", type=int, required=True)
    logins.add_argument("--seconds", type=float, default=0)
    logins.add_argument("--interval", type=float, default=3)
    logins.add_argument("users", nargs="+")
    args = parser.parse_args()
    helper = load_helper()
    if args.command == "login":
        return login(helper, args)
    issuer = helper.issuer_for(args.issuer_port)
    helper.issuer_for = lambda _: issuer
    helper.serve_idp(args.state, args.port, threading.Event())
    return 0


if __name__ == "__main__":
    sys.exit(main())
