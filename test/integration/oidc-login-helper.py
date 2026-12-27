#!/usr/bin/env python3
"""Mock OIDC IdP plus a raw OAUTHBEARER client for the coexistence lane.

The lane (test/integration/oidc-archive-coexistence.sh) owns the daemons; this
helper owns the IdP and the client half of a real first login.

  configure  Generate the IdP key material and repoint a config file's [oidc]
             issuer, token_endpoint, jwks_uri and ca_file at a loopback IdP.
             Run it before xmppd-auth-oidc starts.
  scenario   Serve that IdP and drive the claim: log in a fresh subject so the
             auto-claim succeeds, let core archive a message for a second
             localpart, wait until the row is readable, then assert that the
             second subject's first login is refused by the account-data probe.

Standard library plus the openssl CLI only. Tokens are RS256 JWTs (iss, sub,
aud, exp, preferred_username, kid) signed with the IdP key and validated by
xmppd-auth-oidc against the JWKS served here, so the claim decision runs on a
token the daemon checked end to end. The /token password grant is how the
client obtains that bearer token.

One self-signed pair serves both ends: the IdP's HTTPS listener and the cert
core needs for the c2s STARTTLS upgrade (core binds its own listener in this
lane, and that path always requires STARTTLS). The client upgrades when the
stream advertises <starttls/>, so it also works against an instance that does
not.

Scenario order and why: core's archive writer is one FIFO thread that stores
the recipient row before the sender row, so once the sender copy is readable in
MAM the row keyed on the recipient bare JID is committed. A third subject with
no data is claimed after the refusal to show the decision is per localpart and
that the refusal left the daemon serving.

Exit status 0 means every assertion above held.
"""

import argparse
import base64
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLIENT_ID = "xmppd"
CLIENT_SECRET = "test-secret"
# The IdP is addressed by loopback literal, not by name: xmppd's HTTP client
# resolves the URL host itself and never reads /etc/hosts, so a name here would
# put the host resolver (and its search list) on the lane's critical path.
IDP_HOST = "127.0.0.1"
IDP_KID = "mock-idp-key"
XMPP_DOMAIN = "localhost"
STREAM_OPEN = ("<?xml version='1.0'?><stream:stream xmlns='jabber:client' "
               "xmlns:stream='http://etherx.jabber.org/streams' "
               "to='%s' version='1.0'>")
SASL_NS = "urn:ietf:params:xml:ns:xmpp-sasl"
MAM_NS = "urn:xmpp:mam:2"


def run(argv, stdin_bytes=None, binary=False):
    """Run a tool to completion, returning stdout; raise with stderr on failure."""
    proc = subprocess.run(argv, input=stdin_bytes, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError("%s failed: %s" %
                           (argv[0], proc.stderr.decode("utf-8", "replace").strip()))
    return proc.stdout if binary else proc.stdout.decode("utf-8", "replace")


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def issuer_for(port):
    return "https://%s:%d" % (IDP_HOST, port)


class ScenarioFail(Exception):
    """An assertion the scenario exists to make; message is the evidence."""


def require(condition, message):
    if not condition:
        raise ScenarioFail(message)


# ---------------------------------------------------------------------------
# Mock IdP
# ---------------------------------------------------------------------------

def key_material(state_dir):
    """Self-signed IdP certificate and key, generated once per state directory.

    The SAN names every host spelling the IdP is addressed by: xmppd's client
    compares the URL host with X509_VERIFY_PARAM_set1_host and no host flags, so
    an IP literal is matched against dNSName entries, not iPAddress.
    """
    key_path = os.path.join(state_dir, "key.pem")
    cert_path = os.path.join(state_dir, "cert.pem")
    if not (os.path.exists(key_path) and os.path.exists(cert_path)):
        os.makedirs(state_dir, exist_ok=True)
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "2", "-subj", "/CN=%s" % IDP_HOST,
             "-addext", "subjectAltName=DNS:localhost,DNS:127.0.0.1,IP:127.0.0.1",
             "-keyout", key_path, "-out", cert_path])
    return key_path, cert_path


def jwk_from_key(key_path):
    """The public half of the IdP key as an RSA JWK (base64url n and e)."""
    modulus = run(["openssl", "rsa", "-in", key_path, "-noout", "-modulus"])
    hex_part = modulus.split("=", 1)[1].strip().replace(":", "")
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": IDP_KID,
            "n": b64u(bytes.fromhex(hex_part)), "e": b64u(b"\x01\x00\x01")}


def signed_token(key_path, issuer, localpart):
    """The id_token the IdP hands out for one subject's successful grant."""
    now = int(time.time())
    header = b64u(json.dumps({"alg": "RS256", "kid": IDP_KID},
                             separators=(",", ":")).encode("ascii"))
    claims = {"iss": issuer, "sub": "subject-%s" % localpart, "aud": CLIENT_ID,
              "iat": now, "exp": now + 600, "preferred_username": localpart,
              "email": "%s@%s" % (localpart, XMPP_DOMAIN), "email_verified": True}
    payload = b64u(json.dumps(claims, separators=(",", ":")).encode("ascii"))
    signing = ("%s.%s" % (header, payload)).encode("ascii")
    signature = run(["openssl", "dgst", "-sha256", "-sign", key_path],
                    stdin_bytes=signing, binary=True)
    return "%s.%s.%s" % (header, payload, b64u(signature))


class IdpHandler(BaseHTTPRequestHandler):
    """POST /token (password grant) and GET /certs (JWKS) for one IdP key."""

    key_path = None
    issuer = None
    jwk = None

    def reply(self, status, body):
        payload = json.dumps(body).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def do_GET(self):
        if self.path.split("?")[0] == "/certs":
            self.reply(200, {"keys": [self.jwk]})
        else:
            self.reply(404, {"error": "not_found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/token":
            self.reply(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
        single = {name: values[0] for name, values in form.items() if values}
        localpart = single.get("username", "").split("@")[0]
        accepted = (single.get("grant_type") == "password" and
                    single.get("client_id") == CLIENT_ID and
                    single.get("client_secret") == CLIENT_SECRET and
                    single.get("password") == "pw-%s" % localpart and
                    localpart != "")
        if not accepted:
            self.reply(400, {"error": "invalid_grant"})
            return
        token = signed_token(self.key_path, self.issuer, localpart)
        self.reply(200, {"token_type": "Bearer", "expires_in": 600,
                         "access_token": token, "id_token": token})

    def log_message(self, fmt, *args):
        sys.stderr.write("idp: %s\n" % (fmt % args))


def serve_idp(state_dir, port, ready):
    """HTTPS IdP on the loopback address; `ready` is set once it is listening."""
    key_path, cert_path = key_material(state_dir)
    IdpHandler.key_path = key_path
    IdpHandler.issuer = issuer_for(port)
    IdpHandler.jwk = jwk_from_key(key_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    server = ThreadingHTTPServer(("127.0.0.1", port), IdpHandler)
    server.daemon_threads = True
    server.socket = context.wrap_socket(server.socket, server_side=True)
    ready.set()
    server.serve_forever(poll_interval=0.2)


def fetch_token(port, localpart, timeout=10.0):
    """Ask the IdP for a bearer token with the ROPC password grant."""
    url = "%s/token" % issuer_for(port)
    body = urllib.parse.urlencode({
        "grant_type": "password", "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "username": "%s@%s" % (localpart, XMPP_DOMAIN),
        "password": "pw-%s" % localpart, "scope": "openid email profile",
    }).encode("ascii")
    context = ssl._create_unverified_context()
    request = urllib.request.Request(url, data=body, method="POST")
    deadline = time.time() + timeout
    while True:
        try:
            with urllib.request.urlopen(request, timeout=5, context=context) as reply:
                payload = json.loads(reply.read().decode("utf-8"))
            require("id_token" in payload, "IdP sent no id_token: %s" % payload)
            return payload["id_token"]
        except (urllib.error.URLError, ConnectionError, TimeoutError) as err:
            if time.time() >= deadline:
                raise ScenarioFail("mock IdP /token unreachable: %s" % err) from err
            time.sleep(0.2)


# ---------------------------------------------------------------------------
# Raw XMPP client (no third-party library)
# ---------------------------------------------------------------------------

class XmppClient:
    """One c2s stream: open, OAUTHBEARER, bind, chat, MAM read-back."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = ""
        self.peer = "127.0.0.1:%d" % port

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def send(self, text):
        self.sock.sendall(text.encode("utf-8"))

    def pump(self, wait):
        self.sock.settimeout(wait)
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            return True
        except OSError:
            return False
        if not data:
            return False
        self.buf += data.decode("utf-8", "replace")
        return True

    def wait_any(self, markers, timeout):
        """Return the first marker present in the stream, or None."""
        deadline = time.time() + timeout
        while True:
            for marker in markers:
                if marker in self.buf:
                    return marker
            if time.time() >= deadline:
                return None
            if not self.pump(0.3):
                return None

    def tail(self, limit=300):
        return self.buf[-limit:].replace("\n", " ")

    def await_features(self, label, timeout=10):
        """Wait for a completed feature list; the tail is the evidence if not."""
        # A list can straddle two writes, so wait for it to close rather than
        # for its opening tag.
        require(self.wait_any(["</stream:features>", "</mechanisms>"], timeout) is not None,
                "no %s from %s (tail %s)" % (label, self.peer, self.tail()))

    def open_stream(self):
        self.send(STREAM_OPEN % XMPP_DOMAIN)
        self.await_features("initial stream features")
        if "<starttls" in self.buf:
            self.upgrade_tls()
        self.await_features("SASL mechanisms")

    def upgrade_tls(self):
        """STARTTLS, then reopen the stream over the upgraded socket."""
        self.send("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
        marker = self.wait_any(["<proceed", "<failure"], 10)
        require(marker == "<proceed", "STARTTLS not granted (tail %s)" % self.tail())
        context = ssl._create_unverified_context()
        self.sock = context.wrap_socket(self.sock, server_hostname=XMPP_DOMAIN)
        self.buf = ""
        self.send(STREAM_OPEN % XMPP_DOMAIN)

    def reopen_after_auth(self):
        """Post-SASL stream open: RFC 6120 requires it before a resource bind."""
        self.buf = ""
        self.send(STREAM_OPEN % XMPP_DOMAIN)
        self.await_features("post-auth stream features")

    def mechanisms(self):
        return re.findall(r"<mechanism>([^<]+)</mechanism>", self.buf)

    def auth(self, token, timeout=15.0):
        """SASL OAUTHBEARER with an initial response; 'ok' or 'fail:<reason>'."""
        initial = "n,,\x01auth=Bearer %s\x01\x01" % token
        payload = base64.b64encode(initial.encode("utf-8")).decode("ascii")
        self.send("<auth xmlns='%s' mechanism='OAUTHBEARER'>%s</auth>" %
                  (SASL_NS, payload))
        marker = self.wait_any(["<success", "<failure"], timeout)
        if marker == "<success":
            self.reopen_after_auth()
            return "ok"
        if marker is None:
            raise ScenarioFail("no SASL answer within %.0fs (tail %s)" %
                               (timeout, self.tail()))
        reason = re.search(r"<(not-authorized|invalid-authz|aborted|"
                           r"mechanism-too-weak|malformed-request)",
                           self.buf[self.buf.find("<failure"):])
        return "fail:%s" % (reason.group(1) if reason else "unspecified")

    def bind(self, resource, timeout=10.0):
        self.send("<iq type='set' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>"
                  "<resource>%s</resource></bind></iq>" % resource)
        require(self.wait_any(["<iq type='result'", "<iq type='error'"], timeout)
                == "<iq type='result'", "resource bind failed (tail %s)" % self.tail())

    def chat(self, to, body, stanza_id):
        self.send("<message to='%s' type='chat' id='%s'><body>%s</body></message>" %
                  (to, stanza_id, body))

    def archived(self, body, timeout):
        """Poll MAM until a result carries body; returns the seconds it took."""
        started = time.time()
        attempt = 0
        pattern = re.compile(r"<result[^>]*%s.*?%s" %
                             (re.escape(MAM_NS), re.escape(body)), re.S)
        while time.time() - started < timeout:
            attempt += 1
            self.buf = ""
            query_id = "mam%d" % attempt
            self.send("<iq type='set' id='%s'><query xmlns='%s'>"
                      "<x xmlns='jabber:x:data' type='submit'>"
                      "<field var='FORM_TYPE' type='hidden'><value>%s</value></field>"
                      "</x></query></iq>" % (query_id, MAM_NS, MAM_NS))
            # The finishing IQ comes after every result, so the answer to this
            # attempt is complete once it arrives.
            self.wait_any(["<iq type='result' id='%s'" % query_id,
                           "<iq type='error' id='%s'" % query_id], 5.0)
            if pattern.search(self.buf):
                return time.time() - started
            if "<iq type='error' id='%s'" % query_id in self.buf:
                raise ScenarioFail("core rejected the MAM query (tail %s)" %
                                   self.tail())
        raise ScenarioFail("core never archived the message (MAM showed no result "
                           "carrying it within %.0fs)" % timeout)


# ---------------------------------------------------------------------------
# Scenario
# ---------------------------------------------------------------------------

def read_log(path):
    try:
        with open(path, "r", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def await_log_text(path, needles, timeout=15.0):
    """Wait until every needle appears in a daemon log; return those still missing."""
    deadline = time.time() + timeout
    missing = list(needles)
    while time.time() < deadline:
        text = read_log(path)
        missing = [needle for needle in needles if needle not in text]
        if not missing:
            return []
        time.sleep(0.2)
    return missing


def login_outcome(port, token):
    client = XmppClient(port)
    try:
        client.open_stream()
        return client.auth(token)
    finally:
        client.close()


def drive_scenario(args):
    issuer = issuer_for(args.idp_port)
    alice = XmppClient(args.port)
    alice.open_stream()
    require("OAUTHBEARER" in alice.mechanisms(),
            "core did not advertise OAUTHBEARER: %s (tail %s)" %
            (alice.mechanisms(), alice.tail()))
    require(alice.auth(fetch_token(args.idp_port, "alice")) == "ok",
            "a fresh subject (alice) was not auto-claimed")
    alice.bind("probe")
    print("claim: alice@%s auto-claimed through the mock IdP at %s" %
          (XMPP_DOMAIN, issuer))

    body = "archive-probe-%s" % os.urandom(4).hex()
    alice.chat("lateuser@%s" % XMPP_DOMAIN, body, "probe-1")
    waited = alice.archived(body, 30.0)
    print("archive: core's row for the message is readable after %.1fs" % waited)

    late_token = fetch_token(args.idp_port, "lateuser")
    first = login_outcome(args.port, late_token)
    require(first != "ok",
            "lateuser@%s was auto-claimed although core holds archive data for it"
            % XMPP_DOMAIN)
    print("refused: lateuser login attempt 1 -> SASL %s" % (first,))

    missing = await_log_text(args.auth_log,
                             ["refusing auto-claim of 'lateuser': existing account data found",
                              "OIDC: identity refused (unclaimed_data)"])
    require(not missing, "auth log never showed the probe's refusal (missing %s)" % missing)
    print("refused: the account-data probe named lateuser in %s" % args.auth_log)

    second = login_outcome(args.port, late_token)
    require(second != "ok",
            "lateuser was claimed on a retry, so the refused attempt wrote a binding")
    print("refused: lateuser login attempt 2 -> SASL %s (no binding written)" % (second,))

    third = login_outcome(args.port, fetch_token(args.idp_port, "cleanuser"))
    require(third == "ok",
            "a localpart with no account data was not claimed after the refusal: %s"
            % (third,))
    print("claim: cleanuser@%s still auto-claims, so the refusal is per localpart" %
          XMPP_DOMAIN)

    core_text = read_log(args.core_log)
    require("lock file" not in core_text.lower(),
            "core reported an archive lock while the auth daemon probed it")
    alice.close()
    return 0


def wait_for_idp(port, ready):
    if not ready.wait(20):
        raise ScenarioFail("the mock IdP never finished starting")
    for attempt in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            if attempt == 49:
                raise ScenarioFail("the mock IdP is not listening on %d" % port) from None
            time.sleep(0.1)


def report_failure(args, reason):
    print("scenario FAILED: %s" % reason, file=sys.stderr)
    for path in (args.auth_log, args.core_log):
        text = read_log(path)
        if text:
            print("--- %s (tail) ---" % path, file=sys.stderr)
            print("\n".join(text.splitlines()[-15:]), file=sys.stderr)


def scenario_main(args):
    ready = threading.Event()
    thread = threading.Thread(target=serve_idp,
                              args=(args.state, args.idp_port, ready), daemon=True)
    thread.start()
    try:
        wait_for_idp(args.idp_port, ready)
        return drive_scenario(args)
    except ScenarioFail as fail:
        report_failure(args, fail)
        return 1


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def rewrite_sections(config_path, sections):
    """Set named keys inside the given INI sections, appending any that are absent.

    Lines outside those sections are copied through untouched.
    """
    seen = {name: set() for name in sections}
    lines = []
    current = None

    def pending(name):
        return ["%s = %s" % (key, value) for key, value in sections[name].items()
                if key not in seen[name]]

    with open(config_path, "r") as handle:
        for raw in handle.read().splitlines():
            stripped = raw.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                if current in sections:
                    lines.extend(pending(current))
                current = stripped[1:-1]
            elif current in sections and "=" in stripped:
                key = stripped.split("=", 1)[0].strip()
                if key in sections[current]:
                    seen[current].add(key)
                    raw = "%s = %s" % (key, sections[current][key])
            lines.append(raw)
    if current in sections:
        lines.extend(pending(current))
    with open(config_path, "w") as handle:
        handle.write("\n".join(lines) + "\n")


def configure_main(args):
    key_path, cert_path = key_material(args.state)
    issuer = issuer_for(args.port)
    # xmppd-core binds its own listener in this lane, and that path always
    # requires STARTTLS, so the server side needs a certificate too.
    rewrite_sections(args.config, {
        "tls": {"enabled": "true", "cert": cert_path, "key": key_path},
        "oidc": {"issuer": issuer, "token_endpoint": "%s/token" % issuer,
                 "jwks_uri": "%s/certs" % issuer,
                 "ca_file": cert_path},
    })
    print("configured [tls] and [oidc] for %s (ca_file %s)" % (issuer, cert_path))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    setup = sub.add_parser("configure", help="repoint a config file at the mock IdP")
    setup.add_argument("--state", required=True, help="directory for key material")
    setup.add_argument("--config", required=True, help="xmppd config to rewrite")
    setup.add_argument("--port", type=int, required=True, help="IdP listen port")
    setup.set_defaults(func=configure_main)
    drive = sub.add_parser("scenario", help="drive the claim_blocked scenario")
    drive.add_argument("--state", required=True)
    drive.add_argument("--port", type=int, required=True,
                       help="c2s port xmppd-core is serving")
    drive.add_argument("--idp-port", type=int, required=True)
    drive.add_argument("--auth-log", required=True)
    drive.add_argument("--core-log", required=True)
    drive.set_defaults(func=scenario_main)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
