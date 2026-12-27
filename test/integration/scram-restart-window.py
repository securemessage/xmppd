#!/usr/bin/env python3
"""SCRAM restart-window gate: auth-only and whole-service restarts.

Starts a throwaway xmppd, restarts only xmppd-auth or the whole service,
then attempts a correct-password SCRAM-SHA-256 login every second for 30 s
starting immediately (no wait for the boot-nonce window). The boot-window
refusal must answer temporary-auth-failure, never not-authorized or
account-disabled, and logins must succeed after the first seconds.
"""
import argparse
import base64
import hashlib
import hmac
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

SCRAM_NS = "urn:ietf:params:xml:ns:xmpp-sasl"
STREAM = (
    "<?xml version='1.0'?><stream:stream xmlns='jabber:client' "
    "xmlns:stream='http://etherx.jabber.org/streams' to='localhost' version='1.0'>"
)


def recv_until(sock, markers, timeout=4.0):
    buf = b""
    sock.settimeout(0.2)
    deadline = time.monotonic() + timeout
    markers = [m.encode() if isinstance(m, str) else m for m in markers]
    while time.monotonic() < deadline:
        for m in markers:
            if m in buf:
                return buf.decode("utf-8", "replace")
        try:
            data = sock.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            break
        if not data:
            break
        buf += data
    return buf.decode("utf-8", "replace")


def failure_condition(text):
    m = re.search(r"<failure[^>]*>(.*?)</failure>", text, re.S)
    if not m:
        return "unknown-failure"
    conds = re.findall(r"<([A-Za-z0-9_-]+)\s*/>", m.group(1))
    return conds[0] if conds else "unspecified"


def scram_attempt(port, username, password, timeout=4.0):
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        sock.sendall(STREAM.encode())
        text = recv_until(sock, ["</stream:features>"], timeout)
        if "<starttls" in text:
            sock.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
            text = recv_until(sock, ["<proceed", "<failure"], timeout)
            if "<proceed" not in text:
                return "starttls-failed"
            sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname="localhost")
            sock.sendall(STREAM.encode())
            text = recv_until(sock, ["</stream:features>"], timeout)
        mechs = re.findall(r"<mechanism>([^<]+)</mechanism>", text)
        if "SCRAM-SHA-256" not in mechs:
            return "no-scram-sha-256"
        cnonce = base64.b64encode(os.urandom(18)).decode().rstrip("=")
        first_bare = f"n={username},r={cnonce}"
        b64_first = base64.b64encode(("n,," + first_bare).encode()).decode()
        sock.sendall(f"<auth xmlns='{SCRAM_NS}' mechanism='SCRAM-SHA-256'>{b64_first}</auth>".encode())
        text = recv_until(sock, ["<challenge", "<failure"], timeout)
        if "<failure" in text:
            return "failure:" + failure_condition(text)
        m = re.search(r"<challenge[^>]*>([^<]+)</challenge>", text)
        if not m:
            return "no-challenge"
        server_first = base64.b64decode(m.group(1)).decode()
        m2 = re.match(r"r=([^,]+),s=([^,]+),i=(\d+)$", server_first)
        if not m2:
            return "bad-server-first"
        combined, salt_b64, iters = m2.groups()
        if not combined.startswith(cnonce):
            return "nonce-mismatch"
        salted = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), base64.b64decode(salt_b64), int(iters), 32
        )
        client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        final_wo = f"c=biws,r={combined}"
        auth_msg = f"{first_bare},{server_first},{final_wo}".encode()
        sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
        proof = bytes(a ^ b for a, b in zip(client_key, sig))
        final = f"{final_wo},p={base64.b64encode(proof).decode()}"
        sock.sendall(
            f"<response xmlns='{SCRAM_NS}'>{base64.b64encode(final.encode()).decode()}</response>".encode()
        )
        text = recv_until(sock, ["<success", "<failure"], timeout)
        if "<success" in text:
            return "success"
        if "<failure" in text:
            return "failure:" + failure_condition(text)
        return "no-sasl-result"
    except Exception as exc:  # noqa: BLE001
        return "error:" + type(exc).__name__
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def wait_port(port, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def find_auth_pid(master_pid):
    out = subprocess.check_output(["ps", "-axww", "-o", "pid,ppid,args"], text=True)
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and parts[1] == str(master_pid) and "xmppd-auth" in parts[2]:
            return int(parts[0])
    return None


def run_scenario(bindir, work, tmpdir, scenario, attempts=30):
    port = free_port()
    db = os.path.join(work, "db")
    run = os.path.join(work, "run")
    os.makedirs(db)
    os.makedirs(run)
    cert = os.path.join(work, "cert.pem")
    key = os.path.join(work, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    conf = os.path.join(work, "xmppd.conf")
    auth_sock = os.path.join(work, "auth.sock")
    open(conf, "w").write(f"""[server]
hostname = localhost
bind_address = 127.0.0.1
c2s_port = {port}
db_path = {db}
[core]
workers = 1
[muc]
host = conference.localhost
[tls]
cert = {cert}
key = {key}
[auth]
socket = {auth_sock}
""")
    subprocess.run(
        [os.path.join(bindir, "xmppctl"), "--db", db, "--auth-socket", auth_sock,
         "adduser", "alice@localhost", "--password", "secret-pass"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    log = open(os.path.join(work, "server.log"), "w")
    cmd = [
        os.path.join(bindir, "xmppd"), "--config", conf, "--no-s2s",
        "--run-dir", run,
        "--core-path", os.path.join(bindir, "xmppd-core"),
        "--auth-path", os.path.join(bindir, "xmppd-auth"),
    ]
    proc = subprocess.Popen(cmd, stdout=log, stderr=log)
    try:
        if not wait_port(port):
            return False, ["server-did-not-start"]
        time.sleep(0.5)
        if scenario == "auth":
            auth_pid = find_auth_pid(proc.pid)
            if not auth_pid:
                return False, ["auth-pid-not-found"]
            t0 = time.monotonic()
            os.kill(auth_pid, signal.SIGTERM)
        else:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            t0 = time.monotonic()
            proc = subprocess.Popen(cmd, stdout=log, stderr=log)
            if not wait_port(port):
                return False, ["service-did-not-restart"]
        results = []
        for i in range(attempts):
            target = t0 + i * 1.0
            delay = target - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            at = time.monotonic()
            cond = scram_attempt(port, "alice", "secret-pass")
            results.append((round(at - t0, 2), cond))
        return True, results
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        log.close()


def check_results(results):
    forbidden = [r for r in results if r[1] in ("failure:not-authorized", "failure:account-disabled")]
    allowed = {"success", "failure:temporary-auth-failure"}
    unexpected = [r for r in results if r[1] not in allowed]
    successes = [r for r in results if r[1] == "success"]
    first = successes[0][0] if successes else None
    ok = (not forbidden and not unexpected and len(successes) >= 20
          and first is not None and first <= 10.0)
    return ok, {
        "count": len(results),
        "successes": len(successes),
        "first_success_s": first,
        "not_authorized": sum(1 for r in results if r[1] == "failure:not-authorized"),
        "account_disabled": sum(1 for r in results if r[1] == "failure:account-disabled"),
        "temporary_auth_failure": sum(1 for r in results if r[1] == "failure:temporary-auth-failure"),
        "other": [r for r in unexpected[:5]],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bindir", required=True)
    ap.add_argument("--tmpdir", default=os.environ.get("TMPDIR") or "/var/tmp")
    args = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="xmppd-scram-restart.", dir=args.tmpdir)
    rc = 0
    try:
        for scenario in ("auth", "service"):
            work = os.path.join(tmp, scenario)
            os.makedirs(work)
            ok, info = run_scenario(args.bindir, work, tmp, scenario)
            if isinstance(info, list):
                if info and isinstance(info[0], tuple):
                    passed, summary = check_results(info)
                else:
                    passed, summary = False, {"error": info}
            else:
                passed, summary = False, {"error": info}
            print(f"scenario={scenario} pass={int(passed)} summary={summary}", flush=True)
            if not passed:
                rc = 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
