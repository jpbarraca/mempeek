#!/usr/bin/env python3
"""WebSocket hardening tests for server/server.py: token, Origin, Host.

    python3 tests/test_security.py
"""
import base64
import json
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT, DPORT, TOKEN = 8397, 9397, "s3cr3t-test-token"
FAILURES = []


def check(cond, label):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        FAILURES.append(label)


def upgrade(path="/", host=None, origin=None):
    """Send a WS upgrade; return the HTTP status code."""
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    lines = [f"GET {path} HTTP/1.1", f"Host: {host or '127.0.0.1:%d' % PORT}",
             "Upgrade: websocket", "Connection: Upgrade",
             f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
    if origin:
        lines.append(f"Origin: {origin}")
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    data = s.recv(4096)
    s.close()
    return int(data.split(b" ", 2)[1])


def get(path):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n\r\n".encode())
    data = s.recv(65536)
    s.close()
    return int(data.split(b" ", 2)[1])


def test_output_replay():
    """Fake driver feeds output messages; a later client gets them replayed
    before the snapshot, bounded to ~64 KiB."""
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from ws_client import WSClient
    print("== output replay ==")
    drv = socket.create_connection(("127.0.0.1", DPORT), timeout=5)

    def feed(obj):
        drv.sendall((json.dumps(obj) + "\n").encode())

    feed({"type": "output", "off": 0, "text": "hello\n"})
    feed({"type": "snapshot", "seq": 1, "frames": []})
    time.sleep(0.4)
    c = WSClient("127.0.0.1", PORT, path=f"/?token={TOKEN}")
    seen = []
    for _ in range(3):
        try:
            seen.append(json.loads(c.recv_text(timeout=2)))
        except Exception:
            break
    types = [m["type"] for m in seen]
    check("output" in types and "snapshot" in types and
          types.index("output") < types.index("snapshot"),
          "output replayed before snapshot (%s)" % types)
    check(any(m.get("text") == "hello\n" for m in seen), "replayed text intact")
    c.sock.close()

    off = 6
    for i in range(100):                       # 100 KiB in 1 KiB messages
        feed({"type": "output", "off": off, "text": "x" * 1023 + "\n"})
        off += 1024
    time.sleep(0.6)
    c = WSClient("127.0.0.1", PORT, path=f"/?token={TOKEN}")
    total, n = 0, 0
    while True:
        try:
            m = json.loads(c.recv_text(timeout=1))
        except Exception:
            break
        if m["type"] == "output":
            total += len(m["text"]); n += 1
    check(0 < total <= 64 * 1024 + 1024, "replay bounded (%d chars in %d msgs)" % (total, n))
    c.sock.close()
    drv.close()


def main():
    srv = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "server", "server.py"),
         "--port", str(PORT), "--driver-port", str(DPORT), "--token", TOKEN],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        same = f"http://127.0.0.1:{PORT}"
        q = f"/?token={TOKEN}"
        print("== websocket security ==")
        check(upgrade("/") == 403, "no token -> 403")
        check(upgrade("/?token=wrong") == 403, "wrong token -> 403")
        check(upgrade("/?token=") == 403, "empty token -> 403")
        check(upgrade(q) == 101, "correct token -> 101")
        check(upgrade(q, origin="http://evil.example") == 403, "foreign Origin -> 403")
        check(upgrade(q, origin=same) == 101, "same Origin -> 101")
        check(upgrade(q, host="attacker.example") == 403, "rebinding Host -> 403")
        check(upgrade(q, host=f"localhost:{PORT}", origin=f"http://localhost:{PORT}") == 101,
              "localhost Host+Origin -> 101")
        check(get("/") == 200, "static page without token -> 200")
        check(get("/app.js") == 200, "static asset without token -> 200")
        test_output_replay()
    finally:
        srv.terminate()
        srv.wait(timeout=5)
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES")
        sys.exit(1)
    print("SECURITY TESTS PASSED")


if __name__ == "__main__":
    main()
