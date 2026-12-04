#!/usr/bin/env python3
"""Headless tests for the /src source-listing endpoint of server/server.py.

Starts the relay server on ephemeral ports and checks:
  * a workspace source file is served as JSON {ok, path, lines}
  * paths escaping the workspace root are refused (403)
  * missing files / directories return 404
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILED = []


def check(cond, msg):
    print(("[PASS] " if cond else "[FAIL] ") + msg)
    if not cond:
        FAILED.append(msg)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def get(url):
    """GET a URL, returning (status, json-body-or-{})."""
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode())
        except Exception:
            body = {}
        return e.code, body


def main():
    port, dport = free_port(), free_port()
    srv = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "server", "server.py"),
         "--host", "127.0.0.1", "--port", str(port),
         "--driver-port", str(dport)],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        base = "http://127.0.0.1:%d" % port
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
                break
            except OSError:
                time.sleep(0.1)

        st, body = get(base + "/src?path=" + urllib.parse.quote("tests/demo_recurse.c"))
        check(st == 200 and body.get("ok"), "/src serves a workspace file (status %s)" % st)
        lines = body.get("lines", [])
        check(len(lines) > 5 and any("factorial" in l for l in lines),
              "listing carries real source lines")
        check(body.get("path", "").endswith("demo_recurse.c"), "response echoes the path")

        st, _ = get(base + "/src?path=" + urllib.parse.quote("../../../etc/passwd"))
        check(st == 403, "relative traversal outside workspace -> 403 (got %s)" % st)
        st, _ = get(base + "/src?path=" + urllib.parse.quote("/etc/passwd"))
        check(st == 403, "absolute path outside workspace -> 403 (got %s)" % st)
        st, _ = get(base + "/src?path=tests/definitely_missing.c")
        check(st == 404, "missing file -> 404 (got %s)" % st)
        st, _ = get(base + "/src?path=tests")
        check(st == 404, "directory -> 404 (got %s)" % st)
        st, _ = get(base + "/src")
        check(st == 400, "missing ?path= -> 400 (got %s)" % st)
        # static serving still works alongside the hook
        try:
            with urllib.request.urlopen(base + "/app.js", timeout=5) as r:
                check(r.status == 200 and "javascript" in r.headers.get("Content-Type", ""),
                      "static serving unaffected by the hook")
        except Exception as e:
            check(False, "static serving unaffected by the hook (%s)" % e)
    finally:
        srv.terminate()
        srv.wait(timeout=5)

    if FAILED:
        print("\n%d CHECK(S) FAILED" % len(FAILED))
        sys.exit(1)
    print("\nSRC TESTS PASSED")


if __name__ == "__main__":
    main()
