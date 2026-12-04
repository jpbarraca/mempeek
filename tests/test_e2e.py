#!/usr/bin/env python3
"""Self-contained end-to-end test: starts the relay server and the capture
engine on a demo program, then drives them through a real WebSocket client.

    python3 tests/test_e2e.py
"""
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
from ws_client import run_e2e  # noqa: E402

PORT, DPORT, TOKEN = 8441, 9441, "e2e-test-token"


def wait_listening(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def main():
    target = os.path.join(ROOT, "bin", "demo_recurse")
    if not os.path.exists(target):
        os.makedirs(os.path.dirname(target), exist_ok=True)
        subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer", "-o", target,
                        os.path.join(ROOT, "tests", "demo_recurse.c")], check=True)
    srv = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "server", "server.py"), "--port", str(PORT),
         "--driver-port", str(DPORT), "--token", TOKEN],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gdb = None
    ok = False
    try:
        assert wait_listening(PORT), "server did not start"
        env = dict(os.environ, MEMPEEK_DRIVER_PORT=str(DPORT), MEMPEEK_LINK_TIMEOUT="5")
        gdb = subprocess.Popen(["gdb", "--batch", "-x", os.path.join(ROOT, "gdb", "driver.py"),
                                "--args", target],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        time.sleep(2.5)  # let the engine reach main and the relay cache its snapshot
        ok = run_e2e(PORT, TOKEN)
    finally:
        srv.terminate()
        srv.wait(timeout=5)
        if gdb is not None:
            try:
                gdb.wait(timeout=15)   # relay gone -> driver ends itself (link timeout)
            except subprocess.TimeoutExpired:
                gdb.kill()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
