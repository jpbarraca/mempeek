#!/usr/bin/env python3
"""Round-trip test: the capture engine (gdb + driver.py) runs inside a podman
container while this process plays the relay server, and the browser-side
protocol still works over the driver's outbound TCP link.

Skipped when podman is not installed (e.g. GitHub CI runners).

    python3 tests/test_container.py
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_snapshots import check, FAILURES  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 9322
IMAGE = "mempeek-container-test"


def ensure_image():
    """Build the repo Containerfile once; reuse the image if present."""
    r = subprocess.run(["podman", "image", "exists", IMAGE])
    if r.returncode == 0:
        return True
    print("  building %s from Containerfile (one time)..." % IMAGE)
    r = subprocess.run(["podman", "build", "-t", IMAGE, "-f",
                        os.path.join(ROOT, "Containerfile"), ROOT],
                       stdout=subprocess.DEVNULL)
    return r.returncode == 0


class ContainerHarness:
    """Server side: listens for the driver's connection, then speaks the same
    newline-delimited JSON protocol the browser relay uses."""

    def __init__(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", PORT))
        self.srv.listen(1)
        self.srv.settimeout(120)          # the first run may still apt-install
        self.proc = subprocess.Popen(
            ["podman", "run", "--rm", "-i", "--network=host",
             "--cap-add=SYS_PTRACE", "--security-opt", "seccomp=unconfined",
             "-v", ROOT + ":/src:Z", "-w", "/src",
             "-e", "MEMPEEK_DRIVER_PORT=%d" % PORT,
             IMAGE,
             "bash", "-c",
             # compile the demo inside the image (glibc match), then debug it
             "gcc -g -O0 -fno-omit-frame-pointer tests/demo_recurse.c "
             "-o /tmp/demo_recurse && "
             "exec gdb --batch -x gdb/driver.py --args /tmp/demo_recurse"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.conn, _ = self.srv.accept()
        self.conn.settimeout(30)
        self.buf = b""

    def send(self, cmd, args=None, cid="t0"):
        self.conn.sendall((json.dumps({"type": "command", "id": cid,
                                       "cmd": cmd, "args": args or {}})
                           + "\n").encode())

    def recv(self):
        while b"\n" not in self.buf:
            chunk = self.conn.recv(65536)
            if not chunk:
                raise EOFError("driver link closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def until(self, pred, timeout=30, desc="condition"):
        end = time.time() + timeout
        while time.time() < end:
            try:
                m = self.recv()
            except socket.timeout:
                continue
            except EOFError:
                raise AssertionError("driver link closed while waiting for "
                                     + desc)
            if pred(m):
                return m
        raise AssertionError("timeout waiting for " + desc)

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=15)
        except Exception:
            self.proc.kill()


def main():
    print("== capture engine in a podman container ==")
    if not shutil.which("podman"):
        print("  [SKIP] podman not installed")
        return 0
    if not ensure_image():
        print("  [SKIP] could not build the test image")
        return 0
    h = None
    try:
        h = ContainerHarness()
        hello = h.until(lambda m: m.get("type") == "hello", desc="hello")
        check(hello.get("pid"), "driver connected from inside the container "
              "(target pid %s)" % hello.get("pid"))
        snap = h.until(lambda m: m.get("type") == "snapshot",
                       desc="first snapshot")
        check(snap.get("frames"), "snapshot has stack frames")
        funcs = [f.get("func") for f in snap.get("frames", [])]
        check("main" in funcs, "stopped at main: %s" % funcs[:4])
        h.send("heapview", {"on": True}, cid="hv")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv",
                desc="heapview ack")
        snap2 = h.until(lambda m: m.get("type") == "snapshot"
                        and "heap" in m, desc="snapshot with heap")
        check(snap2["heap"].get("note") is not None
              or snap2["heap"].get("arena"),
              "heap payload decoded in-container: note=%r arena=%r"
              % (snap2["heap"].get("note"), snap2["heap"].get("arena")))
    except AssertionError as e:
        check(False, str(e))
    finally:
        if h:
            h.close()
    if FAILURES:
        print("\n%d FAILURES:" % len(FAILURES))
        for f in FAILURES:
            print("  - " + f)
        return 1
    print("\nCONTAINER TEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())