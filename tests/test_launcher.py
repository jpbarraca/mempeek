#!/usr/bin/env python3
"""Tests for run.py (launcher behaviour): prerequisites, options, startup, shutdown.

    python3 tests/test_launcher.py
"""
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILURES = []
URL_PREFIX = "http://127.0.0.1:"


def check(cond, label):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        FAILURES.append(label)


def listening(port):
    s = socket.socket()
    s.settimeout(0.3)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def run(args, cwd=ROOT, env=None, timeout=120):
    return subprocess.run([sys.executable, os.path.join(cwd, "run.py")] + args, cwd=cwd,
                          capture_output=True, text=True, timeout=timeout, env=env)


def copy_checkout():
    """A pristine copy of the sources (no bin/), as after `git clone`."""
    dst = tempfile.mkdtemp(prefix="mempeek-checkout-")
    for item in ("run.py", "run.sh", "gdb", "server", "static", "vendor", "tests"):
        src = os.path.join(ROOT, item)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(dst, item),
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            shutil.copy2(src, dst)
    return dst


class Launched:
    """run.py started in the background; waits for the printed URL."""

    def __init__(self, cwd, args, timeout=120):
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(cwd, "run.py")] + args, cwd=cwd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            start_new_session=True)
        self.lines, self.url = [], None
        end = time.time() + timeout
        while time.time() < end and self.url is None:
            line = self.proc.stdout.readline()
            if not line:
                break
            self.lines.append(line.rstrip("\n"))
            if line.strip().startswith(URL_PREFIX):
                self.url = line.strip()
        self.out = "\n".join(self.lines)

    def stop(self, sig=signal.SIGINT):
        """Signal run.py only (not its children); wait for it to exit."""
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        try:
            self.proc.stdout.close()
        except Exception:
            pass
        return self.proc.returncode


def leftovers(work, timeout=5):
    """gdb/target processes started from this checkout that are still alive."""
    end = time.time() + timeout
    while True:
        out = subprocess.run(["pgrep", "-af", work], capture_output=True, text=True).stdout
        live = [l for l in out.splitlines() if "pgrep" not in l and "test_launcher" not in l]
        if not live or time.time() > end:
            return live
        time.sleep(0.2)


def wait_closed(port, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if not listening(port):
            return True
        time.sleep(0.1)
    return False


def main():
    print("== launcher: options ==")
    r = run(["--help"])
    check(r.returncode == 0 and "Usage" in r.stdout, "--help prints usage, exit 0")
    r = run(["--bogus"])
    check(r.returncode == 2 and "Usage" in r.stderr, "unknown option -> usage, exit 2")
    r = run(["--port", "abc"])
    check(r.returncode == 2, "non-numeric --port -> exit 2")

    r = subprocess.run(["bash", os.path.join(ROOT, "run.sh"), "--help"],
                       capture_output=True, text=True)
    check(r.returncode == 0 and "Usage" in r.stdout, "run.sh shim forwards to run.py")

    print("== launcher: prerequisites ==")
    fake = tempfile.mkdtemp(prefix="mempeek-nogdb-")
    for d in ("/usr/bin", "/bin"):
        for name in os.listdir(d):
            link = os.path.join(fake, name)
            if name != "gdb" and not os.path.lexists(link):
                os.symlink(os.path.join(d, name), link)
    r = run([], env=dict(os.environ, PATH=fake))
    check(r.returncode != 0 and "gdb" in r.stderr, "missing gdb -> non-zero, message names gdb")
    shutil.rmtree(fake, ignore_errors=True)

    print("== launcher: target and ports ==")
    r = run(["--port", "8431", "--driver-port", "9431", "no/such/binary"])
    check(r.returncode != 0 and "not found" in r.stderr, "missing target -> non-zero with message")
    check(not listening(8431), "no server listening after missing-target failure")

    blocker = socket.socket()
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy = blocker.getsockname()[1]
    r = run(["--port", str(busy), "--driver-port", "9432", "bin/demo_simple"])
    check(r.returncode != 0 and str(busy) in r.stderr, "port in use -> non-zero, message names the port")
    blocker.close()

    print("== launcher: fresh checkout, startup, shutdown ==")
    work = copy_checkout()
    try:
        check(not os.path.exists(os.path.join(work, "bin")), "pristine copy has no bin/")
        port, dport = 8433, 9433
        first = Launched(work, ["--port", str(port), "--driver-port", str(dport), "bin/demo_simple"])
        check(first.url is not None, "URL printed")
        check(os.path.isfile(os.path.join(work, "bin", "demo_recurse")), "bin/ created, demos built")
        check("cc  bin/demo_recurse" in first.out, "first launch compiled the demos")
        if first.url:
            check(first.url.startswith(f"{URL_PREFIX}{port}/?token=") and len(first.url.split("token=")[1]) >= 16,
                  "URL uses the chosen port and carries a token")
            page = urllib.request.urlopen(first.url, timeout=5).read().decode()
            check("MemPeek" in page, "printed URL serves the page")
            check(listening(port), "server is listening")
        rc = first.stop(signal.SIGINT)
        check(wait_closed(port), "server stopped after SIGINT")
        check(rc == 130, "exit status 130 after SIGINT (got %r)" % rc)
        left = leftovers(work)
        check(not left, "no gdb/target left after SIGINT %s" % (left[:2],))

        second = Launched(work, ["--port", str(port), "--driver-port", str(dport), "bin/demo_simple"])
        check(second.url is not None, "second launch prints URL")
        check("cc  bin/" not in second.out, "up-to-date binaries -> no compiler invoked")
        second.stop(signal.SIGTERM)
        check(wait_closed(port), "server stopped after SIGTERM")
        left = leftovers(work)
        check(not left, "no gdb/target left after SIGTERM %s" % (left[:2],))

        # touching a source triggers exactly that rebuild
        os.utime(os.path.join(work, "tests", "demo_swap.c"))
        third = Launched(work, ["--port", str(port), "--driver-port", str(dport), "bin/demo_simple"])
        check("cc  bin/demo_swap" in third.out and "cc  bin/demo_recurse" not in third.out,
              "only the changed source is rebuilt")
        third.stop()     # signalled right after the URL appears: the fork/assign race
        left = leftovers(work)
        check(not left, "no gdb/target left after an immediate SIGINT %s" % (left[:2],))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES")
        sys.exit(1)
    print("LAUNCHER TESTS PASSED")


if __name__ == "__main__":
    main()
