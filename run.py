#!/usr/bin/env python3
# MemPeek launcher: build the demo programs, start the relay server, then run
# the capture engine (GDB) on a target. Open the printed URL in a browser.
#
# This is the Python port of the original run.sh; ./run.sh is a thin exec shim.
import argparse
import ctypes
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)

GCC_FLAGS = ["-g", "-O0", "-fno-omit-frame-pointer"]

# demos that only need the default hardening, and the specials that do not
DEMOS = ["demo_simple", "demo_recurse", "demo_structs", "demo_swap", "demo_chatty",
         "demo_input", "demo_heap", "demo_uaf", "demo_heap_overflow"]
EXTRA = [
    # same source with and without a stack canary, for the overflow walkthrough
    ("demo_overflow", "demo_overflow.c", ["-fno-stack-protector"]),
    ("demo_overflow_canary", "demo_overflow.c", ["-fstack-protector-all"]),
    # glibc's own tcache-key check would otherwise abort demo_double_free before
    # the Heap tab can show the corruption
    ("demo_double_free", "demo_double_free.c",
     ["-fstack-protector-strong", "-DMEMPEEK_ALLOW_DOUBLE_FREE"]),
    ("demo_fastbin_dup", "demo_fastbin_dup.c", ["-fstack-protector-strong"]),
    ("demo_threads", "demo_threads.c", ["-fstack-protector-strong"]),
]
BUILD_JOBS = [(d, d + ".c", ["-fstack-protector-strong"]) for d in DEMOS] + EXTRA


def die(msg, code=1):
    print("run.py: %s" % msg, file=sys.stderr)
    raise SystemExit(code)


USAGE = """Usage: ./run.py [options] [--] [TARGET [ARGS...]]

Builds the demo programs, starts the MemPeek server and runs TARGET under the
capture engine. TARGET defaults to bin/demo_recurse and must be an x86-64 ELF
built with:  gcc -g -O0 -fno-omit-frame-pointer

Options:
  --port N            HTTP/WebSocket port           (default 8080, or $MEMPEEK_PORT)
  --driver-port N     capture-engine TCP port       (default 9124, or $MEMPEEK_DRIVER_PORT)
  --container IMAGE   run the target under GDB inside this podman image instead of
                      natively (build one with: podman build -t mempeek-target -f
                      Containerfile .). Demos are compiled inside the image too,
                      so the binary matches the image's glibc.
  --allow-unsafe-gdb  let the browser console run shell/python/... commands
  -h, --help          show this help

Environment:
  MEMPEEK_TOKEN       pin the WebSocket access token (default: random per run)
  MEMPEEK_DELAY_MS    auto-step delay in ms          (default 400)"""


def usage():
    print(USAGE)


# ---- arguments -------------------------------------------------------------
class _Parser(argparse.ArgumentParser):
    """argparse, but a bad option prints our usage the way run.sh always did."""

    def error(self, message):
        print("%s: error: %s" % (os.path.basename(sys.argv[0]), message), file=sys.stderr)
        print(USAGE, file=sys.stderr)
        raise SystemExit(2)


def parse_args(argv):
    ap = _Parser(prog="run.py", usage=argparse.SUPPRESS, add_help=False, allow_abbrev=False)
    ap.add_argument("-h", "--help", dest="help", action="store_true")
    ap.add_argument("--port", default=os.environ.get("MEMPEEK_PORT", "8080"))
    ap.add_argument("--driver-port", dest="driver_port",
                    default=os.environ.get("MEMPEEK_DRIVER_PORT", "9124"))
    ap.add_argument("--container", default="")
    ap.add_argument("--allow-unsafe-gdb", dest="allow_unsafe_gdb", action="store_true")
    ap.add_argument("pos", nargs=argparse.REMAINDER)
    try:
        ns = ap.parse_args(argv)
    except SystemExit as e:            # argparse already printed its own message
        raise SystemExit(2 if e.code else 0)

    for name, val in (("--port", ns.port), ("--driver-port", ns.driver_port)):
        if not str(val).isdigit():
            die("%s needs a number, got '%s'" % (name, val), 2)

    rest = list(ns.pos)
    if rest and rest[0] == "--":       # "--" only separates options from the target
        rest.pop(0)
    target = rest[0] if rest else "bin/demo_recurse"
    if ns.help:
        usage()
        raise SystemExit(0)
    return ns, target, rest[1:]


# ---- prerequisites ---------------------------------------------------------
def have(tool):
    return shutil.which(tool) is not None


def check_prereqs(container):
    if container:
        if not have("podman"):
            die("--container needs podman on PATH")
        if subprocess.run(["podman", "image", "exists", container],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            die("container image '%s' not found (build one with: "
                "podman build -t %s -f Containerfile .)" % (container, container))
        return
    for tool in ("gdb", "gcc", "python3"):
        if not have(tool):
            die("'%s' not found on PATH (see README, Requirements)" % tool)
    probe = subprocess.run(["gdb", "-batch", "-nx", "-ex", 'python print("py-ok")'],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if probe.stdout.decode(errors="replace").strip() != "py-ok":
        die("this gdb was built without Python support")


# ---- demo builds -----------------------------------------------------------
def stale(src, out):
    """True when out is missing or older than src."""
    if not os.path.exists(out):
        return True
    return os.stat(src).st_mtime > os.stat(out).st_mtime


def gcc_line(src, out, extra):
    return "gcc %s %s %s -o %s" % (" ".join(GCC_FLAGS), " ".join(extra), src, out)


def build_demos(container):
    os.makedirs("bin", exist_ok=True)
    if not container:
        for name, src, extra in BUILD_JOBS:
            src, out = "tests/" + src, "bin/" + name
            if not stale(src, out):
                continue
            print("  cc  " + out, flush=True)
            subprocess.run(["gcc"] + GCC_FLAGS + extra + [src, "-o", out], check=True)
        return
    # With --container the demos are compiled *inside* the image, so the binary
    # matches the image's glibc (a host-built binary may need a newer glibc than
    # the image has).
    print("  cc  demos in %s" % container, flush=True)
    lines = ["set -e", "mkdir -p bin"]
    for name, src, extra in BUILD_JOBS:
        src, out = "tests/" + src, "bin/" + name
        lines.append('[ -e "%s" ] && [ "%s" -ot "%s" ] || %s'
                     % (out, src, out, gcc_line(src, out, extra)))
    subprocess.run(["podman", "run", "--rm", "-v", "%s:/src:Z" % ROOT, "-w", "/src",
                    container, "bash", "-c", "\n".join(lines)], check=True)


# ---- helpers ---------------------------------------------------------------
def port_busy(port):
    s = socket.socket()
    s.settimeout(0.3)
    try:
        return s.connect_ex(("127.0.0.1", int(port))) == 0
    finally:
        s.close()


def be_subreaper():
    """Adopt processes orphaned under us, so nothing can outlive the launcher.

    GDB can exit before the debuggee; without this the debuggee is re-parented
    to init and becomes invisible to the cleanup below.
    """
    try:
        # 36 == PR_SET_CHILD_SUBREAPER
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(36, 1, 0, 0, 0)
    except Exception:
        pass


def _descendants(root):
    """root plus every process below it, by walking /proc (Linux)."""
    kids = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % entry) as f:
                stat = f.read()
            ppid = int(stat[stat.rindex(")") + 2:].split()[1])   # skip the comm field
        except (OSError, ValueError, IndexError):
            continue
        kids.setdefault(ppid, []).append(int(entry))
    out, stack = set(), [root]
    while stack:
        pid = stack.pop()
        if pid in out:
            continue
        out.add(pid)
        stack.extend(kids.get(pid, ()))
    return out


class Cleanup:
    """Kills everything this launcher started when it leaves main().

    GDB defers SIGTERM while its Python driver runs, and it puts the debuggee in
    a process group of its own, so neither a plain kill() nor a killpg() of the
    engine is enough: walk the whole tree instead.
    """

    def __init__(self):
        self.procs = []
        self.files = []
        self.containers = []

    def add(self, proc):
        self.procs.append(proc)
        return proc

    def container(self, name):
        """Names the podman container so it can be removed even when gdb runs
        under conmon, i.e. outside the process group we can signal."""
        self.containers.append(name)
        return name

    def track(self, path):
        self.files.append(path)
        return path

    def close(self):
        # Remove containers first: killing the tree below would also kill conmon,
        # and a container nobody supervises never gets cleaned up.
        for name in self.containers:
            for cmd in (["podman", "stop", "-t", "2", name], ["podman", "rm", "-f", name]):
                try:
                    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=20)
                except Exception:
                    pass
        me = os.getpid()
        for pid in _descendants(me) - {me}:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        for proc in self.procs:              # group members that are not children
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        for path in self.files:
            try:
                os.unlink(path)
            except OSError:
                pass


def _forward(signum, _frame):
    raise SystemExit(128 + signum)


# ---- main ------------------------------------------------------------------
def main(argv):
    ns, target, target_args = parse_args(argv)
    if ns.allow_unsafe_gdb:
        os.environ["MEMPEEK_ALLOW_UNSAFE_GDB"] = "1"
    container = ns.container
    check_prereqs(container)
    build_demos(container)

    if not os.path.isfile(target):
        die("target '%s' not found" % target)

    for port in (ns.port, ns.driver_port):
        if port_busy(port):
            die("port %s is already in use (pick another with --port / --driver-port)" % port)

    be_subreaper()
    cl = Cleanup()
    signal.signal(signal.SIGINT, _forward)
    signal.signal(signal.SIGTERM, _forward)
    try:
        # secret for the WebSocket: only pages opened via the printed URL can control GDB
        token = os.environ.setdefault("MEMPEEK_TOKEN", secrets.token_urlsafe(16))

        log = tempfile.NamedTemporaryFile(prefix="mempeek-server.", suffix=".log", delete=False)
        cl.track(log.name)
        srv = cl.add(subprocess.Popen(
            [sys.executable, "server/server.py", "--host", "127.0.0.1",
             "--port", str(ns.port), "--driver-port", str(ns.driver_port)],
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True))
        log.close()

        for _ in range(50):                     # wait up to ~5 s for the listener
            if port_busy(ns.port):
                break
            if srv.poll() is not None:
                break
            time.sleep(0.1)
        if not port_busy(ns.port):
            with open(log.name, "r", errors="replace") as f:
                sys.stderr.write(f.read())
            die("server did not start listening on port %s" % ns.port)

        print("\n  MemPeek is running. Open this URL in your browser:\n", flush=True)
        print("    http://127.0.0.1:%s/?token=%s" % (ns.port, token), flush=True)
        print("\n  Then use Continue / Step / Auto there.  Ctrl-C stops everything.\n", flush=True)

        engine_env = dict(os.environ, MEMPEEK_DRIVER_PORT=str(ns.driver_port),
                          MEMPEEK_DELAY_MS=os.environ.get("MEMPEEK_DELAY_MS", "400"))
        if container:
            # podman with host networking (the driver dials the server on 127.0.0.1),
            # SYS_PTRACE for gdb, and the repo mounted at /src.
            name = cl.container("mempeek-%d" % os.getpid())
            cmd = ["podman", "run", "--rm", "-i", "--name", name, "--network=host",
                   "--cap-add=SYS_PTRACE", "--security-opt", "seccomp=unconfined",
                   "-v", "%s:/src:Z" % ROOT, "-w", "/src",
                   "-e", "MEMPEEK_DRIVER_PORT", "-e", "MEMPEEK_DELAY_MS",
                   container, "gdb", "--batch", "-x", "gdb/driver.py",
                   "--args", target] + list(target_args)
        else:
            cmd = ["gdb", "--batch", "-x", "gdb/driver.py", "--args", target] + list(target_args)

        engine = cl.add(subprocess.Popen(cmd, env=engine_env, start_new_session=True))
        return engine.wait()
    finally:
        cl.close()


if __name__ == "__main__":
    try:
        rc = main(sys.argv[1:])
    except KeyboardInterrupt:
        rc = 130
    raise SystemExit(rc)