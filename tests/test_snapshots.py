#!/usr/bin/env python3
"""Headless test of the capture engine: drives gdb/driver.py over its TCP
control link and asserts snapshot content — no browser needed.

    python3 tests/test_snapshots.py
"""
import json
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 9321
FAILURES = []


def build_demos():
    for name in ("demo_simple", "demo_recurse", "demo_structs", "demo_swap",
                 "demo_chatty", "demo_input", "demo_heap", "demo_uaf",
                 "demo_heap_overflow"):
        src = os.path.join(ROOT, "tests", name + ".c")
        out = os.path.join(ROOT, "bin", name)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer",
                        "-fstack-protector-strong", src, "-o", out], check=True)


class Harness:
    def __init__(self, binary, extra_env=None):
        self.msgs = []
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", PORT))
        self.srv.listen(1)
        self.srv.settimeout(30)
        env = dict(os.environ, MEMPEEK_DRIVER_PORT=str(PORT))
        env.pop("MEMPEEK_ALLOW_UNSAFE_GDB", None)
        env.update(extra_env or {})
        self.proc = subprocess.Popen(
            ["gdb", "--batch", "-x", os.path.join(ROOT, "gdb", "driver.py"),
             binary],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        self.conn, _ = self.srv.accept()
        self.conn.settimeout(30)
        self.buf = b""

    def send(self, cmd, args=None, cid="t0"):
        self.conn.sendall((json.dumps({"type": "command", "id": cid,
                                       "cmd": cmd, "args": args or {}})
                           + "\n").encode())

    def recv(self):
        while b"\n" not in self.buf:
            try:
                chunk = self.conn.recv(65536)
            except socket.timeout:
                raise
            except OSError as e:  # incl. ConnectionResetError
                raise EOFError("driver link closed (%s)" % e)
            if not chunk:
                raise EOFError("driver link closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        msg = json.loads(line)
        self.msgs.append(msg)
        return msg

    def until(self, pred, timeout=20, desc="condition"):
        end = time.time() + timeout
        while time.time() < end:
            try:
                m = self.recv()
            except socket.timeout:
                continue
            except EOFError:
                raise AssertionError("driver link closed while waiting for " + desc)
            if pred(m):
                return m
        raise AssertionError("timeout waiting for " + desc)

    def drain_snapshots(self, n, timeout=10):
        """Collect the next n snapshots."""
        got = []
        end = time.time() + timeout
        while len(got) < n and time.time() < end:
            try:
                m = self.recv()
            except (socket.timeout, EOFError):
                break
            if m.get("type") == "snapshot":
                got.append(m)
        if len(got) < n:
            raise AssertionError(f"only got {len(got)}/{n} snapshots")
        return got

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()

    def names(self, frame):
        return [v["name"] for v in frame.get("locals", [])]

    def args(self, frame):
        return {v["name"]: v["value"] for v in frame.get("args", [])}


def check(cond, label):
    status = "PASS" if cond else "FAIL"
    print(f"  [{status}] {label}")
    if not cond:
        FAILURES.append(label)


def var_names(frame, kind):
    return [v["name"] for v in frame[kind]]


def test_demo_recurse():
    print("== demo_recurse ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_recurse"))
    try:
        hello = h.until(lambda m: m.get("type") == "hello", desc="hello")
        check(hello.get("target") == "demo_recurse", "hello.target == demo_recurse")

        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint-main",
                       desc="first snapshot")
        check(snap["frames"][0]["func"] == "main", "stopped in main")
        check(len(snap["frames"]) == 1, "single frame at main")
        check("argc" in var_names(snap["frames"][0], "args"),
              "main args include argc")
        check("depth" in var_names(snap["frames"][0], "locals"),
              "main locals include depth")
        st = h.until(lambda m: m.get("type") == "state", desc="state")
        check(st["state"] == "stopped" and st["busy"] is False, "state stopped/busy=false")
        seq0 = snap["seq"]

        # instruction step
        h.send("step", {"count": 1}, "t1")
        ack = h.until(lambda m: m.get("type") == "ack" and m.get("id") == "t1", desc="step ack")
        check(ack.get("ok") is True, "step acked ok")
        snap2 = h.until(lambda m: m.get("type") == "snapshot", desc="post-step snapshot")
        check(snap2["stop_reason"] == "step", "post-step stop_reason == step")
        check(snap2["seq"] > seq0, "seq incremented")
        check(snap2["pc"] != snap["pc"], "pc advanced")

        # breakpoint at factorial, continue
        h.send("break", {"symbol": "factorial"}, "t2")
        ack = h.until(lambda m: m.get("type") == "ack" and m.get("id") == "t2", desc="break ack")
        check(ack.get("ok") is True, "break acked ok")

        h.send("continue", cid="t3")
        snap3 = h.until(lambda m: m.get("type") == "snapshot"
                        and m.get("stop_reason") == "breakpoint",
                        desc="breakpoint hit")
        f0 = snap3["frames"][0]
        check(f0["func"] == "factorial", "stopped in factorial")
        check(f0["args"].get("n") == "5" if isinstance(f0["args"], dict)
              else {a["name"]: a["value"] for a in f0["args"]}.get("n") == "5",
              "factorial arg n == 5")
        check("partial" in var_names(f0, "locals"), "factorial local partial present")
        check(len(snap3["frames"]) == 2, "2 frames (factorial+main)")
        check(f0["ret_addr"] == snap3["frames"][1]["rip"],
              "ret_addr of factorial == main's RIP")

        h.send("continue", cid="t4")
        snap4 = h.until(lambda m: m.get("type") == "snapshot"
                        and m.get("stop_reason") == "breakpoint", desc="second bp hit")
        check(len(snap4["frames"]) == 3, "recursion grew stack to 3 frames")
        inner = {a["name"]: a["value"] for a in snap4["frames"][0]["args"]}
        check(inner.get("n") == "4", "innermost factorial n == 4")

        # auto mode: a few snapshots then pause
        h.send("auto", {"on": True, "delay_ms": 50}, "t5")
        snaps = h.drain_snapshots(3, timeout=10)
        check(len(snaps) == 3, "auto mode produced 3 snapshots")
        h.send("pause", cid="t6")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "t6", desc="pause ack")
        st = h.until(lambda m: m.get("type") == "state" and m.get("mode") == "manual",
                     desc="mode manual after pause")
        check(st["mode"] == "manual", "mode back to manual")

        # run to exit — after the exited snapshot/state the driver ends and
        # closes its link, so a closed link means "session over".
        exited = False
        for i in range(30):
            try:
                h.send("continue", cid="x%d" % i)
                m = h.until(lambda mm: mm.get("type") in ("snapshot", "ack"),
                            timeout=15, desc="continue result")
            except (AssertionError, EOFError):
                break
            if m.get("type") == "snapshot" and m.get("stop_reason") == "exited":
                exited = True
                break
            if m.get("type") == "ack" and not m.get("ok"):
                break
        if not exited:  # in-flight messages may be lost with the closing link
            exited = any(m.get("type") == "snapshot"
                         and m.get("stop_reason") == "exited" for m in h.msgs)
        check(exited, "program ran to exit")
        try:
            st = h.until(lambda mm: mm.get("type") == "state"
                         and mm.get("state") == "exited", timeout=5, desc="state exited")
            check(st["state"] == "exited", "state == exited")
        except AssertionError:
            check(any(m.get("type") == "state" and m.get("state") == "exited"
                      for m in h.msgs), "state == exited (from history)")

        # post-exit command must error-ack
        h.send("step", cid="t9")
        ack = h.until(lambda m: m.get("type") == "ack" and m.get("id") == "t9",
                      desc="post-exit ack")
        check(ack.get("ok") is False, "post-exit step acked ok=false")

        # clean quit
        h.send("quit", cid="t10")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "t10", desc="quit ack")
    finally:
        h.close()


def test_demo_simple():
    print("== demo_simple ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_simple"))
    try:
        h.until(lambda m: m.get("type") == "hello", desc="hello")
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint-main", desc="snap")
        f0 = snap["frames"][0]
        check(f0["func"] == "main", "stopped in main")
        check("x" in var_names(f0, "locals") and "y" in var_names(f0, "locals"),
              "locals x,y present at main")
        regs_ok = all(f0.get(k) for k in ("rip", "rbp", "rsp"))
        check(regs_ok, "RIP/RBP/RSP captured")
        # step until we enter add3 (max 200 instruction steps)
        entered = False
        for i in range(200):
            h.send("step", cid="s%d" % i)
            m = h.until(lambda m: m.get("type") == "snapshot", timeout=15,
                        desc="step snapshot")
            if m["frames"][0]["func"] == "add3":
                entered = True
                args = {a["name"]: a["value"] for a in m["frames"][0]["args"]}
                check(args.get("a") == "10" and args.get("b") == "32",
                      "add3 args a=10 b=32 in registers")
                check(len(m["frames"]) == 2, "2 frames inside add3")
                break
        check(entered, "stepped into add3")
        h.send("quit", cid="q")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "q", desc="quit")
    finally:
        h.close()


def stop_in_vulnerable(binary):
    """Run binary to a breakpoint in vulnerable(); return its frame 0."""
    h = Harness(binary)
    try:
        h.until(lambda m: m.get("type") == "snapshot"
                and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        h.send("break", {"symbol": "vulnerable"}, cid="b")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "b", desc="break ack")
        h.send("continue", cid="c")
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m["frames"] and m["frames"][0]["func"] == "vulnerable",
                       desc="stop in vulnerable")
        h.send("quit", cid="q")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "q", desc="quit")
        return snap["frames"][0]
    finally:
        h.close()


def test_asm():
    print("== asm ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_simple"))
    try:
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        a = snap.get("asm")
        check(a is not None and a["func"] == "main", "asm.func == main")
        addrs = [i["addr"] for i in a["insns"]] if a else []
        check(snap["frames"][0]["rip"] in addrs, "asm contains frame 0 rip")
        texts = [i["text"] for i in a["insns"]] if a else []
        check(bool(texts) and not any("%" in t or "$" in t for t in texts),
              "asm is Intel syntax (no %reg / $imm)")
        check(any(t.startswith("push") and "rbp" in t for t in texts),
              "asm prologue reads push rbp")
        h.send("step", cid="s1")
        s2 = h.until(lambda m: m.get("type") == "snapshot"
                     and m.get("stop_reason") == "step", desc="step snap")
        check(s2.get("asm") == a, "asm identical across steps in same function")
        check(s2["frames"][0]["rip"] in [i["addr"] for i in s2["asm"]["insns"]],
              "asm contains new rip after step")
        h.send("quit", cid="q")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "q", desc="quit")
    finally:
        h.close()


def console(h, line, n=[0]):
    n[0] += 1
    cid = "g%d" % n[0]
    h.send("gdb", {"line": line}, cid=cid)
    return h.until(lambda m: m.get("type") == "ack" and m.get("id") == cid,
                   desc="ack " + cid)


def test_console():
    print("== gdb console ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_simple"))
    try:
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        a = console(h, "print 1+2")
        check(a["ok"] and "$1 = 3" in a.get("output", ""), "print 1+2 -> $1 = 3")
        s1 = h.until(lambda m: m.get("type") == "snapshot"
                     and m.get("stop_reason") == "console", desc="console snapshot")
        check(s1["seq"] > snap["seq"], "snapshot with stop_reason console emitted")
        a = console(h, "frobnicate")
        check(a["ok"] is False and "frobnicate" in (a.get("error") or ""),
              "gdb error acked ok:false naming the command")
        a = console(h, "stepi")
        s2 = h.until(lambda m: m.get("type") == "snapshot"
                     and m.get("stop_reason") == "console"
                     and m["seq"] > s1["seq"], desc="stepi snapshot")
        check(a["ok"] and s2["regs"]["rip"] != s1["regs"]["rip"],
              "stepi via console advances rip")
        a = console(h, "print 1\nprint 2")
        check(a["ok"] is False, "multi-line refused")
        for bad in ("shell id", "sh id", "she id", "py print(1)", "python print(1)",
                    "pi", "!id", "|cat", "pipe p 1 | cat", "source /etc/passwd",
                    "eval \"shell id\"", "set logging enabled on",
                    "frame apply all shell id", "print $_shell(\"id\")",
                    "define foo", "quit", "file /bin/ls", "with confirm off -- p 1"):
            a = console(h, bad)
            check(a["ok"] is False and "blocked" in (a.get("error") or "")
                  or a["ok"] is False and "multi" in (a.get("error") or ""),
                  "blocked: %r" % bad)
        for good in ("p 1", "info registers rip", "set var $x = 5", "x/2i $pc",
                     "bt", "info breakpoints", "disassemble"):
            a = console(h, good)
            check(a["ok"], "allowed: %r" % good)
        h.send("quit", cid="q")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "q", desc="quit")
    finally:
        h.close()


def test_console_unsafe_optin():
    print("== gdb console (unsafe opt-in) ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_simple"),
                extra_env={"MEMPEEK_ALLOW_UNSAFE_GDB": "1"})
    try:
        h.until(lambda m: m.get("type") == "snapshot"
                and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        a = console(h, "shell true")
        check(a["ok"], "shell allowed with MEMPEEK_ALLOW_UNSAFE_GDB=1")
        h.send("quit", cid="q")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "q", desc="quit")
    finally:
        h.close()


def run_to_exit_collect(binary, label):
    """Continue from main to exit; return (output messages, ack index, msgs)."""
    h = Harness(binary)
    try:
        h.until(lambda m: m.get("type") == "snapshot"
                and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        h.send("continue", cid="go")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "go",
                timeout=60, desc="continue ack")
        try:  # trailing messages (exit snapshot/state) — not required
            h.until(lambda m: m.get("type") == "state" and m.get("state") == "exited",
                    timeout=3, desc="exit state")
        except AssertionError:
            pass
        msgs = list(h.msgs)
        h.send("quit", cid="q")
        return msgs
    finally:
        h.close()


def test_program_output():
    print("== program output ==")
    msgs = run_to_exit_collect(os.path.join(ROOT, "bin", "demo_recurse"), "recurse")
    outs = [m for m in msgs if m.get("type") == "output"]
    text = "".join(m["text"] for m in outs)
    check("factorial(5) = 120" in text, "program output forwarded (factorial(5) = 120)")
    pos, ok = 0, True
    for m in outs:
        ok = ok and m["off"] == pos
        pos += len(m["text"])
    check(ok and outs, "offsets contiguous")
    check("\r" not in text, "carriage returns stripped")
    ack_i = next(i for i, m in enumerate(msgs) if m.get("type") == "ack" and m.get("id") == "go")
    last_out = max((i for i, m in enumerate(msgs) if m.get("type") == "output"), default=-1)
    check(0 <= last_out < ack_i, "output arrives before the continue ack")

    msgs = run_to_exit_collect(os.path.join(ROOT, "bin", "demo_chatty"), "chatty")
    text = "".join(m["text"] for m in msgs if m.get("type") == "output")
    check("chatty done" in text, "chatty program ran to exit (not blocked)")
    check(len(text) > 200000, "all %d chars of chatty output forwarded" % len(text))


def test_relay_loss():
    print("== relay loss ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_simple"),
                extra_env={"MEMPEEK_LINK_TIMEOUT": "2"})
    try:
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        inferior = snap["pid"]
        h.conn.close()          # the relay vanishes ...
        h.srv.close()           # ... and does not come back
        t0 = time.time()
        try:
            h.proc.wait(timeout=15)
            exited = True
        except subprocess.TimeoutExpired:
            exited = False
        check(exited, "driver exits after the relay stays gone (%.1fs)" % (time.time() - t0))
        check(not exited or time.time() - t0 >= 1.5, "driver waited for the timeout before giving up")
        try:
            os.kill(inferior, 0)
            alive = True
        except ProcessLookupError:
            alive = False
        check(not alive, "inferior (pid %s) is gone" % inferior)
    finally:
        try:
            h.proc.kill()
        except Exception:
            pass


def collect_until(h, cond, timeout=20, desc="condition"):
    """Receive messages until cond(h.msgs) holds (h.recv records every message)."""
    end = time.time() + timeout
    while time.time() < end:
        if cond(h.msgs):
            return
        try:
            h.recv()
        except socket.timeout:
            continue
        except EOFError:
            break
    raise AssertionError("timeout waiting for " + desc)


def out_text(msgs):
    return "".join(m["text"] for m in msgs if m.get("type") == "output")


def ack_of(msgs, cid):
    return next((m for m in msgs if m.get("type") == "ack" and m.get("id") == cid), None)


def idx_of_ack(msgs, cid):
    return next((i for i, m in enumerate(msgs)
                 if m.get("type") == "ack" and m.get("id") == cid), None)


def test_program_input():
    print("== program input ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_input"))
    try:
        h.until(lambda m: m.get("type") == "snapshot"
                and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        h.send("continue", cid="go")          # the program now blocks reading stdin
        collect_until(h, lambda ms: "name? " in out_text(ms), desc="prompt")
        check(ack_of(h.msgs, "go") is None, "continue still running (program waits for input)")

        h.send("stdin", {"text": "x" * 5000}, cid="big")
        collect_until(h, lambda ms: ack_of(ms, "big"), desc="oversize ack")
        a = ack_of(h.msgs, "big")
        check(a["ok"] is False and "too long" in (a.get("error") or ""), "oversized input refused")

        h.send("stdin", {"text": "world\n"}, cid="i1")
        collect_until(h, lambda ms: ack_of(ms, "i1") and "hello, world" in out_text(ms),
                      desc="hello, world")
        a = ack_of(h.msgs, "i1")
        check(a["ok"] is True and a.get("queued") is False, "stdin acked ok, not queued")
        check("hello, world" in out_text(h.msgs), "program received the line")

        h.send("step", cid="stp")             # arrives while busy -> must queue
        h.send("stdin", {"text": "zzqq\nrow2\n"}, cid="i2")
        h.send("stdin", {"eof": True}, cid="eof")
        collect_until(h, lambda ms: ack_of(ms, "go") and ack_of(ms, "stp")
                      and "read 2 more lines until EOF" in out_text(ms), desc="EOF handled")
        check("read 2 more lines until EOF" in out_text(h.msgs), "EOF ended the program's read loop")
        check(idx_of_ack(h.msgs, "i1") < idx_of_ack(h.msgs, "go"),
              "stdin ack arrives before the blocked continue's ack")
        check("zzqq" not in out_text(h.msgs) and out_text(h.msgs).count("world") == 1,
              "typed text is not echoed back as program output")
        check(ack_of(h.msgs, "stp").get("queued") is True, "command sent while busy is acked queued:true")

        collect_until(h, lambda ms: any(m.get("type") == "state" and m.get("state") == "exited"
                                        for m in ms), desc="exited state")
        h.send("stdin", {"text": "late\n"}, cid="late")
        collect_until(h, lambda ms: ack_of(ms, "late"), desc="late ack")
        a = ack_of(h.msgs, "late")
        check(a["ok"] is False and "exited" in (a.get("error") or ""), "stdin after exit refused")
        h.send("quit", cid="q")
    finally:
        h.close()


def test_regs():
    print("== registers ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_simple"))
    try:
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        r, f0 = snap.get("regs") or {}, snap["frames"][0]
        check(r.get("rip") == f0["rip"], "regs.rip == frame0 rip")
        check(r.get("rsp") == f0["rsp"], "regs.rsp == frame0 rsp")
        check(all(r.get(n) for n in ("rax", "rdi", "r15", "eflags", "cs")),
              "general/segment registers present")
        check(isinstance(r.get("flags"), list), "flags is a list")
        h.send("step", cid="s1")
        s2 = h.until(lambda m: m.get("type") == "snapshot"
                     and m.get("stop_reason") == "step", desc="step snap")
        check(s2["regs"]["rip"] != r["rip"], "regs.rip changes after a step")
        h.send("quit", cid="q")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "q", desc="quit")
    finally:
        h.close()


def test_breakpoint_toggle():
    print("== breakpoint toggle ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_recurse"))
    try:
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint-main", desc="main snap")
        n = [0]

        def cmd(name, args):
            n[0] += 1
            cid = "bp%d" % n[0]
            h.send(name, args, cid=cid)
            ack = h.until(lambda m: m.get("type") == "ack" and m.get("id") == cid,
                          desc="ack " + cid)
            st = h.until(lambda m: m.get("type") == "state", timeout=10, desc="state")
            return ack, st

        line = {"file": "demo_recurse.c", "line": 4}
        ack, st0 = cmd("break", {"symbol": "factorial"})  # baseline: 2 bps
        nb = st0["bp_count"]
        ack, st = cmd("break", line)
        check(ack["ok"] and st["bp_count"] == nb + 1, "line break set (+1)")
        ent = [b for b in st["bps"] if b["line"] == 4]
        check(len(ent) == 1 and ent[0]["file"] == "demo_recurse.c", "bps entry has file/line")
        check(ent and ent[0]["addr"] is not None, "bps entry has resolved addr")
        ack, st = cmd("break", line)
        check(ack["ok"] and st["bp_count"] == nb, "same line break again unsets (-1)")

        asm = snap["asm"]
        addr = asm["insns"][3]["addr"]
        ack, st = cmd("break", {"addr": addr})
        check(ack["ok"] and any(b["addr"] == addr for b in st["bps"]),
              "address break set; bps carries addr")
        ack, st = cmd("break", {"addr": addr})
        check(ack["ok"] and not any(b["addr"] == addr for b in st["bps"])
              and st["bp_count"] == nb, "address break again unsets")
        ack, st = cmd("break", {"addr": "0x0"})
        check(ack["ok"] is False and ack.get("error"), "invalid address acked ok:false")
        check(st["bp_count"] == nb, "invalid address leaves breakpoints unchanged")
        h.send("quit", cid="q")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "q", desc="quit")
    finally:
        h.close()


def test_rerun():
    print("== re-run after exit ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_simple"))
    try:
        h.send("continue", cid="go")
        h.until(lambda m: m.get("type") == "state" and m.get("state") == "exited",
                timeout=30, desc="exited")
        check(True, "program ran to exit")
        # the Re-run button: 'run' must revive the inferior after it is gone
        h.send("run", cid="r1")
        ack = h.until(lambda m: m.get("type") == "ack" and m.get("id") == "r1",
                      timeout=30, desc="run ack")
        check(ack.get("ok") is True, "run acked ok after exit")
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "run", timeout=30, desc="run snapshot")
        check(bool(snap.get("frames")), "re-run stopped at a fresh snapshot with frames")
        st = h.until(lambda m: m.get("type") == "state" and m.get("state") == "stopped",
                     timeout=30, desc="state stopped")
        check(st["state"] == "stopped", "state back to stopped after re-run")
        h.send("continue", cid="go2")
        h.until(lambda m: m.get("type") == "state" and m.get("state") == "exited",
                timeout=30, desc="exited again")
        check(any(m.get("type") == "state" and m.get("state") == "exited"
                  for m in h.msgs[-6:]), "the restarted program runs to exit again")
    finally:
        h.close()


def test_demo_overflow():
    print("== demo_overflow ==")
    root = os.path.join(ROOT, "bin")
    f = stop_in_vulnerable(os.path.join(root, "demo_overflow_canary"))
    c = f.get("canary")
    check(c is not None, "canary captured with -fstack-protector-all")
    check(c is not None and len(c["bytes"]) == 16
          and int(c["addr"], 16) == int(f["rbp"], 16) - 8,
          "canary is 8 bytes at rbp-8")
    check(f.get("saved_rbp") is not None, "saved RBP captured")
    check(any(v.get("bytes") for v in f["locals"]), "locals carry raw bytes")
    f = stop_in_vulnerable(os.path.join(root, "demo_overflow"))
    check(f.get("canary") is None, "no canary with -fno-stack-protector")


if __name__ == "__main__":
    build_demos()
    test_asm()
    test_regs()
    test_program_input()
    test_relay_loss()
    test_program_output()
    test_console()
    test_console_unsafe_optin()
    test_breakpoint_toggle()
    test_demo_overflow()
    test_demo_recurse()
    test_rerun()
    test_demo_simple()
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES:")
        for f in FAILURES:
            print("  - " + f)
        sys.exit(1)
    print("ALL TESTS PASSED")
