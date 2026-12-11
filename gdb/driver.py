#!/usr/bin/env python3
"""MemPeek capture engine — runs inside GDB's embedded Python.

Usage:
    MEMPEEK_DRIVER_PORT=9124 gdb -batch -x gdb/driver.py --args ./bin [args...]

Connects to the relay server over TCP (newline-delimited JSON). The server
is normally on localhost; set MEMPEEK_DRIVER_HOST when the driver runs
elsewhere, e.g. inside a podman container.

Emits:   hello | snapshot | state | ack | diagnostic | output
Accepts: {"type":"command","id":...,"cmd":...,"args":{...}}
Commands: step, next, continue, break, auto, speed, pause, heapview, quit
"""
import gdb
import json
import os
import re
import codecs
import queue
import select
import socket
import sys
import termios
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import heapdecode  # noqa: E402  (sibling module, decodes the glibc heap)

HOST = os.environ.get("MEMPEEK_DRIVER_HOST", "127.0.0.1")
PORT = int(os.environ.get("MEMPEEK_DRIVER_PORT", "9124"))
DELAY_MS = max(20, int(os.environ.get("MEMPEEK_DELAY_MS", "400")))
LINK_TIMEOUT = float(os.environ.get("MEMPEEK_LINK_TIMEOUT", "60"))  # s without relay before giving up
VALUE_LIMIT = 120          # max chars per rendered value
BLOCK_DEPTH_LIMIT = 64     # max DWARF scope blocks to walk per frame
FRAME_LIMIT = 128          # max frames per snapshot

_seq = 0
_mode = "manual"           # "manual" | "auto"
_delay_ms = DELAY_MS
_stop = {"breakpoints": None, "signal": None}
_heap_on = False           # heapview: add a "heap" object to snapshots
_heap_cache = {}           # per-process hints for heapdecode (arena address)


def _dbg(msg):
    try:
        sys.stderr.write("[mempeek-driver] %s\n" % msg)
        sys.stderr.flush()
    except Exception:
        pass


def on_stop(event):
    """Record why the inferior stopped (breakpoint hit / signal)."""
    try:
        bps = getattr(event, "breakpoints", None) or ()
        _stop["breakpoints"] = bps[0] if bps else None
        _stop["signal"] = getattr(event, "stop_signal", None)
    except Exception:
        pass


gdb.events.stop.connect(on_stop)

# Liveness for threads that must not call the GDB API (not thread-safe):
# the main thread updates it from GDB events.
_prog_alive = [False]
_busy = [False]            # an execution command is running (read by the relay thread)


def _set_alive(value):
    def handler(event):
        _prog_alive[0] = value
    return handler


gdb.events.stop.connect(_set_alive(True))
gdb.events.cont.connect(_set_alive(True))
gdb.events.exited.connect(_set_alive(False))


# --------------------------------------------------------------------------
# transport: newline-delimited JSON over localhost TCP
# --------------------------------------------------------------------------
class Wire:
    """Newline-delimited JSON link to the relay.

    A receiver thread reads the socket, so a command can be seen while the main
    thread is blocked inside GDB (a program waiting for input blocks `continue`).
    `immediate(msg)` may claim a message right on that thread (used for `stdin`);
    everything else is queued for the main loop.  Sends are serialised by a lock
    because both threads send."""

    def __init__(self, host, port):
        self.host, self.port = host, port
        self.sock = None
        self.immediate = None          # callable(msg) -> bool (True = handled)
        self._q = queue.Queue()
        self._send_lock = threading.Lock()
        self._buf = b""
        self._stop = False
        self._rx = None

    def connect(self, retries=40):
        for _ in range(retries):
            try:
                s = socket.create_connection((self.host, self.port), timeout=2)
                s.settimeout(0.5)
                self._buf = b""
                self.sock = s
                if self._rx is None:
                    self._rx = threading.Thread(target=self._rx_loop, daemon=True)
                    self._rx.start()
                return True
            except OSError:
                time.sleep(0.25)
        return False

    def ensure(self):
        if self.sock is None:
            self.connect(retries=1)

    def _rx_loop(self):
        while not self._stop:
            s = self.sock
            if s is None:
                time.sleep(0.05)
                continue
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                chunk = b""
            if self.sock is not s:      # link was replaced/dropped meanwhile
                continue
            if not chunk:
                self._drop()
                continue
            self._buf += chunk
            while b"\n" in self._buf:
                line, self._buf = self._buf.split(b"\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8", "replace"))
                except Exception:
                    continue
                try:
                    if self.immediate is not None and self.immediate(msg):
                        continue
                except Exception as e:
                    _dbg("immediate handler failed: %s" % e)
                if isinstance(msg, dict):
                    msg["_q"] = _busy[0]   # arrived while a command was running
                self._q.put(msg)

    def _drop(self):
        s, self.sock = self.sock, None
        try:
            if s:
                s.close()
        except Exception:
            pass
        self._buf = b""

    def close(self):
        """Graceful close: drain unread input so the peer sees FIN, not RST
        (a close() with unread inbound data sends RST, destroying any
        messages still in flight to the peer)."""
        self._stop = True
        if self._rx is not None:
            self._rx.join(timeout=1.5)
        s = self.sock
        if s is None:
            return
        try:
            s.settimeout(0.2)
            deadline = time.time() + 1.0
            while time.time() < deadline:
                if not s.recv(65536):
                    break
        except Exception:
            pass
        self._drop()

    def send(self, obj):
        s = self.sock
        if s is None:
            return
        data = (json.dumps(obj) + "\n").encode()
        try:
            with self._send_lock:
                s.settimeout(5)
                s.sendall(data)
                s.settimeout(0.5)
        except OSError:
            self._drop()

    def pending(self):
        """Number of commands already received and waiting for the main loop."""
        return self._q.qsize()

    def recv_line(self, timeout):
        """Next queued message, or None on timeout / link drop."""
        try:
            return self._q.get(timeout=max(0.0, timeout or 0.0))
        except queue.Empty:
            return None

# --------------------------------------------------------------------------
# capture helpers
# --------------------------------------------------------------------------
def alive():
    try:
        return any(t for i in gdb.inferiors() for t in i.threads())
    except Exception:
        return False


def _nm(x, default="<unknown>"):
    """Symbol/frame name: .name may be attribute or method depending on version."""
    try:
        v = x.name
        if callable(v):
            v = v()
        return v if v else default
    except Exception:
        return default


def _trunc(s, limit=VALUE_LIMIT):
    s = s.strip()
    return s if len(s) <= limit else s[:limit] + "…"


def read_var_safe(frame, sym):
    try:
        return _trunc(str(frame.read_var(sym)))
    except Exception:
        return "<unavailable>"


def type_name(sym):
    try:
        t = sym.type
        if t is None:
            return "?"
        return t.name if t.name else str(t)
    except Exception:
        return "?"


def loc_of(sym, rbp):
    """Location string: rbp-relative slot when addressable, else register."""
    try:
        addr = int(gdb.parse_and_eval("&" + _nm(sym)))
    except Exception:
        return "reg"
    if rbp is not None and -0x800 <= (addr - rbp) <= 0x800:
        off = addr - rbp
        return "rbp" if off == 0 else "rbp%+#x" % off
    return hex(addr)


def addr_of(sym):
    """Address of a symbol's storage, or None when not addressable."""
    try:
        return int(gdb.parse_and_eval("&" + _nm(sym)))
    except Exception:
        return None


def mem_bytes(addr, size, cap=256):
    """Raw memory at addr as a hex string (capped), or None."""
    if addr is None or not size or size <= 0:
        return None
    try:
        return bytes(gdb.selected_inferior().read_memory(addr, min(size, cap))).hex()
    except Exception:
        return None


def sizeof(sym):
    """Type size in bytes, or None."""
    try:
        sz = sym.type.sizeof
        return int(sz) if sz else None
    except Exception:
        return None


REG_ABI = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")  # x86-64 SysV ints/ptrs
_prologue_info = {}


def prologue_window(func):
    """(entry_pc, post_pc) for func, cached.

    gcc -O0 gives arguments a single static DW_OP_fbreg location, which is
    only valid once the prologue has spilled them to their stack slots — at
    the function's entry pc even the gdb CLI prints garbage.  'info line
    <func>' ends exactly where gdb places 'break <func>' (after the spill
    stores), so [entry_pc, post_pc) is the window where scalar arguments
    must be read straight from their SysV ABI registers.
    """
    if func in _prologue_info:
        return _prologue_info[func]
    entry = post = None
    try:
        out = gdb.execute("info line " + func, to_string=True) or ""
        m = re.search(r"starts at address (0x[0-9a-f]+)", out)
        if m:
            entry = int(m.group(1), 16)
        m = re.search(r"ends at (0x[0-9a-f]+)", out)
        if m:
            post = int(m.group(1), 16)
    except Exception:
        entry = post = None
    _prologue_info[func] = (entry, post)
    return (entry, post)


def entry_from_reg(frame, sym, reg):
    """Scalar argument straight from its ABI register (prologue window)."""
    try:
        code = sym.type.code
        if code not in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_PTR,
                        gdb.TYPE_CODE_BOOL, gdb.TYPE_CODE_ENUM):
            return None
        v = frame.read_register(reg)
        val = hex(int(v)) if code == gdb.TYPE_CODE_PTR else str(int(v))
        return {"name": _nm(sym, ""), "value": _trunc(val),
                "type": type_name(sym), "loc": "reg:" + reg,
                "addr": None, "size": sizeof(sym), "bytes": None}
    except Exception:
        return None


def collect_vars(frame, rbp, arg_regs=None):
    """Arguments and in-scope locals from the frame's DWARF block chain.

    arg_regs: when the frame stopped before its prologue finished, the
    SysV register names to read scalar arguments from (by position)."""
    args, locs = [], []
    try:
        block = frame.block()
    except Exception:
        return args, locs
    seen = set()
    b = block
    depth = 0
    ai = 0  # position among arguments → index into REG_ABI
    while b is not None and depth < BLOCK_DEPTH_LIMIT:
        try:
            if not b.is_valid or getattr(b, "is_global", False) \
                    or getattr(b, "is_static", False):
                break
        except Exception:
            break
        try:
            syms = list(b)
        except Exception:
            syms = []
        for s in syms:
            try:
                nm = _nm(s, "")
                if not nm or nm in seen:
                    continue
                seen.add(nm)
                is_arg = getattr(s, "is_argument", False)
                entry = None
                if is_arg and arg_regs is not None and ai < len(arg_regs):
                    entry = entry_from_reg(frame, s, arg_regs[ai])
                if entry is None:
                    a = addr_of(s)
                    entry = {
                        "name": nm,
                        "value": read_var_safe(frame, s),
                        "type": type_name(s),
                        "loc": loc_of(s, rbp),
                        "addr": hex(a) if a is not None else None,
                        "size": sizeof(s),
                        "bytes": mem_bytes(a, sizeof(s)),
                    }
                if is_arg:
                    ai += 1
                    args.append(entry)
                else:
                    locs.append(entry)
            except Exception:
                continue
        if getattr(b, "function", None) is not None:
            break  # function block processed: args + function-level locals
        b = b.superblock
        depth += 1
    return args, locs


def info_symbol(pc):
    """'main + 8 in section…' → 'main+8'."""
    try:
        t = gdb.execute("info symbol " + hex(pc), to_string=True).strip()
        return t.split(" in section")[0].replace(" ", "") or None
    except Exception:
        return None


_canary_info = {}


def canary_offset(func):
    """-8 when func uses the stack protector (canary sits just below the
    saved RBP), else None.  Detected by scanning the disassembly for the
    %fs:0x28 guard load GCC emits; cached per function."""
    if func in _canary_info:
        return _canary_info[func]
    off = None
    try:
        out = gdb.execute("disassemble " + func, to_string=True) or ""
        if "fs:0x28" in out:
            off = -8
    except Exception:
        off = None
    _canary_info[func] = off
    return off


def build_frame(f, level):
    f.select()
    fr = {"level": level, "func": _nm(f)}
    try:
        pc = int(f.pc())
        fr["rip"] = hex(pc)
        fr["rip_sym"] = info_symbol(pc)
    except Exception:
        fr["rip"] = None
        fr["rip_sym"] = None
    try:
        sal = f.find_sal()
        if sal and sal.symtab:
            fr["file"] = os.path.basename(sal.symtab.filename or "")
            fr["line"] = sal.line or None
            try:
                fr["src_path"] = sal.symtab.fullname() or None
            except Exception:
                fr["src_path"] = None
        else:
            fr["file"], fr["line"], fr["src_path"] = None, None, None
    except Exception:
        fr["file"], fr["line"], fr["src_path"] = None, None, None
    rbp = None
    try:
        rbp = int(f.read_register("rbp"))
        fr["rbp"] = hex(rbp)
    except Exception:
        fr["rbp"] = None
    try:
        fr["rsp"] = hex(int(f.read_register("rsp")))
    except Exception:
        fr["rsp"] = None
    fr["saved_rbp"] = None
    fr["canary"] = None
    if rbp is not None and alive():
        inf = gdb.selected_inferior()
        try:
            v = int.from_bytes(bytes(inf.read_memory(rbp, 8)), "little")
            fr["saved_rbp"] = hex(v)
        except Exception:
            pass
        off = canary_offset(fr["func"])
        if off is not None:
            try:
                raw = bytes(inf.read_memory(rbp + off, 8))
                fr["canary"] = {"addr": hex(rbp + off), "bytes": raw.hex(),
                                "value": hex(int.from_bytes(raw, "little"))}
            except Exception:
                pass
    arg_regs = None
    if level == 0 and fr["rip"] is not None and fr["func"]:
        _entry, post_pc = prologue_window(fr["func"])
        if post_pc is not None and int(fr["rip"], 16) < post_pc:
            arg_regs = REG_ABI  # prologue hasn't spilled the args yet
    fr["args"], fr["locals"] = collect_vars(f, rbp, arg_regs)
    fr["ret_addr"] = None
    if level == 0 and rbp is not None:
        try:
            m = gdb.selected_inferior().read_memory(rbp + 8, 8).tobytes()
            fr["ret_addr"] = hex(int.from_bytes(m, "little"))
        except Exception:
            pass
    return fr


_asm_cache = {}
_INSN_RE = re.compile(r"^\s*(?:=>)?\s*(0x[0-9a-f]+)\s*(?:<[^>]*>)?:\s*(.*)$")


def asm_for(pc, func):
    """Disassembly of the function containing pc as
    {func, start, insns:[{addr, text}]}; cached per function, None on failure."""
    key = func or hex(pc)
    try:
        gdb.execute("set disassembly-flavor intel")
    except Exception:
        pass
    if key in _asm_cache:
        return _asm_cache[key]
    res = None
    try:
        out = gdb.execute("disassemble " + hex(pc), to_string=True) or ""
        insns = []
        for line in out.splitlines():
            m = _INSN_RE.match(line)
            if m:
                insns.append({"addr": hex(int(m.group(1), 16)), "text": m.group(2).strip()})
        if insns:
            res = {"func": func, "start": insns[0]["addr"], "insns": insns}
    except Exception:
        res = None
    _asm_cache[key] = res
    return res


REG_NAMES = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
             "rip", "eflags", "cs", "ss", "ds", "es", "fs", "gs")
EFLAGS_BITS = (("CF", 0), ("PF", 2), ("AF", 4), ("ZF", 6), ("SF", 7),
               ("TF", 8), ("IF", 9), ("DF", 10), ("OF", 11))


def read_regs():
    """CPU registers of the newest frame as hex strings (None if unreadable)
    plus the decoded set eflags bit names."""
    regs = {}
    try:
        f = gdb.newest_frame()
    except Exception:
        f = None
    for name in REG_NAMES:
        try:
            regs[name] = hex(int(f.read_register(name)) & 0xFFFFFFFFFFFFFFFF)
        except Exception:
            regs[name] = None
    flags = []
    if regs.get("eflags"):
        ev = int(regs["eflags"], 16)
        flags = [n for n, bit in EFLAGS_BITS if ev & (1 << bit)]
    regs["flags"] = flags
    return regs


def _snapshot_asm(frames):
    try:
        if frames and frames[0]["rip"]:
            return asm_for(int(frames[0]["rip"], 16), frames[0]["func"])
    except Exception:
        pass
    return None


_PTR_RE = re.compile(r"\b(0x[0-9a-fA-F]+)\b")
HEAP_REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
             "r12", "r13", "r14", "r15")


def _ptr_value(entry):
    """Numeric value of a pointer-typed variable entry, or None."""
    if not str(entry.get("type", "")).rstrip().endswith("*"):
        return None
    raw = entry.get("bytes")
    if raw and len(raw) >= 16:
        try:
            return int.from_bytes(bytes.fromhex(raw[:16]), "little")
        except ValueError:
            return None
    m = _PTR_RE.search(str(entry.get("value", "")))
    return int(m.group(1), 16) if m else None


def link_heap_refs(heap, frames, regs):
    """Cross-reference stack and heap: tag values pointing into a chunk's
    user area with `heap_chunk`, and list them as `refs` on the chunk."""
    import bisect
    spans = sorted((int(c["addr"], 16), c) for c in heap["chunks"]
                   if c["state"] not in ("top", "bad", "tcache-struct"))
    starts = [a for a, _ in spans]

    def chunk_for(p):
        if p is None:
            return None
        i = bisect.bisect_right(starts, p) - 1
        if i < 0:
            return None
        a, c = spans[i]
        return c if a + 0x10 <= p < a + c["size"] else None

    for fr in frames:
        for kind in ("args", "locals"):
            for v in fr.get(kind, []):
                c = chunk_for(_ptr_value(v))
                if c is not None:
                    v["heap_chunk"] = c["addr"]
                    c.setdefault("refs", []).append(
                        {"frame": fr["func"], "level": fr["level"], "name": v["name"]})
    tags = {}
    for name in HEAP_REGS:
        try:
            c = chunk_for(int(regs.get(name) or "", 16))
        except ValueError:
            continue
        if c is not None:
            tags[name] = c["addr"]
            c.setdefault("refs", []).append({"frame": None, "level": None, "name": name})
    regs["heap"] = tags


def capture_heap(frames, regs):
    """The snapshot's `heap` object (see heapdecode), with stack references."""
    inf = gdb.selected_inferior()
    if _heap_cache.get("pid") != inf.pid:
        _heap_cache.clear()
        _heap_cache["pid"] = inf.pid
    try:
        with open("/proc/%d/maps" % inf.pid) as fh:
            maps = fh.read()
    except Exception:
        maps = ""
    heap = heapdecode.decode_heap(
        lambda a, n: bytes(inf.read_memory(a, n)), maps, _heap_cache)
    link_heap_refs(heap, frames, regs)
    return heap


def snapshot(stop_reason):
    """Full backtrace snapshot; never aborts on partial reads."""
    global _seq
    frames = []
    try:
        f = gdb.newest_frame()
    except Exception:
        f = None
    while f is not None and len(frames) < FRAME_LIMIT:
        try:
            level = int(f.level())
        except Exception:
            level = len(frames)
        frames.append(build_frame(f, level))
        try:
            f = f.older()
        except Exception:
            f = None
    for i in range(1, len(frames)):
        frames[i]["ret_addr"] = frames[i - 1]["rip"]
    _seq += 1
    try:
        pid = gdb.selected_inferior().pid
    except Exception:
        pid = None
    regs = read_regs()
    snap = {
        "type": "snapshot", "seq": _seq, "stop_reason": stop_reason, "pid": pid,
        "pc": frames[0]["rip"] if frames else None,
        "pc_sym": frames[0]["rip_sym"] if frames else None,
        "frames": frames,
        "asm": _snapshot_asm(frames),
        "regs": regs,
    }
    if _heap_on and alive():
        snap["heap"] = capture_heap(frames, regs)
    return snap


def bp_addrs():
    """{breakpoint number: resolved address} parsed from 'info breakpoints'
    (single-location breakpoints only)."""
    out = {}
    try:
        txt = gdb.execute("info breakpoints", to_string=True) or ""
        for line in txt.splitlines():
            m = re.match(r"^(\d+)\s+\S+\s+\S+\s+\S+\s+(0x[0-9a-fA-F]+)", line)
            if m:
                out[int(m.group(1))] = hex(int(m.group(2), 16))
    except Exception:
        pass
    return out


def bp_list():
    """Current breakpoints as [{num, loc, file, line, addr}]; line
    breakpoints carry the file basename and line, all carry their resolved
    address, so the UI can mark them in the source and assembly views."""
    out = []
    addrs = bp_addrs()
    try:
        for bp in gdb.breakpoints():
            try:
                loc = str(getattr(bp, "location", "") or "")
            except Exception:
                loc = ""
            if not loc:
                continue
            ent = {"num": bp.number, "loc": loc, "file": None, "line": None,
                   "addr": addrs.get(bp.number)}
            m = re.match(r"^(.*):(\d+)$", loc)
            if m:
                ent["file"] = os.path.basename(m.group(1))
                ent["line"] = int(m.group(2))
            out.append(ent)
    except Exception:
        pass
    return out


def state_msg(state, busy=False):
    bps = bp_list()
    return {"type": "state", "state": state, "busy": bool(busy), "mode": _mode,
            "bp_count": len(bps), "bps": bps, "delay_ms": _delay_ms}


# --------------------------------------------------------------------------
# program output: the inferior's stdio is bound to a pty we own
# --------------------------------------------------------------------------
_out_lock = threading.Lock()
_out_off = [0]


_tty = {"master": None}
STDIN_MAX = 4096
EOF_BYTE = b"\x04"   # VEOF: ends the program's read when sent at line start


def _out_reader(master, wire):
    """Background thread: drain the pty so a chatty program never blocks on a
    full buffer, and forward what it wrote right away — the main thread may be
    blocked inside GDB for as long as the program waits for input."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    while True:
        try:
            ready, _, _ = select.select([master], [], [], 0.5)
            if not ready:
                continue
            data = os.read(master, 65536)
        except (OSError, ValueError):
            return
        if not data:
            return
        with _out_lock:
            text = decoder.decode(data).replace("\r", "")
            if text:
                wire.send({"type": "output", "off": _out_off[0], "text": text})
                _out_off[0] += len(text)


def setup_output_tty(wire):
    """Bind the inferior to a pty (line-buffered like a terminal, unlike a
    pipe) and start the reader.  Echo and signal characters are off: the UI
    shows what it sent, and Ctrl-C & co. reach the program as plain bytes.
    Failure only costs the output/input panes."""
    try:
        master, slave = os.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~(termios.ECHO | termios.ECHOE | termios.ECHOK |
                      termios.ECHONL | termios.ISIG)      # lflag; ICANON stays
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        os.set_blocking(master, False)
        gdb.execute("set inferior-tty " + os.ttyname(slave))
        globals()["_slave_keepalive"] = slave  # keep the slave end open
        _tty["master"] = master
        threading.Thread(target=_out_reader, args=(master, wire), daemon=True).start()
    except Exception as e:
        wire.send({"type": "diagnostic", "severity": "warning",
                   "message": "program I/O capture unavailable: %s" % e})


def handle_stdin(msg, wire):
    """Feed the program's stdin.  Runs on the relay thread, right away, even
    while a command is blocked in GDB (a program waiting for input blocks
    it), so it must not touch the GDB API: liveness comes from _prog_alive."""
    if msg.get("type") != "command" or msg.get("cmd") != "stdin":
        return False
    args = msg.get("args") or {}
    err = None
    try:
        if _tty["master"] is None:
            err = "program input unavailable (no terminal)"
        elif not _prog_alive[0]:
            err = "program has exited"
        elif args.get("eof"):
            data = EOF_BYTE
        else:
            text = str(args.get("text", ""))
            if len(text) > STDIN_MAX:
                err = "input too long (%d > %d characters)" % (len(text), STDIN_MAX)
            data = text.encode("utf-8", "replace")
        if err is None:
            os.write(_tty["master"], data)
    except BlockingIOError:
        err = "program input buffer is full"
    except OSError as e:
        err = "cannot write program input: %s" % e
    wire.send({"type": "ack", "id": msg.get("id"), "ok": err is None,
               "error": err, "queued": False})
    return True


def drain_output(wire):
    """Barrier: wait out an output chunk the reader thread is forwarding right
    now, so it reaches the relay before the caller's next message (the ack of
    the command that produced it)."""
    with _out_lock:
        pass


# --------------------------------------------------------------------------
# GDB console (free-form command lines from the browser)
# --------------------------------------------------------------------------
ALLOW_UNSAFE = os.environ.get("MEMPEEK_ALLOW_UNSAFE_GDB") == "1"
CONSOLE_OUT_LIMIT = 64 * 1024
# Commands that run host programs/code, write files, or end the session.
# First word is matched as a prefix: any abbreviation (even an ambiguous one)
# of these is refused.  This is a guard, not a sandbox (see README, Security).
CONSOLE_DENY = ("shell", "python", "python-interactive", "pipe", "source",
                "eval", "compile", "guile", "guile-repl", "define", "document",
                "save", "dump", "restore", "append", "file", "exec-file",
                "symbol-file", "core-file", "gcore", "generate-core-file",
                "target", "attach", "load", "cd", "tty", "with", "quit", "exit")
# aliases gdb defines explicitly; they win over prefix matching
CONSOLE_ALIASES = {"s", "n", "c", "b", "l", "p", "i", "f", "r", "u", "d", "x",
                   "t", "j", "k", "h", "bt"}
CONSOLE_SET_OK = ("var", "variable", "args", "print", "disassembly-flavor")
CONSOLE_WORDS = {"shell", "python", "py", "pipe", "source"}
_console_out = [""]
_console_ran = [False]


def console_denied(line):
    """Name of the refused command in `line`, or None when it may run."""
    if ALLOW_UNSAFE:
        return None
    low = line.strip().lower()
    if "$_shell" in low:
        return "$_shell"
    if low[:1] in ("!", "|"):
        return low[0]
    words = low.split()
    if not words:
        return None
    first = words[0]
    if first not in CONSOLE_ALIASES:
        for d in CONSOLE_DENY:
            if d.startswith(first):
                return d
    if first == "set" and (len(words) < 2 or not (
            words[1].startswith("$") or words[1] in CONSOLE_SET_OK)):
        return "set " + (words[1] if len(words) > 1 else "")
    for w in words:
        if w in CONSOLE_WORDS:
            return w
    return None


def run_console(line, wire):
    """Execute one GDB command line; returns (ok, err, ran).  Captured text
    goes to _console_out[0]."""
    _console_out[0] = ""
    if "\n" in line or "\r" in line:
        return False, "multi-line input refused", False
    if not line.strip():
        return False, "empty command", False
    bad = console_denied(line)
    if bad:
        return False, ("command blocked: %s (start with --allow-unsafe-gdb "
                       "to enable)" % bad), False
    try:
        gdb.newest_frame().select()
    except Exception:
        pass
    wire.send(state_msg("stepping", busy=True))
    try:
        out = gdb.execute(line, to_string=True) or ""
        _console_out[0] = out[:CONSOLE_OUT_LIMIT]
        return True, None, True
    except gdb.error as e:
        return False, str(e), True
    except Exception as e:  # never let a console command kill the session
        return False, "%s: %s" % (type(e).__name__, e), True


# --------------------------------------------------------------------------
# command execution
# --------------------------------------------------------------------------
def execute_cmd(cmd, args, wire):
    """Returns (ok, err, stop_reason, exited)."""
    global _mode, _delay_ms, _heap_on
    args = args or {}
    if cmd in ("step", "next", "continue"):
        if not alive():
            return False, "inferior has exited", None, False
        try:
            gdb.newest_frame().select()
        except Exception:
            pass
        _stop["breakpoints"] = None
        _stop["signal"] = None
        wire.send(state_msg("stepping", busy=True))
        try:
            if cmd == "step":
                gdb.execute("stepi")
            elif cmd == "next":
                gdb.execute("nexti")
            else:
                gdb.execute("continue")
        except gdb.error as e:
            return False, str(e), None, not alive()
        if not alive():
            return True, None, "exited", True
        if _stop["breakpoints"] is not None:
            reason = "breakpoint"
        elif _stop["signal"]:
            reason = "signal"
        else:
            reason = {"step": "step", "next": "next", "continue": "signal"}[cmd]
        return True, None, reason, False
    if cmd == "break":
        sym = str(args.get("symbol") or "").strip()
        fname, line = args.get("file"), args.get("line")
        addr = args.get("addr")
        if addr is not None:
            # address breakpoint with toggle semantics
            try:
                a = int(str(addr), 16)
            except ValueError:
                return False, "invalid address: %r" % (addr,), None, False
            hexa = hex(a)
            try:
                gdb.selected_inferior().read_memory(a, 1)
            except Exception:
                return False, "cannot access memory at address %s" % hexa, None, False
            same = [b["num"] for b in bp_list() if b["addr"] == hexa]
            if same:
                gdb.execute("delete %s" % " ".join(str(n) for n in same))
                return True, None, None, False
            try:
                gdb.execute("break *%s" % hexa, to_string=True)
            except Exception as e:
                return False, str(e), None, False
            return True, None, None, False
        if fname is not None and line is not None:
            # line breakpoint with toggle semantics: clicking a line that
            # already has one removes it again.
            loc = "%s:%d" % (fname, int(line))
            removed = []
            for bp in list(gdb.breakpoints()):
                try:
                    bloc = str(getattr(bp, "location", "") or "")
                except Exception:
                    bloc = ""
                m = re.match(r"^(.*):(\d+)$", bloc)
                if m and int(m.group(2)) == int(line) and \
                        os.path.basename(m.group(1)) == os.path.basename(str(fname)):
                    removed.append(bp.number)
            if removed:
                gdb.execute("delete %s" % " ".join(str(n) for n in removed))
                return True, None, None, False
            try:
                gdb.Breakpoint(loc, gdb.BP_BREAKPOINT)
            except Exception as e:
                return False, str(e), None, False
            return True, None, None, False
        if not sym:
            return False, "missing 'symbol' or 'file'+'line'", None, False
        try:
            gdb.Breakpoint(sym, gdb.BP_BREAKPOINT)
        except Exception as e:
            return False, str(e), None, False
        return True, None, None, False
    if cmd == "run":
        # restart the inferior ('set confirm off' keeps this non-interactive);
        # allowed even after the previous run exited.
        try:
            gdb.newest_frame().select()
        except Exception:
            pass
        _stop["breakpoints"] = None
        _stop["signal"] = None
        wire.send(state_msg("stepping", busy=True))
        try:
            gdb.execute("run")
        except gdb.error as e:
            return False, str(e), None, not alive()
        if not alive():
            return True, None, "exited", True
        if _stop["breakpoints"] is not None:
            return True, None, "run", False
        return True, None, "signal", False
    if cmd == "auto":
        _mode = "auto" if args.get("on") else "manual"
        if args.get("delay_ms"):
            _delay_ms = max(20, int(args["delay_ms"]))
        return True, None, None, False
    if cmd == "speed":
        if args.get("delay_ms"):
            _delay_ms = max(20, int(args["delay_ms"]))
        return True, None, None, False
    if cmd == "pause":
        _mode = "manual"
        return True, None, None, False
    if cmd == "heapview":
        _heap_on = bool(args.get("on"))
        return True, None, None, False
    if cmd == "quit":
        return True, None, None, False
    if cmd == "gdb":
        ok, err, ran = run_console(str(args.get("line") or ""), wire)
        _console_ran[0] = ran
        return ok, err, "console", not alive() and ran
    return False, "unknown command '%s'" % cmd, None, False


def auto_step(wire):
    """One source-line step (auto mode): frames grow/shrink visibly.
    Returns False when the inferior is gone; the main loop emits the
    exited snapshot/state exactly once."""
    if not alive():
        return False
    _stop["breakpoints"] = None
    _stop["signal"] = None
    try:
        gdb.execute("step")  # line-level; GDB finishes no-debug calls
    except gdb.error as e:
        _dbg("auto step failed: %s" % e)
    if alive():
        wire.send(snapshot("step"))
        wire.send(state_msg("stopped"))
        return True
    return False


# --------------------------------------------------------------------------
# main loop
# --------------------------------------------------------------------------
def main():
    global _mode  # main() re-points auto→manual on inferior exit
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")

    wire = Wire(HOST, PORT)
    wire.immediate = lambda m: handle_stdin(m, wire)
    if not wire.connect():
        _dbg("cannot reach relay server on %s:%d — exiting" % (HOST, PORT))
        return

    try:
        gdb.Breakpoint("main", gdb.BP_BREAKPOINT)
    except Exception as e:
        wire.send({"type": "diagnostic", "severity": "error",
                   "message": "cannot set breakpoint on main: %s" % e})
        wire.close()
        return

    setup_output_tty(wire)
    try:
        gdb.execute("run")
    except gdb.error as e:
        wire.send({"type": "diagnostic", "severity": "error",
                   "message": "run failed: %s" % e})
        wire.close()
        return

    target = "<unknown>"
    try:
        if gdb.objfiles():
            target = os.path.basename(gdb.objfiles()[0].filename)
    except Exception:
        pass
    try:
        pid = gdb.selected_inferior().pid
    except Exception:
        pid = None
    wire.send({"type": "hello", "target": target, "pid": pid})
    time.sleep(0.03)  # let the reader thread pick up anything printed before main
    drain_output(wire)

    _exited = False
    if alive():
        wire.send(snapshot("breakpoint-main"))
        wire.send(state_msg("stopped"))
    else:
        wire.send(snapshot("exited"))
        wire.send(state_msg("exited"))
        _exited = True

    down_since = None
    while True:
        wire.ensure()
        if wire.sock is None:                      # relay gone: retry, but not forever
            down_since = down_since or time.time()
            if time.time() - down_since > LINK_TIMEOUT:
                _dbg("relay unreachable for %.0fs — ending session" % LINK_TIMEOUT)
                break
        else:
            down_since = None
        drain_output(wire)
        timeout = (_delay_ms / 1000.0) if _mode == "auto" else 1.0
        cmd = wire.recv_line(timeout)
        if cmd is None:
            if _mode == "auto" and wire.sock is not None:
                if not alive():
                    _mode = "manual"  # inferior gone: stop auto-stepping
                else:
                    _busy[0] = True
                    try:
                        auto_step(wire)
                    finally:
                        _busy[0] = False
            continue
        if cmd.get("type") != "command":
            continue
        cid, c, args = cmd.get("id"), cmd.get("cmd"), cmd.get("args") or {}
        queued = bool(cmd.pop("_q", False)) or wire.pending() > 0
        if c == "quit":
            wire.send({"type": "ack", "id": cid, "ok": True})
            break
        _busy[0] = True
        try:
            ok, err, reason, exited = execute_cmd(c, args, wire)
        finally:
            _busy[0] = False
        time.sleep(0.03)   # reader thread catches up with what the program just printed
        drain_output(wire)  # output precedes the ack of the command that produced it
        ack = {"type": "ack", "id": cid, "ok": ok, "error": err,
               "queued": queued}
        if c == "gdb":
            ack["output"] = _console_out[0]
        wire.send(ack)
        if ok and c in ("step", "next", "continue", "run"):
            # a 'run' after the previous inferior exited revived it: re-arm
            # the exited announcements, otherwise the next exit stays silent
            # because _exited is still True from the last time round.
            _exited = False
        if c == "gdb":
            # console commands may have changed anything: always resync the UI
            if not _console_ran[0]:
                wire.send(state_msg("stopped" if alive() else "exited"))
            elif not alive():
                if not _exited:
                    wire.send(snapshot("exited"))
                    wire.send(state_msg("exited"))
                    _exited = True
                _mode = "manual"
            else:
                _exited = False  # e.g. 'run' from the console revived it
                wire.send(snapshot("console"))
                wire.send(state_msg("stopped"))
            continue
        if exited or (c in ("step", "next", "continue", "run") and not alive()):
            # inferior just exited (or command refused post-exit): emit the
            # exited messages once, then keep serving commands (acked
            # ok:false) until the client quits.
            if not _exited:
                wire.send(snapshot("exited"))
                wire.send(state_msg("exited"))
                _exited = True
            _mode = "manual"
            continue
        if not ok:
            wire.send(state_msg("stopped"))
            continue
        if c in ("step", "next", "continue", "run"):
            wire.send(snapshot(reason))
            wire.send(state_msg("stopped"))
        elif c == "heapview":
            if alive():
                wire.send(snapshot("refresh"))
        elif c in ("break", "auto", "speed", "pause"):
            wire.send(state_msg("stopped" if alive() else "exited"))

    wire.close()
    _dbg("session ended")


main()
