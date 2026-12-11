#!/usr/bin/env python3
"""Heap capture: the glibc heap decoder (synthetic memory) and the capture
engine's `heapview` command against a real program.

    python3 tests/test_heap.py
"""
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "gdb"))

import heapdecode                                   # noqa: E402
from test_snapshots import Harness, check, FAILURES  # noqa: E402

HEAP_LO = 0x555555559000


def glibc_modern():
    """True on glibc >= 2.43: fastbins removed, tcache lazily allocated with
    76 bins whose num_slots[] counts *remaining* capacity (fill count 16)."""
    import ctypes
    buf = ctypes.create_string_buffer(64)
    ctypes.CDLL(None).confstr(2, buf, 64)       # _CS_GNU_LIBC_VERSION
    try:
        maj, minor = (int(x) for x in buf.value.decode().split()[-1].split(".")[:2])
    except ValueError:
        return False
    return (maj, minor) >= (2, 43)


def build():
    os.makedirs(os.path.join(ROOT, "bin"), exist_ok=True)
    for name in ("demo_heap", "demo_uaf", "demo_heap_overflow", "demo_threads"):
        subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer", "-w",
                        os.path.join(ROOT, "tests", name + ".c"),
                        "-o", os.path.join(ROOT, "bin", name)], check=True)
    subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer", "-w",
                    os.path.join(ROOT, "tests", "demo_fastbin_dup.c"),
                    "-o", os.path.join(ROOT, "bin", "demo_fastbin_dup")], check=True)
    # glibc's own tcache-key check would otherwise abort this before the
    # Heap tab can show the corruption
    subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer", "-w",
                    "-DMEMPEEK_ALLOW_DOUBLE_FREE",
                    os.path.join(ROOT, "tests", "demo_double_free.c"),
                    "-o", os.path.join(ROOT, "bin", "demo_double_free")], check=True)


def fake(chunks, extra=None):
    """Memory image: [(size, prev_inuse)] chunks from HEAP_LO, plus overrides
    {addr: u64}. Returns (read, maps_text, hi)."""
    img = bytearray()
    for size, pi in chunks:
        img += struct.pack("<QQ", 0, size | (1 if pi else 0)) + bytes(size - 16)
    hi = HEAP_LO + (len(img) + 0xFFF & ~0xFFF)
    img += bytes(hi - HEAP_LO - len(img))
    for a, v in (extra or {}).items():
        struct.pack_into("<Q", img, a - HEAP_LO, v)

    def read(a, n):
        if not (HEAP_LO <= a and a + n <= hi):
            raise OSError("unreadable")
        return bytes(img[a - HEAP_LO:a - HEAP_LO + n])
    maps = "%x-%x rw-p 00000000 00:00 0 [heap]\n" % (HEAP_LO, hi)
    return read, maps, hi


def test_decoder():
    print("== heap decoder (synthetic) ==")
    h = heapdecode.decode_heap(lambda a, n: b"", "", {})
    check(h["note"] == "no heap yet" and h["range"] is None, "no [heap] mapping -> 'no heap yet'")

    read, maps, hi = fake([(0x290, 1), (0x20, 1), (0x20, 1), (0x1000 - 0x290 - 0x40, 1)])
    h = heapdecode.decode_heap(read, maps, {})
    st = [c["state"] for c in h["chunks"]]
    check(st == ["tcache-struct", "inuse", "inuse", "top"], "walk finds struct, 2 in-use, top: %s" % st)
    check(h["note"] == "arena not found", "no libc mapping -> 'arena not found'")
    check(h["top"]["size"] == 0x1000 - 0x290 - 0x40, "top size from the walk")

    # safe-linking: tcache entry for 0x20 chunks, A -> B (both chunks 0x20)
    a, b = HEAP_LO + 0x290 + 0x10, HEAP_LO + 0x2b0 + 0x10
    extra = {HEAP_LO + 0x10: 2,                            # counts[0] = 2
             HEAP_LO + 0x90: a,                             # entries[0] = A (raw head)
             a: (a >> 12) ^ b,                              # A.next = B, mangled
             b: (b >> 12) ^ 0}                              # B.next = NULL, mangled
    read, maps, hi = fake([(0x290, 1), (0x20, 1), (0x20, 1), (0x1000 - 0x290 - 0x40, 1)], extra)
    h = heapdecode.decode_heap(read, maps, {})
    tc = h["tcache"]
    check(tc and tc[0]["chunks"] == [hex(a - 0x10), hex(b - 0x10)],
          "tcache chain unmangled (safe-linking): %s" % (tc,))

    # glibc >= 2.43: the tcache struct is a 0x300 chunk allocated at the
    # first free (here, mid-heap), with remaining-capacity slots (fill 16)
    # and 76 bins; two 0x20 chunks sit in bin 0
    m_a = HEAP_LO + 0x310
    extra = {HEAP_LO + 0x10 + 8 * k: 0x0010001000100010   # every slot = 16
             for k in range((76 * 2 + 7) // 8)}
    extra[HEAP_LO + 0x10] = 0x001000100010000E            # slots[0] = 14 -> 2 used
    extra[HEAP_LO + 0x10 + 76 * 2] = m_a                  # entries[0] = A
    extra[m_a] = (m_a >> 12) ^ 0                          # A.next = NULL, mangled
    read, maps, hi = fake([(0x300, 1), (0x20, 1), (0x20, 1),
                           (0x1000 - 0x300 - 0x40, 1)], extra)
    h = heapdecode.decode_heap(read, maps, {})
    st = [c["state"] for c in h["chunks"]]
    tc = h["tcache"]
    check(st == ["tcache-struct", "tcache", "inuse", "top"],
          "2.43 struct marked by address, freed chunk in tcache: %s" % st)
    check(tc and tc[0]["size"] == 0x20 and tc[0]["count"] == 2
          and tc[0]["chunks"] == [hex(m_a - 0x10)],
          "2.43 tcache bin decoded from remaining slots: %s" % (tc,))
    check(h["note"] == "arena not found", "2.43 synthetic: no libc -> note")

    # same, but with a retuned fill count (glibc.malloc.tcache_count=8):
    # the decoder must recover 8 from the untouched bins' slots
    extra = {HEAP_LO + 0x10 + 8 * k: 0x0008000800080008
             for k in range((76 * 2 + 7) // 8)}
    extra[HEAP_LO + 0x10] = 0x0008000800080006              # slots[0] = 6
    extra[HEAP_LO + 0x10 + 76 * 2] = m_a
    extra[m_a] = (m_a >> 12) ^ 0
    read, maps, hi = fake([(0x300, 1), (0x20, 1), (0x20, 1),
                           (0x1000 - 0x300 - 0x40, 1)], extra)
    h = heapdecode.decode_heap(read, maps, {})
    tc = h["tcache"]
    check(tc and tc[0]["count"] == 2,
          "2.43 tuned fill count recovered from slots: %s" % (tc,))

    # last_remainder tagging: fake a legacy main_arena in a libc mapping whose
    # top points at our top chunk and whose last_remainder names a freed chunk
    lib_lo = 0x7f0000000000
    a_addr = lib_lo                               # fake main_arena, image base
    top_a = HEAP_LO + 0x220                       # top chunk of the heap below
    rem = HEAP_LO + 0x20                          # freed 0x200 chunk
    head = a_addr + heapdecode.ARENA_TOP          # bins array
    arena_img = bytearray(0x1000)          # whole fake libc mapping
    struct.pack_into("<Q", arena_img, heapdecode.ARENA_TOP, top_a)
    struct.pack_into("<Q", arena_img, heapdecode.ARENA_TOP + 8, rem)
    for i in range(4):                            # empty bins: fd = bk = head
        here = head + i * 0x10 - a_addr
        struct.pack_into("<Q", arena_img, here + 0x10, head + i * 0x10)
        struct.pack_into("<Q", arena_img, here + 0x18, head + i * 0x10)
    arena_img = bytes(arena_img)
    # heap: in-use 0x20, freed 0x200 (the top chunk after it has prev_inuse
    # cleared, so the walk classifies it as free before the remainder tag)
    read, maps, hi = fake([(0x20, 1), (0x200, 1), (0x1000 - 0x220, 0)])

    def read2(addr, n):
        if lib_lo <= addr and addr + n <= lib_lo + 0x1000:
            return arena_img[addr - lib_lo:addr - lib_lo + n]
        return read(addr, n)

    maps2 = ("%x-%x rw-p 00000000 00:00 0 /usr/lib/libc.so.6\n" % (lib_lo, lib_lo + 0x1000)) + maps
    h = heapdecode.decode_heap(read2, maps2, {})
    st = [c["state"] for c in h["chunks"]]
    check(h["note"] is None and st == ["inuse", "remainder", "top"],
          "last_remainder tags the freed chunk: %s" % st)

    # multi-arena: a thread arena embedded in its first anonymous mmap
    # segment (heap_info header, then the malloc_state), linked off
    # main_arena.next; two chunks in it, one freed via a cleared prev_inuse
    seg_lo, seg_sz = 0x7fa000000000, 0x4000
    ta = seg_lo + heapdecode.HEAP_HDR             # embedded thread arena
    ta_top = seg_lo + 0xBD0                       # after A (0x100) and B (0x200)
    t_img = bytearray(seg_sz)
    struct.pack_into("<QQQ", t_img, 0, ta, 0, seg_sz)   # heap_info
    t_off = ta - seg_lo
    struct.pack_into("<Q", t_img, t_off + heapdecode.ARENA_TOP, ta_top)
    struct.pack_into("<Q", t_img, t_off + heapdecode.ARENA_TOP
                     + heapdecode.ARENA_NEXT, 0)         # end of chain
    struct.pack_into("<QQ", t_img, 0x8D0, 0, 0x101)      # chunk A
    struct.pack_into("<QQ", t_img, 0x9D0, 0, 0x201)      # chunk B
    struct.pack_into("<QQ", t_img, 0xBD0, 0, seg_sz - 0xBD0)  # top, pi clear
    t_head = t_off + heapdecode.ARENA_TOP + 0x10         # empty thread bins
    for i in range(heapdecode.NBINS - 1):
        here = t_head + i * 0x10
        bh = ta + heapdecode.ARENA_TOP + i * 0x10
        struct.pack_into("<Q", t_img, here + 0x10, bh)
        struct.pack_into("<Q", t_img, here + 0x18, bh)
    # fake main arena: top points at the [heap] top, next names the thread arena
    lib_lo = 0x7f1000000000
    m_img = bytearray(0x1000)
    m_head = lib_lo + heapdecode.ARENA_TOP
    struct.pack_into("<Q", m_img, heapdecode.ARENA_TOP, HEAP_LO + 0x20)
    struct.pack_into("<Q", m_img, heapdecode.ARENA_TOP
                     + heapdecode.ARENA_NEXT, ta)
    for i in range(4):                            # empty bins: fd = bk = head
        here = m_head + i * 0x10 - lib_lo
        struct.pack_into("<Q", m_img, here + 0x10, m_head + i * 0x10)
        struct.pack_into("<Q", m_img, here + 0x18, m_head + i * 0x10)

    def read3(addr, n):
        if lib_lo <= addr and addr + n <= lib_lo + 0x1000:
            return m_img[addr - lib_lo:addr - lib_lo + n]
        if seg_lo <= addr and addr + n <= seg_lo + seg_sz:
            return t_img[addr - seg_lo:addr - seg_lo + n]
        return read(addr, n)

    maps3 = ("%x-%x rw-p 00000000 00:00 0 /usr/lib/libc.so.6\n" %
             (lib_lo, lib_lo + 0x1000))
    maps3 += "%x-%x rw-p 00000000 00:00 0\n" % (seg_lo, seg_lo + seg_sz)
    maps3 += maps
    read, maps, hi = fake([(0x20, 1), (0x1000 - 0x20, 1)])
    h = heapdecode.decode_heap(read3, maps3, {})
    check(h["note"] is None, "multi-arena: main heap still decodes (%s)"
          % h["note"])
    check(len(h["arenas"]) == 1, "multi-arena: one thread arena found: %s"
          % [v.get("arena") for v in h["arenas"]])
    if h["arenas"]:
        v = h["arenas"][0]
        st = [c["state"] for c in v["chunks"]]
        check(v["arena"] == hex(ta) and v["layout"] == "v1",
              "thread arena identified: %s %s" % (v["arena"], v["layout"]))
        check(st == ["inuse", "free", "top"],
              "thread arena chunk states: %s" % st)
        check(v["top"] and v["top"]["addr"] == hex(ta_top)
              and v["top"]["size"] == seg_sz - 0xBD0,
              "thread arena top located: %s" % v["top"])
        sm = v["summary"]
        check(sm["inuse_bytes"] == 0x100 and sm["free_bytes"] == 0x200,
              "thread arena summary: %s" % sm)

    read, maps, hi = fake([(0x290, 1), (0x20, 1)], {HEAP_LO + 0x290 + 8: 0})
    h = heapdecode.decode_heap(read, maps, {})
    check(h["chunks"][-1]["state"] == "bad" and h["summary"] is not None,
          "zero size marks the chunk bad and still returns a map")

    read, maps, hi = fake([(0x290, 1), (0x20, 1)], {HEAP_LO + 0x290 + 8: 0x100000 | 1})
    h = heapdecode.decode_heap(read, maps, {})
    check(h["chunks"][-1]["state"] == "bad", "size past heap end marks the chunk bad")

    def boom(a, n):
        raise OSError("gone")
    h = heapdecode.decode_heap(boom, maps, {})
    check(h["note"] and h["chunks"] == [], "unreadable heap degrades to a note")


def test_live():
    print("== heap capture (demo_heap) ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_heap"))
    try:
        first = h.until(lambda m: m.get("type") == "snapshot", desc="first snapshot")
        check("heap" not in first, "no heap key while heap view is off")
        h.send("heapview", {"on": True}, cid="hv")
        ack = h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv", desc="ack")
        check(ack["ok"], "heapview ack ok")
        snap = h.until(lambda m: m.get("type") == "snapshot", desc="refresh snapshot")
        check(snap.get("heap", {}).get("note") == "no heap yet", "at main: 'no heap yet'")

        h.send("break", {"symbol": "after_free"}, cid="b1")
        h.until(lambda m: m.get("id") == "b1", desc="break ack")
        h.send("continue", cid="c1")
        snap = h.until(lambda m: m.get("type") == "snapshot"
                       and m.get("stop_reason") == "breakpoint", desc="after_free stop")
        hp = snap["heap"]
        modern = glibc_modern()
        states = {}
        for c in hp["chunks"]:
            states.setdefault(c["state"], []).append(c)
        check(hp["arena"] is not None and hp["note"] is None, "arena located")
        check(hp.get("layout") == ("v2" if modern else "v1"),
              "malloc layout detected (%s)" % hp.get("layout"))
        check(hp["top"] and hp["chunks"][-1]["state"] == "top", "top chunk last")
        # the demo frees 9 small chunks (a + many[0..7]): up to 2.42 the
        # tcache holds 7 and the rest go to the fastbin; 2.43 has no
        # fastbins and a fill count of 16, so all 9 sit in the tcache
        want_tc = 9 if modern else 7
        check(len(states.get("tcache", [])) == want_tc,
              "%d chunks in tcache" % want_tc)
        tc = [b for b in hp["tcache"] if b["size"] == 0x20]
        check(tc and tc[0]["count"] == want_tc,
              "tcache bin 0x20 count %d" % want_tc)
        check(len(states.get("fastbin", [])) == (0 if modern else 2),
              "fastbin chunk count")
        check(len(states.get("unsorted", [])) == 1
              and states["unsorted"][0]["size"] == 0x7e0, "big chunk (0x7e0) in unsorted bin")
        check(hp["bins"]["unsorted"] and len(hp["bins"]["unsorted"][0]["chunks"]) == 1,
              "unsorted bin lists the chunk")
        check(any(c["state"] == "inuse" and c["size"] == 0x200 for c in hp["chunks"]),
              "500-byte allocation shown in-use (0x200)")
        inuse = next(c for c in hp["chunks"] if c["size"] == 0x200)
        check(inuse["data"].startswith(b"in use".hex()), "in-use chunk carries its first bytes")

        # stack -> heap cross-reference, including a dangling pointer
        main = next(f for f in snap["frames"] if f["func"] == "main")
        loc = {v["name"]: v for v in main["locals"]}
        check(loc["b"].get("heap_chunk") == inuse["addr"], "local `b` tagged with its chunk")
        check(any(r["name"] == "b" and r["frame"] == "main" for r in inuse["refs"]),
              "chunk lists `main: b` as referrer")
        dangling = next(c for c in hp["chunks"] if c.get("refs") and
                        any(r["name"] == "a" for r in c["refs"]))
        check(dangling["state"] in ("tcache", "fastbin"),
              "`a` still points at its freed chunk (%s)" % dangling["state"])

        h.send("heapview", {"on": False}, cid="hv2")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv2", desc="ack off")
        h.send("next", cid="n1")
        snap = h.until(lambda m: m.get("type") == "snapshot", desc="step snapshot")
        check("heap" not in snap, "no heap key after turning heap view off")
        h.send("quit")
    finally:
        h.close()


def stop_at(h, symbol):
    """Run to `symbol` and return the snapshot taken there."""
    h.send("break", {"symbol": symbol}, cid="b-" + symbol)
    h.until(lambda m: m.get("id") == "b-" + symbol, desc="break ack")
    h.send("continue", cid="c-" + symbol)
    return h.until(lambda m: m.get("type") == "snapshot"
                   and m.get("stop_reason") == "breakpoint"
                   and m["frames"][0]["func"] == symbol, desc="stop at " + symbol)


def test_live_threads():
    print("== heap capture, thread arenas (demo_threads) ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_threads"))
    try:
        h.send("heapview", {"on": True}, cid="hv")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv",
                desc="ack")
        snap = stop_at(h, "after_threads")
        hp = snap["heap"]
        check(hp.get("note") is None and hp.get("arena") is not None,
              "main arena located (%s)" % hp.get("note"))
        arenas = hp.get("arenas", [])
        check(len(arenas) == 3, "3 thread arenas off main_arena.next: %d"
              % len(arenas))
        for v in arenas:
            check(v["arena"] and v["layout"] in ("v1", "v2") and v["top"],
                  "thread arena %s: layout %s, top found"
                  % (v.get("arena"), v.get("layout")))
            states = [c["state"] for c in v["chunks"]]
            check("tcache-struct" in states or v["layout"] == "v2",
                  "thread arena %s has its tcache struct: %s"
                  % (v.get("arena"), states))
        # each worker freed exactly one chunk into its own tcache
        per = sorted(sum(len(b["chunks"]) for b in v["tcache"])
                     for v in arenas)
        check(per == [1, 1, 1], "one freed chunk in each thread's tcache: %s"
              % per)
    finally:
        h.close()


def referrers(chunk):
    """Variables pointing at the chunk (registers come and go with the code)."""
    return sorted(r["name"] for r in chunk.get("refs", []) if r["frame"])


def test_uaf():
    print("== use after free (demo_uaf) ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_uaf"))
    try:
        h.until(lambda m: m.get("type") == "snapshot", desc="first snapshot")
        h.send("heapview", {"on": True}, cid="hv")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv", desc="ack")

        def session_chunk(snap):
            main = next(f for f in snap["frames"] if f["func"] == "main")
            addr = next(v for v in main["locals"] if v["name"] == "session")["heap_chunk"]
            return next(c for c in snap["heap"]["chunks"] if c["addr"] == addr), addr

        snap = stop_at(h, "after_alloc")
        chunk, addr = session_chunk(snap)
        check(chunk["state"] == "inuse" and chunk["size"] == 0x30, "after_alloc: live 0x30 chunk")
        check(referrers(chunk) == ["session"], "after_alloc: only `session` points at it")

        snap = stop_at(h, "after_free")
        chunk, _ = session_chunk(snap)
        check(chunk["addr"] == addr and chunk["state"] == "tcache",
              "after_free: same chunk now in the tcache")
        check(referrers(chunk) == ["session"], "after_free: `session` still dangles")
        tc = [b for b in snap["heap"]["tcache"] if b["size"] == 0x30]
        check(tc and tc[0]["count"] == 1 and tc[0]["chunks"] == [addr],
              "after_free: tcache 0x30 holds exactly that chunk")

        snap = stop_at(h, "after_reuse")
        chunk, _ = session_chunk(snap)
        check(chunk["addr"] == addr and chunk["state"] == "inuse",
              "after_reuse: the freed chunk is in use again")
        check(referrers(chunk) == ["note", "session"],
              "after_reuse: `session` and `note` name one chunk (%s)" % referrers(chunk))
        check(chunk["data"].startswith(("41" * 8)), "after_reuse: first bytes are the new owner's 'AAAA…'")
        check(not any(b["chunks"] for b in snap["heap"]["tcache"]), "after_reuse: tcache empty again")

        snap = stop_at(h, "after_use")
        chunk, _ = session_chunk(snap)
        check(chunk["addr"] == addr and referrers(chunk) == ["note", "session"],
              "after_use: still one chunk, two owners")
        h.send("quit")
    finally:
        h.close()


def test_double_free():
    print("== double free into the tcache (demo_double_free) ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_double_free"))
    try:
        h.until(lambda m: m.get("type") == "snapshot", desc="first snapshot")
        h.send("heapview", {"on": True}, cid="hv")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv", desc="ack")

        snap = stop_at(h, "after_first_free")
        tc = next(b for b in snap["heap"]["tcache"] if b["size"] == 0x20)
        check(tc["count"] == 1 and len(tc["chunks"]) == 1, "one free: count 1, one chunk")

        snap = stop_at(h, "after_second_free")
        tc = next(b for b in snap["heap"]["tcache"] if b["size"] == 0x20)
        check(tc["count"] == 2, "double free: tcache count is 2")
        check(len(tc["chunks"]) == 1, "but the chain only reaches 1 distinct chunk (it cycles)")
        h.send("quit")
    finally:
        h.close()


def test_fastbin_dup():
    if glibc_modern():
        # glibc >= 2.43 has no fastbins; the demo's third free lands in the
        # tcache and aborts on the key check, so there is nothing to capture
        print("== double free into a fastbin: skipped (glibc >= 2.43 has no fastbins) ==")
        return
    print("== double free into a fastbin (demo_fastbin_dup) ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_fastbin_dup"))
    try:
        h.until(lambda m: m.get("type") == "snapshot", desc="first snapshot")
        h.send("heapview", {"on": True}, cid="hv")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv", desc="ack")

        snap = stop_at(h, "after_dup")
        fast = next(b for b in snap["heap"]["bins"]["fast"] if b["size"] == 0x20)
        check(len(fast["chunks"]) == 2, "fastbin reaches both freed chunks: %s" % fast["chunks"])
        a, b = fast["chunks"]
        check(a != b, "the two chunks are distinct addresses")
        by_addr = {c["addr"]: c for c in snap["heap"]["chunks"]}
        check(by_addr[a]["state"] == "fastbin" and by_addr[b]["state"] == "fastbin",
              "both chunks show as fastbin in the chunk map")
        h.send("quit")
    finally:
        h.close()


def test_heap_overflow():
    print("== heap overflow (demo_heap_overflow) ==")
    h = Harness(os.path.join(ROOT, "bin", "demo_heap_overflow"))
    try:
        h.until(lambda m: m.get("type") == "snapshot", desc="first snapshot")
        h.send("heapview", {"on": True}, cid="hv")
        h.until(lambda m: m.get("type") == "ack" and m.get("id") == "hv", desc="ack")

        before = stop_at(h, "after_alloc")
        main = next(f for f in before["frames"] if f["func"] == "main")
        a_addr = next(v for v in main["locals"] if v["name"] == "a")["heap_chunk"]
        b = next(c for c in before["heap"]["chunks"] if c["addr"] ==
                 next(v for v in main["locals"] if v["name"] == "b")["heap_chunk"])
        check(b["state"] == "inuse" and b["size"] == 0x20, "before: b is a normal 0x20 chunk")

        after = stop_at(h, "after_overflow")
        chunks = {c["addr"]: c for c in after["heap"]["chunks"]}
        a_chunk = next(c for c in after["heap"]["chunks"] if c["addr"] == a_addr)
        check(a_chunk["state"] == "inuse", "after: the overflowed chunk itself still looks fine")
        nxt = chunks.get(b["addr"])
        check(nxt is None or nxt["size"] != b["size"] or nxt["state"] == "bad",
              "after: the next chunk's size field no longer matches its pre-overflow state")
        h.send("quit")
    finally:
        h.close()


if __name__ == "__main__":
    build()
    test_decoder()
    test_live()
    test_live_threads()
    test_uaf()
    test_double_free()
    test_fastbin_dup()
    test_heap_overflow()
    print()
    if FAILURES:
        print("%d FAILURES:" % len(FAILURES))
        for f in FAILURES:
            print("  - " + f)
        sys.exit(1)
    print("ALL TESTS PASSED")
