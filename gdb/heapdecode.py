"""glibc heap decoder for MemPeek — pure Python, no GDB and no libc symbols.

The capture engine hands it a memory reader and the process mappings; it
returns the `heap` object of a snapshot. Targets x86-64 glibc >= 2.32
(safe-linking, 16-bit tcache counts). Anything it cannot decode degrades to
a note; it never raises.

    decode_heap(read, maps_text, cache) -> dict

`read(addr, size) -> bytes` raises on unreadable memory. `cache` is a dict the
caller keeps per process (it remembers where the main arena was found).
"""
import struct

CHUNK_LIMIT = 2000        # max chunks walked
BIN_CHAIN_LIMIT = 256     # max entries followed per bin
HEAP_READ_LIMIT = 8 << 20  # heap bytes mirrored per snapshot
DATA_BYTES = 16           # user bytes shown per chunk
MIN_CHUNK = 0x20
TCACHE_CHUNK = 0x290      # size of the tcache_perthread_struct chunk
TCACHE_BINS = 64
ARENA_TOP = 0x60          # offsetof(malloc_state, top)
ARENA_FAST = 0x10         # offsetof(malloc_state, fastbinsY)
NFASTBINS = 10
NBINS = 127               # bins 1..126 used (1 = unsorted, 2..63 small, 64.. large)


def parse_maps(text):
    """/proc/<pid>/maps text -> [(start, end, perms, path)]."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5 or "-" not in parts[0]:
            continue
        try:
            lo, hi = (int(x, 16) for x in parts[0].split("-"))
        except ValueError:
            continue
        out.append((lo, hi, parts[1], parts[5].strip() if len(parts) > 5 else ""))
    return out


class _Mem:
    """Memory reader with a one-shot mirror of the heap for cheap word reads."""

    def __init__(self, read, lo, hi):
        self._read = read
        self.lo, self.hi = lo, hi
        try:
            self._img = read(lo, min(hi - lo, HEAP_READ_LIMIT))
        except Exception:
            self._img = b""

    def inheap(self, a):
        return self.lo <= a < self.lo + len(self._img)

    def u64(self, a):
        if self.inheap(a) and a + 8 <= self.lo + len(self._img):
            return struct.unpack_from("<Q", self._img, a - self.lo)[0]
        return struct.unpack("<Q", self._read(a, 8))[0]

    def u16(self, a):
        return struct.unpack("<H", self.bytes(a, 2))[0]

    def bytes(self, a, n):
        if self.inheap(a) and a + n <= self.lo + len(self._img):
            return self._img[a - self.lo:a - self.lo + n]
        return self._read(a, n)


def _unmangle(stored, pos):
    """glibc safe-linking: stored = (pos >> 12) ^ next."""
    return stored ^ (pos >> 12)


def _find_arena(read, maps, mem, top, cache):
    """Address of main_arena, or None. Looks for a libc data word equal to the
    heap's top pointer at offsetof(malloc_state, top) and validates the
    surrounding fastbin/bin heads."""
    heap_lo, heap_hi = mem.lo, mem.hi
    known = cache.get("arena")
    if known is not None:
        try:
            if mem.u64(known + ARENA_TOP) == top:
                return known
        except Exception:
            pass
        cache.pop("arena", None)

    def in_heap(v):
        return heap_lo <= v < heap_hi

    def valid(arena):
        try:
            for i in range(NFASTBINS):
                v = mem.u64(arena + ARENA_FAST + 8 * i)
                if v and not in_heap(v):
                    return False
            head = arena + ARENA_TOP
            for i in (1, 2, 3):       # unsorted + first small bins
                here = head + (i - 1) * 0x10
                fd, bk = mem.u64(here + 0x10), mem.u64(here + 0x18)
                for v in (fd, bk):
                    if v != here and not in_heap(v):
                        return False
            return True
        except Exception:
            return False

    packed = struct.pack("<Q", top)
    for i, (lo, hi, perms, path) in enumerate(maps):
        if "libc" not in path or not perms.startswith("rw"):
            continue
        regions = [(lo, hi)]
        if i + 1 < len(maps) and maps[i + 1][0] == hi and maps[i + 1][2].startswith("rw") \
                and not maps[i + 1][3]:
            regions.append((maps[i + 1][0], maps[i + 1][1]))   # libc .bss
        for rlo, rhi in regions:
            try:
                data = read(rlo, rhi - rlo)
            except Exception:
                continue
            pos = data.find(packed)
            while pos != -1:
                if pos % 8 == 0 and pos >= ARENA_TOP:
                    arena = rlo + pos - ARENA_TOP
                    if valid(arena):
                        cache["arena"] = arena
                        return arena
                pos = data.find(packed, pos + 1)
    return None


def _chain(mem, head, pos_of, mangled, limit=BIN_CHAIN_LIMIT):
    """Follow a singly linked free list. `head` is the first user/chunk
    pointer; pos_of(p) is the address of its fd field."""
    out, seen, p = [], set(), head
    while p and len(out) < limit and p not in seen:
        seen.add(p)
        out.append(p)
        try:
            nxt = mem.u64(pos_of(p))
        except Exception:
            break
        p = _unmangle(nxt, pos_of(p)) if mangled else nxt
    return out


def _tcache(mem, first):
    """tcache bins [{size, count, chunks}] from the first heap chunk (None if
    the heap does not start with a tcache struct)."""
    try:
        if mem.u64(first + 8) & ~7 != TCACHE_CHUNK:
            return None
        counts = [mem.u16(first + 0x10 + 2 * i) for i in range(TCACHE_BINS)]
        ents = [mem.u64(first + 0x90 + 8 * i) for i in range(TCACHE_BINS)]
    except Exception:
        return None
    out = []
    for i in range(TCACHE_BINS):
        if not counts[i] and not ents[i]:
            continue
        # entries point at user memory; fd lives at the user pointer
        ch = _chain(mem, ents[i], lambda p: p, True, limit=max(counts[i], 1) + 8)
        out.append({"size": MIN_CHUNK + 0x10 * i, "count": counts[i],
                    "chunks": [c - 0x10 for c in ch]})
    return out


def _fastbins(mem, arena):
    out = []
    for i in range(NFASTBINS):
        try:
            head = mem.u64(arena + ARENA_FAST + 8 * i)
        except Exception:
            continue
        if head:
            ch = _chain(mem, head, lambda p: p + 0x10, True)
            out.append({"size": MIN_CHUNK + 0x10 * i, "chunks": ch})
    return out


def _bins(mem, arena):
    """(unsorted, small, large) bin lists; each [{size?, chunks}]."""
    unsorted, small, large = [], [], []
    base = arena + ARENA_TOP
    for i in range(1, NBINS):
        here = base + (i - 1) * 0x10
        try:
            fd = mem.u64(here + 0x10)
        except Exception:
            continue
        if fd == here:
            continue
        ch, seen, p = [], {here}, fd
        while p not in seen and len(ch) < BIN_CHAIN_LIMIT:
            seen.add(p)
            ch.append(p)
            try:
                p = mem.u64(p + 0x10)
            except Exception:
                break
        if i == 1:
            unsorted.append({"chunks": ch})
        elif i < 64:
            small.append({"size": i * 0x10, "chunks": ch})
        else:
            large.append({"chunks": ch})
    return unsorted, small, large


def _walk(mem, top_addr):
    """Chunk list from the heap base. Returns (chunks, top)."""
    chunks, top = [], None
    addr = mem.lo
    while addr < mem.hi and len(chunks) < CHUNK_LIMIT:
        try:
            raw = mem.u64(addr + 8)
        except Exception:
            chunks.append({"addr": addr, "size": 0, "state": "bad"})
            break
        size, prev_inuse = raw & ~7, bool(raw & 1)
        # the top chunk ends exactly at the end of the heap mapping
        is_top = addr == top_addr or (top_addr is None and size >= MIN_CHUNK
                                      and addr + size == mem.hi)
        if is_top:
            top = {"addr": addr, "size": size}
            chunks.append({"addr": addr, "size": size, "state": "top",
                           "prev_inuse": prev_inuse})
            break
        if size < MIN_CHUNK or size % 16 or addr + size > mem.hi:
            chunks.append({"addr": addr, "size": size, "state": "bad",
                           "prev_inuse": prev_inuse})
            break
        chunks.append({"addr": addr, "size": size, "state": "inuse",
                       "prev_inuse": prev_inuse})
        addr += size
    return chunks, top


def decode_heap(read, maps_text, cache):
    heap = {"range": None, "arena": None, "chunks": [], "tcache": [],
            "bins": {"fast": [], "unsorted": [], "small": [], "large": []},
            "top": None, "summary": None, "note": None}
    try:
        maps = parse_maps(maps_text)
        region = next(((lo, hi) for lo, hi, _p, path in maps if path == "[heap]"), None)
        if region is None:
            heap["note"] = "no heap yet"
            return heap
        mem = _Mem(read, *region)
        heap["range"] = [region[0], region[1]]
        if not mem._img:
            heap["note"] = "heap memory unreadable"
            return heap

        # arena first (it names the top chunk), found via the last chunk's address
        tc = _tcache(mem, mem.lo)
        _, top_guess = _walk(mem, None)
        arena = _find_arena(read, maps, mem, top_guess["addr"], cache) if top_guess else None
        top_addr = None
        if arena is not None:
            heap["arena"] = arena
            try:
                top_addr = mem.u64(arena + ARENA_TOP)
            except Exception:
                top_addr = None
        chunks, top = _walk(mem, top_addr)
        heap["top"] = top

        free_as = {}
        if tc:
            heap["tcache"] = tc
            for b in tc:
                for c in b["chunks"]:
                    free_as.setdefault(c, "tcache")
        if arena is not None:
            fast = _fastbins(mem, arena)
            unsorted, small, large = _bins(mem, arena)
            heap["bins"] = {"fast": fast, "unsorted": unsorted, "small": small,
                            "large": large}
            for kind, lst in (("fastbin", fast), ("unsorted", unsorted),
                              ("small", small), ("large", large)):
                for b in lst:
                    for c in b["chunks"]:
                        free_as.setdefault(c, kind)
        else:
            heap["note"] = "arena not found"

        for i, c in enumerate(chunks):
            if c["state"] == "inuse":
                st = free_as.get(c["addr"])
                nxt = chunks[i + 1] if i + 1 < len(chunks) else None
                if st:
                    c["state"] = st
                elif nxt is not None and nxt["state"] != "bad" and not nxt["prev_inuse"]:
                    c["state"] = "free"
            if c["state"] in ("inuse", "tcache", "fastbin", "free", "unsorted", "small", "large"):
                try:
                    c["data"] = mem.bytes(c["addr"] + 0x10, min(DATA_BYTES, max(c["size"] - 0x10, 0))).hex()
                except Exception:
                    c["data"] = None
        # the tcache struct itself is bookkeeping, not a user allocation
        if tc is not None and chunks and chunks[0]["size"] == TCACHE_CHUNK:
            chunks[0]["state"] = "tcache-struct"
            chunks[0].pop("data", None)
        heap["chunks"] = chunks
        inuse = sum(c["size"] for c in chunks if c["state"] == "inuse")
        free = sum(c["size"] for c in chunks if c["state"] in
                   ("tcache", "fastbin", "free", "unsorted", "small", "large"))
        heap["summary"] = {"inuse_bytes": inuse, "free_bytes": free,
                           "chunks": len(chunks),
                           "truncated": len(chunks) >= CHUNK_LIMIT}
    except Exception as e:  # never abort a snapshot
        heap["note"] = "heap decode failed: %s" % e
    return _hexify(heap)


def _hexify(heap):
    """Addresses as hex strings, like the rest of the snapshot."""
    h = hex
    if heap["range"]:
        heap["range"] = [h(x) for x in heap["range"]]
    if heap["arena"] is not None:
        heap["arena"] = h(heap["arena"])
    if heap["top"]:
        heap["top"] = {"addr": h(heap["top"]["addr"]), "size": heap["top"]["size"]}
    for c in heap["chunks"]:
        c["addr"] = h(c["addr"])
    for b in heap["tcache"]:
        b["chunks"] = [h(x) for x in b["chunks"]]
    for lst in heap["bins"].values():
        for b in lst:
            b["chunks"] = [h(x) for x in b["chunks"]]
    return heap
