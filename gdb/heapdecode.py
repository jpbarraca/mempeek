"""glibc heap decoder for MemPeek — pure Python, no GDB and no libc symbols.

The capture engine hands it a memory reader and the process mappings; it
returns the `heap` object of a snapshot. Targets x86-64 glibc >= 2.32
(safe-linking, 16-bit tcache counts). Both malloc layouts are supported:
glibc <= 2.42 (fastbins, tcache struct as first chunk, 64 bins) and
glibc >= 2.43 (fastbins removed, tcache lazily allocated with 76 bins and
remaining-capacity slots). Anything it cannot decode degrades to a note; it
never raises.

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
TCACHE_CHUNK = 0x290      # tcache struct chunk, glibc <= 2.42 (64 bins)
TCACHE_CHUNK_V2 = 0x300   # tcache struct chunk, glibc >= 2.43 (76 bins)
TCACHE_BINS = 64          # small bins, both layouts
TCACHE_BINS_V2 = 76       # glibc >= 2.43: 64 small + 12 large
TCACHE_FILL = 7           # default per-bin capacity, glibc <= 2.42
TCACHE_FILL_V2 = 16       # default per-bin capacity, glibc >= 2.43 (TCACHE_FILL_COUNT)
ARENA_TOP = 0x60          # offsetof(malloc_state, top), glibc <= 2.42
ARENA_TOP_V2 = 0x08       # offsetof(malloc_state, top), glibc >= 2.43
ARENA_FAST = 0x10         # offsetof(malloc_state, fastbinsY), glibc <= 2.42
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
    """(address of main_arena, offset of its top field), or None.

    Looks for a libc data word equal to the heap's top pointer; the word *is*
    the `top` field, whose offset inside malloc_state differs between glibc
    layouts: 0x60 up to 2.42 (mutex, flags, have_fastchunks, fastbinsY[10])
    and 0x08 from 2.43 on, which removed the fastbins. The bin array sits at
    top-field + 0x10 in both layouts, so only the fastbin scan differs."""
    heap_lo, heap_hi = mem.lo, mem.hi
    known = cache.get("arena")
    if known is not None:
        try:
            if mem.u64(known[0] + known[1]) == top:
                return tuple(known)
        except Exception:
            pass
        cache.pop("arena", None)

    def in_heap(v):
        return heap_lo <= v < heap_hi

    def valid(arena, toff):
        try:
            if toff == ARENA_TOP:       # legacy: fastbinsY holds NULL or heap ptrs
                for i in range(NFASTBINS):
                    v = mem.u64(arena + ARENA_FAST + 8 * i)
                    if v and not in_heap(v):
                        return False
            elif mem.u64(arena) > 0xFFFFFFFF:
                return False            # 2.43+: mutex and flags are two small ints
            head = arena + toff
            for i in (1, 2, 3):         # unsorted + first small bins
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
                    for toff in (ARENA_TOP, ARENA_TOP_V2):
                        arena = rlo + pos - toff
                        if valid(arena, toff):
                            cache["arena"] = [arena, toff]
                            return arena, toff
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


def _tcache_legacy(mem, first):
    """glibc <= 2.42 tcache: the first heap chunk is the 0x290 struct with
    counts[] (chunks per bin) then entries[]. Returns (bins, struct_addr) or
    (None, None)."""
    try:
        if mem.u64(first + 8) & ~7 != TCACHE_CHUNK:
            return None, None
        counts = [mem.u16(first + 0x10 + 2 * i) for i in range(TCACHE_BINS)]
        ents = [mem.u64(first + 0x90 + 8 * i) for i in range(TCACHE_BINS)]
    except Exception:
        return None, None
    out = []
    for i in range(TCACHE_BINS):
        if not counts[i] and not ents[i]:
            continue
        # entries point at user memory; fd lives at the user pointer
        ch = _chain(mem, ents[i], lambda p: p, True, limit=max(counts[i], 1) + 8)
        out.append({"size": MIN_CHUNK + 0x10 * i, "count": counts[i],
                    "chunks": [c - 0x10 for c in ch]})
    return out, first


def _tc_size_v2(i):
    """Chunk size represented by tcache bin i in glibc >= 2.43. The first 64
    bins are 0x20 + 0x10*i; the 12 large bins cover power-of-two ranges
    (large_csize2tidx), so we report the range's lower bound."""
    if i < TCACHE_BINS:
        return MIN_CHUNK + 0x10 * i
    return 1 << (11 + i - TCACHE_BINS)


def _tcache_v2(mem, chunks):
    """glibc >= 2.43 tcache: allocated lazily at the first free(), a 0x300
    chunk that can sit anywhere in the heap. num_slots[] holds the *remaining*
    capacity (starts at TCACHE_FILL_V2, decremented on put). Returns (bins,
    struct_addr) or (None, None)."""
    for c in chunks:
        if c["size"] != TCACHE_CHUNK_V2:
            continue
        try:
            user = c["addr"] + 0x10
            slots = [mem.u16(user + 2 * i) for i in range(TCACHE_BINS_V2)]
            ents = [mem.u64(user + 2 * TCACHE_BINS_V2 + 8 * i)
                    for i in range(TCACHE_BINS_V2)]
        except Exception:
            continue
        if any(s > 0x100 for s in slots) or any(
                e and not mem.inheap(e) for e in ents):
            continue
        # num_slots holds the remaining capacity; the fill count may be
        # retuned via glibc.malloc.tcache_count, but untouched bins still
        # carry the initial fill, so recover it from the struct itself (if
        # every bin was used at least once, the clamp below still reports
        # the true chain lengths)
        fill = max(slots)
        out = []
        for i in range(TCACHE_BINS_V2):
            count = fill - slots[i]
            ch = _chain(mem, ents[i], lambda p: p, True, limit=fill + 8)
            if count <= 0 and not ch:
                continue
            out.append({"size": _tc_size_v2(i), "count": max(count, len(ch)),
                        "chunks": [x - 0x10 for x in ch]})
        return out, c["addr"]
    return None, None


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


def _bins(mem, arena, toff):
    """(unsorted, small, large) bin lists; each [{size?, chunks}]. The bin
    array sits at top-field + 0x10 in both glibc layouts."""
    unsorted, small, large = [], [], []
    base = arena + toff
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
    heap = {"range": None, "arena": None, "layout": None, "chunks": [],
            "tcache": [],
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
        _, top_guess = _walk(mem, None)
        found = _find_arena(read, maps, mem, top_guess["addr"], cache) if top_guess else None
        arena, toff = found if found else (None, None)
        top_addr = rem_addr = None
        if arena is not None:
            heap["arena"] = arena
            heap["layout"] = "v2" if toff != ARENA_TOP else "v1"
            try:
                top_addr = mem.u64(arena + toff)
                # last_remainder follows top in both layouts (the remainder
                # of the most recent small-request split, kept unsorted)
                rem_addr = mem.u64(arena + toff + 8)
                if not mem.inheap(rem_addr):
                    rem_addr = None
            except Exception:
                top_addr = rem_addr = None
        chunks, top = _walk(mem, top_addr)
        heap["top"] = top

        # the tcache struct is the first heap chunk up to glibc 2.42; from 2.43
        # on it is a 0x300 chunk allocated at the first free(), anywhere in the
        # heap. Both are validated structurally, so try legacy first.
        tc, tc_struct = _tcache_legacy(mem, mem.lo)
        if tc is None:
            tc, tc_struct = _tcache_v2(mem, chunks)

        free_as = {}
        if tc:
            heap["tcache"] = tc
            for b in tc:
                for c in b["chunks"]:
                    free_as.setdefault(c, "tcache")
        if arena is not None:
            fast = [] if toff != ARENA_TOP else _fastbins(mem, arena)  # no fastbins in 2.43+
            unsorted, small, large = _bins(mem, arena, toff)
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
                    # a bin-listed chunk that is also last_remainder gets the
                    # more specific label (the pointer can go stale otherwise)
                    c["state"] = ("remainder" if rem_addr is not None
                                  and c["addr"] == rem_addr
                                  and st in ("unsorted", "small", "large", "free")
                                  else st)
                elif nxt is not None and nxt["state"] != "bad" and not nxt["prev_inuse"]:
                    c["state"] = ("remainder" if rem_addr is not None
                                  and c["addr"] == rem_addr else "free")
            if c["state"] in ("inuse", "tcache", "fastbin", "free", "unsorted",
                              "small", "large", "remainder"):
                try:
                    c["data"] = mem.bytes(c["addr"] + 0x10, min(DATA_BYTES, max(c["size"] - 0x10, 0))).hex()
                except Exception:
                    c["data"] = None
        # the tcache struct itself is bookkeeping, not a user allocation
        if tc_struct is not None:
            for c in chunks:
                if c["addr"] == tc_struct:
                    c["state"] = "tcache-struct"
                    c.pop("data", None)
                    break
        heap["chunks"] = chunks
        inuse = sum(c["size"] for c in chunks if c["state"] == "inuse")
        free = sum(c["size"] for c in chunks if c["state"] in
                   ("tcache", "fastbin", "free", "unsorted", "small", "large",
                    "remainder"))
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
