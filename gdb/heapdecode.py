"""glibc heap decoder for MemPeek — pure Python, no GDB and no libc symbols.

The capture engine hands it a memory reader and the process mappings; it
returns the `heap` object of a snapshot. Targets x86-64 glibc >= 2.32
(safe-linking, 16-bit tcache counts). Both malloc layouts are supported:
glibc <= 2.42 (fastbins, tcache struct as first chunk, 64 bins) and
glibc >= 2.43 (fastbins removed, tcache lazily allocated with 76 bins and
remaining-capacity slots). Thread arenas are decoded too: they stay linked
in a circular chain off main_arena.next and keep their chunks in mmap'd
segments behind a heap_info header. Anything it cannot decode degrades to a
note; it never raises.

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
ARENA_NEXT = 0x810        # offsetof(malloc_state, next) - top-field offset, both layouts
HEAP_HDR = 0x30           # sizeof(heap_info); new thread-heap segments start chunks here
ARENA_SIZE_V1 = 0x898     # sizeof(malloc_state), glibc <= 2.42 (measured, 2.39)
ARENA_SIZE_V2 = 0x840     # sizeof(malloc_state), glibc >= 2.43 (2112 bytes)
ARENA_CHAIN_LIMIT = 16    # max thread arenas followed off main_arena.next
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

    def __init__(self, read, lo, hi, extra=()):
        self._read = read
        self.lo, self.hi = lo, hi
        # extra: further heap-ish ranges (thread-arena segments) that count
        # as "in the heap" for validation without being mirrored
        self._extra = list(extra)
        try:
            self._img = read(lo, min(hi - lo, HEAP_READ_LIMIT)) if hi > lo else b""
        except Exception:
            self._img = b""

    def inheap(self, a):
        return (self.lo <= a < self.lo + len(self._img)
                or any(l <= a < h for l, h in self._extra))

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


def _walk(mem, top_addr, lo=None, hi=None):
    """Chunk list from `lo` (default: the heap base) up to `hi` (default: the
    heap end). Returns (chunks, top)."""
    chunks, top = [], None
    lo = mem.lo if lo is None else lo
    hi = mem.hi if hi is None else hi
    addr = lo
    while addr < hi and len(chunks) < CHUNK_LIMIT:
        try:
            raw = mem.u64(addr + 8)
        except Exception:
            chunks.append({"addr": addr, "size": 0, "state": "bad"})
            break
        size, prev_inuse = raw & ~7, bool(raw & 1)
        # the top chunk ends exactly at the end of the heap/segment
        is_top = addr == top_addr or (size >= MIN_CHUNK and addr + size == hi)
        if is_top:
            top = {"addr": addr, "size": size}
            chunks.append({"addr": addr, "size": size, "state": "top",
                           "prev_inuse": prev_inuse})
            break
        if size < MIN_CHUNK or size % 16 or addr + size > hi:
            chunks.append({"addr": addr, "size": size, "state": "bad",
                           "prev_inuse": prev_inuse})
            break
        chunks.append({"addr": addr, "size": size, "state": "inuse",
                       "prev_inuse": prev_inuse})
        addr += size
    return chunks, top


def _find_segments(read, maps, arena):
    """(lo, hi) ranges of the rw mappings that start with a heap_info naming
    `arena`. Thread arenas keep their chunks in anonymous mmap segments; the
    heap_info header carries the arena pointer and the (page-aligned) heap
    size, which is where the segment's chunks end."""
    out = []
    for lo, hi, perms, path in maps:
        if not perms.startswith("rw") or path == "[heap]" or "libc" in path \
                or hi - lo < HEAP_HDR + MIN_CHUNK:
            continue
        try:
            ar_ptr, _prev, size = struct.unpack("<QQQ", read(lo, 24))
        except Exception:
            continue
        if ar_ptr != arena or size < 0x1000 or size > 1 << 30:
            continue
        out.append((lo, lo + size))
    return out


def _thread_arena_view(read, maps, arena, toff):
    """Decode one non-main arena, or None.

    The arena struct is embedded in its first heap segment, right after the
    heap_info header (arena.c: a = h->ar_ptr = (mstate)(h + 1)), and the top
    chunk starts after it; later segments hold chunks from +HEAP_HDR on."""
    segs = _find_segments(read, maps, arena)
    if not segs:
        return None
    try:
        top_addr = struct.unpack("<Q", read(arena + toff, 8))[0]
        if not any(l <= top_addr < h for l, h in segs):
            return None                      # stale or bogus chain entry
        rem_addr = struct.unpack("<Q", read(arena + toff + 8, 8))[0]
        if not any(l <= rem_addr < h for l, h in segs):
            rem_addr = None
    except Exception:
        return None
    mem = _Mem(read, 0, 0, extra=segs)
    asize = ARENA_SIZE_V2 if toff == ARENA_TOP_V2 else ARENA_SIZE_V1
    chunks = []
    first_start = None
    for seg_lo, seg_hi in segs:
        embedded = arena == seg_lo + HEAP_HDR
        start = seg_lo + HEAP_HDR + (asize if embedded else 0)
        if embedded:       # glibc aligns the first chunk so chunk2mem is aligned
            start = (start + 15) & ~15
        if embedded:
            first_start = start
        walked, _ = _walk(mem, top_addr, start, seg_hi)
        chunks.extend(walked)
    if not chunks:
        return None
    view = {"arena": arena, "layout": "v2" if toff != ARENA_TOP else "v1",
            "segments": segs, "chunks": chunks, "tcache": [],
            "bins": {"fast": [], "unsorted": [], "small": [], "large": []},
            "top": None, "summary": None}
    # the tcache struct: first chunk of the thread heap up to 2.42, a 0x300
    # chunk anywhere in it from 2.43 on (same struct as the main arena's)
    tc, tc_struct = None, None
    if first_start is not None:
        tc, tc_struct = _tcache_legacy(mem, first_start)
    if tc is None:
        tc, tc_struct = _tcache_v2(mem, chunks)
    if tc is not None:
        view["tcache"] = tc
    fast = [] if toff != ARENA_TOP else _fastbins(mem, arena)
    unsorted, small, large = _bins(mem, arena, toff)
    view["bins"] = {"fast": fast, "unsorted": unsorted, "small": small,
                    "large": large}
    top = next((c for c in chunks if c["state"] == "top"), None)
    if top:
        view["top"] = {"addr": top["addr"], "size": top["size"]}
    free_as = _state_map(view["tcache"], view["bins"])
    _assign_states(chunks, free_as, rem_addr, mem, tc_struct)
    view["summary"] = _summarize(chunks)
    return view


def _other_arenas(read, maps, main_arena, toff):
    """Views of the thread arenas linked off main_arena.next. arena.c keeps
    every arena ever created in one circular chain (never unlinked), so this
    walks it back to the main arena."""
    out, seen, p = [], {main_arena}, None
    try:
        p = struct.unpack("<Q", read(main_arena + toff + ARENA_NEXT, 8))[0]
    except Exception:
        return out
    while p and p not in seen and len(out) < ARENA_CHAIN_LIMIT:
        seen.add(p)
        if p % 16 == 0:
            try:
                v = _thread_arena_view(read, maps, p, toff)
            except Exception:
                v = None
            if v is not None:
                out.append(v)
        try:
            p = struct.unpack("<Q", read(p + toff + ARENA_NEXT, 8))[0]
        except Exception:
            break
    return out


def _state_map(tcache, bins):
    """chunk address -> state for everything the tcache and bins list."""
    free_as = {}
    for b in tcache:
        for c in b["chunks"]:
            free_as.setdefault(c, "tcache")
    for kind, lst in (("fastbin", bins["fast"]), ("unsorted", bins["unsorted"]),
                      ("small", bins["small"]), ("large", bins["large"])):
        for b in lst:
            for c in b["chunks"]:
                free_as.setdefault(c, kind)
    return free_as


def _assign_states(chunks, free_as, rem_addr, mem, tc_struct):
    """Label freed chunks from the bin lists / prev_inuse bits, tag
    last_remainder, dump user data, and mark the tcache struct."""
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


def _summarize(chunks):
    inuse = sum(c["size"] for c in chunks if c["state"] == "inuse")
    free = sum(c["size"] for c in chunks if c["state"] in
               ("tcache", "fastbin", "free", "unsorted", "small", "large",
                "remainder"))
    return {"inuse_bytes": inuse, "free_bytes": free,
            "chunks": len(chunks),
            "truncated": len(chunks) >= CHUNK_LIMIT}


def decode_heap(read, maps_text, cache):
    heap = {"range": None, "arena": None, "layout": None, "chunks": [],
            "tcache": [], "arenas": [],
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

        if tc:
            heap["tcache"] = tc
        if arena is not None:
            fast = [] if toff != ARENA_TOP else _fastbins(mem, arena)  # no fastbins in 2.43+
            unsorted, small, large = _bins(mem, arena, toff)
            heap["bins"] = {"fast": fast, "unsorted": unsorted, "small": small,
                            "large": large}
        free_as = _state_map(heap["tcache"], heap["bins"])
        if arena is not None:
            # thread arenas stay linked off main_arena.next, never unlinked
            heap["arenas"] = _other_arenas(read, maps, arena, toff)
        else:
            heap["note"] = "arena not found"

        _assign_states(chunks, free_as, rem_addr, mem, tc_struct)
        heap["chunks"] = chunks
        heap["summary"] = _summarize(chunks)
    except Exception as e:  # never abort a snapshot
        heap["note"] = "heap decode failed: %s" % e
    return _hexify(heap)


def _hexify_view(v):
    """Addresses of one arena view (main or thread) as hex strings."""
    if v.get("arena") is not None:
        v["arena"] = hex(v["arena"])
    if v.get("segments"):
        v["segments"] = [[hex(x) for x in s] for s in v["segments"]]
    if v.get("top"):
        v["top"] = {"addr": hex(v["top"]["addr"]), "size": v["top"]["size"]}
    for c in v["chunks"]:
        c["addr"] = hex(c["addr"])
    for b in v["tcache"]:
        b["chunks"] = [hex(x) for x in b["chunks"]]
    for lst in v["bins"].values():
        for b in lst:
            b["chunks"] = [hex(x) for x in b["chunks"]]


def _hexify(heap):
    """Addresses as hex strings, like the rest of the snapshot."""
    h = hex
    if heap["range"]:
        heap["range"] = [h(x) for x in heap["range"]]
    _hexify_view(heap)
    for v in heap["arenas"]:
        _hexify_view(v)
    return heap
