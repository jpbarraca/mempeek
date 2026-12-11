# MemPeek

Watch a running program's call stack and heap from your browser.

MemPeek runs an x86-64 ELF binary under GDB, stops at `main`, and shows — live
— every stack frame with its **RIP / RBP / RSP**, arguments and local variables,
a byte-level map of the stack (saved RBP, return address, stack canary), the glibc
**heap** (chunks, tcache, fastbins, unsorted/small/large bins, the top chunk), the
CPU registers, the source or disassembly with the current instruction highlighted,
and the program's own output. Pointers link the two views: a local that points into
a heap chunk carries a **heap** badge that jumps to the chunk, and a chunk lists
the variables and registers that reference it — so a dangling pointer to a freed
chunk is easy to spot. You drive the session from the browser: single-step,
step over, continue, set breakpoints by clicking a line, or let it run
automatically. A GDB console is built in.

It is meant for teaching and debugging: stack frames, calling conventions, buffer
overflows and allocator behaviour (tcache, fastbins, use-after-free) are much
easier to understand when you can see them move.

![MemPeek screenshot](docs/screenshot.png)

![MemPeek heap view](docs/screenshot-heap.png)

## Requirements

- Linux on x86-64 (WSL2 works). MemPeek uses `ptrace` and pseudo-terminals.
- **GDB with Python support** — developed and tested with GDB 16.3 (embedded
  Python 3.13) on Debian; other recent versions should work but are untested.
- **Python 3** for the server (standard library only, no `pip install`).
- **gcc**, to build the demo programs (and your own targets).
- A modern browser.

## Quick start

```bash
git clone <this repository> mempeek && cd mempeek
./run.sh              # or: python3 run.py
```

`run.sh` (a thin shim over `run.py`) builds the demos, starts the server and the
capture engine, and prints a
URL like `http://127.0.0.1:8080/?token=…` — open **that** URL (the token is what
lets the page control GDB, see [Security](#gdb-console--security)).

```bash
./run.sh bin/demo_structs            # another demo
./run.sh --port 8123 ./mytool arg1   # your own program (see below), custom port
./run.sh --help
```

| Option | Meaning |
|---|---|
| `--port N` | HTTP/WebSocket port (default `8080`, or `$MEMPEEK_PORT`) |
| `--driver-port N` | capture-engine port (default `9124`, or `$MEMPEEK_DRIVER_PORT`) |
| `--allow-unsafe-gdb` | let the console run `shell`, `python`, … (off by default) |
| `--container IMAGE` | run the target under GDB inside this podman image (see below) |

Environment: `MEMPEEK_TOKEN` pins the access token, `MEMPEEK_DELAY_MS` sets the
auto-step delay, `MEMPEEK_LINK_TIMEOUT` is how long the engine waits for a lost
server before ending the session (default 60 s).

### Your own program

Debug info and the frame pointer are required, and optimisations should be off:

```bash
gcc -g -O0 -fno-omit-frame-pointer -o mytool mytool.c
./run.sh ./mytool
```

### Running the target in a container

The capture engine (GDB) can run inside a podman container instead of
natively, so you can debug against the glibc of your choosing — handy for
reproducing allocator behaviour that differs between distros (e.g. the
glibc 2.43 malloc layout changes) and for running the deliberately broken
demos in a sandbox:

```bash
podman build -t mempeek-target -f Containerfile .
./run.sh --container mempeek-target -- bin/demo_heap
```

With `--container`, the demo programs are compiled *inside* the image so the
binary matches its glibc, and the driver connects back to the server over
podman's host networking — nothing is port-forwarded. A standalone engine
anywhere on the network can also connect with
`MEMPEEK_DRIVER_HOST=<server-ip>` (plus `MEMPEEK_DRIVER_PORT`), as long as
the server was started with `--host` on a reachable address.

## Using the UI

A code column and a console on the left; on the right a **Stack | Heap** tab switch
that swaps the two remaining columns:

| Area | What it shows |
|---|---|
| **Code** (left) | Source or Assembly (Intel syntax), syntax-highlighted; the current line/instruction is highlighted, return addresses of the other frames are marked. **Click a line or instruction to set/clear a breakpoint** (red dot). |
| **Stack tab: Frames** | One card per stack frame, innermost on top: RIP, RBP, RSP, return address, arguments, locals. Changed values flash. Click a card to inspect its memory. Pointers into the heap carry a **heap** badge. |
| **Stack tab: Memory / Registers** | Byte map of the selected frame (variables, saved RBP, return RIP, canary) above the CPU registers and decoded flags. |
| **Heap tab: Chunks** | Every chunk from the heap base to the top, in address order: size, state (in use, tcache, fastbin, unsorted, small, large, free, top), first bytes, and which variables/registers point at it. Changed chunks flash. |
| **Heap tab: Arena & bins** | Heap range, arena and top chunk, in-use/free totals, and the tcache, fastbin, unsorted, small and large bin chains. Click an address to jump to its chunk. |
| **Console** (bottom left) | The program's stdout/stderr together with GDB command results. Type any GDB command (`bt`, `x/8gx $rsp`, `p n`, `stepi`, …); ↑/↓ for history. Switch the input box to **Program input** to type to the program's stdin (the **EOF** button sends Ctrl-D). |

Column widths and the console/register heights are draggable and remembered.

| Control | Action | Key |
|---|---|---|
| ▶ Continue | run to the next breakpoint or exit | `c` |
| ⤵ Step Into | one instruction, into calls | `s` |
| ⤴ Step Over | one instruction, over calls | `n` |
| Break | breakpoint at a symbol | — |
| Auto / speed / ⏸ Pause | line-level self-stepping | space |
| ↻ Re-run / ■ Quit | restart the program / end the session | — |

Controls are disabled while the program is running; commands sent meanwhile are
queued, never dropped. A reloaded page replays the latest state and output.

`bin/demo_input` is interactive: press Continue, then switch the console to
**Program input** and answer its prompts (finish with the EOF button).

`bin/demo_heap` allocates and frees chunks so that every heap state shows up at
once (in use, tcache, fastbin, unsorted). `bin/demo_uaf` is a use-after-free to
walk through in the **Heap** tab: `./run.sh bin/demo_uaf`, add breakpoints
`after_alloc`, `after_free`, `after_reuse`, `after_use` and Continue between them.
After `after_free` the chunk is in the tcache but `session` still points at it; at
`after_reuse` a new allocation got the same chunk, so `session` and `note` both
reference it; the stale `session->greet` call then runs the other owner's data
(harmlessly: it prints a line).

Three more demos cover other memory-safety bug classes, each stoppable at its
own markers and harmless to run:

| Demo | Bug class | What to look for |
|---|---|---|
| `bin/demo_double_free` | double free into the tcache | at `after_second_free`, the tcache bin's count (2) is higher than the number of distinct chunks its chain reaches (1) — the free list has become a cycle |
| `bin/demo_fastbin_dup` | double free into a fastbin (classic non-adjacent pattern: free A, free B, free A again) | at `after_dup`, the fastbin's chain reaches both freed chunks, each naming the other as its successor |
| `bin/demo_heap_overflow` | buffer overflow into the next chunk | at `after_overflow`, the chunk after the overflowed one has a size that no longer matches what it was at `after_alloc` |

None of these demos go further than making the corruption visible: nothing is
reallocated into a corrupted free-list entry or used to redirect control flow.

`bin/demo_overflow` and `bin/demo_overflow_canary` are the same program built
without and with a stack canary: step past the `strcpy` and watch the memory map
to see the overflow run past its buffer.

## GDB console & security

The console can run **any GDB command**, and GDB can run programs, so access to the
WebSocket is access to your account. MemPeek therefore:

- generates a **random token** per run; only the URL printed at startup can connect
  (`MEMPEEK_TOKEN` / `--token` pin one);
- refuses WebSocket upgrades with a foreign `Origin` or a non-loopback `Host`
  (blocks cross-site hijacking and DNS rebinding);
- listens on `127.0.0.1` only by default;
- refuses console commands that run host programs or write files — `shell`,
  `python`, `pipe`, `source`, `eval`, `define`, `save`, `file`, … and `$_shell`
  (`./run.sh --allow-unsafe-gdb` lifts this).

The command filter guards against accidents; it is **not a sandbox**. `call` and
`print` can still invoke functions in the debugged program (for example libc
`system`). Treat anyone who has the token as able to run code as you, and do not
expose the server beyond loopback.

## How it works

```
GDB + driver.py ⇄ JSON lines / TCP ⇄ server.py ⇄ WebSocket ⇄ browser
 (capture engine)                     (relay, static files)
```

- `gdb/driver.py` runs inside GDB's embedded Python: it launches the target on a
  pseudo-terminal (for its output), stops at `main`, walks the frames
  (`gdb.Frame`), reads arguments and locals from DWARF scope blocks, captures
  registers, memory and disassembly, executes commands and streams snapshots.
- `server/server.py` serves `static/`, broadcasts driver messages to every
  browser, relays browser commands back, and caches the last snapshot, state and
  recent output so a reconnecting page recovers instantly. `vendor/minws.py` is a
  small dependency-free RFC 6455 implementation.
- `static/` is a vanilla-JS single page; there is no build step.

### Protocol (JSON over WebSocket)

```json
{"type":"snapshot","seq":42,"stop_reason":"step","pc":"0x…",
 "frames":[{"level":0,"func":"factorial","rip":"0x…","rbp":"0x…","rsp":"0x…",
            "ret_addr":"0x…","saved_rbp":"0x…","canary":{"addr":"0x…","bytes":"…"},
            "file":"demo_recurse.c","line":4,
            "args":[{"name":"n","value":"3","type":"int","loc":"rbp-0x24","bytes":"03000000"}],
            "locals":[…]}],
 "regs":{"rax":"0x…","rip":"0x…","flags":["IF"]},
 "asm":{"func":"factorial","start":"0x…","insns":[{"addr":"0x…","text":"push rbp"}]}}
{"type":"state","state":"stopped","busy":false,"mode":"manual","bps":[{"loc":"main","addr":"0x…"}]}
{"type":"output","off":0,"text":"factorial(5) = 120\n"}      // program stdout/stderr
{"type":"ack","id":"c17","ok":true}
{"type":"command","id":"c17","cmd":"step","args":{}}          // browser → driver
```

With `heapview{on:true}` every snapshot also carries a `heap` object (chunks, tcache,
bins, arena, top). It is decoded from raw memory, so it works without libc debug
symbols; the page enables it on connect.

Commands: `step`, `next`, `continue`, `run`, `break{symbol}` / `break{file,line}` /
`break{addr}` (the last two toggle), `auto{on,delay_ms}`, `speed{delay_ms}`,
`pause`, `heapview{on}`, `gdb{line}`, `stdin{text}` / `stdin{eof}`, `quit`. States:
`launched → at-main → stepping (busy) → stopped → … → exited`.

## Development

```bash
tests/run_all.sh              # whole suite (needs gdb, gcc, python3)
tests/run_all.sh security     # only suites whose name contains "security"
```

## Limitations

- Linux x86-64 (System V ABI), single-threaded programs, built `-g -O0
  -fno-omit-frame-pointer`; optimised builds have no recoverable variable locations.
- Heap view: glibc >= 2.32 (safe-linking), including both malloc layouts
  (<= 2.42 and >= 2.43) and thread arenas off `main_arena.next`; mmapped
  chunks are not tracked. It is decoded heuristically from raw memory (libc
  has no symbols here); when the arena cannot be found you still get the
  chunk map. Tested on glibc 2.39, 2.41 and 2.43.
- Read-only view: MemPeek does not write the program's memory or registers (the
  GDB console can, if you ask it to).
- Auto mode steps by source line, so it does not crawl through code without debug
  info such as `printf`.
- The source panel serves files only from the working directory or the repository.
- Tested on one platform (Debian, GDB 16.3, Python 3.13).
