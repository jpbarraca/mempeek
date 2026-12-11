#!/usr/bin/env bash
# MemPeek launcher: build the demo programs, start the relay server, then run
# the capture engine (GDB) on a target. Open the printed URL in a browser.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

usage() {
  cat <<'EOF'
Usage: ./run.sh [options] [--] [TARGET [ARGS...]]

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
  MEMPEEK_DELAY_MS    auto-step delay in ms          (default 400)
EOF
}

die() { echo "run.sh: $*" >&2; exit 1; }

PORT="${MEMPEEK_PORT:-8080}"
DRIVER_PORT="${MEMPEEK_DRIVER_PORT:-9124}"
CONTAINER=""

# ---- options ---------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --allow-unsafe-gdb) export MEMPEEK_ALLOW_UNSAFE_GDB=1; shift ;;
    --container)
      [ $# -ge 2 ] || { echo "run.sh: $1 needs a value" >&2; usage >&2; exit 2; }
      CONTAINER="$2"; shift 2 ;;
    --port|--driver-port)
      [ $# -ge 2 ] || { echo "run.sh: $1 needs a value" >&2; usage >&2; exit 2; }
      case "$2" in ''|*[!0-9]*) echo "run.sh: $1 needs a number, got '$2'" >&2; exit 2 ;; esac
      if [ "$1" = "--port" ]; then PORT="$2"; else DRIVER_PORT="$2"; fi
      shift 2 ;;
    --) shift; break ;;
    -*) echo "run.sh: unknown option '$1'" >&2; usage >&2; exit 2 ;;
    *) break ;;
  esac
done

# ---- prerequisites ---------------------------------------------------------
if [ -n "$CONTAINER" ]; then
  command -v podman >/dev/null 2>&1 || die "--container needs podman on PATH"
  podman image exists "$CONTAINER" 2>/dev/null \
    || die "container image '$CONTAINER' not found (build one with: podman build -t $CONTAINER -f Containerfile .)"
else
  for tool in gdb gcc python3; do
    command -v "$tool" >/dev/null 2>&1 || die "'$tool' not found on PATH (see README, Requirements)"
  done
  gdb -batch -nx -ex 'python print("py-ok")' 2>/dev/null | grep -qx 'py-ok' \
    || die "this gdb was built without Python support"
fi

# ---- build demos (only what changed) -----------------------------------------
# With --container the demos are compiled *inside* the image, so the binary
# matches the image's glibc (a host-built binary may need a newer glibc than
# the image has).
if [ -n "$CONTAINER" ]; then
  echo "  cc  demos in $CONTAINER"
  podman run --rm -v "$PWD:/src:Z" -w /src "$CONTAINER" bash -c '
    set -e; mkdir -p bin
    for demo in demo_simple demo_recurse demo_structs demo_swap demo_chatty demo_input demo_heap demo_uaf \
                demo_heap_overflow; do
      [ -e "bin/$demo" ] && [ "tests/$demo.c" -ot "bin/$demo" ] || \
        gcc -g -O0 -fno-omit-frame-pointer -fstack-protector-strong "tests/$demo.c" -o "bin/$demo"
    done
    [ -e bin/demo_overflow ] && [ tests/demo_overflow.c -ot bin/demo_overflow ] || \
      gcc -g -O0 -fno-omit-frame-pointer tests/demo_overflow.c -o bin/demo_overflow
    [ -e bin/demo_overflow_canary ] && [ tests/demo_overflow.c -ot bin/demo_overflow_canary ] || \
      gcc -g -O0 -fno-omit-frame-pointer -fstack-protector-all tests/demo_overflow.c -o bin/demo_overflow_canary
    [ -e bin/demo_double_free ] && [ tests/demo_double_free.c -ot bin/demo_double_free ] || \
      gcc -g -O0 -fno-omit-frame-pointer -fstack-protector-strong -DMEMPEEK_ALLOW_DOUBLE_FREE \
        tests/demo_double_free.c -o bin/demo_double_free
    [ -e bin/demo_fastbin_dup ] && [ tests/demo_fastbin_dup.c -ot bin/demo_fastbin_dup ] || \
      gcc -g -O0 -fno-omit-frame-pointer -fstack-protector-strong tests/demo_fastbin_dup.c -o bin/demo_fastbin_dup
    [ -e bin/demo_threads ] && [ tests/demo_threads.c -ot bin/demo_threads ] || \
      gcc -g -O0 -fno-omit-frame-pointer -fstack-protector-strong tests/demo_threads.c -o bin/demo_threads
  ' || die "demo build inside '$CONTAINER' failed"
  mkdir -p bin
else
mkdir -p bin
build() {  # build OUT SRC [gcc flags...]
  local out="$1" src="$2"; shift 2
  if [ ! -e "$out" ] || [ "$src" -nt "$out" ]; then
    echo "  cc  $out"
    gcc -g -O0 -fno-omit-frame-pointer "$@" "$src" -o "$out"
  fi
}
for demo in demo_simple demo_recurse demo_structs demo_swap demo_chatty demo_input demo_heap demo_uaf \
            demo_heap_overflow; do
  build "bin/$demo" "tests/$demo.c" -fstack-protector-strong
done
# same source with and without a stack canary, for the overflow walkthrough
build bin/demo_overflow        tests/demo_overflow.c -fno-stack-protector
build bin/demo_overflow_canary tests/demo_overflow.c -fstack-protector-all
# demo_double_free: glibc's own tcache-key check would otherwise abort it
# before the Heap tab can show the corruption
build bin/demo_double_free tests/demo_double_free.c -fstack-protector-strong -DMEMPEEK_ALLOW_DOUBLE_FREE
build bin/demo_fastbin_dup tests/demo_fastbin_dup.c -fstack-protector-strong
fi   # end of native/container demo-build split

# ---- target ------------------------------------------------------------------
TARGET="${1:-bin/demo_recurse}"
[ $# -gt 0 ] && shift
[ -f "$TARGET" ] || die "target '$TARGET' not found"

# ---- ports -------------------------------------------------------------------
port_busy() {
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.3)
sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
PY
}
for p in "$PORT" "$DRIVER_PORT"; do
  if port_busy "$p"; then die "port $p is already in use (pick another with --port / --driver-port)"; fi
done

# ---- start the server --------------------------------------------------------
# secret for the WebSocket: only pages opened via the printed URL can control GDB
MEMPEEK_TOKEN="${MEMPEEK_TOKEN:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')}"
export MEMPEEK_TOKEN

LOG="$(mktemp -t mempeek-server.XXXXXX)"
SRV="" GDB_PID=""   # (cleanup uses the job table; these are for readability)

# GDB defers SIGTERM while its Python driver runs, so stop it for real: kill
# the debuggee (its child) first, then GDB itself.  Walk bash's own job table,
# which is populated at fork time, so a signal arriving right after launch
# cannot miss a process.
kill_tree() {
  local pid="$1" kids
  kids="$(pgrep -P "$pid" 2>/dev/null || ps -o pid= --ppid "$pid" 2>/dev/null || true)"
  [ -n "$kids" ] && kill -KILL $kids 2>/dev/null || true
  kill -KILL "$pid" 2>/dev/null || true
}
cleanup() {
  trap - EXIT
  local j
  for j in $(jobs -p); do kill_tree "$j"; done
  rm -f "$LOG"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

python3 server/server.py --host 127.0.0.1 --port "$PORT" --driver-port "$DRIVER_PORT" >"$LOG" 2>&1 &
SRV=$!

for _ in $(seq 1 50); do                      # wait up to ~5 s for the listener
  port_busy "$PORT" && break
  kill -0 "$SRV" 2>/dev/null || { cat "$LOG" >&2; die "server exited during startup"; }
  sleep 0.1
done
port_busy "$PORT" || { cat "$LOG" >&2; die "server did not start listening on port $PORT"; }

echo
echo "  MemPeek is running. Open this URL in your browser:"
echo
echo "    http://127.0.0.1:$PORT/?token=$MEMPEEK_TOKEN"
echo
echo "  Then use Continue / Step / Auto there.  Ctrl-C stops everything."
echo

# ---- run the capture engine (in the background so signals act immediately) -----
# In container mode: podman with host networking (the driver dials the server
# on 127.0.0.1), SYS_PTRACE for gdb, and the repo mounted at /src.
if [ -n "$CONTAINER" ]; then
  podman run --rm -i --network=host \
    --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
    -v "$PWD:/src:Z" -w /src \
    -e MEMPEEK_DRIVER_PORT="$DRIVER_PORT" \
    -e MEMPEEK_DELAY_MS="${MEMPEEK_DELAY_MS:-400}" \
    "$CONTAINER" gdb --batch -x gdb/driver.py --args "$TARGET" "$@" &
else
  MEMPEEK_DRIVER_PORT="$DRIVER_PORT" MEMPEEK_DELAY_MS="${MEMPEEK_DELAY_MS:-400}" \
    gdb --batch -x gdb/driver.py --args "$TARGET" "$@" &
fi
GDB_PID=$!
rc=0
wait "$GDB_PID" || rc=$?
exit "$rc"
