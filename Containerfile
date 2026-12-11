# MemPeek capture-engine image: run the debugged program under GDB inside a
# container, with the glibc of your choosing (reproduces distro-specific
# allocator behaviour, e.g. the glibc 2.43 malloc layout changes).
#
#   podman build -t mempeek-target .
#   ./run.sh --container mempeek-target -- bin/demo_recurse
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
        gdb gcc libc6-dev python3 procps \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src