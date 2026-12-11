#!/usr/bin/env bash
# Thin shim: the launcher lives in run.py (see ./run.py --help).
cd "$(dirname "${BASH_SOURCE[0]}")" && exec python3 run.py "$@"