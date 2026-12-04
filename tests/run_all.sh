#!/usr/bin/env bash
# Run the whole MemPeek test suite. Needs gdb (with Python), gcc and python3.
#   tests/run_all.sh            # everything
#   tests/run_all.sh security   # only suites whose file name contains "security"
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1

filter="${1:-}"
failed=()
ran=0
for t in tests/test_*.py; do
  name="$(basename "$t" .py)"
  [[ -n "$filter" && "$name" != *"$filter"* ]] && continue
  ran=$((ran + 1))
  echo "=== $name ==="
  if ! python3 "$t"; then failed+=("$name"); fi
  echo
done

if [ "$ran" -eq 0 ]; then echo "no test matches '$filter'" >&2; exit 2; fi
if [ "${#failed[@]}" -gt 0 ]; then
  echo "FAILED: ${failed[*]}" >&2
  exit 1
fi
echo "all $ran suites passed"
