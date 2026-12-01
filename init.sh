#!/bin/bash
# Ogedakru harness initialization and verification.
#
# This is the standard startup path: an agent runs it FIRST, before touching
# any code, and it must leave the tree in a state where the next agent can run
# it again immediately. It fails fast (set -e) so a broken baseline is never
# mistaken for a passing one.
#
# The interpreter is pinned deliberately. Ogedakru requires Python >= 3.11
# (tomllib), and the system python3 on a typical macOS host is 3.9 and cannot
# import the package. The venv carries pytest and nothing else -- the core is
# stdlib-only.

set -e

cd "$(dirname "$0")"

PY=".venv/bin/python"

echo "=== Ogedakru Harness Initialization ==="

echo "--- interpreter ---"
if [ ! -x "$PY" ]; then
  echo "FAIL: $PY is missing."
  echo "Create it with: python3.11 -m venv .venv && $PY -m pip install pytest"
  exit 1
fi
"$PY" --version

# A Python older than 3.11 imports ogedakru's config module and fails on
# tomllib. Check the floor explicitly so the error names the cause.
"$PY" - <<'PYEOF'
import sys
if sys.version_info < (3, 11):
    sys.exit(f"FAIL: ogedakru requires Python >= 3.11, this is {sys.version.split()[0]}")
print(f"interpreter OK: {sys.version.split()[0]}")
PYEOF

echo
echo "=== Verification: test suite ==="
"$PY" -m pytest

echo
echo "=== Verification: static syntax check (compile) ==="
"$PY" -m compileall -q ogedakru tests

echo
echo "=== Verification: the harness entrypoint parses ==="
bash -n init.sh

echo
echo "=== Verification Complete ==="
echo ""
echo "Next steps:"
echo "1. Read feature_list.json to see the current feature state"
echo "2. Pick ONE unfinished feature and work it to completion"
echo "3. Implement only that feature"
echo "4. Re-run ./init.sh before claiming done"
echo "5. Update progress.md and feature_list.json with the evidence"
