#!/usr/bin/env bash
# Candidate checks. Exits non-zero on any failure. Requires: python3, cryptography.
set -u -o pipefail
cd "$(dirname "$0")"
fail=0
step() { echo "== $1"; }

step "1. candidate tests"
python3 test_chronicle_hardened.py > /dev/null || { echo "FAIL step 1"; fail=1; }
step "2. candidate tests under python -O"
python3 -O test_chronicle_hardened.py > /dev/null || { echo "FAIL step 2"; fail=1; }
step "3. before/after probe matches the recorded table (includes must-fail mutants C7/C7b)"
python3 -I probe_before_after.py | diff - probe_before_after.tsv || { echo "FAIL step 3"; fail=1; }
step "4. canonical chronicle untouched and its own suite reports 0 failures"
git diff --quiet origin/main -- ../chronicle || { echo "FAIL step 4: canonical chronicle changed"; fail=1; }
(cd ../chronicle && python3 test_chronicle.py | grep -q "FAILED: 0") || { echo "FAIL step 4"; fail=1; }

if [ "$fail" -ne 0 ]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS (E2-scoped candidate; not canonical, not a proof)"
