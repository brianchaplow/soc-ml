#!/usr/bin/env bash
# Task 9: the sliver_http_distcc case entry must append exactly one 13-column
# row with tool=sliver, the target service in the service column, a
# transport-specific technique id, and comma-free k=v notes carrying run_id.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; RUN="$(dirname "$HERE")/run_attack.sh"
PY="$HOME/miniconda3/envs/soc-ml/bin/python"

# --- Part A: run the REAL dispatch (keyword -> case -> run_framework_attack)
#     with a stub sliver_c2.sh so no live infra is needed. ---
t2="$(mktemp -d)"; stub="$(mktemp -d)"
printf '#!/bin/bash\nexit 0\n' > "$stub/sliver_c2.sh"; chmod +x "$stub/sliver_c2.sh"
ATTACK_LOG="$t2/log.csv" RESULTS_BASE="$t2/r" SCRIPTS_DIR="$stub" AUTO_CONFIRM=true \
    bash "$RUN" --yes sliver_http_distcc < /dev/null > /dev/null 2>&1 || true
crow="$(tail -n1 "$t2/log.csv" 2>/dev/null || true)"
if ! CROW="$crow" "$PY" - <<'PY'
import csv, os
line = os.environ.get("CROW", "")
r = next(csv.reader([line])) if line else []
assert len(r) == 13, ("case row not 13 cols", r)
assert r[6] == "sliver", ("tool", r)
assert r[8] == "10.10.40.20", ("target_ip", r)
assert r[10] == "distcc", ("service", r)
assert r[5] == "T1071.001", ("technique", r)
assert r[4] == "http", ("subcategory", r)
assert "transport=http" in r[12] and "exploit=distcc_exec" in r[12] and "run_id=" in r[12], ("notes", r)
assert "," not in r[12].replace('"', ''), ("notes has comma", r)
print("PASS case sliver_http_distcc row")
PY
then echo "FAIL Part A (case row)"; exit 1; fi

# --- Part B: column-mapping contract via a direct run_framework_attack call. ---
tmp="$(mktemp -d)"; export ATTACK_LOG="$tmp/log.csv" RESULTS_BASE="$tmp/r" RUN_ATTACK_LIB_ONLY=1
source "$RUN"; set +e; export AUTO_CONFIRM=true; init_log
SCRIPTS_DIR="$tmp"; printf '#!/bin/bash\nexit 0\n' > "$tmp/sliver_c2.sh"; chmod +x "$tmp/sliver_c2.sh"
RUN_ID="rtest"; NOTES="transport=http exploit=distcc_exec run_id=$RUN_ID"
run_framework_attack c2 http T1071.001 sliver 10.10.40.20 3632 distcc "$NOTES" 30 -- "$tmp/sliver_c2.sh" http distcc_exec 10.10.40.20 3632 linux "$RUN_ID" < /dev/null
row="$(tail -n1 "$ATTACK_LOG")"
if ! ROW="$row" "$PY" - <<'PY'
import csv, os
r = next(csv.reader([os.environ["ROW"]]))
assert len(r) == 13, r
assert r[6] == "sliver" and r[8] == "10.10.40.20" and r[10] == "distcc" and r[5] == "T1071.001", r
assert "run_id=rtest" in r[12] and "," not in r[12].replace('"', ''), r
print("PASS row contract")
PY
then echo "FAIL Part B (row contract)"; exit 1; fi
echo "ALL PASS"
