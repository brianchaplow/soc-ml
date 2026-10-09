#!/usr/bin/env bash
# Review Focus: a secret (fake token, PEM block) present in the driver's data
# must be ABSENT from output.log, meta.json, the results dir, and the csv row.
# The guard is redact() (allowlist). This test first proves it can DETECT a leak
# (an unredacted emission IS found), then proves the real redacted path is clean.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"; cd "$REPO"   # repo root (parent of attacks/)
RUN="$REPO/attacks/run_attack.sh"
PY="$HOME/.sliver-venv/bin/python"

export REPO
export CANARY_TOKEN="CANARYTOKEN${RANDOM}${RANDOM}"
export CANARY_PEM="-----BEGIN RSA PRIVATE KEY-----"

# Driver that emits what prep would, through the REAL redact() (secret in
# non-allowlisted keys must be stripped).
clean_drv="$(mktemp)"
cat > "$clean_drv" <<'PYEOF'
import json, os, sys
sys.path.insert(0, os.environ["REPO"])
from attacks.sliver.sliver_c2 import redact
d = {"implant_name": "slv_canary", "stager_url": "http://10.10.20.20:0/slv_canary",
     "cert": os.environ["CANARY_PEM"], "token": os.environ["CANARY_TOKEN"]}
sys.stdout.write(json.dumps(redact(d)) + "\n")
sys.stderr.write("prep failed: RuntimeError\n")  # prep except path: type name only
sys.exit(1)
PYEOF

# Driver that leaks the secret raw (no redact) -- used only to prove detection.
leak_drv="$(mktemp)"
cat > "$leak_drv" <<'PYEOF'
import os, sys
sys.stdout.write(os.environ["CANARY_TOKEN"] + "\n")
sys.stdout.write(os.environ["CANARY_PEM"] + "\n")
sys.exit(1)
PYEOF

export RUN_ATTACK_LIB_ONLY=1
source "$RUN"; set +e; export AUTO_CONFIRM=true

run_chain() {  # $1 = results base, $2 = driver.py
    export RESULTS_BASE="$1/r" ATTACK_LOG="$1/log.csv"
    init_log >/dev/null 2>&1
    run_framework_attack c2 http T1071.001 sliver 10.10.40.20 3632 distcc \
        "transport=http exploit=distcc_exec run_id=canary" 30 -- "$PY" "$2" < /dev/null >/dev/null 2>&1
}

secret_present() {  # $1 = dir to grep (results base + csv)
    grep -rqF "$CANARY_TOKEN" "$1" 2>/dev/null || grep -rqF "$CANARY_PEM" "$1" 2>/dev/null
}

# 1. detection sanity: the unredacted driver MUST leave the secret somewhere.
tmpL="$(mktemp -d)"; run_chain "$tmpL" "$leak_drv"
if secret_present "$tmpL"; then echo "PASS canary detects a raw leak"; else echo "FAIL canary blind (detection broken)"; exit 1; fi

# 2. the real redacted path MUST leave no secret in any durable artifact.
tmpC="$(mktemp -d)"; run_chain "$tmpC" "$clean_drv"
if secret_present "$tmpC"; then
    echo "FAIL secret leaked into a durable artifact"
    grep -rlF "$CANARY_TOKEN" "$tmpC" 2>/dev/null; grep -rlF "$CANARY_PEM" "$tmpC" 2>/dev/null
    exit 1
fi
# explicit per-artifact checks (output.log + meta.json must exist and be clean)
rdir="$(find "$tmpC/r" -maxdepth 1 -mindepth 1 -type d | head -1)"
[ -f "$rdir/output.log" ] || { echo "FAIL no output.log produced"; exit 1; }
[ -f "$rdir/meta.json" ] || { echo "FAIL no meta.json produced"; exit 1; }
# guard against a false pass: the clean driver must have actually run redact and
# emitted the allowlisted implant_name (not crashed before reaching redact).
grep -qF "slv_canary" "$rdir/output.log" || { echo "FAIL clean driver did not emit redacted output (import/exec error?)"; exit 1; }
echo "PASS no secret in output.log/meta.json/results/csv"
echo "ALL PASS"
