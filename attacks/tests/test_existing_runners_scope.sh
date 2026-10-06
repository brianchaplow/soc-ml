#!/bin/bash
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$(dirname "$HERE")/run_attack.sh"
export RUN_ATTACK_LIB_ONLY=1
source "$RUN"
set +e
export AUTO_CONFIRM=true
PY="$HOME/miniconda3/envs/soc-ml/bin/python"
tmp="$(mktemp -d)"; export ATTACK_LOG="$tmp/log.csv"; export RESULTS_BASE="$tmp/r"
init_log
fail=0
rows(){ wc -l < "$ATTACK_LOG"; }

# run_script_attack out-of-scope -> no row, validate_scope SAFETY ABORT
b=$(rows); ( run_script_attack nonexistent.sh x web T1190 custom 8.8.8.8 80 http "n" ) 2>"$tmp/e1"; a=$(rows)
{ [[ "$b" == "$a" ]] && grep -q "outside authorized scope" "$tmp/e1"; } && echo "PASS script out-of-scope blocked" || { echo "FAIL script not blocked"; fail=1; }

# run_msf_attack out-of-scope -> no row, validate_scope SAFETY ABORT
b=$(rows); ( run_msf_attack dummy.rc 8.8.8.8 445 exploit test T1210 "n" ) 2>"$tmp/e2"; a=$(rows)
{ [[ "$b" == "$a" ]] && grep -q "outside authorized scope" "$tmp/e2"; } && echo "PASS msf out-of-scope blocked" || { echo "FAIL msf not blocked"; fail=1; }

# run_ad_attack out-of-scope -> no row, validate_scope message (not the old "NOT in VLAN 30"), and no exit of harness
b=$(rows); ( run_ad_attack kerberoast credential T1558 impacket 8.8.8.8 88 kerberos "n" ) 2>"$tmp/e3"; a=$(rows)
{ [[ "$b" == "$a" ]] && grep -q "outside authorized scope" "$tmp/e3"; } && echo "PASS ad out-of-scope blocked" || { echo "FAIL ad not blocked"; fail=1; }

# honest success: in-scope + missing script -> row success=false (not hardcoded true)
( run_script_attack nonexistent.sh x web T1190 custom 10.10.40.21 80 http "n" ) >/dev/null 2>&1
"$PY" -c 'import csv,sys;assert next(csv.reader([sys.argv[1]]))[11]=="false"' "$(tail -n1 "$ATTACK_LOG")" && echo "PASS honest success=false on missing script" || { echo "FAIL success not false"; fail=1; }

rm -rf "$tmp"; exit $fail
