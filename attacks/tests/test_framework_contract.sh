#!/bin/bash
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$(dirname "$HERE")/run_attack.sh"
ROOT="$(dirname "$(dirname "$HERE")")"
PY="$HOME/miniconda3/envs/soc-ml/bin/python"
tmp="$(mktemp -d)"; export ATTACK_LOG="$tmp/log.csv"; export RESULTS_BASE="$tmp/results"
export RUN_ATTACK_LIB_ONLY=1
source "$RUN"
set +e                     # run_attack.sh sets -e; do not inherit errexit into the test harness
export AUTO_CONFIRM=true   # set AFTER source: run_attack.sh resets AUTO_CONFIRM=false while sourcing
init_log                   # sourced run skips MAIN's init_log; write the header to the temp log
fail=0

# 1 + 2: in-scope VLAN40 /bin/true -> one row, 13 fields, correct tool/src/dest/success
run_framework_attack recon test_ok T1046 unit 10.10.40.21 445 smb "Campaign: unit | Phase: p" 30 -- /bin/true
row=$(tail -n1 "$ATTACK_LOG")
nf=$("$PY" -c 'import csv,sys;print(len(next(csv.reader([sys.argv[1]]))))' "$row")
[[ "$nf" == 13 ]] && echo "PASS 13 fields" || { echo "FAIL fields=$nf"; fail=1; }
"$PY" -c 'import csv,sys
r=next(csv.reader([sys.argv[1]]))
assert r[6]=="unit" and r[7]=="10.10.20.20" and r[8]=="10.10.40.21" and r[11]=="true", "bad row:%r"%r' "$row" && echo "PASS row fields" || { echo "FAIL row fields"; fail=1; }

# 3: /bin/false -> success=false, exit code propagated
run_framework_attack recon test_bad T1046 unit 10.10.40.21 445 smb "n" 30 -- /bin/false; rc=$?
[[ "$rc" != 0 ]] && echo "PASS exit propagated" || { echo "FAIL exit not propagated"; fail=1; }
"$PY" -c 'import csv,sys;assert next(csv.reader([sys.argv[1]]))[11]=="false"' "$(tail -n1 "$ATTACK_LOG")" && echo "PASS success=false" || { echo "FAIL success!=false"; fail=1; }

# 4: out-of-scope -> no row appended, SAFETY ABORT on stderr
before=$(wc -l < "$ATTACK_LOG")
run_framework_attack recon oos T1046 unit 8.8.8.8 445 smb "n" 30 -- /bin/true 2>"$tmp/err"
after=$(wc -l < "$ATTACK_LOG")
{ [[ "$before" == "$after" ]] && grep -q "SAFETY ABORT" "$tmp/err"; } && echo "PASS out-of-scope blocked" || { echo "FAIL out-of-scope not blocked"; fail=1; }

# 5: VLAN30 AD under auto-confirm -> row appended
run_framework_attack lateral ad T1021 unit 10.10.30.40 445 smb "n" 30 -- /bin/true
"$PY" -c 'import csv,sys;assert next(csv.reader([sys.argv[1]]))[8]=="10.10.30.40"' "$(tail -n1 "$ATTACK_LOG")" && echo "PASS vlan30 row" || { echo "FAIL vlan30 row"; fail=1; }

# RF4: comma + embedded quote in notes -> 13 fields AND the notes value round-trips (escaping works)
run_framework_attack recon notes T1046 unit 10.10.40.21 445 smb 'a,b "c" | Campaign: x' 30 -- /bin/true
"$PY" -c 'import csv,sys
r=next(csv.reader([sys.argv[1]]))
assert len(r)==13, "fields=%d"%len(r)
assert r[12]=="a,b \"c\" | Campaign: x", "notes=%r"%r[12]' "$(tail -n1 "$ATTACK_LOG")" && echo "PASS comma/quote notes" || { echo "FAIL comma/quote notes"; fail=1; }

# RF5: concurrent appends -> exactly 2 well-formed rows, none corrupt
base=$(wc -l < "$ATTACK_LOG")
run_framework_attack recon c1 T1046 unit 10.10.40.21 445 smb n 30 -- /bin/true &
run_framework_attack recon c2 T1046 unit 10.10.40.22 445 smb n 30 -- /bin/true &
wait
added=$(( $(wc -l < "$ATTACK_LOG") - base ))
bad=$("$PY" -c 'import csv,sys;print(sum(1 for r in csv.reader(open(sys.argv[1])) if len(r)!=13))' "$ATTACK_LOG")
{ [[ "$added" == 2 && "$bad" == 0 ]]; } && echo "PASS concurrent" || { echo "FAIL concurrent added=$added bad=$bad"; fail=1; }

# 6: labelability - the test_ok row + a matching alert -> attack_confirmed
( cd "$ROOT" && "$PY" - "$ATTACK_LOG" <<'PYEOF'
import sys, pandas as pd
from src.data.extract_with_attacks import AttackCorrelator
log = sys.argv[1]
a = pd.read_csv(log); r = a[a["subcategory"] == "test_ok"].iloc[0]
alert = pd.DataFrame([{"@timestamp": r["timestamp_start"], "src_ip": "10.10.20.20", "dest_ip": "10.10.40.21"}])
out = AttackCorrelator(log).label_dataframe(alert)
assert bool(out["attack_confirmed"].iloc[0]), "alert not labelled attack_confirmed"
print("PASS labelable")
PYEOF
) || fail=1

rm -rf "$tmp"
exit $fail
