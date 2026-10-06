#!/bin/bash
# Production runs run_attack.sh with `set -e`. A failing/timed-out attack must still be logged
# (success=false), not abort the harness before log_complete. The SUT call runs in a ( set -e; ... )
# subshell to replicate production errexit while keeping the test harness itself safe.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$(dirname "$HERE")/run_attack.sh"
export RUN_ATTACK_LIB_ONLY=1
source "$RUN"
set +e
export AUTO_CONFIRM=true
PY="$HOME/miniconda3/envs/soc-ml/bin/python"
tmp="$(mktemp -d)"; export ATTACK_LOG="$tmp/log.csv"; export RESULTS_BASE="$tmp/r"
SCRIPTS_DIR="$tmp"                       # redirect run_script_attack to a controlled failing script
printf '#!/bin/bash\nexit 3\n' > "$tmp/fail.sh"
init_log
fail=0

# run_framework_attack: failing command under errexit must still log success=false
( set -e; run_framework_attack recon errx T1046 unit 10.10.40.21 445 smb "n" 30 -- /bin/false ) >/dev/null 2>&1
if "$PY" -c 'import csv,sys;r=next(csv.reader([sys.argv[1]]));assert r[4]=="errx" and r[11]=="false"' "$(tail -n1 "$ATTACK_LOG")" 2>/dev/null; then
  echo "PASS framework errexit-safe (logged success=false)"
else
  echo "FAIL framework errexit abort (no success=false row)"; fail=1
fi

# run_script_attack: failing script under errexit must still log success=false
( set -e; run_script_attack fail.sh errs web T1190 custom 10.10.40.21 80 http "n" ) >/dev/null 2>&1
if "$PY" -c 'import csv,sys;r=next(csv.reader([sys.argv[1]]));assert r[4]=="errs" and r[11]=="false"' "$(tail -n1 "$ATTACK_LOG")" 2>/dev/null; then
  echo "PASS script-runner errexit-safe (logged success=false)"
else
  echo "FAIL script-runner errexit abort (no success=false row)"; fail=1
fi

rm -rf "$tmp"; exit $fail
