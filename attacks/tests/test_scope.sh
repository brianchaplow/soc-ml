#!/bin/bash
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$(dirname "$HERE")/run_attack.sh"
export RUN_ATTACK_LIB_ONLY=1
source "$RUN"
fail=0
check(){ local t="$1" want="$2"; if validate_scope "$t" >/dev/null 2>&1; then got=in; else got=out; fi; if [[ "$got" == "$want" ]]; then echo "PASS $t -> $want"; else echo "FAIL $t -> got $got want $want"; fail=1; fi; }
AUTO_CONFIRM=true
check 10.10.40.21 in
check 10.10.40.0/24 in
check 10.10.30.40 in
check 10.10.30.41 in
check 10.10.30.99 out
check 8.8.8.8 out
check 10.10.40.999 out
check "10.10.30.40x" out
check 10.10.20.20 out
exit $fail
