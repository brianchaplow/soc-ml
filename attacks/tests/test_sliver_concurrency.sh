#!/usr/bin/env bash
# Review Focus (TOCTOU): two chains in one campaign must not collide on the
# stager port. The stager binds port 0 (OS-assigned), so two concurrent runs get
# distinct ports. The C2 listener-ensure in prep is flock-serialized (keyed
# transport+port) so concurrent preps create exactly one listener; that half
# needs a live sliver-server and is validated at the Task 12 smoke. Here we prove
# the host-free half (distinct stager ports) and that the flock is present.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"   # repo root (parent of attacks/)
SC="$REPO/attacks/scripts/sliver_c2.sh"

t1="$(mktemp -d)"; t2="$(mktemp -d)"
# Hold both stagers alive at once (confirm delay) so the OS cannot recycle one
# port for the other; stager.pid is written before the confirm wait.
SLIVER_RESULTS="$t1" SLIVER_PY_STUB=1 SLIVER_MSF_STUB=1 SLIVER_CONFIRM=true SLIVER_CONFIRM_DELAY=3 \
    bash "$SC" http distcc_exec 10.10.40.20 3632 linux c1 < /dev/null >/dev/null 2>&1 &
p1=$!
SLIVER_RESULTS="$t2" SLIVER_PY_STUB=1 SLIVER_MSF_STUB=1 SLIVER_CONFIRM=true SLIVER_CONFIRM_DELAY=3 \
    bash "$SC" http distcc_exec 10.10.40.20 3632 linux c2 < /dev/null >/dev/null 2>&1 &
p2=$!

for _ in $(seq 1 50); do
    [ -s "$t1/stager.pid" ] && [ -s "$t2/stager.pid" ] && break
    sleep 0.1
done
port1="$(grep -s '^stager_port=' "$t1/stager.pid" | cut -d= -f2)"
port2="$(grep -s '^stager_port=' "$t2/stager.pid" | cut -d= -f2)"
wait "$p1" "$p2" 2>/dev/null || true

[[ "$port1" =~ ^[0-9]+$ ]] && [[ "$port2" =~ ^[0-9]+$ ]] || { echo "FAIL ports not numeric ($port1 / $port2)"; exit 1; }
[ "$port1" != "$port2" ] && echo "PASS distinct stager ports ($port1 != $port2)" || { echo "FAIL stager port collision ($port1)"; exit 1; }

# the listener-ensure must be flock-serialized in prep (live-validated at Task 12)
grep -qE "fcntl\.flock" "$REPO/attacks/sliver/sliver_c2.py" && echo "PASS prep listener-ensure is flock-serialized" || { echo "FAIL no flock in prep"; exit 1; }
echo "ALL PASS"
