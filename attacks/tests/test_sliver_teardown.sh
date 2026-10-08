#!/usr/bin/env bash
# Review Focus: a SIGTERM from the outer `timeout` during any phase must still
# close the owned HTTP stager port (an EXIT-only trap would not fire on an
# untrapped TERM). Stubs replace the python/msf calls but keep the REAL stager
# and the REAL trap.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; SC="$(dirname "$HERE")/scripts/sliver_c2.sh"

check_port_closed() {  # $1 = results dir holding stager.pid
  local port
  port="$(grep -s '^stager_port=' "$1/stager.pid" | cut -d= -f2)"
  if [ -n "$port" ] && ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "PASS stager port $port closed"
  else
    echo "FAIL stager still listening on '$port'"; exit 1
  fi
}

# A. TERM arrives during confirm (stager already up, confirm polling)
tmpA="$(mktemp -d)"
SLIVER_RESULTS="$tmpA" SLIVER_PY_STUB=1 SLIVER_MSF_STUB=1 SLIVER_CONFIRM=false SLIVER_CONFIRM_DELAY=10 \
  timeout -s TERM 2 bash "$SC" http distcc_exec 10.10.40.20 3632 linux rA >/dev/null 2>&1 || true
sleep 1
check_port_closed "$tmpA"

# B. TERM arrives during msf delivery (stager already up, msf running)
tmpB="$(mktemp -d)"
SLIVER_RESULTS="$tmpB" SLIVER_PY_STUB=1 SLIVER_MSF_STUB=1 SLIVER_MSF_DELAY=10 \
  timeout -s TERM 2 bash "$SC" http distcc_exec 10.10.40.20 3632 linux rB >/dev/null 2>&1 || true
sleep 1
check_port_closed "$tmpB"

# C. structural: the trap must cover TERM (not EXIT only)
grep -qE 'trap +cleanup +EXIT +INT +TERM' "$SC" && echo "PASS trap covers EXIT INT TERM" || { echo "FAIL trap not EXIT INT TERM"; exit 1; }

echo "ALL PASS"
