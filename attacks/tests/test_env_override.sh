#!/bin/bash
# Asserts ATTACK_LOG is overridable by the environment.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$(dirname "$HERE")/run_attack.sh"
tmp="$(mktemp -d)"
export ATTACK_LOG="$tmp/log.csv"
# init_log runs at startup; --list exits after init_log but before any attack.
bash "$RUN" --list >/dev/null 2>&1
if [[ -f "$ATTACK_LOG" ]]; then
  echo "PASS: env ATTACK_LOG honored"; rm -rf "$tmp"; exit 0
else
  echo "FAIL: ATTACK_LOG not created at override path"; rm -rf "$tmp"; exit 1
fi
