#!/usr/bin/env bash
# Nightly top-up of the ML scorer v5 Suricata alert export (SOC plan 2026-10-05-ml-scorer-v5-retrain,
# Task 2 Step 5) and the Zeek conn export. brisket keeps ~45 days of wazuh-alerts and zeek-conn; this
# keeps data/raw/v5 and data/raw/v5_zeek complete past that.
#
# Re-exports the last 7 UTC days, not only yesterday: sear sleeps on lid-close, and an idempotent
# 7-day window fills in any night it missed (each day takes ~1 s). Runs before sear-backup.sh (03:30)
# so the night's files land in that snapshot.
# A clean run writes heartbeat `ml-v5-export` on brisket (job-liveness-monitor.sh, SLA 49h); a failed
# export or an unreachable brisket leaves the heartbeat stale, which is what makes a dead export visible.
#
# Cron (sear, America/New_York): 15 3 * * * $HOME/soc-ml/ops/v5_export_nightly.sh >> $HOME/logs/v5-export.log 2>&1
set -uo pipefail
cd "$HOME/soc-ml" || exit 1
PY="$HOME/miniconda3/envs/soc-ml/bin/python"
# Host settings stay out of git: copy ops/v5_export.env.example to ops/v5_export.env.local and fill it in.
[ -f ops/v5_export.env.local ] && . ops/v5_export.env.local
BRISKET_TS="${BRISKET_TS:?set BRISKET_TS in ops/v5_export.env.local}"
BRISKET_USER="${BRISKET_USER:?set BRISKET_USER in ops/v5_export.env.local}"
START=$(date -u -d "7 days ago" +%F)
END=$(date -u -d yesterday +%F)

echo "$(date -u +%FT%TZ) start $START..$END"
# --min-rows 1: an empty day means a drifted location filter or a dead shipper, never a quiet day
# (the lowest real day since 2026-08-22 had 408 Suricata alerts), so it must not write a heartbeat.
if ! out=$(timeout 1800 "$PY" -m src.data.v5_export --start "$START" --end "$END" --out data/raw/v5 --min-rows 1 2>&1); then
  printf '%s\n' "$out" | grep -v " INFO - " | tail -5
  echo "$(date -u +%FT%TZ) FAILED export (heartbeat not written)"
  exit 1
fi
n=$(printf '%s\n' "$out" | grep -c $'\\.parquet\t[0-9]')   # export prints "<path>\t<rows>" per day
if [ "$n" -ne 7 ]; then
  echo "$(date -u +%FT%TZ) FAILED expected 7 day files, got $n (heartbeat not written)"
  exit 1
fi
# Zeek conn (src.data.v5_zeek_export, added 2026-10-05): insurance for a later Zeek-join model.
# --skip-unchanged re-pages a day only when its index count moved (normally just yesterday, ~1 min).
if ! zout=$(timeout 3600 "$PY" -m src.data.v5_zeek_export --start "$START" --end "$END" --out data/raw/v5_zeek \
    --min-rows 1 --skip-unchanged 2>&1); then
  printf '%s\n' "$zout" | grep -v " INFO - " | tail -5
  echo "$(date -u +%FT%TZ) FAILED zeek export (heartbeat not written)"
  exit 1
fi
zn=$(printf '%s\n' "$zout" | grep -c $'\\.parquet\t[0-9]')
if [ "$zn" -ne 7 ]; then
  echo "$(date -u +%FT%TZ) FAILED expected 7 zeek day files, got $zn (heartbeat not written)"
  exit 1
fi
echo "$(date -u +%FT%TZ) zeek: $(printf '%s\n' "$zout" | grep -c $'\texported$') exported, $(printf '%s\n' "$zout" | grep -c $'\tskipped$') unchanged"
# Bounded ssh, same options as sear-backup.sh: a silently dead session must not hang cron.
if ! timeout 60 ssh -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes \
    "$BRISKET_USER@$BRISKET_TS" 'mkdir -p ~/.heartbeats && date +%s > ~/.heartbeats/ml-v5-export'; then
  echo "$(date -u +%FT%TZ) export OK but heartbeat push to brisket failed"
  exit 2
fi
echo "$(date -u +%FT%TZ) OK $n day file(s), heartbeat written"
