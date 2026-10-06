"""Export Zeek conn records (brisket `zeek-conn-YYYY.MM.DD`) to daily parquet + raw gzip JSONL.

Insurance for a later Zeek-join model (v6, plan owner decision R2): brisket keeps ~45 days, and the
labelled 2026-09 campaigns roll off from ~2026-11-05. Same integrity rules as src/data/v5_export.py
(count check, shard/timeout check, never shrink, atomic replace). Pages with the scroll API in _doc
order: some conn docs share ts + uid (2026-09-23: search_after on them skipped 5 docs and the count
check refused the day), and sorting on `_id` would load fielddata onto the indexer heap.

Usage: python -m src.data.v5_zeek_export --start 2026-08-22 --end 2026-10-05 --out data/raw/v5_zeek \
           [--min-rows 1] [--skip-unchanged]
--skip-unchanged re-exports a day only when the index `_count` differs from the existing file's rows,
so the nightly 7-day window costs one count query per settled day.
"""
import argparse
import os

import pandas as pd

from src.data.v5_export import _check, _client, export_index_day, file_rows

ZIDX = "zeek-conn-{d}"
ZCOLS = ["@timestamp", "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service",
         "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig", "local_resp", "missed_bytes",
         "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "ip_proto"]
ALL = {"match_all": {}}


def zeek_row(src: dict) -> dict:
    return {k: src.get(k) for k in ZCOLS}


def _paths(day, out_dir):
    return (os.path.join(out_dir, f"conn_{day}.parquet"), os.path.join(out_dir, "raw", f"conn_{day}.jsonl.gz"))


def export_zeek_day(call, day: str, out_dir: str) -> str:
    path, raw = _paths(day, out_dir)
    return export_index_day(call, "/" + ZIDX.format(d=day.replace("-", ".")), ALL, None, zeek_row, ZCOLS,
                            path, raw, f"zeek {day}", scroll=True)


def run(start, end, out_dir, min_rows=0, skip_unchanged=False, call=None, log=None) -> list:
    """[(path, rows, 'exported'|'skipped')] for every day; SystemExit if any day has < min_rows.
    `log` (e.g. print) receives one "<path>\\t<rows>\\t<how>" line per finished day."""
    os.makedirs(out_dir, exist_ok=True)
    call = call or _client()
    out = []
    for d in pd.date_range(start, end, freq="D"):
        day = d.strftime("%Y-%m-%d")
        path, _ = _paths(day, out_dir)
        how = "exported"
        if skip_unchanged and os.path.exists(path):
            c = call("/" + ZIDX.format(d=day.replace("-", ".")) + "/_count", {"query": ALL})
            _check(c, f"zeek {day}")
            if int(c["count"]) == file_rows(path):
                how = "skipped"
        if how == "exported":
            export_zeek_day(call, day, out_dir)
        out.append((path, file_rows(path), how))
        if log:
            log(f"{path}\t{out[-1][1]}\t{how}")
    low = [f"{os.path.basename(p)[5:15]}={n}" for p, n, _ in out if n < min_rows]
    if low:
        raise SystemExit(f"zeek days below --min-rows {min_rows}: {', '.join(low)}")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--out", default="data/raw/v5_zeek")
    ap.add_argument("--min-rows", type=int, default=0)
    ap.add_argument("--skip-unchanged", action="store_true")
    a = ap.parse_args()
    run(a.start, a.end, a.out, a.min_rows, a.skip_unchanged, log=lambda s: print(s, flush=True))
