"""Export Suricata alerts (Wazuh, location eve.json) from brisket's indexer to daily parquet.

Usage: python -m src.data.v5_export --start 2026-08-22 --end 2026-10-05 --out data/raw/v5 [--min-rows 1]
Credentials: config/opensearch.yaml `connection` block + .env (OPENSEARCH_*), resolved by the
project's SOCOpenSearchClient; never printed.
Each day also keeps the raw `_source` documents in <out>/raw/alerts_<day>.jsonl.gz, because
brisket retention is ~45 days and anything flatten drops is otherwise gone for good.

Integrity rules (an export that silently loses rows is worse than one that fails):
- a search that timed out or lost shards raises; so does fetching fewer rows than `_count` reported;
- a day is never rewritten with fewer rows than its existing file (retention may already have
  removed the index's older copy, so a shrink would be permanent);
- files are written to .tmp and moved into place, so an interrupted run leaves the old copy intact.
The sort tiebreak is Wazuh's keyword `id` (doc_values), not `_id` (heap fielddata on the indexer).
"""
import argparse
import gzip
import json
import os

import pandas as pd

from src.serving.flatten import NUMERIC, TEXT, flatten

IDX = "wazuh-alerts-4.x-{d}"
COLUMNS = ["@timestamp", *NUMERIC, *TEXT]
QUERY = {"bool": {"filter": [{"term": {"location": "/var/log/suricata/eve.json"}}]}}


def _client():
    from src.utils.opensearch import SOCOpenSearchClient

    transport = SOCOpenSearchClient().client.transport

    def call(path, body):
        return transport.perform_request("POST", path, body=body)
    return call


def _check(resp, day):
    if resp.get("timed_out"):
        raise RuntimeError(f"{day}: search timed out")
    if (resp.get("_shards") or {}).get("failed", 0):
        raise RuntimeError(f"{day}: shard failure {resp['_shards']}")


def export_day(call, day: str, out_dir: str) -> str:
    index = "/" + IDX.format(d=day.replace("-", "."))
    count = call(index + "/_count", {"query": QUERY})
    _check(count, day)
    expected = int(count["count"])
    rows, raw, after = [], [], None
    body = {"size": 5000, "sort": [{"timestamp": "asc"}, {"id": "asc"}], "query": QUERY}
    while True:
        if after:
            body["search_after"] = after
        resp = call(index + "/_search", body)
        _check(resp, day)
        hits = resp["hits"]["hits"]
        if not hits:
            break
        rows.extend(flatten(h["_source"]) for h in hits)
        raw.extend({"_id": h["_id"], "_source": h["_source"]} for h in hits)
        after = hits[-1]["sort"]
    if len(rows) < expected:
        raise RuntimeError(f"{day}: fetched {len(rows)} rows but _count reported {expected}")
    path = os.path.join(out_dir, f"alerts_{day}.parquet")
    if os.path.exists(path):
        have = len(pd.read_parquet(path, columns=["@timestamp"]))
        if len(rows) < have:
            raise RuntimeError(f"{day}: refusing to shrink {path} from {have} to {len(rows)} rows")
    raw_path = os.path.join(out_dir, "raw", f"alerts_{day}.jsonl.gz")
    os.makedirs(os.path.dirname(raw_path), exist_ok=True)
    with gzip.open(raw_path + ".tmp", "wt") as fh:
        for r in raw:
            fh.write(json.dumps(r) + "\n")
    pd.DataFrame(rows, columns=COLUMNS).to_parquet(path + ".tmp", index=False)
    os.replace(raw_path + ".tmp", raw_path)
    os.replace(path + ".tmp", path)
    return path


def run(start: str, end: str, out_dir: str, min_rows: int = 0, call=None) -> list:
    """Export every day in [start, end], then fail (SystemExit) if any day has fewer than min_rows.
    All days are written before the check, so one empty day does not cost the others."""
    os.makedirs(out_dir, exist_ok=True)
    call = call or _client()
    out = []
    for d in pd.date_range(start, end, freq="D"):
        p = export_day(call, d.strftime("%Y-%m-%d"), out_dir)
        out.append((p, len(pd.read_parquet(p, columns=["@timestamp"]))))
    low = [f"{os.path.basename(p)[7:17]}={n}" for p, n in out if n < min_rows]
    if low:
        raise SystemExit(f"days below --min-rows {min_rows}: {', '.join(low)}")
    return out


def export_range(start: str, end: str, out_dir: str) -> list:
    return [p for p, _ in run(start, end, out_dir)]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--out", default="data/raw/v5")
    ap.add_argument("--min-rows", type=int, default=0)
    a = ap.parse_args()
    for p, n in run(a.start, a.end, a.out, a.min_rows):
        print(f"{p}\t{n}")
