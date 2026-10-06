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
        path, _, qs = path.partition("?")
        params = dict(p.split("=", 1) for p in qs.split("&")) if qs else None
        return transport.perform_request("POST", path, params=params, body=body)
    return call


def _check(resp, day):
    if resp.get("timed_out"):
        raise RuntimeError(f"{day}: search timed out")
    if (resp.get("_shards") or {}).get("failed", 0):
        raise RuntimeError(f"{day}: shard failure {resp['_shards']}")


def file_rows(path: str) -> int:
    import pyarrow.parquet as pq
    return pq.ParquetFile(path).metadata.num_rows


def export_index_day(call, index, query, sort, to_row, columns, path, raw_path, label, scroll=False) -> str:
    """Page one daily index into `path` (parquet of to_row rows) and `raw_path` (gzip JSONL of every
    hit, streamed per page), enforcing the integrity rules in the module docstring.
    search_after on `sort` by default; scroll=True pages with the scroll API in _doc order instead
    (needed when no doc_values sort key is unique, e.g. Zeek conn docs sharing ts + uid)."""
    count = call(index + "/_count", {"query": query})
    _check(count, label)
    expected = int(count["count"])
    rows, after, sid = [], None, None
    body = {"size": 5000, "sort": ["_doc"] if scroll else sort, "query": query}
    os.makedirs(os.path.dirname(raw_path), exist_ok=True)
    tmps = (raw_path + ".tmp", path + ".tmp")
    try:
        with gzip.open(tmps[0], "wt") as fh:
            while True:
                if scroll and sid:
                    resp = call("/_search/scroll", {"scroll": "2m", "scroll_id": sid})
                elif scroll:
                    resp = call(index + "/_search?scroll=2m", body)
                else:
                    if after:
                        body["search_after"] = after
                    resp = call(index + "/_search", body)
                _check(resp, label)
                sid = resp.get("_scroll_id", sid)
                hits = resp["hits"]["hits"]
                if not hits:
                    break
                for h in hits:
                    rows.append(to_row(h["_source"]))
                    fh.write(json.dumps({"_id": h["_id"], "_source": h["_source"]}) + "\n")
                if not scroll:
                    after = hits[-1]["sort"]
        if len(rows) < expected:
            raise RuntimeError(f"{label}: fetched {len(rows)} rows but _count reported {expected}")
        if os.path.exists(path):
            have = file_rows(path)
            if len(rows) < have:
                raise RuntimeError(f"{label}: refusing to shrink {path} from {have} to {len(rows)} rows")
        pd.DataFrame(rows, columns=columns).to_parquet(tmps[1], index=False)
        os.replace(tmps[0], raw_path)
        os.replace(tmps[1], path)
    finally:
        for t in tmps:
            if os.path.exists(t):
                os.remove(t)
    return path


def export_day(call, day: str, out_dir: str) -> str:
    return export_index_day(call, "/" + IDX.format(d=day.replace("-", ".")), QUERY,
                            [{"timestamp": "asc"}, {"id": "asc"}], flatten, COLUMNS,
                            os.path.join(out_dir, f"alerts_{day}.parquet"),
                            os.path.join(out_dir, "raw", f"alerts_{day}.jsonl.gz"), day)


def run(start: str, end: str, out_dir: str, min_rows: int = 0, call=None) -> list:
    """Export every day in [start, end], then fail (SystemExit) if any day has fewer than min_rows.
    All days are written before the check, so one empty day does not cost the others."""
    os.makedirs(out_dir, exist_ok=True)
    call = call or _client()
    out = []
    for d in pd.date_range(start, end, freq="D"):
        p = export_day(call, d.strftime("%Y-%m-%d"), out_dir)
        out.append((p, file_rows(p)))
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
