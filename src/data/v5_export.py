"""Export Suricata alerts (Wazuh, location eve.json) from brisket's indexer to daily parquet.

Usage: python -m src.data.v5_export --start 2026-08-22 --end 2026-10-05 --out data/raw/v5
Credentials: config/opensearch.yaml `connection` block + .env (OPENSEARCH_*), resolved by the
project's SOCOpenSearchClient; never printed.
Each day also keeps the raw `_source` documents in <out>/raw/alerts_<day>.jsonl.gz, because
brisket retention is ~45 days and anything flatten drops is otherwise gone for good.
"""
import argparse
import gzip
import json
import os

import pandas as pd

from src.serving.flatten import NUMERIC, TEXT, flatten

IDX = "wazuh-alerts-4.x-{d}"
COLUMNS = ["@timestamp", *NUMERIC, *TEXT]


def _client():
    from src.utils.opensearch import SOCOpenSearchClient

    transport = SOCOpenSearchClient().client.transport

    def call(path, body):
        return transport.perform_request("POST", path, body=body)
    return call


def export_day(call, day: str, out_dir: str) -> str:
    rows, raw, after = [], [], None
    body = {"size": 5000, "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
            "query": {"bool": {"filter": [{"term": {"location": "/var/log/suricata/eve.json"}}]}}}
    while True:
        if after:
            body["search_after"] = after
        hits = call("/" + IDX.format(d=day.replace("-", ".")) + "/_search", body)["hits"]["hits"]
        if not hits:
            break
        rows.extend(flatten(h["_source"]) for h in hits)
        raw.extend({"_id": h["_id"], "_source": h["_source"]} for h in hits)
        after = hits[-1]["sort"]
    os.makedirs(os.path.join(out_dir, "raw"), exist_ok=True)
    with gzip.open(os.path.join(out_dir, "raw", f"alerts_{day}.jsonl.gz"), "wt") as fh:
        for r in raw:
            fh.write(json.dumps(r) + "\n")
    path = os.path.join(out_dir, f"alerts_{day}.parquet")
    pd.DataFrame(rows, columns=COLUMNS).to_parquet(path, index=False)
    return path


def export_range(start: str, end: str, out_dir: str) -> list:
    os.makedirs(out_dir, exist_ok=True)
    call = _client()
    return [export_day(call, d.strftime("%Y-%m-%d"), out_dir)
            for d in pd.date_range(start, end, freq="D")]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--out", default="data/raw/v5")
    a = ap.parse_args()
    for p in export_range(a.start, a.end, a.out):
        print(p)
