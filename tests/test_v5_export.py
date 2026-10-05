# tests/test_v5_export.py
import gzip
import json
import os

import pandas as pd
import pytest

from src.data.v5_export import export_day, run
from src.serving.flatten import NUMERIC, TEXT


def _hit(i, ts):
    return {"_id": f"id{i}", "sort": [ts, f"wid{i}"],
            "_source": {"timestamp": ts, "id": f"wid{i}", "location": "/var/log/suricata/eve.json",
                        "data": {"src_ip": "10.10.20.20", "dest_ip": "10.10.40.10", "dest_port": str(400 + i)}}}


class StubCall:
    """Serves pages of hits (and _count) and records every request so search_after can be checked."""

    def __init__(self, pages, count=None, shards_failed=0, timed_out=False):
        self.pages, self.bodies, self.paths = list(pages), [], []
        self.count = sum(len(p) for p in pages) if count is None else count
        self.shards_failed, self.timed_out = shards_failed, timed_out

    def __call__(self, path, body):
        self.paths.append(path)
        if path.endswith("/_count"):
            return {"count": self.count, "_shards": {"failed": 0}}
        self.bodies.append(json.loads(json.dumps(body)))
        return {"timed_out": self.timed_out, "_shards": {"failed": self.shards_failed},
                "hits": {"hits": self.pages.pop(0) if self.pages else []}}


def test_export_day_pages_with_search_after(tmp_path):
    call = StubCall([[_hit(1, "2026-09-30T00:00:01Z"), _hit(2, "2026-09-30T00:00:02Z")],
                     [_hit(3, "2026-09-30T00:00:03Z")]])
    path = export_day(call, "2026-09-30", str(tmp_path))
    df = pd.read_parquet(path)
    assert df["dest_port"].tolist() == [401, 402, 403]
    search_paths = [p for p in call.paths if p.endswith("/_search")]
    assert search_paths[0] == "/wazuh-alerts-4.x-2026.09.30/_search"
    assert "search_after" not in call.bodies[0]
    assert call.bodies[1]["search_after"] == ["2026-09-30T00:00:02Z", "wid2"]
    assert call.bodies[2]["search_after"] == ["2026-09-30T00:00:03Z", "wid3"]


def test_export_empty_day_keeps_flatten_columns(tmp_path):
    path = export_day(StubCall([]), "2026-09-30", str(tmp_path))
    df = pd.read_parquet(path)
    assert len(df) == 0
    assert set(["@timestamp", *NUMERIC, *TEXT]) <= set(df.columns)


def test_export_keeps_raw_source(tmp_path):
    export_day(StubCall([[_hit(1, "2026-09-30T00:00:01Z")]]), "2026-09-30", str(tmp_path))
    with gzip.open(tmp_path / "raw" / "alerts_2026-09-30.jsonl.gz", "rt") as fh:
        lines = [json.loads(x) for x in fh]
    assert lines[0]["_id"] == "id1" and lines[0]["_source"]["data"]["dest_port"] == "401"


def test_sort_tiebreak_avoids__id_fielddata(tmp_path):
    # Sorting on _id loads _id fielddata onto the production indexer heap; Wazuh's keyword `id` uses doc_values.
    call = StubCall([[_hit(1, "2026-09-30T00:00:01Z")]])
    export_day(call, "2026-09-30", str(tmp_path))
    keys = [k for s in call.bodies[0]["sort"] for k in s]
    assert "_id" not in keys and keys == ["timestamp", "id"]


def _existing(tmp_path, n):
    export_day(StubCall([[_hit(i, f"2026-09-30T00:00:0{i}Z") for i in range(1, n + 1)]]), "2026-09-30", str(tmp_path))
    return tmp_path / "alerts_2026-09-30.parquet"


def test_shard_failure_raises_and_keeps_existing_file(tmp_path):
    p = _existing(tmp_path, 3)
    with pytest.raises(RuntimeError, match="shard"):
        export_day(StubCall([[_hit(1, "2026-09-30T00:00:01Z")]], shards_failed=1), "2026-09-30", str(tmp_path))
    assert len(pd.read_parquet(p)) == 3


def test_timed_out_search_raises(tmp_path):
    with pytest.raises(RuntimeError, match="timed out"):
        export_day(StubCall([[_hit(1, "2026-09-30T00:00:01Z")]], timed_out=True), "2026-09-30", str(tmp_path))


def test_fewer_rows_than_count_raises(tmp_path):
    with pytest.raises(RuntimeError, match="count"):
        export_day(StubCall([[_hit(1, "2026-09-30T00:00:01Z")]], count=5), "2026-09-30", str(tmp_path))
    assert not os.path.exists(tmp_path / "alerts_2026-09-30.parquet")


def test_never_shrinks_an_existing_day(tmp_path):
    p = _existing(tmp_path, 3)
    with pytest.raises(RuntimeError, match="shrink"):
        export_day(StubCall([[_hit(1, "2026-09-30T00:00:01Z")]]), "2026-09-30", str(tmp_path))
    assert len(pd.read_parquet(p)) == 3
    assert not [f for f in os.listdir(tmp_path) if f.endswith(".tmp")]


def _router(pages):
    stubs = {d: StubCall(p) for d, p in pages.items()}

    def call(path, body):
        return stubs[path.split("4.x-")[1].split("/")[0].replace(".", "-")](path, body)
    return call


def test_run_fails_when_a_day_has_fewer_than_min_rows(tmp_path):
    # A drifted location filter or a dead shipper yields empty days; that must not look like a clean run.
    pages = {"2026-09-29": [[_hit(1, "2026-09-29T00:00:01Z")]], "2026-09-30": []}
    with pytest.raises(SystemExit, match="2026-09-30"):
        run("2026-09-29", "2026-09-30", str(tmp_path), min_rows=1, call=_router(pages))
    out = run("2026-09-29", "2026-09-29", str(tmp_path / "b"), min_rows=1, call=_router(pages))
    assert [n for _, n in out] == [1]
