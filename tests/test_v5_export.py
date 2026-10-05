# tests/test_v5_export.py
import gzip
import json

import pandas as pd

from src.data.v5_export import export_day
from src.serving.flatten import NUMERIC, TEXT


def _hit(i, ts):
    return {"_id": f"id{i}", "sort": [ts, f"id{i}"],
            "_source": {"timestamp": ts, "location": "/var/log/suricata/eve.json",
                        "data": {"src_ip": "10.10.20.20", "dest_ip": "10.10.40.10", "dest_port": str(400 + i)}}}


class StubCall:
    """Serves pages of hits and records every request body so search_after can be checked."""

    def __init__(self, pages):
        self.pages, self.bodies, self.paths = list(pages), [], []

    def __call__(self, path, body):
        self.paths.append(path)
        self.bodies.append(json.loads(json.dumps(body)))
        return {"hits": {"hits": self.pages.pop(0) if self.pages else []}}


def test_export_day_pages_with_search_after(tmp_path):
    call = StubCall([[_hit(1, "2026-09-30T00:00:01Z"), _hit(2, "2026-09-30T00:00:02Z")],
                     [_hit(3, "2026-09-30T00:00:03Z")]])
    path = export_day(call, "2026-09-30", str(tmp_path))
    df = pd.read_parquet(path)
    assert df["dest_port"].tolist() == [401, 402, 403]
    assert call.paths[0] == "/wazuh-alerts-4.x-2026.09.30/_search"
    assert "search_after" not in call.bodies[0]
    assert call.bodies[1]["search_after"] == ["2026-09-30T00:00:02Z", "id2"]
    assert call.bodies[2]["search_after"] == ["2026-09-30T00:00:03Z", "id3"]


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
