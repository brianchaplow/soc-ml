# tests/test_v5_zeek_export.py
import gzip
import json
import os

import pandas as pd
import pytest

from src.data.v5_zeek_export import ZCOLS, export_zeek_day, run, zeek_row


def _z(i, ts):
    return {"_id": f"z{i}", "sort": [ts, f"C{i}"],
            "_source": {"@timestamp": "2026-09-30T00:00:00Z", "ts": ts, "uid": f"C{i}", "id.orig_h": "10.10.20.20",
                        "id.orig_p": 50000 + i, "id.resp_h": "10.10.40.10", "id.resp_p": 22, "proto": "tcp",
                        "conn_state": "S0", "orig_bytes": 0, "local_orig": True, "zeek_log_type": "conn"}}


class Stub:
    def __init__(self, pages, count=None):
        self.pages, self.bodies, self.paths = list(pages), [], []
        self.count = sum(len(p) for p in pages) if count is None else count

    def __call__(self, path, body):
        self.paths.append(path)
        if path.endswith("/_count"):
            return {"count": self.count, "_shards": {"failed": 0}}
        self.bodies.append(json.loads(json.dumps(body)))
        return {"timed_out": False, "_shards": {"failed": 0}, "_scroll_id": f"sid{len(self.bodies)}",
                "hits": {"hits": self.pages.pop(0) if self.pages else []}}


def test_zeek_row_keeps_conn_fields_and_nulls_missing():
    r = zeek_row(_z(1, 1.5)["_source"])
    assert r["id.resp_p"] == 22 and r["uid"] == "C1" and r["local_orig"] is True
    assert r["service"] is None and set(r) == set(ZCOLS)


def test_zeek_export_scrolls_in_doc_order_and_keeps_raw(tmp_path):
    # 2026-09-23 had docs sharing (ts, uid): search_after skipped 5 and the count check refused the day.
    # Scroll in _doc order needs no unique sort key and no _id fielddata.
    call = Stub([[_z(1, 1.0), _z(2, 2.0)], [_z(3, 3.0)]])
    path = export_zeek_day(call, "2026-09-30", str(tmp_path))
    df = pd.read_parquet(path)
    assert df["uid"].tolist() == ["C1", "C2", "C3"]
    searches = [p for p in call.paths if not p.endswith("/_count")]
    assert searches[0] == "/zeek-conn-2026.09.30/_search?scroll=2m"
    assert call.bodies[0]["sort"] == ["_doc"] and "search_after" not in call.bodies[0]
    assert searches[1] == "/_search/scroll" and call.bodies[1] == {"scroll": "2m", "scroll_id": "sid1"}
    assert call.bodies[2] == {"scroll": "2m", "scroll_id": "sid2"}
    with gzip.open(tmp_path / "raw" / "conn_2026-09-30.jsonl.gz", "rt") as fh:
        assert [json.loads(x)["_source"]["uid"] for x in fh] == ["C1", "C2", "C3"]


def test_zeek_skip_unchanged_day_does_not_search(tmp_path):
    export_zeek_day(Stub([[_z(1, 1.0), _z(2, 2.0)]]), "2026-09-30", str(tmp_path))
    call = Stub([[_z(1, 1.0), _z(2, 2.0)]])
    out = run("2026-09-30", "2026-09-30", str(tmp_path), skip_unchanged=True, call=lambda p, b: call(p, b))
    assert out[0][1:] == (2, "skipped")
    assert not [p for p in call.paths if not p.endswith("/_count")]


def test_zeek_grown_day_is_reexported(tmp_path):
    export_zeek_day(Stub([[_z(1, 1.0)]]), "2026-09-30", str(tmp_path))
    out = run("2026-09-30", "2026-09-30", str(tmp_path), skip_unchanged=True,
              call=Stub([[_z(1, 1.0), _z(2, 2.0)]]))
    assert out[0][1:] == (2, "exported")


def test_zeek_never_shrinks_and_leaves_no_tmp(tmp_path):
    export_zeek_day(Stub([[_z(1, 1.0), _z(2, 2.0)]]), "2026-09-30", str(tmp_path))
    with pytest.raises(RuntimeError, match="shrink"):
        export_zeek_day(Stub([[_z(1, 1.0)]]), "2026-09-30", str(tmp_path))
    assert len(pd.read_parquet(tmp_path / "conn_2026-09-30.parquet")) == 2
    leftovers = [f for d, _, fs in os.walk(tmp_path) for f in fs if f.endswith(".tmp")]
    assert not leftovers


def test_zeek_run_min_rows(tmp_path):
    with pytest.raises(SystemExit, match="2026-09-30"):
        run("2026-09-30", "2026-09-30", str(tmp_path), min_rows=1, call=Stub([]))
