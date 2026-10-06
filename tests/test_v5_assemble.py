# tests/test_v5_assemble.py
import gzip
import json

import pandas as pd

from src.data.v5_assemble import COLUMNS, dedupe, load_current, normalize_old


def test_normalize_old_keeps_contract_columns_and_drops_identity_and_labels():
    old = pd.DataFrame([{"@timestamp": "2026-02-05T07:25:30.911Z", "src_ip": "10.10.20.20", "dest_ip": "10.10.40.10",
                         "src_port": 5, "dest_port": 80, "proto": "TCP", "vlan": 20, "zeek_uid": "C1",
                         "label_binary": 1, "label_attack_type": "x", "flow.bytes_toserver": 9,
                         "alert.signature_id": 7}])
    out, dropped = normalize_old(old, era="v2_0205")
    assert list(out.columns) == COLUMNS + ["era"]
    assert out.loc[0, "proto"] == "tcp" and out.loc[0, "event_type"] == "alert"
    assert out.loc[0, "flow.pkts_toclient"] == 0 and out.loc[0, "community_id"] == ""
    assert {"vlan", "zeek_uid", "label_binary", "label_attack_type"} <= set(dropped)


def test_dedupe_drops_rows_seen_in_two_overlapping_extracts():
    a = pd.DataFrame([{"@timestamp": pd.Timestamp("2026-02-05T08:00:00Z"), "src_ip": "1.1.1.1", "src_port": 1,
                       "dest_ip": "2.2.2.2", "dest_port": 2, "alert.signature_id": 3, "era": "a"}])
    b = a.assign(era="b")
    out = dedupe(pd.concat([a, b], ignore_index=True))
    assert len(out) == 1 and out["era"].tolist() == ["a"]


def test_load_current_flattens_raw_with_sensor_time(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    doc = {"_id": "x", "_source": {"timestamp": "2026-09-30T14:02:20.000+0000",
                                   "data": {"timestamp": "2026-09-30T14:02:11.000000+0000", "src_ip": "10.10.20.20",
                                            "dest_ip": "10.10.40.10", "dest_port": "445", "proto": "TCP",
                                            "event_type": "alert"}}}
    with gzip.open(raw / "alerts_2026-09-30.jsonl.gz", "wt") as fh:
        fh.write(json.dumps(doc) + "\n")
    out = load_current(str(raw))
    assert out.loc[0, "@timestamp"] == "2026-09-30T14:02:11.000000+0000"
    assert out.loc[0, "dest_port"] == 445 and out.loc[0, "era"] == "current"
