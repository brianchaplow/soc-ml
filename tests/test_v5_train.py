# tests/test_v5_train.py
import json

import numpy as np
import pandas as pd

from src.models.v5_train import train_and_evaluate


def synth(n, pos_rate, seed, day):
    r = np.random.default_rng(seed)
    y = (r.random(n) < pos_rate).astype(int)
    return pd.DataFrame({"@timestamp": pd.Timestamp(day, tz="UTC"), "src_ip": "10.10.20.20", "dest_ip": "10.10.40.10",
        "dest_port": np.where(y == 1, 445, 443), "src_port": 50000, "proto": "tcp", "direction": "", "event_type": "alert",
        "flow.bytes_toserver": np.where(y == 1, 900, 300) + r.integers(0, 50, n), "flow.bytes_toclient": 0,
        "flow.pkts_toserver": 6, "flow.pkts_toclient": 0, "alert.signature": "", "alert.signature_id": 0,
        "alert.severity": 2, "alert.category": "", "alert.action": "", "community_id": "", "label": y,
        "attack_id": np.where(y == 1, "A1", None), "attack_category": np.where(y == 1, "smb", None)})


def test_train_and_evaluate_reports_pr_auc_and_shuffled_control(tmp_path):
    tr = synth(400, 0.2, 1, "2026-01-27").assign(split="train")
    te = synth(200, 0.2, 2, "2026-09-30").assign(split="test")
    train_and_evaluate(pd.concat([tr, te]), allow=["dest_port", "bytes_toserver"], out_dir=str(tmp_path), device="cpu")
    meta = json.load(open(tmp_path / "metadata.json"))
    m = meta["metrics"]
    assert m["test"]["pr_auc"] > 0.9
    assert m["shuffled_control"]["pr_auc"] < 0.5
    assert meta["allow"] == ["dest_port", "bytes_toserver"] and (tmp_path / "model.json").exists()
    # The booster must carry the allowlist names (serving builds DMatrix(feature_names=allow)).
    assert set(m["top_gain"]) <= set(meta["allow"])
    import xgboost as xgb
    b = xgb.Booster()
    b.load_model(str(tmp_path / "model.json"))
    assert b.feature_names == ["dest_port", "bytes_toserver"]


def test_predictions_saved_for_gate_analysis(tmp_path):
    tr = synth(300, 0.3, 3, "2026-01-27").assign(split="train")
    va = synth(100, 0.0, 4, "2026-08-25").assign(split="val")
    te = synth(100, 0.3, 5, "2026-09-30").assign(split="test")
    train_and_evaluate(pd.concat([tr, va, te]), allow=["dest_port", "bytes_toserver"], out_dir=str(tmp_path), device="cpu")
    p = pd.read_parquet(tmp_path / "predictions.parquet")
    assert set(p["split"]) == {"val", "test"} and len(p) == 200
    assert {"score", "label", "attack_id", "attack_category", "@timestamp"} <= set(p.columns)
    m = json.load(open(tmp_path / "metadata.json"))["metrics"]
    assert set(m["val_benign_per_day_at"]) == {"0.5", "0.7", "0.9"}
