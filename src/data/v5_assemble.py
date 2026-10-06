"""Task 4 Step 3: assemble the eras into data/v5/dataset_<UTC ts>.parquet.

Eras: the v2-era raw extracts that contain VLAN 40 attack traffic, the v3 extract, and the current
era rebuilt from data/raw/v5/raw/*.jsonl.gz with the CURRENT flatten (Suricata event time), so a
later flatten change never leaves the parquet exports and the dataset disagreeing.
Overlapping extracts (2026-02-05 sits inside 2026-02-04..06) are de-duplicated on KEY.
Labelling runs one UTC day at a time: AttackCorrelator scans every row per subnet attack, so
bounding the rows per call keeps it linear in practice.

Usage: python -m src.data.v5_assemble [--splits config/v5_splits.yaml] [--attack-log attacks/attack_log.csv]
"""
import argparse
import datetime
import glob
import gzip
import json
import os

import pandas as pd
import yaml

from src.data.v5_dataset import _utc, build
from src.serving.flatten import NUMERIC, TEXT, flatten

COLUMNS = ["@timestamp", *NUMERIC, *TEXT]
OLD = {"v2_0127": "data/raw/alerts_d587a5e1.parquet", "v2_0204": "data/raw/alerts_47c7fb0e.parquet",
       "v2_0205": "data/raw/alerts_77ef5c45.parquet", "v3_0211": "data/raw/alerts_cb0e87f6.parquet"}
KEY = ["@timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "alert.signature_id"]


def _types(out):
    for c in NUMERIC:
        out[c] = pd.to_numeric(out[c], errors="coerce").fillna(0).astype("int64")
    for c in TEXT:
        out[c] = out[c].fillna("").astype(str)
    out["proto"] = out["proto"].str.lower()
    return out


def normalize_old(df, era):
    """-> (frame with exactly COLUMNS + era, list of dropped source columns)."""
    dropped = [c for c in df.columns if c not in COLUMNS]
    out = pd.DataFrame({c: df[c] if c in df.columns else (0 if c in NUMERIC else "") for c in COLUMNS})
    out = _types(out)
    out.loc[out["event_type"] == "", "event_type"] = "alert"   # these extracts hold alert events only
    out["era"] = era
    return out.reset_index(drop=True), dropped


def load_current(raw_dir):
    rows = []
    for p in sorted(glob.glob(os.path.join(raw_dir, "alerts_*.jsonl.gz"))):
        with gzip.open(p, "rt") as fh:
            rows.extend(flatten(json.loads(ln)["_source"]) for ln in fh)
    out = _types(pd.DataFrame(rows, columns=COLUMNS))
    out["era"] = "current"
    return out


def dedupe(df):
    return df.drop_duplicates(subset=KEY, keep="first").reset_index(drop=True)


def main(splits_path, attack_log, out_dir="data/v5"):
    splits = yaml.safe_load(open(splits_path))
    splits = {k: splits.get(k) or [] for k in ("train", "val", "test")}
    frames, colmap = [], {}
    for era, p in OLD.items():
        f, dropped = normalize_old(pd.read_parquet(p), era)
        frames.append(f)
        colmap[era] = {"source": p, "rows": len(f), "renamed": {}, "dropped": dropped}
    cur = load_current("data/raw/v5/raw")
    frames.append(cur)
    colmap["current"] = {"source": "data/raw/v5/raw/alerts_*.jsonl.gz", "rows": len(cur), "renamed": {}, "dropped": []}
    os.makedirs("results", exist_ok=True)
    json.dump(colmap, open("results/v5_column_map.json", "w"), indent=2)
    for f in frames:
        f["@timestamp"] = _utc(f["@timestamp"])
    allrows = pd.concat(frames, ignore_index=True)
    before = len(allrows)
    allrows = dedupe(allrows)
    print(f"rows {before:,} -> {len(allrows):,} after de-duplication")
    day = allrows["@timestamp"].dt.strftime("%Y-%m-%d")
    parts = [build([g.reset_index(drop=True)], attack_log, splits) for _, g in allrows.groupby(day, sort=True)]
    df = pd.concat(parts, ignore_index=True)
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"dataset_{ts}.parquet")
    keep = COLUMNS + ["era", "label", "split", "attack_id", "attack_category", "attack_subcategory",
                      "attack_campaign", "attack_direction"]
    df[keep].to_parquet(path, index=False)
    print("wrote", path)
    tab = df.assign(cls=df["label"].map({1: "attack", 0: "benign"}).where(df["split"] != "excluded", "excluded"))
    print(tab.groupby(["split", "cls"]).size().unstack(fill_value=0).to_string())
    print(tab.groupby(["era", "cls"]).size().unstack(fill_value=0).to_string())
    pos = df[df["label"] == 1]
    print("positives by direction:", pos["attack_direction"].value_counts().to_dict())
    print("positive attacks by split:", pos.groupby("split")["attack_id"].nunique().to_dict())
    print("positives by category (split=test):",
          pos[pos["split"] == "test"]["attack_category"].value_counts().to_dict())
    return path


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--splits", default="config/v5_splits.yaml")
    ap.add_argument("--attack-log", default="attacks/attack_log.csv")
    a = ap.parse_args()
    main(a.splits, a.attack_log)
