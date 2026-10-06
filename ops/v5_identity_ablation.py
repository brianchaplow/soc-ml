"""Task 8 Step 2: identity checks for a trained v5 model (read-only on the model dir).

1. |Pearson r| between each top-gain allowed feature and (src_ip == sear OR dest_ip == sear) on the
   val + test rows: > 0.9 means the model is reading the attacker's identity through a proxy -> stop.
2. Retrain once with identity features added back (models/ablation_identity_<ts>/) and report the PR-AUC
   change. The plan names `vlan`, but flatten carries no vlan (every row would read 0), so the
   address-derived flags stand in: is_internal_src/dest, is_internal_traffic, is_inbound, is_outbound.

Usage: python -m ops.v5_identity_ablation --model models/xgboost_v5_<ts> --dataset data/v5/dataset_<ts>.parquet
"""
import argparse
import datetime
import json
import os
import pickle

import numpy as np
import pandas as pd

from src.models.v5_train import train_and_evaluate

SEAR = "10.10.20.20"

ap = argparse.ArgumentParser()
ap.add_argument("--model", required=True)
ap.add_argument("--dataset", required=True)
a = ap.parse_args()

meta = json.load(open(os.path.join(a.model, "metadata.json")))
fe = pickle.load(open(os.path.join(a.model, "feature_engineer.pkl"), "rb"))
df = pd.read_parquet(a.dataset)
df = df[df["split"] != "excluded"]
ev = df[df["split"].isin(["val", "test"])].reset_index(drop=True)
X = pd.DataFrame(fe.transform(ev), columns=fe.feature_names)
sear = ((ev["src_ip"] == SEAR) | (ev["dest_ip"] == SEAR)).astype(float).to_numpy()
print(f"val+test rows {len(ev):,}; share touching sear {sear.mean():.3f}")
top = list(meta["metrics"]["top_gain"])[:8]
worst = 0.0
for f in top:
    x = X[f].to_numpy(dtype=float)
    r = 0.0 if x.std() == 0 else float(np.corrcoef(x, sear)[0, 1])
    worst = max(worst, abs(r))
    print(f"  {f:28s} gain {meta['metrics']['top_gain'][f]:>12.1f}  r(sear) {r:+.3f}")
print("IDENTITY PROXY: STOP" if worst > 0.9 else f"max |r| {worst:.3f} <= 0.9: no identity proxy among top-gain features")

IDENT = ["is_internal_src", "is_internal_dest", "is_internal_traffic", "is_inbound", "is_outbound"]
out = os.path.join("models", "ablation_identity_" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S"))
m = train_and_evaluate(df, list(meta["allow"]) + IDENT, out)
base = meta["metrics"]["test"]["pr_auc"]
print(f"PR-AUC allowlist {base:.4f} -> with identity flags {m['test']['pr_auc']:.4f} "
      f"(delta {m['test']['pr_auc'] - base:+.4f}); top gain {list(m['top_gain'])[:5]}; ablation model in {out}")
