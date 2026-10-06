"""Train + evaluate XGBoost v5 on a date-split dataset. GPU by default, CPU fallback logged.

Usage: python -m src.models.v5_train --dataset data/v5/dataset_<ts>.parquet [--features config/v5_features.yaml]
Writes models/xgboost_v5_<UTC ts>/ with model.json, feature_engineer.pkl, metadata.json and
predictions.parquet (val + test rows with score, label, attack_id/category) for the Task 8 gate analysis.
"""
import argparse
import datetime
import json
import os
import pickle
import subprocess

import numpy as np
import pandas as pd
import sklearn
import xgboost as xgb
import yaml
from sklearn.metrics import average_precision_score

from src.data.features import FeatureEngineer


def _xy(fe, df, allow, fit=False):
    X = fe.fit_transform(df)[0] if fit else fe.transform(df)
    X = pd.DataFrame(X, columns=fe.feature_names)[allow]
    return X, df["label"].to_numpy()


def _device(requested):
    if requested != "cuda":
        return "cpu"
    try:
        xgb.XGBClassifier(device="cuda", n_estimators=1).fit(np.zeros((2, 1)), [0, 1])
        return "cuda"
    except Exception as e:  # noqa: BLE001
        print(f"[v5_train] CUDA unavailable ({type(e).__name__}); falling back to CPU")
        return "cpu"


def _pr(y, p):
    return float(average_precision_score(y, p)) if y.any() else None


def train_and_evaluate(df, allow, out_dir, device="cuda", seed=7):
    dev = _device(device)
    tr, te = df[df["split"] == "train"], df[df["split"] == "test"]
    va = df[df["split"] == "val"]
    fe = FeatureEngineer()
    Xtr, ytr = _xy(fe, tr, allow, fit=True)
    Xte, yte = _xy(fe, te, allow)
    pos = max(1, int(ytr.sum()))
    neg = max(1, len(ytr) - pos)
    model = xgb.XGBClassifier(n_estimators=400, max_depth=6, learning_rate=0.08, subsample=0.9,
                              colsample_bytree=0.9, tree_method="hist", device=dev,
                              scale_pos_weight=neg / pos, eval_metric="aucpr", random_state=seed)
    model.fit(Xtr, ytr)
    p = model.predict_proba(Xte)[:, 1]
    prev = float(yte.mean()) if len(yte) else None
    pr = _pr(yte, p)
    metrics = {"device": dev, "prevalence_test": prev,
               "rows": {"train": int(len(tr)), "val": int(len(va)), "test": int(len(te)),
                        "train_pos": int(ytr.sum()), "test_pos": int(yte.sum())},
               # (PR-AUC - prevalence) / (1 - prevalence): 0 = no better than a constant, 1 = perfect.
               "test": {"pr_auc": pr, "pr_auc_lift": None if pr is None or prev in (None, 1.0)
                        else (pr - prev) / (1 - prev)}}
    shuf = np.random.default_rng(seed).permutation(ytr)
    ctrl = xgb.XGBClassifier(n_estimators=200, max_depth=6, tree_method="hist", device=dev,
                             random_state=seed).fit(Xtr, shuf)
    metrics["shuffled_control"] = {"pr_auc": _pr(yte, ctrl.predict_proba(Xte)[:, 1])}
    preds = [te.assign(score=p)]
    if len(va):
        Xva, _ = _xy(fe, va, allow)
        pv = model.predict_proba(Xva)[:, 1]
        days = max(1, va["@timestamp"].dt.normalize().nunique())
        metrics["val_benign_per_day_at"] = {str(t): float((pv[va["label"].to_numpy() == 0] >= t).sum() / days)
                                           for t in (0.5, 0.7, 0.9)}
        preds.append(va.assign(score=pv))
    # xgboost 3.1.3 reads no feature names from a pandas 3.0 DataFrame (the booster would save f0..fN),
    # so name the booster explicitly; serving builds DMatrix(feature_names=allow) against these.
    model.get_booster().feature_names = list(allow)
    gain = model.get_booster().get_score(importance_type="gain")
    metrics["top_gain"] = dict(sorted(gain.items(), key=lambda kv: -kv[1])[:10])
    os.makedirs(out_dir, exist_ok=True)
    keep = [c for c in ["@timestamp", "split", "label", "score", "attack_id", "attack_category",
                        "attack_direction", "era", "src_ip", "dest_ip", "dest_port", "alert.signature"]
            if c in preds[0].columns]
    pd.concat(preds)[keep].to_parquet(os.path.join(out_dir, "predictions.parquet"), index=False)
    model.get_booster().save_model(os.path.join(out_dir, "model.json"))
    with open(os.path.join(out_dir, "feature_engineer.pkl"), "wb") as fh:
        pickle.dump(fe, fh)
    sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    with open(os.path.join(out_dir, "metadata.json"), "w") as fh:
        json.dump({"model_type": "xgboost_v5", "allow": allow, "metrics": metrics, "git": sha,
                   "versions": {"xgboost": xgb.__version__, "sklearn": sklearn.__version__, "pandas": pd.__version__,
                                "numpy": np.__version__},
                   "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}, fh, indent=2)
    return metrics


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--features", default="config/v5_features.yaml")
    ap.add_argument("--device", default="cuda")
    a = ap.parse_args()
    allow = yaml.safe_load(open(a.features))["allow"]
    df = pd.read_parquet(a.dataset)
    df = df[df["split"] != "excluded"]
    out = os.path.join("models", "xgboost_v5_" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S"))
    m = train_and_evaluate(df, allow, out, device=a.device)
    print(out)
    print(json.dumps(m, indent=2))
