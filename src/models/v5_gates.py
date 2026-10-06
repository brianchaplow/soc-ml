"""Task 8: gate table for a trained v5 model (owner decision R5).

Usage: python -m src.models.v5_gates --model models/xgboost_v5_<ts> [--max-benign-per-day 20]
Reads the model dir's predictions.parquet + metadata.json, picks the operating threshold on the val
split (lowest score keeping benign alerts at or under the cap per day), writes "threshold" and "gates"
back into metadata.json, and writes results/v5_run_<ts>.md.

The R5 gates are reported exactly as approved, plus "pr_auc_above_prevalence": on a blitz-dominated
test era (prevalence ~0.7) "PR-AUC >= 0.60" alone is met by a constant score.
"""
import argparse
import json
import os

import numpy as np
import pandas as pd


def pick_threshold(val, max_benign_per_day=20):
    benign = np.sort(val.loc[val["label"] == 0, "score"].to_numpy())[::-1]
    days = max(1, val["@timestamp"].dt.normalize().nunique())
    budget = int(max_benign_per_day * days)
    if len(benign) <= budget:
        return 0.5
    return float(np.nextafter(benign[budget], 1.0))


def _recall(pos, t):
    if not len(pos):
        return None, None
    rows = float((pos["score"] >= t).mean())
    attacks = float(pos.groupby("attack_id")["score"].max().ge(t).mean())
    return rows, attacks


def evaluate_gates(pred, metrics, max_benign_per_day=20):
    val, test = pred[pred["split"] == "val"], pred[pred["split"] == "test"]
    t = pick_threshold(val, max_benign_per_day)
    days = max(1, val["@timestamp"].dt.normalize().nunique())
    pos = test[test["label"] == 1]
    r_rows, r_att = _recall(pos, t)
    per_cat = {}
    for cat, g in pos.groupby("attack_category"):
        rr, ra = _recall(g, t)
        per_cat[cat] = {"rows": int(len(g)), "attacks": int(g["attack_id"].nunique()),
                        "recall_rows": rr, "recall_attacks": ra}
    pr = (metrics.get("test") or {}).get("pr_auc")
    prev = metrics.get("prevalence_test")
    shuf = (metrics.get("shuffled_control") or {}).get("pr_auc")
    gates = {"pr_auc_ge_0.60": pr is not None and pr >= 0.60,
             "pr_auc_above_prevalence": pr is not None and prev is not None and pr > prev,
             "shuffled_le_1.5x_prevalence": shuf is not None and prev is not None and shuf <= 1.5 * prev,
             "recall_ge_0.50_at_le_20_benign_day": r_rows is not None and r_rows >= 0.50}
    return {"threshold": t, "max_benign_per_day": max_benign_per_day,
            "val_benign_per_day_at_threshold": float((val.loc[val["label"] == 0, "score"] >= t).sum() / days),
            "test_benign_per_day_at_threshold": float(
                (test.loc[test["label"] == 0, "score"] >= t).sum() / max(1, test["@timestamp"].dt.normalize().nunique())),
            "recall_rows": r_rows, "recall_attacks": r_att, "per_category": per_cat, "gates": gates}


def report(model_dir, max_benign_per_day=20):
    meta_path = os.path.join(model_dir, "metadata.json")
    meta = json.load(open(meta_path))
    pred = pd.read_parquet(os.path.join(model_dir, "predictions.parquet"))
    pred["@timestamp"] = pd.to_datetime(pred["@timestamp"], utc=True)
    g = evaluate_gates(pred, meta["metrics"], max_benign_per_day)
    meta["threshold"], meta["gates"] = g["threshold"], g
    json.dump(meta, open(meta_path, "w"), indent=2)
    m = meta["metrics"]
    lines = [f"# v5 run {os.path.basename(model_dir)}", "",
             f"device {m['device']} | rows {m.get('rows')} | git {meta.get('git')}", "",
             "| Gate | Value | Pass |", "|---|---|---|",
             f"| test PR-AUC >= 0.60 | {m['test']['pr_auc']:.4f} | {g['gates']['pr_auc_ge_0.60']} |",
             f"| test PR-AUC above prevalence ({m['prevalence_test']:.3f}) | lift {m['test'].get('pr_auc_lift')} | "
             f"{g['gates']['pr_auc_above_prevalence']} |",
             f"| shuffled-label PR-AUC <= 1.5 x prevalence | {m['shuffled_control']['pr_auc']:.4f} | "
             f"{g['gates']['shuffled_le_1.5x_prevalence']} |",
             f"| recall >= 0.50 at <= {max_benign_per_day} benign/day (val) | rows {g['recall_rows']:.3f}, "
             f"attacks {g['recall_attacks']:.3f} | {g['gates']['recall_ge_0.50_at_le_20_benign_day']} |", "",
             f"threshold {g['threshold']:.4f}: val benign/day {g['val_benign_per_day_at_threshold']:.1f}, "
             f"test benign/day {g['test_benign_per_day_at_threshold']:.1f}", "",
             "| Category | Rows | Attacks | Recall rows | Recall attacks |", "|---|---|---|---|---|"]
    for cat, v in sorted(g["per_category"].items()):
        lines.append(f"| {cat} | {v['rows']} | {v['attacks']} | {v['recall_rows']:.3f} | {v['recall_attacks']:.3f} |")
    lines += ["", f"top gain: {m.get('top_gain')}"]
    os.makedirs("results", exist_ok=True)
    out = os.path.join("results", f"v5_run_{os.path.basename(model_dir).replace('xgboost_v5_', '')}.md")
    open(out, "w").write("\n".join(lines) + "\n")
    return out, g


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--max-benign-per-day", type=float, default=20)
    a = ap.parse_args()
    path, g = report(a.model, a.max_benign_per_day)
    print(open(path).read())
