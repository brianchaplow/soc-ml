"""Task 8: gate table for a trained v5 model (owner decision R5).

Usage: python -m src.models.v5_gates --model models/xgboost_v5_<ts> [--max-benign-per-day 20]
Reads the model dir's predictions.parquet + metadata.json, picks the operating threshold on the val
split (lowest score keeping benign alerts at or under the cap per day), writes "threshold" and "gates"
back into metadata.json, and writes results/v5_run_<ts>.md.

R5 gates as revised by Brian 2026-10-06 (the approved "PR-AUC >= 0.60" and "shuffled PR-AUC <= 1.5 x
prevalence" could not fail on the blitz-dominated test era, prevalence ~0.71):
  - PR-AUC lift over prevalence, (PR-AUC - prevalence) / (1 - prevalence), >= 0.50
  - recall >= 0.50 of test attack rows at the val threshold (<= 20 benign alerts/day on val)
  - test-era benign alerts/day at that threshold <= 20
Raw PR-AUC and the shuffled-label control are kept as reported info.
"""
LIFT_MIN = 0.50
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

    def lift(x):
        return None if x is None or prev is None or prev >= 1 else (x - prev) / (1 - prev)

    test_benign_day = float((test.loc[test["label"] == 0, "score"] >= t).sum()
                            / max(1, test["@timestamp"].dt.normalize().nunique()))
    gates = {"pr_auc_lift_ge_0.50": lift(pr) is not None and lift(pr) >= LIFT_MIN,
             "recall_ge_0.50_at_le_20_benign_day": r_rows is not None and r_rows >= 0.50,
             "test_benign_le_20_day": test_benign_day <= max_benign_per_day}
    return {"threshold": t, "max_benign_per_day": max_benign_per_day,
            "val_benign_per_day_at_threshold": float((val.loc[val["label"] == 0, "score"] >= t).sum() / days),
            "test_benign_per_day_at_threshold": test_benign_day,
            "recall_rows": r_rows, "recall_attacks": r_att, "per_category": per_cat, "gates": gates,
            "info": {"pr_auc": pr, "prevalence": prev, "pr_auc_lift": lift(pr), "shuffled_pr_auc": shuf,
                     "shuffled_lift": lift(shuf)}}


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
             "| Gate (R5 as revised 2026-10-06) | Value | Pass |", "|---|---|---|",
             f"| PR-AUC lift over prevalence >= {LIFT_MIN} | {g['info']['pr_auc_lift']:.3f} (PR-AUC "
             f"{g['info']['pr_auc']:.4f}, prevalence {g['info']['prevalence']:.3f}) | {g['gates']['pr_auc_lift_ge_0.50']} |",
             f"| recall >= 0.50 at <= {max_benign_per_day:g} benign/day (val) | rows {g['recall_rows']:.3f}, "
             f"attacks {g['recall_attacks']:.3f} | {g['gates']['recall_ge_0.50_at_le_20_benign_day']} |",
             f"| test-era benign/day at that threshold <= {max_benign_per_day:g} | "
             f"{g['test_benign_per_day_at_threshold']:.1f} | {g['gates']['test_benign_le_20_day']} |", "",
             f"info: shuffled-label PR-AUC {g['info']['shuffled_pr_auc']:.4f} (lift {g['info']['shuffled_lift']:.3f})", "",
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
