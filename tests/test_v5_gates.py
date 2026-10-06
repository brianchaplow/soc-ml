# tests/test_v5_gates.py
import pandas as pd

from src.models.v5_gates import evaluate_gates, pick_threshold


def _val(scores, days=2):
    ts = [pd.Timestamp("2026-08-25", tz="UTC") + pd.Timedelta(days=i % days) for i in range(len(scores))]
    return pd.DataFrame({"@timestamp": ts, "split": "val", "label": 0, "score": scores})


def test_pick_threshold_is_lowest_that_keeps_benign_per_day_under_cap():
    # 2 days; 40 benign at 0.95, 40 at 0.6 -> at t=0.6: 80/2=40/day; at 0.95: 40/2=20/day
    val = _val([0.95] * 40 + [0.6] * 40)
    t = pick_threshold(val, max_benign_per_day=20)
    assert 0.6 < t <= 0.95
    assert (val["score"] >= t).sum() / 2 <= 20


def test_gates_report_row_and_attack_level_recall_per_category():
    val = _val([0.1] * 10)
    test = pd.DataFrame({"@timestamp": pd.Timestamp("2026-09-30", tz="UTC"), "split": "test",
                         "label": [1, 1, 1, 0], "score": [0.9, 0.2, 0.8, 0.1],
                         "attack_id": ["A", "A", "B", None], "attack_category": ["web", "web", "c2", None]})
    g = evaluate_gates(pd.concat([val, test]), {"test": {"pr_auc": 0.8}, "prevalence_test": 0.75,
                                                "shuffled_control": {"pr_auc": 0.7}}, max_benign_per_day=20)
    assert g["recall_rows"] == 2 / 3
    assert g["recall_attacks"] == 1.0                      # A and B each have one row >= threshold
    assert g["per_category"]["web"]["recall_rows"] == 0.5 and g["per_category"]["c2"]["recall_attacks"] == 1.0
    assert g["gates"]["pr_auc_ge_0.60"] is True
    assert g["gates"]["pr_auc_above_prevalence"] is True
    assert g["gates"]["shuffled_le_1.5x_prevalence"] is True
    assert g["gates"]["recall_ge_0.50_at_le_20_benign_day"] is True


def test_pr_auc_below_prevalence_is_flagged():
    val = _val([0.1] * 4)
    test = pd.DataFrame({"@timestamp": pd.Timestamp("2026-09-30", tz="UTC"), "split": "test",
                         "label": [1, 0], "score": [0.5, 0.5], "attack_id": ["A", None], "attack_category": ["web", None]})
    g = evaluate_gates(pd.concat([val, test]), {"test": {"pr_auc": 0.65}, "prevalence_test": 0.7,
                                                "shuffled_control": {"pr_auc": 0.7}})
    assert g["gates"]["pr_auc_ge_0.60"] is True and g["gates"]["pr_auc_above_prevalence"] is False
