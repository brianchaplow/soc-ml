# tests/test_v5_dataset.py
import pandas as pd

from src.data.v5_dataset import build

LOG = "tests/fixtures/v5_attack_log.csv"   # 2 attacks: one scan, one decoy


def rows(*specs):
    return pd.DataFrame([{"@timestamp": t, "src_ip": s, "dest_ip": d, "dest_port": 445} for t, s, d in specs])


SPLITS = {"train": ["2026-09-30", "2026-09-30"], "val": [], "test": []}


def test_attack_row_labelled_positive():
    df = build([rows(("2026-09-30T14:00:10Z", "10.10.20.20", "10.10.40.10"))], LOG, SPLITS)
    assert df["label"].tolist() == [1]


def test_decoy_rows_excluded():
    df = build([rows(("2026-09-30T15:00:10Z", "212.107.86.162", "10.10.40.10"))], LOG, SPLITS)
    assert df["split"].tolist() == ["excluded"]


def test_decoy_reply_rows_excluded():
    # The target answering a spoofed decoy source is decoy traffic too: neither class.
    df = build([rows(("2026-09-30T15:00:20Z", "10.10.40.10", "212.107.86.162"))], LOG, SPLITS)
    assert df["split"].tolist() == ["excluded"] and df["label"].tolist() == [0]


def test_sear_outside_window_is_benign():
    df = build([rows(("2026-09-30T18:00:00Z", "10.10.20.20", "151.101.1.1"))], LOG, SPLITS)
    assert df["label"].tolist() == [0] and df["split"].tolist() == ["train"]


def test_out_of_range_dates_excluded():
    df = build([rows(("2026-10-01T00:00:00Z", "8.8.8.8", "10.10.20.30"))], LOG, SPLITS)
    assert df["split"].tolist() == ["excluded"]


def test_reverse_direction_row_labelled_positive():
    # Brute-force, exploit and credential alerts are almost all target -> attacker (2026-10-05 coverage audit).
    df = build([rows(("2026-09-30T14:00:20Z", "10.10.40.10", "10.10.20.20"))], LOG, SPLITS)
    assert df["label"].tolist() == [1]
    assert df["attack_direction"].tolist() == ["reverse"] and df["attack_id"].tolist() == ["T-SCAN"]


def test_reverse_row_outside_window_is_not_positive():
    df = build([rows(("2026-09-30T18:00:00Z", "10.10.40.10", "10.10.20.20"))], LOG, SPLITS)
    assert df["label"].tolist() == [0] and df["split"].tolist() == ["excluded"]


def test_vlan40_traffic_outside_logged_windows_is_excluded():
    # VLAN 40 is the isolated target network: traffic touching it outside a logged window is an
    # unlogged attack or target noise (08-24/25 had sear -> VLAN 40 HOMELAB hits with nothing logged),
    # so it is neither class. sear's own internet traffic stays benign.
    df = build([rows(("2026-09-30T18:00:00Z", "10.10.20.20", "10.10.40.10"),
                     ("2026-09-30T18:00:01Z", "10.10.40.20", "10.10.20.20"),
                     ("2026-09-30T18:00:02Z", "10.10.20.20", "151.101.1.1"))], LOG, SPLITS)
    assert df["split"].tolist() == ["excluded", "excluded", "train"]
    assert df["label"].tolist() == [0, 0, 0]


def test_mixed_timestamp_formats_across_eras():
    a = rows(("2026-09-30T14:00:10.5-0000", "10.10.20.20", "10.10.40.10"))
    b = rows(("2026-09-30T18:00:00Z", "10.10.20.20", "151.101.1.1"))
    b["@timestamp"] = pd.to_datetime(b["@timestamp"], utc=True)
    df = build([a, b], LOG, SPLITS)
    assert df["label"].tolist() == [1, 0]


def test_scanner_rows_excluded():
    # The ACAS/Nessus scanner (10.10.30.30, VM 105) sweeps the fleet with benign but attack-shaped
    # traffic (Log4Shell DNS canaries, port sweeps). It is never in attack_log, so without an explicit
    # rule it would label benign and poison the benign class. Both directions are neither class;
    # sear's own internet traffic in the same window stays benign.
    df = build([rows(("2026-09-30T18:00:00Z", "10.10.30.30", "10.10.30.40"),
                     ("2026-09-30T18:00:01Z", "10.10.30.41", "10.10.30.30"),
                     ("2026-09-30T18:00:02Z", "10.10.20.20", "151.101.1.1"))], LOG, SPLITS)
    assert df["split"].tolist() == ["excluded", "excluded", "train"]
    assert df["label"].tolist() == [0, 0, 0]
