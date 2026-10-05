# tests/test_v5_coverage.py
import pandas as pd

from src.data.v5_coverage import coverage, gate

ATT = pd.DataFrame([
    {"attack_id": "A1", "timestamp_start": "2026-09-30T14:00:00Z", "timestamp_end": "2026-09-30T14:01:00Z",
     "source_ip": "10.10.20.20", "target_ip": "10.10.40.10", "category": "recon", "notes": "Campaign: blitz | x"},
    {"attack_id": "A2", "timestamp_start": "2026-09-30T15:00:00Z", "timestamp_end": "2026-09-30T15:01:00Z",
     "source_ip": "10.10.20.20", "target_ip": "10.10.40.0/24", "category": "exploit", "notes": "Campaign: blitz | y"}])
ROWS = pd.DataFrame([{"@timestamp": "2026-09-30T14:00:30Z", "src_ip": "10.10.20.20", "dest_ip": "10.10.40.10"}])


def test_uncovered_attack_reported():
    rep = coverage(ATT, ROWS)
    assert rep.set_index("attack_id").loc["A1", "covered"]
    assert not rep.set_index("attack_id").loc["A2", "covered"]


def test_gate_fraction():
    rep = coverage(ATT, ROWS)
    assert gate(rep, 0.5) and not gate(rep, 0.7)


def test_rows_from_other_sources_do_not_count_as_covered():
    # A decoy scan's spoofed source (or another host) reaching the target inside the window
    # is not a positive-eligible row; the labeller requires src == the attack's source_ip.
    rows = pd.DataFrame([{"@timestamp": "2026-09-30T15:00:30Z", "src_ip": "212.107.86.162",
                          "dest_ip": "10.10.40.10"}])
    rep = coverage(ATT, rows).set_index("attack_id")
    assert not rep.loc["A2", "covered"]
    assert rep.loc["A2", "n_rows_any_src"] == 1


def test_reverse_direction_rows_count_as_covered():
    # Response-side signatures, callbacks and exfil raise alerts with src = target, dest = attacker.
    rows = pd.DataFrame([{"@timestamp": "2026-09-30T14:00:30Z", "src_ip": "10.10.40.10",
                          "dest_ip": "10.10.20.20"}])
    rep = coverage(ATT, rows).set_index("attack_id")
    assert rep.loc["A1", "covered"]
    assert rep.loc["A1", "n_rows"] == 0 and rep.loc["A1", "n_rows_reverse"] == 1


def test_label_pad_column_uses_the_correlator_window():
    # AttackCorrelator labels inside [start - 5s, end + 30s], attacker -> target only. A row 60 s after
    # the end is inside the coverage pad (120 s) but can never become a positive.
    rows = pd.DataFrame([
        {"@timestamp": "2026-09-30T14:02:00Z", "src_ip": "10.10.20.20", "dest_ip": "10.10.40.10"},
        {"@timestamp": "2026-09-30T15:01:10Z", "src_ip": "10.10.20.20", "dest_ip": "10.10.40.99"}])
    rep = coverage(ATT, rows).set_index("attack_id")
    assert rep.loc["A1", "covered"] and rep.loc["A1", "n_rows_label_pad"] == 0
    assert rep.loc["A2", "n_rows_label_pad"] == 1
