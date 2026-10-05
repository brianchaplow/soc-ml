"""Per-attack observability: how many sensor rows fall inside each logged attack window.

Columns (all inside the coverage window [start - pad_before, end + pad_after] unless noted):
- n_rows: attacker (the attack's source_ip) -> target rows.
- n_rows_reverse: target -> attacker rows (response-side signatures, callbacks, exfil).
- n_rows_any_src: any source -> target; a gap between this and n_rows is decoy or neighbour traffic.
- n_rows_label_pad: attacker -> target rows inside AttackCorrelator's own window [start - 5s, end + 30s]
  (src/data/extract_with_attacks.py), i.e. rows that can actually become positives under the current
  labeller, which matches forward-direction rows only.
- covered: n_rows + n_rows_reverse > 0 (the attack is visible to the sensor in either direction).
"""
import ipaddress

import pandas as pd

LABEL_PAD = ("5s", "30s")  # AttackCorrelator: window_start = start - 5 s, window_end = end + 30 s


def _in_target(ip, target):
    try:
        net = ipaddress.ip_network(str(target), strict=False)
        return ipaddress.ip_address(str(ip)) in net
    except ValueError:
        return False


def coverage(attacks, rows, pad_before="30s", pad_after="120s"):
    t = pd.to_datetime(rows["@timestamp"], utc=True)
    out = []
    for a in attacks.itertuples():
        start, end = pd.to_datetime(a.timestamp_start, utc=True), pd.to_datetime(a.timestamp_end, utc=True)
        win_mask = (t >= start - pd.Timedelta(pad_before)) & (t <= end + pd.Timedelta(pad_after))
        lab_mask = (t >= start - pd.Timedelta(LABEL_PAD[0])) & (t <= end + pd.Timedelta(LABEL_PAD[1]))
        win, src_ip = rows[win_mask], str(a.source_ip)
        to_tgt = [_in_target(d, a.target_ip) for d in win["dest_ip"]]
        from_atk = [str(s) == src_ip for s in win["src_ip"]]
        fwd = [x and y for x, y in zip(to_tgt, from_atk)]
        rev = [_in_target(s, a.target_ip) and str(d) == src_ip for s, d in zip(win["src_ip"], win["dest_ip"])]
        in_lab = lab_mask[win_mask].to_numpy()
        n, n_rev = int(sum(fwd)), int(sum(rev))
        camp = str(a.notes).split("Campaign:")[1].split("|")[0].strip() if "Campaign:" in str(a.notes) else ""
        out.append({"attack_id": a.attack_id, "campaign": camp, "category": a.category,
                    "n_rows": n, "n_rows_reverse": n_rev, "n_rows_any_src": int(sum(to_tgt)),
                    "n_rows_label_pad": int(sum(f and lab for f, lab in zip(fwd, in_lab))),
                    "covered": (n + n_rev) > 0})
    return pd.DataFrame(out)


def gate(report, min_fraction=0.7):
    return len(report) > 0 and report["covered"].mean() >= min_fraction
