"""Per-attack observability: how many sensor rows fall inside each logged attack window.

A row counts toward `n_rows` (and `covered`) only when it comes from the attack's own source_ip and
reaches its target, the same predicate the v5 labeller uses for a positive. `n_rows_any_src` keeps
the looser count (any source to the target) so a window full of decoy or neighbour traffic shows up
as a gap between the two columns instead of as false coverage.
"""
import ipaddress

import pandas as pd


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
        s = pd.to_datetime(a.timestamp_start, utc=True) - pd.Timedelta(pad_before)
        e = pd.to_datetime(a.timestamp_end, utc=True) + pd.Timedelta(pad_after)
        win = rows[(t >= s) & (t <= e)]
        hit = [_in_target(d, a.target_ip) for d in win["dest_ip"]]
        n_any = int(sum(hit))
        n = int(sum(h and str(src) == str(a.source_ip) for h, src in zip(hit, win["src_ip"])))
        camp = str(a.notes).split("Campaign:")[1].split("|")[0].strip() if "Campaign:" in str(a.notes) else ""
        out.append({"attack_id": a.attack_id, "campaign": camp, "category": a.category,
                    "n_rows": n, "n_rows_any_src": n_any, "covered": n > 0})
    return pd.DataFrame(out)


def gate(report, min_fraction=0.7):
    return len(report) > 0 and report["covered"].mean() >= min_fraction
