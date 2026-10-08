"""Assemble the v5 training table: label by attack_log windows, exclude decoys, split by date.

Labels come only from attacks/attack_log.csv through AttackCorrelator (window start - 5 s .. end + 30 s,
source = the attack's source_ip or sear, destination inside the target). The correlator matches the
attacker -> target direction only, but brute-force, exploit and credential alerts are almost all
target -> attacker (2026-10-05 coverage audit: brute 19,429 reverse rows vs 2 forward), so a second
pass runs the same correlator over the row with src/dest swapped; rows it confirms (and the forward
pass did not) are positives with attack_direction = "reverse".
"""
import ipaddress

import pandas as pd

from src.data.extract_with_attacks import AttackCorrelator

SEAR = "10.10.20.20"
VLAN40 = "10.10.40."
SCANNER = "10.10.30.30"  # ACAS/Nessus scanner (VM 105): benign scan traffic, never in attack_log
ATTACK_COLS = ["attack_confirmed", "attack_id", "attack_category", "attack_subcategory", "attack_technique",
               "attack_tool", "attack_campaign"]


def _in(ip, target):
    try:
        return ipaddress.ip_address(str(ip)) in ipaddress.ip_network(str(target), strict=False)
    except ValueError:
        return False


def _split_for(ts, splits):
    d = ts.strftime("%Y-%m-%d")
    for name, rng in splits.items():
        if rng and rng[0] <= d <= rng[1]:
            return name
    return "excluded"


def _utc(col):
    """Mixed eras: ISO strings with Z, +0000 or -0400 offsets, or already-parsed datetimes."""
    if pd.api.types.is_datetime64_any_dtype(col):
        return pd.to_datetime(col, utc=True)
    return pd.to_datetime(col.astype(str), utc=True, format="ISO8601")


def build(frames, attack_log, splits):
    df = pd.concat([f.assign(**{"@timestamp": _utc(f["@timestamp"])}) for f in frames], ignore_index=True)
    corr = AttackCorrelator(attack_log)
    df = corr.label_dataframe(df)
    df["attack_direction"] = df["attack_confirmed"].map({True: "forward", False: None})
    swapped = df[["@timestamp", "src_ip", "dest_ip"]].rename(columns={"src_ip": "dest_ip", "dest_ip": "src_ip"})
    rev = corr.label_dataframe(swapped.copy())
    take = rev["attack_confirmed"].to_numpy() & ~df["attack_confirmed"].to_numpy().astype(bool)
    for c in ATTACK_COLS:
        df.loc[take, c] = rev.loc[take, c]
    df.loc[take, "attack_direction"] = "reverse"
    df["label"] = df["attack_confirmed"].astype(bool).astype(int)
    df["split"] = [_split_for(t, splits) for t in df["@timestamp"]]
    # VLAN 40 is the isolated target network: unlabelled rows touching it are unlogged attacks or target
    # noise (2026-08-24/25: sear -> VLAN 40 HOMELAB hits, nothing in the log), never known-benign.
    v40 = (df["src_ip"].astype(str).str.startswith(VLAN40) | df["dest_ip"].astype(str).str.startswith(VLAN40))
    df.loc[v40 & (df["label"] == 0), "split"] = "excluded"
    # The ACAS/Nessus scanner (10.10.30.30) sweeps the fleet with attack-shaped but benign traffic
    # (Log4Shell DNS canaries, port sweeps). It is never in attack_log, so it would otherwise label
    # benign and poison the benign class. Drop every row touching it from both classes.
    scan = (df["src_ip"].astype(str) == SCANNER) | (df["dest_ip"].astype(str) == SCANNER)
    df.loc[scan, "split"] = "excluded"
    df.loc[scan, "label"] = 0
    att = pd.read_csv(attack_log)
    for a in att[att["subcategory"] == "decoy"].itertuples():
        s = pd.to_datetime(a.timestamp_start, utc=True) - pd.Timedelta("30s")
        e = pd.to_datetime(a.timestamp_end, utc=True) + pd.Timedelta("120s")
        w = df.index[(df["@timestamp"] >= s) & (df["@timestamp"] <= e)]
        if not len(w):
            continue
        sub = df.loc[w]
        probe = (sub["src_ip"] != SEAR) & sub["dest_ip"].map(lambda d: _in(d, a.target_ip))   # spoofed -> target
        reply = (sub["dest_ip"] != SEAR) & sub["src_ip"].map(lambda x: _in(x, a.target_ip))   # target -> spoofed
        m = w[(probe | reply).to_numpy()]
        df.loc[m, "split"] = "excluded"
        df.loc[m, "label"] = 0
    return df
