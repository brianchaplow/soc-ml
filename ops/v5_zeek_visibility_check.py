"""Read-only: for each attack the Suricata-alert coverage audit marked uncovered, did Zeek see any
attacker <-> target connection (either originator)? Separates 'sensor blind' from 'no Suricata alert'.
Run from ~/soc-ml on sear: python -m ops.v5_zeek_visibility_check (after src.data.v5_coverage wrote results/v5_coverage_current_era.csv)
"""
import pandas as pd
from src.utils.opensearch import SOCOpenSearchClient

c = SOCOpenSearchClient().client
idx = sorted(r["index"] for r in c.cat.indices(index="zeek-conn*", format="json", h="index"))
print("zeek indices:", len(idx), idx[0] if idx else None, "..", idx[-1] if idx else None)
m = c.indices.get_mapping(index=idx[-1])
props = list(m.values())[0]["mappings"]["properties"]
idp = props.get("id", {}).get("properties", {})
print("id.* mapping:", {k: v.get("type") for k, v in idp.items()}, "ts:", props.get("ts", {}).get("type"),
      "@timestamp:", props.get("@timestamp", {}).get("type"))

rep = pd.read_csv("results/v5_coverage_current_era.csv")
att = pd.read_csv("attacks/attack_log.csv").set_index("attack_id")
unc = rep[~rep["covered"]]
out = []
for r in unc.itertuples():
    a = att.loc[r.attack_id]
    s = (pd.to_datetime(a.timestamp_start, utc=True) - pd.Timedelta("30s")).isoformat()
    e = (pd.to_datetime(a.timestamp_end, utc=True) + pd.Timedelta("120s")).isoformat()
    win = {"range": {"@timestamp": {"gte": s, "lte": e}}}
    fwd = {"bool": {"filter": [win, {"term": {"id.orig_h": a.source_ip}}, {"term": {"id.resp_h": a.target_ip}}]}}
    rev = {"bool": {"filter": [win, {"term": {"id.orig_h": a.target_ip}}, {"term": {"id.resp_h": a.source_ip}}]}}
    n_fwd = c.count(index="zeek-conn*", body={"query": fwd})["count"]
    n_rev = c.count(index="zeek-conn*", body={"query": rev})["count"]
    out.append({"attack_id": r.attack_id, "category": r.category, "subcategory": a.subcategory,
                "target": a.target_ip, "port": a.target_port, "zeek_conns": n_fwd + n_rev,
                "zeek_fwd": n_fwd, "zeek_rev": n_rev})
z = pd.DataFrame(out)
z.to_csv("results/v5_coverage_uncovered_zeek.csv", index=False)
print("uncovered:", len(z), "| zeek saw traffic:", int((z["zeek_conns"] > 0).sum()),
      "| zeek saw nothing:", int((z["zeek_conns"] == 0).sum()))
print(z.groupby("category").agg(n=("zeek_conns", "size"), zeek_seen=("zeek_conns", lambda x: int((x > 0).sum())),
                                conns=("zeek_conns", "sum")).to_string())
print("ZEEK-BLIND:")
print(z[z["zeek_conns"] == 0][["attack_id", "category", "subcategory", "target", "port"]].to_string(index=False))
