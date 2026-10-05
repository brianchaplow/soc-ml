"""Read-only: do smokehouse Wazuh agent queue-full events (rules 202/203) overlap the uncovered attacks?
Run from ~/soc-ml on sear: python -m ops.v5_agent_queue_overlap (after src.data.v5_coverage wrote results/v5_coverage_current_era.csv)
"""
import pandas as pd
from src.utils.opensearch import SOCOpenSearchClient

c = SOCOpenSearchClient().client
q = {"bool": {"filter": [{"terms": {"rule.id": ["202", "203"]}}, {"term": {"agent.name": "smokehouse"}},
                         {"range": {"timestamp": {"gte": "2026-08-22"}}}]}}
hits = c.search(index="wazuh-alerts-4.x-*", body={"size": 1000, "query": q, "_source": ["timestamp", "rule.id"],
                                                  "sort": [{"timestamp": "asc"}]})["hits"]["hits"]
ev = pd.DataFrame([{"t": h["_source"]["timestamp"], "rule": h["_source"]["rule"]["id"]} for h in hits])
ev["t"] = pd.to_datetime(ev["t"], utc=True)
print("smokehouse queue events:", len(ev), ev["rule"].value_counts().to_dict())
print("by day:", ev.groupby(ev["t"].dt.strftime("%m-%d")).size().to_dict())

rep = pd.read_csv("results/v5_coverage_current_era.csv")
att = pd.read_csv("attacks/attack_log.csv").set_index("attack_id")
rows = []
for r in rep.itertuples():
    a = att.loc[r.attack_id]
    s = pd.to_datetime(a.timestamp_start, utc=True) - pd.Timedelta("5min")
    e = pd.to_datetime(a.timestamp_end, utc=True) + pd.Timedelta("5min")
    rows.append({"attack_id": r.attack_id, "covered": r.covered, "category": r.category,
                 "queue_full_near": int(((ev["t"] >= s) & (ev["t"] <= e) & (ev["rule"] == "203")).sum())})
z = pd.DataFrame(rows)
print(z.groupby("covered").agg(n=("attack_id", "size"),
                               with_queue_full=("queue_full_near", lambda x: int((x > 0).sum()))).to_string())
u = z[~z["covered"]]
print("uncovered by category (n, with queue-full within +-5 min):")
print(u.groupby("category").agg(n=("attack_id", "size"),
                                qf=("queue_full_near", lambda x: int((x > 0).sum()))).to_string())
