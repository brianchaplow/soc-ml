"""The single Wazuh alert -> flat row mapping for ML scorer v5.

Used by training (src/data/v5_export.py) AND vendored byte-for-byte into the serving container
(brisket ~/docker/ml-scorer-v5/flatten.py); tests/test_v5_parity.py asserts the two copies match.
Deliberately carries no vlan or host-identity derivation (v3's flatten inferred vlan from src_ip).
"""
NUMERIC = ("src_port", "dest_port", "flow.bytes_toserver", "flow.bytes_toclient",
           "flow.pkts_toserver", "flow.pkts_toclient", "alert.signature_id", "alert.severity")
TEXT = ("src_ip", "dest_ip", "proto", "direction", "event_type", "community_id",
        "alert.signature", "alert.category", "alert.action")


def _get(d, dotted):
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def flatten(alert: dict) -> dict:
    data = alert.get("data") or {}
    # Suricata's own event time first: Wazuh's timestamp is manager ingest time (5-15 s later on
    # 2026-09-30). Time is a labelling key only, never a model feature.
    row = {"@timestamp": str(data.get("timestamp") or alert.get("@timestamp") or alert.get("timestamp") or "")}
    for k in NUMERIC:
        row[k] = _int(_get(data, k))
    for k in TEXT:
        v = _get(data, k)
        row[k] = "" if v is None else str(v)
    row["proto"] = row["proto"].lower()
    return row
