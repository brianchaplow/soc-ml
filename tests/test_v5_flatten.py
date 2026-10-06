# tests/test_v5_flatten.py
from src.serving.flatten import flatten

WAZUH = {"timestamp": "2026-09-30T14:02:11.000+0000", "location": "/var/log/suricata/eve.json",
         "data": {"src_ip": "10.10.20.20", "dest_ip": "10.10.40.10", "src_port": "51514", "dest_port": "1433",
                  "proto": "TCP", "event_type": "alert", "community_id": "1:abc=",
                  "flow": {"bytes_toserver": "180", "bytes_toclient": "0", "pkts_toserver": "3", "pkts_toclient": "0"},
                  "alert": {"signature": "ET SCAN Suspicious inbound to MSSQL port 1433", "signature_id": "2010935",
                            "severity": "2", "category": "Potentially Bad Traffic", "action": "allowed"}}}


def test_flatten_maps_wazuh_fields():
    f = flatten(WAZUH)
    assert f["src_ip"] == "10.10.20.20" and f["dest_port"] == 1433 and f["proto"] == "tcp"
    assert f["flow.bytes_toserver"] == 180 and f["flow.pkts_toclient"] == 0
    assert f["alert.signature_id"] == 2010935
    assert f["@timestamp"].startswith("2026-09-30T14:02:11")


def test_flatten_missing_flow_defaults_to_zero_not_nan():
    a = {"timestamp": "2026-09-30T00:00:00Z", "data": {"src_ip": "1.2.3.4", "dest_ip": "5.6.7.8"}}
    f = flatten(a)
    assert f["flow.bytes_toserver"] == 0 and f["dest_port"] == 0


def test_flatten_has_no_vlan_key():
    assert "vlan" not in flatten(WAZUH)


def test_flatten_prefers_suricata_event_time():
    # Wazuh's timestamp is manager ingest time (5-15 s late on 2026-09-30); labels need the sensor's time.
    a = dict(WAZUH, timestamp="2026-09-30T14:02:20.000+0000")
    a["data"] = dict(WAZUH["data"], timestamp="2026-09-30T10:02:11.123456-0400")
    assert flatten(a)["@timestamp"] == "2026-09-30T10:02:11.123456-0400"
    assert flatten(WAZUH)["@timestamp"].startswith("2026-09-30T14:02:11")  # no data.timestamp: fall back
