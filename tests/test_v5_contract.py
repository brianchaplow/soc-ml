# tests/test_v5_contract.py
import re

import pandas as pd
import yaml

from src.data.features import FeatureEngineer
from src.serving.flatten import flatten

CFG = yaml.safe_load(open("config/v5_features.yaml"))
ALLOW = CFG["allow"]
IDENTITY = re.compile(r"(^|_)(vlan|src_ip|dest_ip|src_is_|is_internal|is_private|is_inbound|is_outbound|community_id)")
TIME = re.compile(r"(hour|day_of_week|weekend|business_hours|is_night|_5min$)")


def test_no_identity_features():
    assert not [f for f in ALLOW if IDENTITY.search(f)]


def test_no_time_or_window_features():
    # The attack log is time-structured (campaign schedules), and 5-minute windows need a batch.
    assert not [f for f in ALLOW if TIME.search(f)]


def test_no_zeek_features_under_r2():
    assert not [f for f in ALLOW if f.startswith("zeek_")]


def test_every_engineered_feature_is_classified():
    fe = FeatureEngineer()
    fe.fit_transform(pd.DataFrame([flatten({"timestamp": "2026-09-30T14:02:11Z", "data": {"dest_port": "445"}})]))
    deny = set(CFG["deny"])
    assert set(fe.feature_names) == set(ALLOW) | deny and not set(ALLOW) & deny


def test_single_alert_equals_batch_row():
    a = {"timestamp": "2026-09-30T14:02:11Z", "data": {"src_ip": "10.10.20.20", "dest_ip": "10.10.40.10",
         "dest_port": "445", "proto": "TCP", "flow": {"bytes_toserver": "900", "pkts_toserver": "6"}}}
    b = dict(a)
    b["data"] = dict(a["data"], dest_port="80")
    fe = FeatureEngineer()
    fe.fit_transform(pd.DataFrame([flatten(a), flatten(b)]))
    one = pd.DataFrame(fe.transform(pd.DataFrame([flatten(a)])), columns=fe.feature_names)[ALLOW]
    both = pd.DataFrame(fe.transform(pd.DataFrame([flatten(a), flatten(b)])), columns=fe.feature_names)[ALLOW]
    pd.testing.assert_series_equal(one.iloc[0], both.iloc[0], check_names=False)
