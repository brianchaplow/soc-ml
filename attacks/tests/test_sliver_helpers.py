from attacks.sliver.sliver_c2 import implant_name


def test_implant_name_is_deterministic_and_safe():
    n = implant_name("http", "linux", "10.10.40.20", "abc123")
    assert n == "slv_http_linux_10_10_40_20_abc123"
    assert n == implant_name("http", "linux", "10.10.40.20", "abc123")  # stable given run_id


def test_implant_name_differs_per_run():
    assert implant_name("http", "linux", "10.10.40.20", "r1") != \
           implant_name("http", "linux", "10.10.40.20", "r2")
