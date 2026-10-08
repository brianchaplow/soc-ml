import re


def implant_name(transport: str, os_: str, target_ip: str, run_id: str) -> str:
    raw = f"slv_{transport}_{os_}_{target_ip.replace('.', '_')}_{run_id}"
    return re.sub(r"[^a-z0-9_]", "_", raw.lower())
