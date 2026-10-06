"""Exit 0 if target (host or CIDR) is in authorized campaign scope, else 1.
Scope: anything inside 10.10.40.0/24, plus exactly 10.10.30.40 and 10.10.30.41."""
import ipaddress
import sys

VLAN40 = ipaddress.ip_network("10.10.40.0/24")
AD_HOSTS = {ipaddress.ip_address("10.10.30.40"), ipaddress.ip_address("10.10.30.41")}


def in_scope(target: str) -> bool:
    target = target.strip()
    try:
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            return net.version == 4 and net.subnet_of(VLAN40)
        ip = ipaddress.ip_address(target)
        return ip in VLAN40 or ip in AD_HOSTS
    except ValueError:
        return False


if __name__ == "__main__":
    sys.exit(0 if len(sys.argv) == 2 and in_scope(sys.argv[1]) else 1)
