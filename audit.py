"""List devices on YOUR OWN home network and check a few risky ports."""
import ipaddress
import json
import platform
import re
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 3389: "Remote Desktop", 5900: "VNC"}
KNOWN = Path("known_devices.json")


def validate(text):
    network = ipaddress.ip_network(text, strict=False)
    home = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if network.version != 4 or network.prefixlen < 24 or not any(network.subnet_of(n) for n in home):
        raise ValueError("Use a private home range of /24 or smaller, e.g. 192.168.1.0/24")
    return network


def ping(ip):
    flag = "-n" if platform.system() == "Windows" else "-c"
    try:
        result = subprocess.run(["ping", flag, "1", ip], capture_output=True, timeout=2)
        return ip if result.returncode == 0 else None
    except subprocess.TimeoutExpired:
        return None


def open_ports(ip):
    found = []
    for port, name in PORTS.items():
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex((ip, port)) == 0:
                found.append(f"{port} {name}")
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python audit.py 192.168.1.0/24")
    network = validate(sys.argv[1])
    with ThreadPoolExecutor(32) as pool:
        live = [ip for ip in pool.map(ping, map(str, network.hosts())) if ip]
    arp = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    known = set(json.loads(KNOWN.read_text())) if KNOWN.exists() else set()
    seen = set(known)
    for ip in live:
        line = next((l for l in arp.splitlines() if re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", l)), "")
        mac = re.search(r"(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", line)
        device = mac.group().lower() if mac else ip
        status = "known" if device in known else "NEW"
        seen.add(device)
        print(f"{ip:<16}{device:<20}{status:<7}{', '.join(open_ports(ip))}")
    KNOWN.write_text(json.dumps(sorted(seen), indent=2))
    print(f"\n{len(live)} device(s) answered")


if __name__ == "__main__":
    main()
