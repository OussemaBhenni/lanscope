"""Core LAN discovery logic for LanScope.

Discovery methods:

* "arp" (default): a threaded ping sweep to populate the OS ARP cache,
  then the local ARP table is parsed. Works without admin rights and
  without any extra driver.
* "scapy" (optional): sends standard ARP *requests* (who-has) and reads
  the replies. Faster and gives MACs directly. Requires Scapy and, on
  Windows, Npcap.

The scanner auto-detects the real subnet mask of the active adapter, so
it scans the correct network instead of assuming a /24. On a large
network (for example a /16) it does not try to ping every address: it
sweeps the host's own /24 and the gateway's /24, and always merges what
the OS already knows from its ARP table.

Note on ARP requests: asking "who has this IP?" is normal neighbour
discovery, exactly what `arp-scan` or `nmap -sn` do. It is not ARP
spoofing (which means sending forged *replies*). LanScope never sends
forged replies and never answers for another host.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import platform
import re
import socket
import subprocess
import uuid
from dataclasses import asdict, dataclass, field
from typing import List, Optional

try:
    from mac_vendor_lookup import MacLookup

    _mac_lookup = MacLookup()
except Exception:  # library missing or offline
    _mac_lookup = None


IS_WINDOWS = platform.system().lower().startswith("win")
IS_MAC = platform.system().lower() == "darwin"

# Above this host count a network is considered "large" and is not swept
# address by address.
LARGE_NETWORK_THRESHOLD = 1024

_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
_IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


@dataclass
class Device:
    ip: str
    mac: str
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    is_self: bool = False
    is_gateway: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    devices: List[Device] = field(default_factory=list)
    local_ip: str = ""
    gateway: Optional[str] = None
    prefix: int = 24
    network: str = ""
    hosts_scanned: int = 0
    truncated: bool = False
    note: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "local_ip": self.local_ip,
            "gateway": self.gateway,
            "prefix": self.prefix,
            "network": self.network,
            "hosts_scanned": self.hosts_scanned,
            "truncated": self.truncated,
            "note": self.note,
            "count": len(self.devices),
            "devices": [d.to_dict() for d in self.devices],
        }


def _ip_sort_key(ip: str):
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def normalize_mac(mac: str) -> str:
    return mac.lower().replace("-", ":")


def get_local_ip() -> str:
    """Best-effort primary local IPv4 address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def get_self_mac() -> str:
    node = uuid.getnode()
    return ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in range(40, -1, -8))


def get_default_gateway() -> Optional[str]:
    try:
        if IS_WINDOWS:
            out = subprocess.run(
                ["ipconfig"], capture_output=True, text=True
            ).stdout
            gw = None
            for line in out.splitlines():
                if "Default Gateway" in line:
                    m = _IP_RE.search(line)
                    if m and m.group(0) != "0.0.0.0":
                        gw = m.group(0)
            return gw
        out = subprocess.run(["ip", "route"], capture_output=True, text=True).stdout
        m = re.search(r"default via (" + _IP_RE.pattern + ")", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def _mask_to_prefix(mask: str) -> Optional[int]:
    try:
        return sum(bin(int(o)).count("1") for o in mask.split("."))
    except Exception:
        return None


def detect_prefix(local_ip: str) -> Optional[int]:
    """Read the active adapter's subnet prefix length from the OS."""
    try:
        if IS_WINDOWS:
            out = subprocess.run(
                ["ipconfig"], capture_output=True, text=True
            ).stdout
            lines = out.splitlines()
            for i, line in enumerate(lines):
                if "IPv4 Address" in line and local_ip in line:
                    for j in range(i, min(i + 4, len(lines))):
                        if "Subnet Mask" in lines[j]:
                            m = _IP_RE.search(lines[j])
                            if m:
                                return _mask_to_prefix(m.group(0))
            return None

        if IS_MAC:
            out = subprocess.run(
                ["ifconfig"], capture_output=True, text=True
            ).stdout
            for line in out.splitlines():
                if f"inet {local_ip} " in line:
                    m = re.search(r"netmask (0x[0-9a-fA-F]+)", line)
                    if m:
                        return bin(int(m.group(1), 16)).count("1")
            return None

        # Linux: try `ip` first, then fall back to `ifconfig`.
        try:
            out = subprocess.run(
                ["ip", "-o", "-f", "inet", "addr", "show"],
                capture_output=True, text=True,
            ).stdout
            m = re.search(re.escape(local_ip) + r"/(\d+)", out)
            if m:
                return int(m.group(1))
        except FileNotFoundError:
            pass

        out = subprocess.run(
            ["ifconfig"], capture_output=True, text=True
        ).stdout
        for line in out.splitlines():
            if f"inet {local_ip} " in line or f"inet addr:{local_ip} " in line:
                m = re.search(r"(?:netmask|Mask:)\s*(" + _IP_RE.pattern + ")", line)
                if m:
                    return _mask_to_prefix(m.group(1))
    except Exception:
        pass
    return None


def guess_subnet(local_ip: str, prefix: int = 24) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(f"{local_ip}/{prefix}", strict=False)


def _ping(ip: str, timeout_ms: int = 600) -> bool:
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        r = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        return r.returncode == 0
    except Exception:
        return False


def ping_hosts(hosts: List[str], workers: int = 128,
               timeout_ms: int = 600) -> None:
    if not hosts:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(lambda ip: _ping(ip, timeout_ms), hosts))


def read_arp_table() -> dict:
    table: dict = {}
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    except Exception:
        return table
    for line in out.splitlines():
        mac_m = _MAC_RE.search(line)
        ip_m = _IP_RE.search(line)
        if not (mac_m and ip_m):
            continue
        mac = normalize_mac(mac_m.group(0))
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        table[ip_m.group(0)] = mac
    return table


def _scapy_scan(targets, timeout: int = 3) -> dict:
    # ARP REQUEST (op=1) broadcast = standard neighbour discovery.
    from scapy.all import ARP, Ether, srp  # type: ignore

    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst=targets)
    answered, _ = srp(pkt, timeout=timeout, verbose=0)
    table: dict = {}
    for _, reply in answered:
        table[reply.psrc] = normalize_mac(reply.hwsrc)
    return table


def resolve_hostname(ip: str, timeout: float = 1.0) -> Optional[str]:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(old)


def lookup_vendor(mac: str) -> Optional[str]:
    if _mac_lookup is None:
        return None
    try:
        return _mac_lookup.lookup(mac)
    except Exception:
        return None


def _build_targets(network, local_ip, gateway, full):
    """Pick which addresses to actively probe, and a note if trimmed."""
    if network.num_addresses <= LARGE_NETWORK_THRESHOLD or full:
        return [str(h) for h in network.hosts()], False, None

    subnets = {ipaddress.ip_network(f"{local_ip}/24", strict=False)}
    if gateway:
        try:
            subnets.add(ipaddress.ip_network(f"{gateway}/24", strict=False))
        except ValueError:
            pass
    hosts = []
    for sub in subnets:
        hosts.extend(str(h) for h in sub.hosts())

    note = (
        f"Large network ({network.with_prefixlen}). Swept the local and "
        f"gateway /24 ranges only; other devices may exist elsewhere. "
        f"Known hosts from the ARP cache are still included."
    )
    return hosts, True, note


def scan(prefix: Optional[int] = None, method: str = "arp",
         resolve_names: bool = True, vendors: bool = True,
         full: bool = False) -> ScanResult:
    """Scan the local network.

    prefix=None auto-detects the real subnet mask from the OS.
    """
    local_ip = get_local_ip()
    gateway = get_default_gateway()

    detected = detect_prefix(local_ip)
    used_prefix = prefix if prefix else (detected or 24)
    network = guess_subnet(local_ip, used_prefix)

    targets, truncated, note = _build_targets(network, local_ip, gateway, full)

    if method == "scapy":
        found = _scapy_scan(targets)
    else:
        ping_hosts(targets)
        found = read_arp_table()

    # Keep only addresses inside the detected network.
    table = {ip: mac for ip, mac in found.items()
             if ipaddress.ip_address(ip) in network}

    # Always make sure this machine itself is listed.
    if local_ip not in table:
        table[local_ip] = get_self_mac()

    devices = []
    for ip in sorted(table, key=_ip_sort_key):
        dev = Device(ip=ip, mac=table[ip])
        dev.is_self = ip == local_ip
        dev.is_gateway = gateway is not None and ip == gateway
        if vendors:
            dev.vendor = lookup_vendor(dev.mac)
        devices.append(dev)

    if resolve_names:
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
            names = list(ex.map(lambda d: resolve_hostname(d.ip), devices))
        for dev, name in zip(devices, names):
            dev.hostname = name

    return ScanResult(
        devices=devices,
        local_ip=local_ip,
        gateway=gateway,
        prefix=used_prefix,
        network=network.with_prefixlen,
        hosts_scanned=len(targets),
        truncated=truncated,
        note=note,
    )
