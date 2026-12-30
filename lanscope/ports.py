"""TCP port scanning and banner grabbing for hosts on your own network.

Uses ordinary TCP connect() calls (no raw sockets, no admin rights). This is
the same thing any client does when it opens a connection, so it only tells
you which services are reachable on a host you are allowed to probe.
"""

from __future__ import annotations

import concurrent.futures
import re
import socket
from dataclasses import asdict, dataclass
from typing import List, Optional

# A broad set of commonly-open service ports (nmap-style top list). Blank scans
# use this; for a thorough sweep type a range like 1-65535 (or use Full scan).
COMMON_PORTS = sorted(set([
    21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 123,
    135, 137, 139, 143, 161, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1521, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2181, 2222, 2375, 2376, 3000, 3128, 3268, 3306, 3389, 3690, 4444,
    4567, 4711, 4786, 4899, 5000, 5001, 5009, 5060, 5101, 5190, 5357, 5432,
    5555, 5601, 5631, 5666, 5672, 5800, 5900, 5985, 5986, 6000, 6001, 6379,
    6443, 6646, 6667, 7000, 7001, 7070, 7777, 8000, 8008, 8009, 8080, 8081,
    8083, 8088, 8089, 8443, 8888, 9000, 9001, 9090, 9100, 9200, 9300, 9418,
    9999, 10000, 11211, 27017, 27018, 28017, 49152, 49153, 49154,
]))

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 123: "ntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 3306: "mysql", 3389: "rdp",
    5060: "sip", 5432: "postgres", 5900: "vnc", 6379: "redis", 8000: "http-alt",
    8080: "http-alt", 8443: "https-alt", 9000: "http-alt", 9100: "printer",
    27017: "mongodb",
}


@dataclass
class PortResult:
    port: int
    state: str
    service: Optional[str] = None
    banner: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


_HTTP_PORTS = (80, 8080, 8000, 8443, 443, 9000, 8888)


def _grab_banner(sock: socket.socket, port: int) -> Optional[str]:
    try:
        sock.settimeout(1.5)
        if port in _HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(1024)
        text = data.decode("latin-1", "replace")
        if port in _HTTP_PORTS:
            for line in text.splitlines():
                if line.lower().startswith("server:"):
                    return line.split(":", 1)[1].strip()[:200]
        for line in text.splitlines():
            if line.strip():
                return line.strip()[:200]
        return None
    except Exception:
        return None


# Patterns: banner -> (product, version). First match wins.
_VERSION_PATTERNS = [
    (re.compile(r"OpenSSH\D{0,20}?([0-9][\w.\-]*)", re.I), "OpenSSH"),
    (re.compile(r"\bSSH-2\.0-([^\s_]+)", re.I), "SSH"),
    (re.compile(r"Apache(?:/| )([0-9][\w.]*)", re.I), "Apache httpd"),
    (re.compile(r"nginx/([0-9][\w.]*)", re.I), "nginx"),
    (re.compile(r"Microsoft-IIS/([0-9][\w.]*)", re.I), "Microsoft IIS"),
    (re.compile(r"vsftpd ([0-9][\w.]*)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD ([0-9][\w.]*)", re.I), "ProFTPD"),
    (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd"),
    (re.compile(r"Exim ([0-9][\w.]*)", re.I), "Exim"),
    (re.compile(r"Postfix", re.I), "Postfix"),
    (re.compile(r"MySQL[ /\-]?([0-9][\w.]*)", re.I), "MySQL"),
    (re.compile(r"MariaDB[ /\-]?([0-9][\w.]*)", re.I), "MariaDB"),
    (re.compile(r"PostgreSQL ([0-9][\w.]*)", re.I), "PostgreSQL"),
    (re.compile(r"Redis.{0,20}?version:?([0-9][\w.]*)", re.I | re.S), "Redis"),
    (re.compile(r"Dovecot", re.I), "Dovecot"),
    (re.compile(r"\bPHP/([0-9][\w.]*)", re.I), "PHP"),
]


def service_version(banner: Optional[str], service: Optional[str] = None) -> dict:
    """Best-effort product + version from a banner, and a CVE search keyword."""
    out: dict = {"product": None, "version": None, "keyword": None}
    if not banner:
        return out
    for rx, product in _VERSION_PATTERNS:
        m = rx.search(banner)
        if m:
            ver = m.group(1) if m.groups() else None
            out["product"] = product
            out["version"] = ver
            out["keyword"] = f"{product} {ver}".strip() if ver else product
            return out
    return out


import errno as _errno

# errno values that mean "the host actively refused" => definitively closed
_REFUSED = {_errno.ECONNREFUSED, 10061, _errno.ECONNRESET, 10054}


def _scan_one(host: str, port: int, timeout: float, retries: int = 1) -> Optional[PortResult]:
    """Connect-scan one port. A timeout/filtered result is retried (packets get
    dropped over lossy links like a VPN), but an active refusal is trusted as
    closed and not retried. This recovers open-but-slow ports that a single
    aggressive pass misses."""
    t = timeout
    for attempt in range(retries + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(t)
        try:
            rc = sock.connect_ex((host, port))
            if rc == 0:
                banner = _grab_banner(sock, port)
                return PortResult(port=port, state="open",
                                  service=PORT_NAMES.get(port), banner=banner)
            if rc in _REFUSED:
                return None  # closed, no point retrying
        except socket.timeout:
            pass  # filtered / dropped -> retry
        except Exception:
            return None
        finally:
            sock.close()
        t = t * 1.6  # give the retry more time
    return None


def scan_ports(host: str, ports: Optional[List[int]] = None,
               timeout: float = 1.0, workers: Optional[int] = None) -> List[dict]:
    """Return the open ports on a single host.

    Concurrency auto-scales with the number of ports so a full 1-65535 sweep
    stays reasonably fast (a connect scan is I/O-bound).
    """
    ports = ports or COMMON_PORTS
    if workers is None:
        # moderate concurrency: too many simultaneous connects over a VPN/tunnel
        # cause SYN drops and false negatives. Reliability over raw speed.
        workers = min(max(64, len(ports) // 40), 256)
    results: List[PortResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(_scan_one, host, p, timeout) for p in ports]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                results.append(res)
    results.sort(key=lambda r: r.port)
    return [r.to_dict() for r in results]


# Ports that widen attack surface notably if exposed.
RISKY_PORTS = {23: 4, 21: 3, 3389: 4, 445: 4, 135: 3, 139: 3, 5900: 4,
               3306: 3, 5432: 3, 6379: 4, 27017: 4, 1433: 3, 9200: 3, 11211: 4,
               2049: 3, 161: 2, 512: 3, 513: 3, 514: 3}


def risk_score(open_ports: List[dict]) -> dict:
    """Rough attack-surface score (0-100) from the open ports of a host."""
    score = 0
    reasons = []
    for p in open_ports:
        port = p.get("port")
        w = RISKY_PORTS.get(port, 1)
        score += w
        if port in RISKY_PORTS:
            reasons.append(f"{port}/{p.get('service') or 'tcp'} exposed")
    level = "low"
    if score >= 12:
        level = "critical"
    elif score >= 7:
        level = "high"
    elif score >= 3:
        level = "medium"
    return {"score": min(score * 6, 100), "level": level,
            "open_count": len(open_ports), "reasons": reasons}


def parse_ports(spec: str) -> List[int]:
    """Parse a port spec like '22,80,443' or '1-1024'."""
    out: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    return [p for p in out if 1 <= p <= 65535]
