"""DNS inspection (defensive / analysis).

Looks up the records of a domain you care about and reports the resolver in
use. With dnspython installed it reads A/AAAA/MX/NS/TXT/SRV/CNAME and checks
for a DNSSEC signature; without it, it falls back to the standard library for
A/AAAA and reverse (PTR) lookups.
"""

from __future__ import annotations

import socket
from typing import Dict, List

try:
    import dns.resolver  # type: ignore
    import dns.reversename  # type: ignore
    _HAVE_DNSPYTHON = True
except Exception:
    _HAVE_DNSPYTHON = False

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "SOA"]


def _stdlib_lookup(domain: str) -> dict:
    out: Dict[str, List[str]] = {"A": [], "AAAA": []}
    try:
        for info in socket.getaddrinfo(domain, None):
            family, _, _, _, sockaddr = info[0], info[1], info[2], info[3], info[4]
            addr = sockaddr[0]
            if ":" in addr:
                if addr not in out["AAAA"]:
                    out["AAAA"].append(addr)
            elif addr not in out["A"]:
                out["A"].append(addr)
    except Exception as exc:
        out["error"] = str(exc)
    return out


def lookup(domain: str) -> dict:
    result: dict = {"domain": domain, "records": {}, "dnssec": None,
                    "resolver": get_resolvers(), "engine": "dnspython" if _HAVE_DNSPYTHON else "stdlib"}
    if not _HAVE_DNSPYTHON:
        result["records"] = _stdlib_lookup(domain)
        result["note"] = "Install dnspython for MX/NS/TXT/SRV and DNSSEC checks."
        return result

    resolver = dns.resolver.Resolver()
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype, raise_on_no_answer=False)
            vals = [r.to_text() for r in answers] if answers.rrset else []
            if vals:
                result["records"][rtype] = vals
        except Exception:
            continue

    try:
        answers = resolver.resolve(domain, "A", want_dnssec=True)
        result["dnssec"] = any(getattr(r, "rdtype", None) == 46 for r in answers.response.answer for r in r)  # RRSIG=46
    except Exception:
        try:
            resolver.resolve(domain, "DNSKEY")
            result["dnssec"] = True
        except Exception:
            result["dnssec"] = False
    return result


def reverse(ip: str) -> dict:
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip)
        return {"ip": ip, "hostname": host}
    except Exception as exc:
        return {"ip": ip, "hostname": None, "error": str(exc)}


def get_resolvers() -> List[str]:
    """Best-effort list of the system DNS servers."""
    servers: List[str] = []
    if _HAVE_DNSPYTHON:
        try:
            servers = list(dns.resolver.Resolver().nameservers)
        except Exception:
            pass
    if not servers:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("nameserver"):
                        servers.append(line.split()[1])
        except Exception:
            pass
    return servers
