"""Host vulnerability assessment (defensive, authorized scope only).

Ties the pieces together for a host you are allowed to check: scan the open
ports, guess each service's product and version from its banner, and look up
the CVEs that apply to that version. The goal is to find weak points on your
own systems so you can patch them. It identifies; it does not exploit.
"""

from __future__ import annotations

from typing import List, Optional

from . import cve, eol
from .ports import risk_score, scan_ports, service_version


def audit_host(host: str, ports: Optional[List[int]] = None,
               timeout: float = 1.0, cve_limit: int = 5,
               do_cve: bool = True) -> dict:
    open_ports = scan_ports(host, ports, timeout)
    cache: dict = {}
    findings = []
    for p in open_ports:
        sv = service_version(p.get("banner"), p.get("service"))
        entry = {**p, **sv, "cves": []}
        if sv.get("product") and sv.get("version"):
            entry["support"] = eol.assess(sv["product"], sv["version"])
        if do_cve and sv.get("product") and sv.get("version"):
            key = f"{sv['product']}|{sv['version']}"
            if key not in cache:
                res = cve.search_product(sv["product"], sv["version"], cve_limit)
                cache[key] = res.get("cves", [])
                if res.get("error"):
                    entry["cve_error"] = res["error"]
                if res.get("note"):
                    entry["cve_note"] = res["note"]
            entry["cves"] = cache[key]
        findings.append(entry)

    total_cves = sum(len(f["cves"]) for f in findings)
    identified = [f for f in findings if f.get("version")]
    eol_count = sum(1 for f in findings if (f.get("support") or {}).get("status") == "eol")
    return {
        "host": host,
        "risk": risk_score(open_ports),
        "open_count": len(open_ports),
        "identified_services": len(identified),
        "total_cves": total_cves,
        "eol_count": eol_count,
        "ports": findings,
    }
