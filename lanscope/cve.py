"""CVE correlation via the NVD 2.0 API (defensive).

Two modes:

* search(keyword): free-text search. Coarse, can over- or under-match.
* search_product(product, version): VERSION-ACCURATE. Builds a CPE for known
  products and asks NVD which CVEs apply to that exact version
  (virtualMatchString). This removes most false positives (e.g. 20-year-old
  Windows RPC CVEs matching a modern host) and catches real ones that a
  keyword misses (e.g. an old Oracle version).

Results are enriched with real-world exploitability (CISA KEV + FIRST EPSS,
see threat_intel.py) and sorted KEV first, then EPSS, then CVSS — a known-
exploited CVE outranks a merely critical one. If those feeds are unreachable
the CVEs are still returned, with unknown intel and a note.

Lookup only; it never exploits anything. Needs internet access at runtime.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import List, Optional

from . import threat_intel

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# product name (substring, lower-case) -> CPE "part:vendor:product"
CPE_MAP = [
    ("openssh", "a:openbsd:openssh"),
    ("apache", "a:apache:http_server"),
    ("nginx", "a:nginx:nginx"),
    ("internet information", "a:microsoft:internet_information_services"),
    ("iis", "a:microsoft:internet_information_services"),
    ("mariadb", "a:mariadb:mariadb"),
    ("mysql", "a:oracle:mysql"),
    ("postgre", "a:postgresql:postgresql"),
    ("oracle", "a:oracle:database_server"),
    ("exim", "a:exim:exim"),
    ("proftpd", "a:proftpd:proftpd"),
    ("vsftpd", "a:vsftpd:vsftpd"),
    ("postfix", "a:postfix:postfix"),
    ("dovecot", "a:dovecot:dovecot"),
    ("redis", "a:redis:redis"),
    ("php", "a:php:php"),
]


def _get(url: str, timeout: float):
    req = urllib.request.Request(url, headers={"User-Agent": "LanScope/0.6"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _summarize(cve: dict) -> dict:
    descs = cve.get("descriptions", [])
    desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    score, sev = None, None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            d0 = metrics[key][0].get("cvssData", {})
            score = d0.get("baseScore")
            sev = d0.get("baseSeverity") or metrics[key][0].get("baseSeverity")
            # Derive a missing score/severity from the CVSS vector when possible.
            if (score is None or sev is None) and d0.get("vectorString"):
                try:
                    from cvss import CVSS3
                    c = CVSS3(d0["vectorString"])
                    score = score if score is not None else c.base_score
                    sev = sev or c.severities()[0]
                except Exception:
                    pass
            break
    if sev is None and isinstance(score, (int, float)):
        sev = ("CRITICAL" if score >= 9 else "HIGH" if score >= 7
               else "MEDIUM" if score >= 4 else "LOW")
    return {"id": cve.get("id"), "score": score, "severity": sev, "summary": desc[:240]}


def _vtuple(v: str):
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums) if nums else None


def _applies(cve: dict, cpe_base: str, version: str) -> bool:
    """True only if `version` genuinely falls in a CVE's declared CPE range.

    Drops the big source of false positives: old CVEs tagged 'all versions'
    (version '*' with no start/end bound), which otherwise match everything.
    """
    target = _vtuple(version)
    if target is None:
        return True
    prefix = "cpe:2.3:" + cpe_base + ":"
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "")
                if not crit.startswith(prefix):
                    continue
                parts = crit.split(":")
                cver = parts[5] if len(parts) > 5 else "*"
                vs_i, vs_e = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                ve_i, ve_e = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                has_range = any([vs_i, vs_e, ve_i, ve_e])
                if cver not in ("*", "-"):
                    if _vtuple(cver) == target:
                        return True
                    continue
                if has_range:
                    ok = True
                    if vs_i and _vtuple(vs_i) and target < _vtuple(vs_i): ok = False
                    if vs_e and _vtuple(vs_e) and target <= _vtuple(vs_e): ok = False
                    if ve_i and _vtuple(ve_i) and target > _vtuple(ve_i): ok = False
                    if ve_e and _vtuple(ve_e) and target >= _vtuple(ve_e): ok = False
                    if ok:
                        return True
                    continue
                # version '*' with no range = "all versions": unreliable, skip
    return False


def _parse(data: dict, limit: int) -> List[dict]:
    out = [_summarize(item.get("cve", {})) for item in data.get("vulnerabilities", [])[:limit]]
    out.sort(key=lambda c: c["score"] or 0, reverse=True)
    return out


def _cpe_for(product: Optional[str]) -> Optional[str]:
    p = (product or "").lower()
    for key, cpe in CPE_MAP:
        if key in p:
            return cpe
    return None


def _clean_version(version: Optional[str]) -> Optional[str]:
    m = re.match(r"[0-9]+(?:\.[0-9]+)*", version or "")
    return m.group(0) if m else None


def search(keyword: str, limit: int = 8, timeout: float = 12.0) -> dict:
    keyword = (keyword or "").strip()
    if not keyword:
        return {"keyword": keyword, "cves": [], "error": "empty keyword"}
    q = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": limit})
    try:
        data = _get(f"{NVD_URL}?{q}", timeout)
    except Exception as exc:
        return {"keyword": keyword, "cves": [], "error": f"NVD lookup failed: {exc}"}
    cves = threat_intel.enrich_cves(_parse(data, limit),
                                    timeout=min(8.0, timeout))
    return {"keyword": keyword, "count": len(cves), "cves": cves}


def search_product(product: Optional[str], version: Optional[str],
                   limit: int = 8, timeout: float = 15.0) -> dict:
    """Version-accurate lookup. Returns a clear note when no CPE is known so we
    don't spam irrelevant keyword matches."""
    cpe = _cpe_for(product)
    ver = _clean_version(version)
    if not cpe or not ver:
        return {"product": product, "version": version, "cves": [],
                "note": "No version-accurate CVE source for this service. "
                        "Use OpenVAS or Nessus to verify it."}
    vms = f"cpe:2.3:{cpe}:{ver}:*:*:*:*:*:*:*"
    # ask NVD for more than we show, since we filter out over-broad matches
    q = urllib.parse.urlencode({"virtualMatchString": vms, "resultsPerPage": 60})
    try:
        data = _get(f"{NVD_URL}?{q}", timeout)
    except Exception as exc:
        return {"product": product, "version": version, "cves": [],
                "cpe": vms, "error": f"NVD lookup failed: {exc}"}
    kept = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        if _applies(cve, cpe, ver):
            kept.append(_summarize(cve))
    # Enrich before truncating: a KEV-listed CVE must make the cut even if
    # its CVSS score alone would have ranked it below the limit.
    kept = threat_intel.enrich_cves(kept, timeout=min(8.0, timeout))[:limit]
    return {"product": product, "version": version, "cpe": vms,
            "count": len(kept), "cves": kept,
            "note": None if kept else "No CVE recorded for this exact version (good sign)."}
