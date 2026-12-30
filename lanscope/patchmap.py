"""Missing-patch cross-reference for authenticated Linux scans.

Given the installed packages read over SSH, this maps each (package, version)
to published distribution security advisories using the OSV.dev API (free, no
key). OSV aggregates Ubuntu (USN), Debian (DSA/DLA) and Alpine advisories, so a
result reads as "package X is affected by USN-.../CVE-..., fixed in version Y"
instead of a generic version guess. This is the credentialed, patch-level view
a vulnerability scanner gives.

Network calls go to api.osv.dev. If it is unreachable, assess_packages returns
an empty list and the rest of the scan is unaffected.
"""

from __future__ import annotations

import json
import urllib.request
from typing import List, Optional

_OSV_BATCH = "https://api.osv.dev/v1/querybatch"
_OSV_VULN = "https://api.osv.dev/v1/vulns/"

# distro id (from /etc/os-release ID=) -> OSV ecosystem name
_ECOSYSTEM = {
    "ubuntu": "Ubuntu", "debian": "Debian", "alpine": "Alpine",
    "rocky": "Rocky Linux", "almalinux": "AlmaLinux",
}

_MAX_DETAIL = 40  # cap per-vuln detail fetches so one scan stays bounded


def ecosystem_for(os_id: Optional[str]) -> Optional[str]:
    return _ECOSYSTEM.get((os_id or "").lower())


def _post(url: str, payload: dict, timeout: float) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _get(url: str, timeout: float) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _severity_of(vuln: dict) -> tuple:
    """Return (severity_label, score_or_None) from an OSV vuln record."""
    for s in vuln.get("severity", []) or []:
        vec = s.get("score", "")
        if vec.startswith("CVSS:3"):
            try:
                from cvss import CVSS3
                c = CVSS3(vec)
                return c.severities()[0].lower(), c.base_score
            except Exception:
                pass
    db = vuln.get("database_specific", {}) or {}
    lab = (db.get("severity") or "").lower()
    if lab in ("critical", "high", "medium", "moderate", "low"):
        return ("medium" if lab == "moderate" else lab), None
    return "medium", None  # advisories without a score still matter


def _fixed_version(vuln: dict, pkg: str) -> Optional[str]:
    for aff in vuln.get("affected", []) or []:
        if aff.get("package", {}).get("name") != pkg:
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if ev.get("fixed"):
                    return ev["fixed"]
    return None


def assess_packages(os_id: Optional[str], packages: List[tuple], timeout: float = 15.0) -> dict:
    """packages: list of (name, version). Returns {ok, ecosystem, findings:[...]}."""
    eco = ecosystem_for(os_id)
    if not eco:
        return {"ok": False, "error": f"no OSV ecosystem mapping for '{os_id}'", "findings": []}
    pkgs = [(n, v) for n, v in packages if n and v]
    if not pkgs:
        return {"ok": True, "ecosystem": eco, "findings": []}

    queries = [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v in pkgs]
    try:
        res = _post(_OSV_BATCH, {"queries": queries}, timeout)
    except Exception as exc:
        return {"ok": False, "error": f"OSV unreachable: {exc}", "findings": []}

    # collect (package, version, vuln_id) for hits
    hits = []
    for (name, ver), r in zip(pkgs, res.get("results", [])):
        for v in (r.get("vulns") or []):
            hits.append((name, ver, v.get("id")))

    findings: List[dict] = []
    detail_cache: dict = {}
    _RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for name, ver, vid in hits:
        if not vid:
            continue
        if vid not in detail_cache:
            if len(detail_cache) >= _MAX_DETAIL:
                # beyond the cap, record the advisory id without details
                findings.append({"severity": "medium", "title": f"{vid} — {name} {ver}",
                                 "detail": f"{name} {ver} is affected by {vid} (details not fetched; cap reached)."})
                continue
            try:
                detail_cache[vid] = _get(_OSV_VULN + vid, timeout)
            except Exception:
                detail_cache[vid] = {}
        v = detail_cache[vid]
        sev, score = _severity_of(v) if v else ("medium", None)
        fixed = _fixed_version(v, name) if v else None
        aliases = ", ".join(a for a in (v.get("aliases") or []) if a.startswith("CVE"))[:60]
        summary = (v.get("summary") or v.get("details") or "")[:160]
        detail = f"{name} {ver} affected by {vid}"
        if aliases:
            detail += f" ({aliases})"
        if fixed:
            detail += f"; fixed in {fixed}"
        if summary:
            detail += f". {summary}"
        findings.append({"severity": sev, "title": f"Missing patch: {name} {ver} ({vid})",
                         "detail": detail, "score": score})
    findings.sort(key=lambda f: _RANK.get(f["severity"], 9))
    return {"ok": True, "ecosystem": eco, "advisories": len(findings), "findings": findings}
