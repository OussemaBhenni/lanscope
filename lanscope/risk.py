"""Risk prioritisation model.

Turns a flat list of findings into a ranked view by combining two axes:

  severity  : how bad the issue is   (critical/high/medium/low/info)
  exposure  : how reachable it is     (internet-facing > LAN > local-only),
              nudged up for a remotely reachable network service and for a
              finding that is remotely exploitable.

risk = severity_weight * exposure_factor, mapped to a 0-100 score and a
priority band (P1-P4). This is a transparent heuristic, not a CVSS
environmental score, but it answers "what do I fix first".

Exploitability intel (threat_intel.py) then multiplies the score:
  kev=True   x1.5  confirmed exploited in the wild (CISA KEV)
  epss>=0.5  x1.35 exploitation very likely within 30 days (FIRST EPSS)
  epss>=0.1  x1.2  exploitation likely
Findings without intel (kev/epss absent or None) score exactly as before.
"""

from __future__ import annotations

from typing import List

_SEV_WEIGHT = {"critical": 40, "high": 28, "medium": 16, "low": 6, "info": 1}
_EXPOSURE = {"internet": 2.5, "lan": 1.6, "local": 1.0, "unknown": 1.3}

# words that hint a finding is about a network-reachable service
_NET_HINT = ("port ", "tls", "ssl", "http", "smb", "rdp", "protocol", "cipher",
             "heartbleed", "robot", "certificate", "exposed")


def _exposure_for(finding: dict, default: str) -> str:
    exp = finding.get("exposure")
    if exp in _EXPOSURE:
        return exp
    title = (finding.get("title", "") + " " + finding.get("detail", "")).lower()
    if any(h in title for h in _NET_HINT):
        return default if default != "local" else "lan"
    return default


def _intel_boost(finding: dict):
    """(multiplier, [reasons]) from KEV/EPSS fields; (1.0, []) without intel."""
    boost, reasons = 1.0, []
    if finding.get("kev") is True:
        boost *= 1.5
        reasons.append("CISA KEV: known exploited (x1.5)")
    epss = finding.get("epss")
    if isinstance(epss, (int, float)) and not isinstance(epss, bool):
        epss = min(max(float(epss), 0.0), 1.0)
        if epss >= 0.5:
            boost *= 1.35
            reasons.append(f"EPSS {epss:.0%}: exploitation very likely (x1.35)")
        elif epss >= 0.1:
            boost *= 1.2
            reasons.append(f"EPSS {epss:.0%}: exploitation likely (x1.2)")
    return boost, reasons


def _band(score: float) -> str:
    if score >= 70:
        return "P1"
    if score >= 45:
        return "P2"
    if score >= 20:
        return "P3"
    return "P4"


def score_findings(findings: List[dict], default_exposure: str = "lan") -> dict:
    """Annotate each finding with risk score/band/exposure and return a ranked copy."""
    ranked = []
    for f in findings:
        sev = str(f.get("severity", "info")).lower()
        exp = _exposure_for(f, default_exposure)
        boost, reasons = _intel_boost(f)
        raw = _SEV_WEIGHT.get(sev, 1) * _EXPOSURE.get(exp, 1.3) * boost
        score = int(min(round(raw), 100))
        g = dict(f)
        g["exposure"] = exp
        g["risk"] = score
        g["priority"] = _band(score)
        if reasons:
            g["intel_boost"] = round(boost, 3)
            g["risk_factors"] = reasons
        ranked.append(g)
    ranked.sort(key=lambda x: x["risk"], reverse=True)
    bands: dict = {}
    for g in ranked:
        bands[g["priority"]] = bands.get(g["priority"], 0) + 1
    top = ranked[0]["risk"] if ranked else 0
    overall = ("critical" if top >= 70 else "high" if top >= 45
               else "medium" if top >= 20 else "low")
    return {"findings": ranked, "bands": bands, "overall": overall,
            "max_risk": top, "count": len(ranked)}
