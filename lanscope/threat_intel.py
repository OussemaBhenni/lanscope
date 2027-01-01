"""Exploitability enrichment for CVEs: CISA KEV + FIRST EPSS (defensive).

CVSS says how bad a vulnerability *would* be; it says nothing about whether
anyone is exploiting it. Two free, keyless public feeds close that gap:

* CISA KEV (Known Exploited Vulnerabilities): CVEs confirmed exploited in
  the wild, with the date CISA added them and known ransomware use.
* FIRST EPSS: a daily probability (0-1) that a CVE will be exploited in
  the next 30 days, plus its percentile among all scored CVEs.

`enrich_cves` annotates CVE dicts (as produced by `cve.py`) with `kev`,
`kev_date_added`, `kev_ransomware`, `epss`, `epss_percentile` and an
explainable `priority`, then sorts KEV first, then EPSS, then CVSS.

Stdlib only. Short timeouts, and any network failure degrades gracefully:
the CVEs come back with unknown (None) intel and an `intel_note`, never
with a fabricated "not exploited". Parsing is kept separate from fetching
and the fetcher is injectable, so tests run fully offline.
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"

# The KEV catalogue is ~1 MB and changes at most daily; cache it in memory
# so an assessment with many services downloads it once, not per service.
KEV_TTL_SECONDS = 12 * 3600
_kev_cache: Dict = {"expires": 0.0, "data": None}

Fetcher = Callable[[str, float], dict]


def _fetch_json(url: str, timeout: float) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "LanScope/0.6"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def clear_cache() -> None:
    """Drop the in-memory KEV cache (used by tests)."""
    _kev_cache["expires"] = 0.0
    _kev_cache["data"] = None


# ------------------------------------------------------------------- parsing
def parse_kev(data: dict) -> Dict[str, dict]:
    """KEV catalogue JSON -> {CVE_ID: {date_added, due_date, ransomware}}."""
    out: Dict[str, dict] = {}
    for v in (data or {}).get("vulnerabilities", []) or []:
        cve_id = (v.get("cveID") or "").strip().upper()
        if not cve_id:
            continue
        out[cve_id] = {
            "date_added": v.get("dateAdded"),
            "due_date": v.get("dueDate"),
            # KEV encodes this as "Known" / "Unknown".
            "ransomware": str(v.get("knownRansomwareCampaignUse") or "")
            .strip().lower() == "known",
        }
    return out


def _as_float(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_epss(data: dict) -> Dict[str, dict]:
    """EPSS API JSON -> {CVE_ID: {epss, percentile, date}} (floats 0-1)."""
    out: Dict[str, dict] = {}
    for row in (data or {}).get("data", []) or []:
        cve_id = (row.get("cve") or "").strip().upper()
        epss = _as_float(row.get("epss"))
        if not cve_id or epss is None:
            continue
        out[cve_id] = {"epss": epss,
                       "percentile": _as_float(row.get("percentile")),
                       "date": row.get("date")}
    return out


# ------------------------------------------------------------------- fetching
def get_kev(fetcher: Optional[Fetcher] = None,
            timeout: float = 8.0) -> Dict[str, dict]:
    """Parsed KEV catalogue, cached in memory for KEV_TTL_SECONDS.

    An injected fetcher bypasses the cache (deterministic tests). Raises on
    network/parse failure; callers decide how to degrade.
    """
    if fetcher is not None:
        return parse_kev(fetcher(KEV_URL, timeout))
    now = time.time()
    if _kev_cache["data"] is not None and now < _kev_cache["expires"]:
        return _kev_cache["data"]
    data = parse_kev(_fetch_json(KEV_URL, timeout))
    _kev_cache["data"] = data
    _kev_cache["expires"] = now + KEV_TTL_SECONDS
    return data


def get_epss(cve_ids: List[str], fetcher: Optional[Fetcher] = None,
             timeout: float = 8.0) -> Dict[str, dict]:
    """EPSS scores for `cve_ids`, one batched request per 100 ids."""
    fetch = fetcher or _fetch_json
    ids = [c.strip().upper() for c in cve_ids if c and c.strip()]
    out: Dict[str, dict] = {}
    for i in range(0, len(ids), 100):
        q = urllib.parse.urlencode({"cve": ",".join(ids[i:i + 100])})
        out.update(parse_epss(fetch(f"{EPSS_URL}?{q}", timeout)))
    return out


# --------------------------------------------------------------- prioritising
def priority_for(kev: Optional[bool], epss: Optional[float],
                 score: Optional[float]) -> str:
    """Explainable priority band: the band plus *why*, in one string."""
    if kev:
        return "P1 · KEV — known exploited in the wild, patch first"
    if epss is not None and epss >= 0.5:
        return f"P1 · EPSS {epss:.0%} — exploitation very likely"
    if epss is not None and epss >= 0.1:
        return f"P2 · EPSS {epss:.0%} — exploitation likely"
    if score is not None and score >= 9:
        return f"P2 · CVSS {score:g} — critical severity, no exploit signal"
    if score is not None and score >= 7:
        return f"P3 · CVSS {score:g} — high severity, no exploit signal"
    if epss is not None:
        return f"P4 · EPSS {epss:.1%} — exploitation unlikely"
    return "P4 · no exploit signal (KEV/EPSS unavailable or absent)"


def _sort_key(cve: dict):
    # KEV first (unknown counts as not-KEV for ordering only), then EPSS
    # descending (unknown last), then CVSS descending.
    return (0 if cve.get("kev") else 1,
            -(cve["epss"] if cve.get("epss") is not None else -1.0),
            -(cve.get("score") or 0))


def enrich_cves(cves: List[dict], fetcher: Optional[Fetcher] = None,
                timeout: float = 8.0) -> List[dict]:
    """Annotate + sort CVE dicts by real-world exploitability.

    Never raises and never invents intel: a failed feed leaves its fields
    None and adds an `intel_note` explaining the degradation. Input dicts
    are not mutated.
    """
    out = [dict(c) for c in cves]
    if not out:
        return out
    ids = [c.get("id") or "" for c in out]

    kev_map: Optional[Dict[str, dict]] = None
    epss_map: Optional[Dict[str, dict]] = None
    notes: List[str] = []
    try:
        kev_map = get_kev(fetcher=fetcher, timeout=timeout)
    except Exception:
        notes.append("CISA KEV unavailable (offline?) — KEV status unknown")
    try:
        epss_map = get_epss(ids, fetcher=fetcher, timeout=timeout)
    except Exception:
        notes.append("FIRST EPSS unavailable (offline?) — EPSS unknown")
    note = "; ".join(notes) or None

    for c in out:
        cve_id = (c.get("id") or "").strip().upper()
        if kev_map is None:
            c["kev"] = None
            c["kev_date_added"] = None
            c["kev_ransomware"] = None
        else:
            hit = kev_map.get(cve_id)
            c["kev"] = hit is not None
            c["kev_date_added"] = hit["date_added"] if hit else None
            c["kev_ransomware"] = hit["ransomware"] if hit else False
        epss_hit = (epss_map or {}).get(cve_id)
        c["epss"] = epss_hit["epss"] if epss_hit else None
        c["epss_percentile"] = epss_hit["percentile"] if epss_hit else None
        c["priority"] = priority_for(c["kev"], c["epss"], c.get("score"))
        if note:
            c["intel_note"] = note
    out.sort(key=_sort_key)
    return out
