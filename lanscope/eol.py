"""End-of-life / unsupported version detection (defensive, native).

For a detected product + version, decides whether that version is still
supported, merely outdated, or end-of-life (EOL / unsupported). An EOL service
is a serious finding on its own (no security patches), independent of any CVE:
this is what a "Oracle Database Unsupported Version Detection" style alert is.

Primary source is the public endoflife.date data API (a plain data lookup, not
an external scanner). A small bundled baseline is used when offline or when the
product is not covered, so the core check works without internet.
"""

from __future__ import annotations

import json
import re
import urllib.request
from datetime import date
from typing import Optional

# product-name substring (lower) -> endoflife.date slug
SLUGS = [
    ("oracle", "oracle-database"),
    ("openssh", "openssh"),
    ("apache", "apache"),
    ("nginx", "nginx"),
    ("php", "php"),
    ("mariadb", "mariadb"),
    ("mysql", "mysql"),
    ("postgre", "postgresql"),
    ("openssl", "openssl"),
    ("exim", "exim"),
    ("samba", "samba"),
    ("redis", "redis"),
    ("dovecot", "dovecot"),
    ("proftpd", "proftpd"),
    ("postfix", "postfix"),
    ("windows-server", "windows-server"),
    ("windows", "windows"),
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("centos", "centos"),
    ("rocky", "rocky-linux"),
    ("alma", "almalinux"),
    ("node", "nodejs"),
    ("python", "python"),
    ("tomcat", "tomcat"),
]

# offline fallback: below this version = treat as end-of-life
FALLBACK_MIN = {
    "oracle-database": "19", "php": "8.2", "mysql": "8.0", "postgresql": "13",
    "openssl": "3.0", "apache": "2.4", "mariadb": "10.6",
}

_cache: dict = {}


def _vtuple(v: str):
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums) if nums else None


def _past(datestr: str) -> bool:
    try:
        y, m, d = (int(x) for x in datestr.split("-"))
        return date(y, m, d) <= date.today()
    except Exception:
        return False


def _slug_for(product: Optional[str]) -> Optional[str]:
    p = (product or "").lower()
    for key, slug in SLUGS:
        if key in p:
            return slug
    return None


def _fetch(slug: str, timeout: float = 8.0):
    if slug in _cache:
        return _cache[slug]
    url = f"https://endoflife.date/api/{slug}.json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "LanScope/0.6"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        data = None
    _cache[slug] = data
    return data


def _match_cycle(cycles: list, version: str):
    best, best_len = None, -1
    for c in cycles:
        cyc = str(c.get("cycle", ""))
        if version == cyc or version.startswith(cyc + "."):
            if len(cyc) > best_len:
                best, best_len = c, len(cyc)
    return best


def assess(product: Optional[str], version: Optional[str]) -> dict:
    slug = _slug_for(product)
    vt = _vtuple(version or "")
    if not slug or not vt:
        return {"status": "unknown"}

    cycles = _fetch(slug)
    if cycles:
        best = _match_cycle(cycles, version)
        if best is None:
            # No matching cycle. Only call it EOL when the version is genuinely
            # below the oldest tracked release (e.g. Oracle 10.2 vs cycles 11+).
            # If the cycle names are not plain numeric prefixes (e.g. Windows
            # "11-24h2") or the version is newer than everything tracked, we
            # cannot tell -> unknown, never a false "end-of-life".
            majors = [_vtuple(str(c.get("cycle", "")))[0] for c in cycles
                      if _vtuple(str(c.get("cycle", "")))]
            if majors and vt[0] < min(majors):
                return {"status": "eol", "severity": "high", "source": "endoflife.date",
                        "message": f"{product} {version} is older than the oldest supported release (end-of-life)."}
            return {"status": "unknown"}
        eol = best.get("eol")
        is_eol = eol is True or (isinstance(eol, str) and _past(eol))
        latest = best.get("latest")
        if is_eol:
            since = f" (since {eol})" if isinstance(eol, str) else ""
            return {"status": "eol", "severity": "high", "source": "endoflife.date",
                    "latest": latest, "eol_date": eol if isinstance(eol, str) else None,
                    "message": f"{product} {best.get('cycle')} is end-of-life{since}: unsupported, no security fixes."}
        if latest and _vtuple(latest) and vt < _vtuple(latest):
            return {"status": "outdated", "severity": "low", "source": "endoflife.date",
                    "latest": latest,
                    "message": f"{product} {version} is supported but outdated (latest {latest})."}
        return {"status": "ok", "severity": "info", "source": "endoflife.date",
                "latest": latest, "message": f"{product} {version} is supported."}

    # offline fallback
    fm = FALLBACK_MIN.get(slug)
    if fm and vt < _vtuple(fm):
        return {"status": "eol", "severity": "high", "source": "bundled",
                "message": f"{product} {version} is below the supported baseline ({fm}); end-of-life."}
    return {"status": "unknown"}
