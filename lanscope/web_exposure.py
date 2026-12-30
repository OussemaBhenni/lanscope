"""Web exposure checks (read-only, GET requests only).

Looks for sensitive files and endpoints that should not be publicly reachable:
exposed version-control and env files, backups, directory listing, and a few
well-known admin/management panels. It only issues GET requests and reads the
response; it sends no payloads and does not log in. Authorized targets only.
"""

from __future__ import annotations

from typing import List
from urllib.parse import urljoin

try:
    import requests
    _OK = True
except Exception:
    _OK = False

# path -> (what it is, severity, signature that confirms a real exposure)
_SENSITIVE = [
    ("/.git/HEAD", "Exposed Git repository", "high", "ref:"),
    ("/.git/config", "Exposed Git config", "high", "[core]"),
    ("/.env", "Exposed .env file", "critical", "="),
    ("/.env.local", "Exposed .env.local", "critical", "="),
    ("/config.php.bak", "Exposed PHP config backup", "high", "<?php"),
    ("/wp-config.php.bak", "Exposed WordPress config backup", "critical", "DB_"),
    ("/.DS_Store", "Exposed .DS_Store", "low", "Bud1"),
    ("/backup.zip", "Exposed backup archive", "high", "PK"),
    ("/backup.sql", "Exposed SQL dump", "critical", "INSERT"),
    ("/.svn/entries", "Exposed SVN metadata", "high", ""),
    ("/server-status", "Apache server-status exposed", "medium", "Apache Server Status"),
    ("/phpinfo.php", "phpinfo() exposed", "high", "phpinfo"),
]
_PANELS = [
    ("/admin", "Admin panel reachable"),
    ("/manager/html", "Tomcat manager reachable"),
    ("/phpmyadmin/", "phpMyAdmin reachable"),
    ("/.well-known/security.txt", "security.txt present"),
]


def available() -> bool:
    return _OK


def _get(url, timeout):
    return requests.get(url, timeout=timeout, verify=False, allow_redirects=False,
                        headers={"User-Agent": "LanScope/az"})


def check(base: str, timeout: float = 6.0) -> dict:
    if not _OK:
        return {"ok": False, "error": "requests not installed", "findings": []}
    if not base.startswith("http"):
        base = "http://" + base
    if not base.endswith("/"):
        base += "/"
    findings: List[dict] = []
    checked = 0
    for path, label, sev, sig in _SENSITIVE:
        checked += 1
        try:
            r = _get(urljoin(base, path.lstrip("/")), timeout)
        except Exception:
            continue
        if r.status_code == 200 and (not sig or sig in r.text[:2000]):
            findings.append({"severity": sev, "title": label,
                             "detail": f"{urljoin(base, path.lstrip('/'))} is publicly reachable (HTTP 200). Remove or restrict it."})
    # directory listing on root
    try:
        r = _get(base, timeout)
        if r.status_code == 200 and "Index of /" in r.text[:3000]:
            findings.append({"severity": "medium", "title": "Directory listing enabled",
                             "detail": f"{base} returns an auto-generated index. Disable directory listing."})
    except Exception:
        pass
    # known panels / security.txt (informational unless sensitive)
    for path, label in _PANELS:
        checked += 1
        try:
            r = _get(urljoin(base, path.lstrip("/")), timeout)
        except Exception:
            continue
        if r.status_code in (200, 401, 403):
            sev = "info" if "security.txt" in path else "low"
            state = "present" if r.status_code == 200 else f"protected (HTTP {r.status_code})"
            findings.append({"severity": sev, "title": label,
                             "detail": f"{urljoin(base, path.lstrip('/'))} {state}."})
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: rank.get(f["severity"], 9))
    return {"ok": True, "base": base, "paths_checked": checked, "findings": findings,
            "summary": f"{len(findings)} exposure finding(s)"}
