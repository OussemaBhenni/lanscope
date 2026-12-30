"""HTTP security-header audit (defensive).

Makes a normal HTTP(S) request to a host you are allowed to check and reports
which security headers are present or missing (HSTS, CSP, X-Frame-Options,
X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
"""

from __future__ import annotations

import ssl
import urllib.request

WANTED = {
    "strict-transport-security": "HSTS (force HTTPS)",
    "content-security-policy": "CSP (limits injected content)",
    "x-frame-options": "clickjacking protection",
    "x-content-type-options": "MIME-sniffing protection",
    "referrer-policy": "referrer leakage control",
    "permissions-policy": "feature permissions",
}


def audit(url: str, timeout: float = 6.0) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    result: dict = {"url": url, "present": {}, "missing": [], "server": None}
    try:
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "LanScope/0.5"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
    except Exception as exc:
        result["error"] = str(exc)
        return result

    result["server"] = headers.get("server")
    for h, desc in WANTED.items():
        if h in headers:
            result["present"][h] = headers[h][:120]
        else:
            result["missing"].append({"header": h, "why": desc})
    result["score"] = f"{len(result['present'])}/{len(WANTED)}"
    return result
