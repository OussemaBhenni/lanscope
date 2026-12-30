"""Website posture check (read-only, for sites you are authorized to test).

Reads what a website already exposes and reports its security posture in plain
language: HTTPS enforcement, security headers, cookie flags, allowed methods,
security.txt and robots.txt, and the server technology it advertises.

It only makes ordinary GET/HEAD/OPTIONS requests, the same a browser does. It
sends no attack payloads, does no fuzzing and tries no exploits. For active web
penetration testing use a dedicated tool such as OWASP ZAP.
"""

from __future__ import annotations

import http.client
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .http_headers import WANTED


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _normalize(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _get(url: str, method: str = "GET", follow: bool = True, timeout: float = 7.0):
    ctx = ssl.create_default_context()
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow:
        handlers.append(_NoRedirect)
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method=method,
                                 headers={"User-Agent": "LanScope/0.5 (authorized posture check)"})
    return opener.open(req, timeout=timeout)


def _exists(base: str, path: str) -> bool:
    try:
        r = _get(base.rstrip("/") + path, method="GET", timeout=5)
        return 200 <= r.status < 300
    except Exception:
        return False


def check(url: str) -> dict:
    url = _normalize(url)
    parsed = urlparse(url)
    out: dict = {"url": url, "findings": [], "headers": {}, "cookies": [],
                 "methods": [], "server": None}

    def finding(level, text):
        out["findings"].append({"level": level, "text": text})

    try:
        resp = _get(url, method="GET")
    except Exception as exc:
        out["error"] = f"Could not reach the site: {exc}"
        return out

    headers = {k.lower(): v for k, v in resp.headers.items()}
    out["server"] = headers.get("server")
    out["powered_by"] = headers.get("x-powered-by")
    final = resp.geturl()
    out["final_url"] = final

    # HTTPS enforcement: does http:// redirect to https?
    if parsed.scheme == "https":
        try:
            http_url = "http://" + parsed.netloc + (parsed.path or "/")
            r = _get(http_url, method="GET", follow=False, timeout=5)
            loc = r.headers.get("Location", "")
            if 300 <= r.status < 400 and loc.startswith("https://"):
                finding("good", "HTTP is redirected to HTTPS.")
            else:
                finding("warn", "HTTP is not redirected to HTTPS.")
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location", "") if e.headers else ""
            finding("good" if loc.startswith("https://") else "warn",
                    "HTTP redirect to HTTPS present." if loc.startswith("https://")
                    else "HTTP does not clearly redirect to HTTPS.")
        except Exception:
            pass

    # security headers
    for h, desc in WANTED.items():
        if h in headers:
            out["headers"][h] = headers[h][:120]
        else:
            finding("warn", f"Missing header: {h} ({desc}).")
    if "strict-transport-security" in headers:
        finding("good", "HSTS is set (forces HTTPS).")

    # cookie flags
    for raw in resp.headers.get_all("Set-Cookie") or []:
        low = raw.lower()
        name = raw.split("=", 1)[0]
        flags = {"secure": "secure" in low, "httponly": "httponly" in low,
                 "samesite": "samesite" in low}
        out["cookies"].append({"name": name, **flags})
        missing = [k for k, v in flags.items() if not v]
        if missing:
            finding("warn", f"Cookie '{name}' is missing: {', '.join(missing)}.")

    # allowed methods
    try:
        r = _get(url, method="OPTIONS", timeout=5)
        allow = r.headers.get("Allow", "")
        out["methods"] = [m.strip() for m in allow.split(",") if m.strip()]
        risky = [m for m in out["methods"] if m.upper() in ("PUT", "DELETE", "TRACE", "CONNECT")]
        if risky:
            finding("warn", f"Potentially risky methods allowed: {', '.join(risky)}.")
    except Exception:
        pass

    base = f"{parsed.scheme}://{parsed.netloc}"
    out["security_txt"] = _exists(base, "/.well-known/security.txt") or _exists(base, "/security.txt")
    out["robots_txt"] = _exists(base, "/robots.txt")
    finding("good" if out["security_txt"] else "info",
            "security.txt found (contact for reports)." if out["security_txt"]
            else "No security.txt (optional, lets researchers report issues).")

    good = sum(1 for f in out["findings"] if f["level"] == "good")
    warn = sum(1 for f in out["findings"] if f["level"] == "warn")
    out["summary"] = {"good": good, "warn": warn}
    return out
