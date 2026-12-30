"""OWASP ZAP integration (passive AND active, clearly separated).

Drives an already-running OWASP ZAP instance through its REST API. LanScope does
not send attack payloads itself; it asks ZAP to do its job and reads the alerts.

* passive_scan: spider the site, then read ZAP's PASSIVE findings. ZAP sends
  only normal requests (crawl); no attack payloads.
* active_scan: run ZAP's ACTIVE scan, which DOES send attack payloads (XSS, SQLi
  probes, etc.). Only on targets you are authorized to test. Clearly flagged.

Configure the ZAP API URL and key in Settings. Start ZAP with its API enabled.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Optional

from . import settings as settings_mod

_LOG = os.path.join(tempfile.gettempdir(), "lanscope_zap.log")

# Common install locations, checked when no explicit path is set.
_COMMON_PATHS = [
    r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
    r"C:\Program Files (x86)\ZAP\Zed Attack Proxy\zap.bat",
    "/Applications/OWASP ZAP.app/Contents/Java/zap.sh",
    "/usr/share/zaproxy/zap.sh",
    "/opt/zaproxy/zap.sh",
    "/snap/bin/zaproxy",
]


def _cfg():
    s = settings_mod.load()
    return s.get("zap_api_url", "http://127.0.0.1:8080"), s.get("zap_api_key", "")


def find_zap() -> Optional[str]:
    """Locate the ZAP launcher: configured path, common paths, then PATH."""
    p = settings_mod.load().get("zap_path", "").strip()
    if p and os.path.exists(p):
        return p
    for c in _COMMON_PATHS:
        if os.path.exists(c):
            return c
    for name in ("zap.sh", "zap.bat", "zaproxy", "owasp-zap"):
        w = shutil.which(name)
        if w:
            return w
    return None


def launch() -> dict:
    """Start the installed ZAP as a daemon with the configured port and key."""
    if available().get("ok"):
        return {"ok": True, "already_running": True, "message": "ZAP is already running."}
    path = find_zap()
    if not path:
        return {"ok": False,
                "error": "ZAP executable not found. Install ZAP, or set its path in Settings."}
    s = settings_mod.load()
    base = s.get("zap_api_url", "http://127.0.0.1:8080")
    port = urllib.parse.urlparse(base).port or 8080
    key = s.get("zap_api_key", "")
    if not key:
        key = secrets.token_hex(12)
        settings_mod.save({"zap_api_key": key})
    # Use a dedicated home dir so LanScope's ZAP never clashes with a ZAP you
    # already have open ("home directory is already in use").
    zap_home = os.path.join(os.path.expanduser("~"), "lanscope-zap")
    try:
        os.makedirs(zap_home, exist_ok=True)
    except Exception:
        pass
    args = ["-daemon", "-port", str(port), "-dir", zap_home,
            "-config", f"api.key={key}",
            "-config", "api.addrs.addr.name=127.0.0.1", "-config", "api.addrs.addr.regex=false"]
    try:
        logf = open(_LOG, "w", encoding="utf-8", errors="replace")
        logf.write(f"[LanScope] launching: {path} {' '.join(args)}\n")
        logf.flush()
        if os.name == "nt":
            # .bat must go through cmd on Windows; detach so it keeps running.
            cmd = ["cmd", "/c", path] + args
            subprocess.Popen(cmd, cwd=os.path.dirname(path), stdout=logf, stderr=logf,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        else:
            subprocess.Popen([path] + args, cwd=os.path.dirname(path),
                             stdout=logf, stderr=logf)
    except Exception as exc:
        return {"ok": False, "error": f"Could not start ZAP: {exc}"}
    return {"ok": True, "starting": True, "port": port, "path": path,
            "message": f"Starting ZAP on port {port}. Give it ~30s. If it stays down, check the ZAP log."}


def log(max_chars: int = 4000) -> dict:
    try:
        with open(_LOG, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        return {"ok": True, "log": text[-max_chars:]}
    except FileNotFoundError:
        return {"ok": False, "error": "No ZAP log yet (launch ZAP first)."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _call(component: str, kind: str, action: str, params: dict, timeout: float = 20.0):
    base, key = _cfg()
    params = dict(params or {})
    if key:
        params["apikey"] = key
    url = f"{base}/JSON/{component}/{kind}/{action}/?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def available() -> dict:
    try:
        v = _call("core", "view", "version", {}, timeout=6)
        return {"ok": True, "version": v.get("version")}
    except Exception as exc:
        return {"ok": False, "error": f"Cannot reach ZAP API: {exc}"}


def _alerts(url: str) -> list:
    try:
        data = _call("core", "view", "alerts", {"baseurl": url, "start": 0, "count": 200})
        out = []
        for a in data.get("alerts", []):
            out.append({"risk": a.get("risk"), "name": a.get("alert"),
                        "url": a.get("url"), "param": a.get("param"),
                        "description": (a.get("description") or "")[:300],
                        "solution": (a.get("solution") or "")[:300]})
        risk_order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
        out.sort(key=lambda a: risk_order.get(a["risk"], 9))
        return out
    except Exception:
        return []


def passive_scan(url: str, max_wait: int = 120) -> dict:
    chk = available()
    if not chk.get("ok"):
        return chk
    try:
        _call("spider", "action", "scan", {"url": url})
        # wait for spider to finish (bounded)
        for _ in range(max_wait):
            st = _call("spider", "view", "status", {})
            if int(st.get("status", 0)) >= 100:
                break
            time.sleep(1)
        # let passive scanner drain
        for _ in range(max_wait):
            rec = _call("pscan", "view", "recordsToScan", {})
            if int(rec.get("recordsToScan", 0)) == 0:
                break
            time.sleep(1)
        return {"ok": True, "mode": "passive", "url": url, "alerts": _alerts(url)}
    except Exception as exc:
        return {"ok": False, "error": f"ZAP passive scan failed: {exc}"}


def active_scan(url: str, max_wait: int = 600) -> dict:
    """ACTIVE: sends attack payloads via ZAP. Authorized targets only."""
    chk = available()
    if not chk.get("ok"):
        return chk
    try:
        _call("ascan", "action", "scan", {"url": url, "recurse": "true"})
        for _ in range(max_wait):
            st = _call("ascan", "view", "status", {})
            if int(st.get("status", 0)) >= 100:
                break
            time.sleep(2)
        return {"ok": True, "mode": "active", "url": url, "alerts": _alerts(url)}
    except Exception as exc:
        return {"ok": False, "error": f"ZAP active scan failed: {exc}"}
