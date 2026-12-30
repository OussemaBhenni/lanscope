"""Tenable Nessus integration (ACTIVE vulnerability scanning).

Drives a local Nessus instance (Nessus Essentials works natively on Windows)
through its REST API. Nessus actively probes targets, so this is ACTIVE and for
authorized scope only. LanScope creates/launches scans and reads results; it
does not scan by itself.

Set the Nessus URL and API keys in Settings. Get the keys in the Nessus web UI:
Settings -> My Account -> API Keys -> Generate.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Optional

from . import settings as settings_mod


def _cfg():
    s = settings_mod.load()
    return (s.get("nessus_url", "https://127.0.0.1:8834"),
            s.get("nessus_access_key", ""), s.get("nessus_secret_key", ""))


def _req(method: str, path: str, body: Optional[dict] = None, timeout: float = 25.0):
    base, ak, sk = _cfg()
    url = base.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("X-ApiKeys", f"accessKey={ak}; secretKey={sk}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    ctx = ssl._create_unverified_context()  # Nessus uses a self-signed cert
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        raise RuntimeError(f"HTTP {e.code}: {body or e.reason}")


def available() -> dict:
    _, ak, sk = _cfg()
    if not ak or not sk:
        return {"ok": False, "error": "Set Nessus access/secret keys in Settings "
                                       "(Nessus UI -> My Account -> API Keys)."}
    try:
        st = _req("GET", "/server/status")
        return {"ok": True, "status": st.get("status")}
    except Exception as exc:
        return {"ok": False, "error": f"Cannot reach Nessus: {exc}"}


def list_scans() -> dict:
    chk = available()
    if not chk.get("ok"):
        return chk
    try:
        d = _req("GET", "/scans")
        scans = [{"id": s.get("id"), "name": s.get("name"), "status": s.get("status")}
                 for s in (d.get("scans") or [])]
        return {"ok": True, "scans": scans}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _basic_template_uuid() -> Optional[str]:
    d = _req("GET", "/editor/scan/templates")
    templates = d.get("templates", [])
    for t in templates:
        if t.get("name") == "basic":
            return t.get("uuid")
    return templates[0].get("uuid") if templates else None


def scan_host(target: str) -> dict:
    """Create and launch a Nessus 'basic network scan' against one host."""
    chk = available()
    if not chk.get("ok"):
        return chk
    if chk.get("status") and chk["status"] != "ready":
        return {"ok": False,
                "error": f"Nessus is still initializing (status: {chk['status']}). "
                         "Wait until it is 'ready', then scan."}
    try:
        uuid = _basic_template_uuid()
        if not uuid:
            return {"ok": False, "error": "No scan template found in Nessus."}
        body = {"uuid": uuid, "settings": {
            "name": f"LanScope - {target}", "text_targets": target, "enabled": True}}
        created = _req("POST", "/scans", body)
        sid = (created.get("scan") or {}).get("id")
        if not sid:
            return {"ok": False, "error": "Nessus did not return a scan id."}
        _req("POST", f"/scans/{sid}/launch")
        return {"ok": True, "scan_id": sid,
                "message": f"Nessus scan launched on {target}. Use 'Get results' with scan id {sid}."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def results(scan_id: str) -> dict:
    chk = available()
    if not chk.get("ok"):
        return chk
    try:
        d = _req("GET", f"/scans/{scan_id}")
        vulns = []
        for v in (d.get("vulnerabilities") or []):
            vulns.append({"name": v.get("plugin_name"), "severity": v.get("severity"),
                          "count": v.get("count"), "family": v.get("plugin_family")})
        order = {4: 0, 3: 1, 2: 2, 1: 3, 0: 4}
        vulns.sort(key=lambda x: order.get(x["severity"], 9))
        return {"ok": True, "status": (d.get("info") or {}).get("status"),
                "vulnerabilities": vulns}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# Nessus severity codes -> label
SEVERITY = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
