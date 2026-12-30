"""LanScope — FastAPI application (v0.4).

LAN inventory, ARP/MITM monitoring, passive listening, TLS/port/DNS analysis,
honeypot and reporting. Everything here is read-only inventory, passive
monitoring or an ordinary client connection within an authorized scope. It
does not block, throttle or redirect any device.

Run:  python -m uvicorn app:app   then open http://127.0.0.1:8000
"""

from __future__ import annotations

import asyncio
import csv
import io
import os

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse

from lanscope.scanner import scan, read_arp_table, get_default_gateway
from lanscope.arp_monitor import monitor
from lanscope.passive import passive
from lanscope.honeypot import honeypot
from lanscope import ports as ports_mod
from lanscope import tls_inspect, dns_tools, report, cve, http_headers, web_check, audit, eol
from lanscope import nmap_scan, zap_scan, openvas_scan, nessus_scan
from lanscope import assessment, ssl_deep, report_assess, authscan, defaultcreds
from lanscope import web_exposure, netenum, history
from lanscope import risk as risk_mod
import csv, io
from pydantic import BaseModel
from lanscope import settings as settings_mod
from lanscope.scope import scope, require, ScopeError

app = FastAPI(title="LanScope", version="0.6.0",
              description="LAN inventory and defensive network analysis")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(BASE_DIR, "static", "index.html")


try:
    from fastapi.staticfiles import StaticFiles
    app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
except Exception:
    pass


@app.get("/")
def index():
    return FileResponse(INDEX)


@app.get("/api/health")
def health():
    return {"ok": True, "app": "LanScope", "version": app.version}


# --------------------------------------------------------------------- scan
@app.get("/api/scan")
async def api_scan(prefix: str = "auto", method: str = "arp",
                   names: bool = True, vendors: bool = True, full: bool = False):
    try:
        p = None if prefix in ("auto", "", "0") else int(prefix)
        if p is not None and not 1 <= p <= 32:
            raise HTTPException(400, "prefix must be 1..32")
        result = await asyncio.to_thread(scan, p, method, names, vendors, full)
        return JSONResponse(result.to_dict())
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(500, f"Scan failed: {exc}")


@app.get("/api/export.csv")
async def export_csv(prefix: str = "auto", method: str = "arp", full: bool = False):
    p = None if prefix in ("auto", "", "0") else int(prefix)
    result = await asyncio.to_thread(scan, p, method, True, True, full)
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=["ip", "mac", "hostname", "vendor", "is_self", "is_gateway"])
    w.writeheader()
    for d in result.to_dict()["devices"]:
        w.writerow(d)
    out.seek(0)
    return StreamingResponse(iter([out.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=lanscope-devices.csv"})


@app.get("/api/report.html")
async def report_html(prefix: str = "auto", method: str = "arp", full: bool = False):
    p = None if prefix in ("auto", "", "0") else int(prefix)
    result = await asyncio.to_thread(scan, p, method, True, True, full)
    html = report.build_html(result.to_dict(), monitor.history(50))
    return HTMLResponse(html, headers={"Content-Disposition": "attachment; filename=lanscope-report.html"})


# ------------------------------------------------------------- ARP monitor
@app.post("/api/arp/check")
async def arp_check():
    table = await asyncio.to_thread(read_arp_table)
    gw = await asyncio.to_thread(get_default_gateway)
    return monitor.observe(table, gateway=gw)


@app.post("/api/arp/baseline")
async def arp_baseline():
    table = await asyncio.to_thread(read_arp_table)
    return monitor.set_baseline(table)


@app.get("/api/arp/status")
def arp_status():
    return monitor.status()


@app.get("/api/arp/events")
def arp_events(limit: int = Query(100, ge=1, le=1000)):
    return {"events": monitor.history(limit)}


@app.post("/api/arp/reset")
def arp_reset():
    return monitor.reset()


# ---------------------------------------------------------------- passive
@app.post("/api/passive/start")
def passive_start(iface: str | None = None):
    r = passive.start(iface)
    if not r.get("ok"):
        raise HTTPException(400, r.get("error"))
    return r


@app.post("/api/passive/stop")
def passive_stop():
    return passive.stop()


@app.get("/api/passive/status")
def passive_status():
    return passive.status()


@app.get("/api/passive/devices")
def passive_devices():
    return {"devices": passive.devices()}


@app.get("/api/passive/events")
def passive_events(limit: int = Query(100, ge=1, le=500)):
    return {"events": passive.events(limit)}


# ------------------------------------------------------------------- ports
@app.get("/api/ports")
async def api_ports(host: str, ports: str | None = None, timeout: float = 1.0):
    try:
        require("port_scan", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    plist = ports_mod.parse_ports(ports) if ports else None
    result = await asyncio.to_thread(ports_mod.scan_ports, host, plist, timeout)
    return {"host": host, "open_ports": result, "risk": ports_mod.risk_score(result)}


@app.get("/api/audit")
async def api_audit(host: str, ports: str | None = None, cve: bool = True):
    """Scan a host, identify service versions and match CVEs. Authorized scope only."""
    try:
        require("audit", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    plist = ports_mod.parse_ports(ports) if ports else None
    return await asyncio.to_thread(audit.audit_host, host, plist, 1.0, 5, cve)


# --------------------------------------------------------------------- TLS
@app.get("/api/tls")
async def api_tls(host: str, port: int = 443):
    try:
        require("tls_inspect", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    return await asyncio.to_thread(tls_inspect.inspect, host, port)


@app.get("/api/tls/matrix")
async def api_tls_matrix(host: str, port: int = 443):
    try:
        require("tls_inspect", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    return await asyncio.to_thread(tls_inspect.protocol_matrix, host, port)


# ------------------------------------------------------------ HTTP headers
@app.get("/api/http-headers")
async def api_http_headers(url: str):
    return await asyncio.to_thread(http_headers.audit, url)


@app.get("/api/webcheck")
async def api_webcheck(url: str):
    return await asyncio.to_thread(web_check.check, url)


# --------------------------------------------------------------------- CVE
@app.get("/api/cve")
async def api_cve(keyword: str, limit: int = Query(8, ge=1, le=20)):
    return await asyncio.to_thread(cve.search, keyword, limit)


# --------------------------------------------------------------------- DNS
@app.get("/api/dns")
async def api_dns(domain: str):
    return await asyncio.to_thread(dns_tools.lookup, domain)


@app.get("/api/dns/reverse")
async def api_dns_reverse(ip: str):
    return await asyncio.to_thread(dns_tools.reverse, ip)


# --------------------------------------------------------------- honeypot
@app.post("/api/honeypot/start")
def honeypot_start(port: int = 2222):
    r = honeypot.start(port)
    if not r.get("ok"):
        raise HTTPException(400, r.get("error"))
    return r


@app.post("/api/honeypot/stop")
def honeypot_stop():
    return honeypot.stop()


@app.get("/api/honeypot/status")
def honeypot_status():
    return honeypot.status()


@app.get("/api/honeypot/hits")
def honeypot_hits(limit: int = Query(100, ge=1, le=500)):
    return {"hits": honeypot.hits(limit)}


# ------------------------------------------------------------------- scope
@app.get("/api/scope")
def scope_get():
    return scope.status()


@app.post("/api/scope")
def scope_set(subnets: str = "", enforce: bool = True):
    nets = [s.strip() for s in subnets.split(",") if s.strip()]
    r = scope.set_scope(nets, enforce)
    if not r.get("ok"):
        raise HTTPException(400, r.get("error"))
    return r


@app.get("/api/scope/audit")
def scope_audit(limit: int = Query(100, ge=1, le=1000)):
    return {"audit": scope.audit_log(limit)}


# --------------------------------------------- guided assessment (PTES-style)
@app.post("/api/assess")
async def api_assess(target: str, mode: str = "active", vuln: bool = False):
    """Run a phased assessment (recon -> scan -> vuln analysis -> report).

    Active mode performs scanning, so it requires the target to be in scope.
    Passive mode (DNS/cert/posture only) does not scan and is unrestricted.
    """
    if mode == "active":
        host = target.split("://")[-1].split("/")[0].split(":")[0]
        try:
            require("assess", host)
        except ScopeError as exc:
            raise HTTPException(403, str(exc))
    data = await asyncio.to_thread(assessment.run, target, mode, vuln)
    if data.get("ok"):
        try:
            history.record("assessment", target, data)
        except Exception:
            pass
    return data


@app.get("/api/assess/export.json")
async def api_assess_json(target: str, mode: str = "active", vuln: bool = False):
    data = await asyncio.to_thread(assessment.run, target, mode, vuln)
    return JSONResponse(data, headers={"Content-Disposition": "attachment; filename=lanscope-assessment.json"})


@app.get("/api/assess/export.csv")
async def api_assess_csv(target: str, mode: str = "active", vuln: bool = False):
    data = await asyncio.to_thread(assessment.run, target, mode, vuln)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["priority", "risk", "severity", "finding", "detail", "phase"])
    for f in data.get("findings", []):
        w.writerow([f.get("priority", ""), f.get("risk", ""), f.get("severity", ""),
                    f.get("title", ""), f.get("detail", ""), f.get("phase", "")])
    return HTMLResponse(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": "attachment; filename=lanscope-findings.csv"})


@app.get("/api/history")
def api_history(target: str | None = None, limit: int = 50):
    return {"scans": history.list_scans(target, limit)}


@app.get("/api/history/diff")
def api_history_diff(target: str):
    return history.diff(target)


@app.get("/api/web-exposure")
async def api_web_exposure(url: str):
    try:
        require("web_exposure", url.split("://")[-1].split("/")[0])
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    return await asyncio.to_thread(web_exposure.check, url)


@app.get("/api/snmp")
async def api_snmp(host: str, port: int = 161):
    try:
        require("snmp", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    return await asyncio.to_thread(netenum.snmp_check, host, port)


@app.get("/api/smb")
async def api_smb(host: str):
    try:
        require("smb", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    return await asyncio.to_thread(netenum.smb_check, host)


@app.post("/api/assess/report.html")
async def api_assess_report(target: str, mode: str = "active", vuln: bool = False):
    """Run an assessment and return a detailed, printable HTML report."""
    if mode == "active":
        host = target.split("://")[-1].split("/")[0].split(":")[0]
        try:
            require("assess", host)
        except ScopeError as exc:
            raise HTTPException(403, str(exc))
    data = await asyncio.to_thread(assessment.run, target, mode, vuln)
    html = await asyncio.to_thread(report_assess.build_html, data)
    return HTMLResponse(html)


@app.get("/api/ssl-deep")
async def api_ssl_deep(host: str, port: int = 443):
    """ACTIVE deep TLS/SSL analysis via sslyze (Heartbleed, ROBOT, ciphers, cert)."""
    try:
        require("ssl_deep", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    return await asyncio.to_thread(ssl_deep.scan, host, port)


class AuthScanBody(BaseModel):
    host: str
    method: str = "ssh"          # ssh | winrm
    username: str
    password: str | None = None  # kept only for this request, never stored
    key_path: str | None = None  # SSH private key file (preferred over password)
    port: int | None = None
    use_ssl: bool = False


@app.post("/api/auth-scan")
async def api_auth_scan(body: AuthScanBody):
    """Authenticated, read-only host inspection (SSH or WinRM). Authorized scope only.

    Credentials come in the request body (not the URL) and are used only for this
    call; nothing is written to disk.
    """
    try:
        require("auth_scan", body.host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    if body.method == "winrm":
        if not body.password:
            raise HTTPException(400, "WinRM requires a username and password")
        data = await asyncio.to_thread(authscan.winrm_audit, body.host, body.username,
                                       body.password, body.port or 5985, body.use_ssl)
    else:
        data = await asyncio.to_thread(authscan.ssh_audit, body.host, body.username,
                                       body.password, body.key_path, body.port or 22)
    if data.get("ok"):
        r = risk_mod.score_findings(data.get("findings", []), default_exposure="local")
        data["findings"] = r["findings"]
        data["risk"] = {"overall": r["overall"], "max_risk": r["max_risk"], "bands": r["bands"]}
        try:
            history.record("auth", body.host, data)
        except Exception:
            pass
    return data


@app.post("/api/default-creds")
async def api_default_creds(host: str, service: str, port: int | None = None):
    """Audit a service for well-known vendor default credentials. Authorized scope only.

    Tries a short fixed list of documented defaults and stops at the first that
    works. Not a brute-forcer.
    """
    try:
        require("default_creds", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    if service == "all":
        return await asyncio.to_thread(defaultcreds.check_all, host)
    return await asyncio.to_thread(defaultcreds.check, host, service, port)


# --------------------------------------------- external tools (nmap/ZAP/GVM)
@app.get("/api/tools/status")
def tools_status():
    return {"nmap": {"ok": nmap_scan.available()},
            "zap": zap_scan.available(),
            "openvas": openvas_scan.available(),
            "nessus": nessus_scan.available(),
            "sslyze": {"ok": ssl_deep.available()},
            "auth": authscan.available(),
            "netenum": netenum.available(),
            "web_exposure": {"ok": web_exposure.available()}}


@app.get("/api/nmap")
async def api_nmap(host: str, ports: str | None = None,
                   os_detect: bool = False, vuln: bool = False,
                   cve_lookup: bool = False):
    """ACTIVE. nmap -sV service/version detection, authorized scope only."""
    try:
        require("nmap", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    result = await asyncio.to_thread(nmap_scan.scan, host, ports, os_detect, vuln)
    if result.get("ok") and cve_lookup:
        seen: dict = {}
        for h in result.get("hosts", []):
            for p in h.get("ports", []):
                prod, ver = p.get("product"), p.get("version")
                if prod and ver:
                    key = f"{prod}|{ver}"
                    if key not in seen:
                        r = await asyncio.to_thread(cve.search_product, prod, ver, 5)
                        seen[key] = r
                    p["cves"] = seen[key].get("cves", [])
                    if seen[key].get("note"):
                        p["cve_note"] = seen[key]["note"]
    # end-of-life / unsupported version check (always, when a version is known)
    for h in result.get("hosts", []):
        for p in h.get("ports", []):
            if p.get("product") and p.get("version"):
                p["support"] = await asyncio.to_thread(eol.assess, p["product"], p["version"])
    return result


@app.post("/api/zap/launch")
def api_zap_launch():
    """Start the installed ZAP locally (daemon). The server runs on your machine."""
    return zap_scan.launch()


@app.get("/api/zap/log")
def api_zap_log():
    return zap_scan.log()


@app.post("/api/zap/passive")
async def api_zap_passive(url: str):
    """PASSIVE. ZAP spider + passive findings (no attack payloads)."""
    return await asyncio.to_thread(zap_scan.passive_scan, url)


@app.post("/api/zap/active")
async def api_zap_active(url: str):
    """ACTIVE. ZAP active scan: sends attack payloads. Authorized targets only."""
    return await asyncio.to_thread(zap_scan.active_scan, url)


@app.get("/api/openvas/tasks")
async def api_openvas_tasks():
    return await asyncio.to_thread(openvas_scan.list_tasks)


@app.post("/api/openvas/start")
async def api_openvas_start(task_id: str):
    """ACTIVE. Starts a Greenbone scan task you created. Authorized scope only."""
    return await asyncio.to_thread(openvas_scan.start_task, task_id)


@app.get("/api/openvas/results")
async def api_openvas_results(task_id: str | None = None):
    return await asyncio.to_thread(openvas_scan.results, task_id)


@app.get("/api/nessus/scans")
async def api_nessus_scans():
    return await asyncio.to_thread(nessus_scan.list_scans)


@app.post("/api/nessus/scan")
async def api_nessus_scan(host: str):
    """ACTIVE. Create + launch a Nessus scan on one host. Authorized scope only."""
    try:
        require("nessus", host)
    except ScopeError as exc:
        raise HTTPException(403, str(exc))
    return await asyncio.to_thread(nessus_scan.scan_host, host)


@app.get("/api/nessus/results")
async def api_nessus_results(scan_id: str):
    return await asyncio.to_thread(nessus_scan.results, scan_id)


# --------------------------------------------------------------- settings
@app.get("/api/settings")
def settings_get():
    return settings_mod.load()


@app.post("/api/settings")
async def settings_set(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        raise HTTPException(400, "Expected a JSON object.")
    return settings_mod.save(body)
