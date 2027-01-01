"""Guided assessment orchestrator (PTES-style, defensive).

Give it one target (an IP/host or a URL) and a mode, and it runs the relevant
phases automatically by chaining LanScope's own checks:

  1. Reconnaissance      (intelligence gathering)
  2. Enumeration & scan  (active only)
  3. Vulnerability analysis
  4. Reporting           (findings ranked by severity)

Exploitation and post-exploitation (the offensive PTES phases) are intentionally
NOT automated. The report points to dedicated tools to run manually on an
authorized target instead.

Modes:
  passive = no port scanning / no probes: DNS, certificate read, HTTP posture.
  active  = full: port/version scan, EOL + CVE, optional nmap vuln scripts, TLS.
"""

from __future__ import annotations

from urllib.parse import urlparse

from . import cve, dns_tools, eol, http_headers, nmap_scan, tls_inspect, web_check
from . import ssl_deep, web_exposure, threatmodel, risk as risk_mod
from . import ports as ports_mod


def _tls_findings(host, port, out_steps, findings, phase):
    """Deep TLS via sslyze when available, else the lightweight inspector."""
    if ssl_deep.available():
        d = ssl_deep.scan(host, port)
        if d.get("ok"):
            for f in d["findings"]:
                findings.append({"severity": f["severity"], "title": f"{f['title']} (port {port})",
                                 "detail": f["detail"], "phase": phase})
            out_steps.append({"name": f"Deep TLS :{port} (sslyze)",
                              "data": {"protocols": d.get("protocols"), "certificate": d.get("certificate"),
                                       "findings": len(d["findings"])}})
            return
    t = tls_inspect.inspect(host, port)
    for w in t.get("warnings", []):
        findings.append({"severity": "medium", "title": f"TLS issue on port {port}", "detail": w, "phase": phase})
    out_steps.append({"name": f"TLS :{port}", "data": {"protocol": t.get("protocol"), "warnings": t.get("warnings")}})

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_TLS_PORTS = {443, 8443, 993, 995, 465}


def _finding(bucket, severity, title, detail, phase, **extra):
    bucket.append({"severity": severity, "title": title, "detail": detail,
                   "phase": phase, **extra})


def _run_host(target, mode, vuln_scripts, phases, findings):
    # ---- Phase 1: Reconnaissance (passive) ----
    recon = {"name": "Reconnaissance", "mode": "passive", "steps": []}
    rev = dns_tools.reverse(target)
    recon["steps"].append({"name": "Reverse DNS", "data": rev})
    recon["steps"].append({"name": "Resolvers", "data": {"resolvers": dns_tools.get_resolvers()}})
    phases.append(recon)

    if mode != "active":
        phases.append({"name": "Enumeration & scanning", "mode": "active",
                       "steps": [{"name": "Skipped", "data": {"note": "Passive mode: no scanning. Switch to active for ports, versions and vulnerabilities."}}]})
        return

    # ---- Phase 2: Enumeration & scanning (active) ----
    enum = {"name": "Enumeration & scanning", "mode": "active", "steps": []}
    host_ports = []
    os_name = None
    if nmap_scan.available():
        nm = nmap_scan.scan(target, vuln_scripts=vuln_scripts)
        if nm.get("ok") and nm.get("hosts"):
            h0 = nm["hosts"][0]
            os_name = h0.get("os")
            host_ports = h0.get("ports", [])
            enum["steps"].append({"name": "nmap -sV", "data": {"os": os_name, "open": len(host_ports), "command": nm.get("command")}})
        else:
            enum["steps"].append({"name": "nmap", "data": {"error": nm.get("error")}})
    if not host_ports:
        op = ports_mod.scan_ports(target)
        host_ports = [{"port": p["port"], "protocol": "tcp", "service": p.get("service"),
                       "product": None, "version": None, "banner": p.get("banner"),
                       "scripts": []} for p in op]
        # recover product/version from banner
        for p in host_ports:
            sv = ports_mod.service_version(p.get("banner"), p.get("service"))
            p.update({k: sv.get(k) for k in ("product", "version")})
        enum["steps"].append({"name": "TCP connect scan", "data": {"open": len(host_ports)}})
    risk = ports_mod.risk_score([{"port": p["port"], "service": p.get("service")} for p in host_ports])
    enum["steps"].append({"name": "Attack surface", "data": risk})
    enum["ports"] = host_ports
    phases.append(enum)
    if risk.get("level") in ("high", "critical"):
        _finding(findings, "medium" if risk["level"] == "high" else "high",
                 f"Large attack surface ({risk['level']})",
                 f"{risk['open_count']} open ports; score {risk['score']}/100.", "Enumeration")

    # ---- Phase 3: Vulnerability analysis ----
    vuln = {"name": "Vulnerability analysis", "mode": "active", "steps": []}
    seen_cve = {}
    for p in host_ports:
        prod, ver = p.get("product"), p.get("version")
        if prod and ver:
            sup = eol.assess(prod, ver)
            p["support"] = sup
            if sup.get("status") == "eol":
                _finding(findings, "high", f"End-of-life: {prod} {ver} (port {p['port']})",
                         sup.get("message", ""), "Vulnerability analysis")
            elif sup.get("status") == "outdated":
                _finding(findings, "low", f"Outdated: {prod} {ver} (port {p['port']})",
                         sup.get("message", ""), "Vulnerability analysis")
            key = f"{prod}|{ver}"
            if key not in seen_cve:
                seen_cve[key] = cve.search_product(prod, ver, 5).get("cves", [])
            p["cves"] = seen_cve[key]
            for c in p["cves"]:
                sev = (c.get("severity") or "").lower() or ("high" if (c.get("score") or 0) >= 7 else "medium")
                # kev/epss ride along so risk.score_findings can boost
                # known-exploited CVEs above merely-severe ones.
                _finding(findings, sev if sev in _SEV_RANK else "medium",
                         f"{c['id']} on {prod} {ver} (port {p['port']})",
                         f"CVSS {c.get('score')} · {c.get('priority', '')}: "
                         f"{c.get('summary')}", "Vulnerability analysis",
                         cve_id=c.get("id"), kev=c.get("kev"), epss=c.get("epss"))
        # nmap vuln script hits
        for s in (p.get("scripts") or []):
            out = (s.get("output") or "")
            if out and ("VULNERABLE" in out.upper() or "CVE-" in out.upper()):
                _finding(findings, "high", f"nmap {s['id']} (port {p['port']})",
                         out[:300], "Vulnerability analysis")
    # TLS on TLS ports
    for p in host_ports:
        if p["port"] in _TLS_PORTS:
            _tls_findings(target, p["port"], vuln["steps"], findings, "Vulnerability analysis")
    vuln["steps"].insert(0, {"name": "Version/EOL/CVE analysis", "data": {"services_checked": len([p for p in host_ports if p.get('version')])}})
    phases.append(vuln)


def _run_url(target, mode, phases, findings):
    host = urlparse(target).hostname or target
    recon = {"name": "Reconnaissance", "mode": "passive", "steps": []}
    recon["steps"].append({"name": "DNS", "data": dns_tools.lookup(host)})
    cert = tls_inspect.inspect(host, 443)
    recon["steps"].append({"name": "TLS certificate", "data": {"issuer": cert.get("issuer"), "not_after": cert.get("not_after"), "warnings": cert.get("warnings")}})
    for w in cert.get("warnings", []):
        _finding(findings, "medium", "TLS certificate issue", w, "Reconnaissance")
    phases.append(recon)
    # deep TLS as part of vuln analysis for URLs
    _deep_steps: list = []
    _tls_findings(host, 443, _deep_steps, findings, "Vulnerability analysis")

    vuln = {"name": "Vulnerability analysis", "mode": "active (light)" if mode != "active" else "active", "steps": []}
    wc = web_check.check(target)
    vuln["steps"].append({"name": "Web posture", "data": {"server": wc.get("server"), "summary": wc.get("summary")}})
    for f in wc.get("findings", []):
        if f.get("level") == "warn":
            _finding(findings, "medium", "Web hardening gap", f.get("text", ""), "Vulnerability analysis")
    matrix = tls_inspect.protocol_matrix(host, 443)
    for w in matrix.get("warnings", []):
        _finding(findings, "medium", "Weak TLS protocol", w, "Vulnerability analysis")
    vuln["steps"].append({"name": "TLS protocol matrix", "data": matrix.get("protocols")})
    vuln["steps"].extend(_deep_steps)
    # exposed files / panels (GET-only)
    if mode == "active" and web_exposure.available():
        exp = web_exposure.check(target)
        for f in exp.get("findings", []):
            _finding(findings, f["severity"], f["title"], f["detail"], "Vulnerability analysis")
        vuln["steps"].append({"name": "Web exposure", "data": {"paths_checked": exp.get("paths_checked"), "findings": len(exp.get("findings", []))}})
    phases.append(vuln)


def run(target: str, mode: str = "active", vuln_scripts: bool = False) -> dict:
    target = (target or "").strip()
    is_url = target.startswith("http://") or target.startswith("https://")
    phases: list = []
    findings: list = []
    try:
        if is_url:
            _run_url(target, mode, phases, findings)
        else:
            _run_host(target, mode, vuln_scripts, phases, findings)
    except Exception as exc:
        return {"ok": False, "error": f"Assessment failed: {exc}", "target": target}

    findings.sort(key=lambda f: _SEV_RANK.get(f["severity"], 9))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    # risk prioritisation: a URL is internet-facing, a host defaults to LAN
    risk = risk_mod.score_findings(findings, default_exposure="internet" if is_url else "lan")
    findings = risk["findings"]
    phases.append({"name": "Exploitation", "mode": "manual",
                   "steps": [{"name": "Not automated", "data": {"note": "Exploitation and post-exploitation are not automated by LanScope. On an authorized target, use dedicated tools (Metasploit, ZAP active scan) manually."}}]})
    result = {"ok": True, "target": target, "type": "url" if is_url else "host",
              "mode": mode, "phases": phases, "findings": findings, "counts": counts,
              "risk": {"overall": risk["overall"], "max_risk": risk["max_risk"], "bands": risk["bands"]}}
    result["threat_model"] = threatmodel.build(result)
    return result
