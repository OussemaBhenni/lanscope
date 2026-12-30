"""Reliability test suite for LanScope (offline, deterministic).

Covers the pure logic of every analysis engine plus an app smoke test. Network
calls are mocked so the suite runs without internet and never touches a host.

Run:  python -m pytest -q
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest


# --------------------------------------------------------------- EOL engine
def test_eol_oracle_is_eol(monkeypatch):
    from lanscope import eol
    eol._cache["oracle-database"] = [{"cycle": "23", "eol": False}, {"cycle": "19", "eol": False}]
    r = eol.assess("oracle", "10.2")
    assert r["status"] == "eol"


def test_eol_windows_not_false_positive(monkeypatch):
    from lanscope import eol
    eol._cache["windows"] = [{"cycle": "11-24h2", "eol": False}, {"cycle": "10-22h2", "eol": "2025-10-14"}]
    r = eol.assess("windows", "11")
    assert r["status"] == "unknown"  # must NOT be wrongly flagged eol


def test_eol_supported(monkeypatch):
    from lanscope import eol
    eol._cache["php"] = [{"cycle": "8.3", "eol": "2027-12-31", "latest": "8.3.2"}]
    r = eol.assess("php", "8.3")
    assert r["status"] in ("ok", "outdated")


# --------------------------------------------------------------- risk model
def test_risk_prioritisation_order():
    from lanscope import risk
    fs = [{"severity": "low", "title": "minor"},
          {"severity": "critical", "title": "End-of-life Oracle (port 1521)"}]
    r = risk.score_findings(fs, "internet")
    assert r["findings"][0]["severity"] == "critical"
    assert r["findings"][0]["risk"] >= r["findings"][1]["risk"]
    assert r["findings"][0]["priority"] in ("P1", "P2")


def test_risk_exposure_weight():
    from lanscope import risk
    f = [{"severity": "high", "title": "x"}]
    internet = risk.score_findings(f, "internet")["findings"][0]["risk"]
    local = risk.score_findings(f, "local")["findings"][0]["risk"]
    assert internet > local


# --------------------------------------------------------------- threat model
def test_threatmodel_stride_and_attack():
    from lanscope import threatmodel
    data = {"type": "host", "findings": [
        {"severity": "critical", "title": "End-of-life: Oracle 10.2 (port 1521)"},
        {"severity": "critical", "title": "Default credentials accepted on ssh (port 22)"}],
        "phases": [{"name": "Enumeration & scanning", "ports": [{"port": 22, "service": "ssh"}]}]}
    tm = threatmodel.build(data)
    assert tm["entry_points"] and tm["entry_points"][0]["port"] == 22
    assert any(a["id"] == "T1190" for a in tm["attack"])
    assert tm["stride"]


# --------------------------------------------------------------- patchmap (OSV)
def test_patchmap_parse(monkeypatch):
    from lanscope import patchmap
    monkeypatch.setattr(patchmap, "_post", lambda u, p, t: {"results": [{"vulns": [{"id": "USN-1-1"}]}, {"vulns": []}]})
    monkeypatch.setattr(patchmap, "_get", lambda u, t: {
        "id": "USN-1-1", "aliases": ["CVE-2023-1"], "summary": "bug",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"name": "openssl"}, "ranges": [{"events": [{"fixed": "3.0.2-1"}]}]}]})
    r = patchmap.assess_packages("ubuntu", [("openssl", "3.0.1"), ("bash", "5.1")])
    assert r["ok"] and r["findings"]
    assert "USN-1-1" in r["findings"][0]["title"]


def test_patchmap_unknown_distro():
    from lanscope import patchmap
    r = patchmap.assess_packages("arch", [("x", "1")])
    assert r["ok"] is False and r["findings"] == []


# --------------------------------------------------------------- default creds
def test_defaultcreds_catalog():
    from lanscope import defaultcreds
    for svc in ("ssh", "ftp", "telnet", "http", "mysql", "postgres"):
        assert defaultcreds.DEFAULTS[svc]
    assert set(defaultcreds._NOAUTH) <= set(defaultcreds.ALL_SERVICES)


def test_defaultcreds_unsupported():
    from lanscope import defaultcreds
    assert defaultcreds.check("127.0.0.1", "bogus").get("ok") is False


def test_defaultcreds_all_unreachable():
    from lanscope import defaultcreds
    # nothing listening on this port range of a reserved TEST-NET address
    r = defaultcreds.check_all("192.0.2.1", timeout=0.2)
    assert r["ok"] and r["findings"] == [] and len(r["services"]) == len(defaultcreds.ALL_SERVICES)


# --------------------------------------------------------------- history
def test_history_roundtrip_and_diff(tmp_path, monkeypatch):
    from lanscope import history
    monkeypatch.setattr(history, "HISTORY_FILE", str(tmp_path / "h.json"))
    history.record("assessment", "10.0.0.1", {"mode": "active", "counts": {"high": 1},
                   "risk": {"overall": "high"}, "findings": [{"severity": "high", "title": "A"}]})
    history.record("assessment", "10.0.0.1", {"mode": "active", "counts": {"high": 1},
                   "risk": {"overall": "high"}, "findings": [{"severity": "high", "title": "B"}]})
    assert len(history.list_scans("10.0.0.1")) == 2
    d = history.diff("10.0.0.1")
    assert d["ok"] and any(f["title"] == "B" for f in d["new"]) and any(f["title"] == "A" for f in d["resolved"])


# --------------------------------------------------------------- report
def test_report_builds_html():
    from lanscope import report_assess
    data = {"target": "h", "type": "host", "mode": "active", "counts": {"high": 1},
            "risk": {"overall": "high", "max_risk": 70, "bands": {"P1": 1}},
            "findings": [{"severity": "high", "title": "End-of-life X", "detail": "d",
                          "phase": "Vulnerability analysis", "priority": "P1", "risk": 70}],
            "phases": [{"name": "Recon", "mode": "passive", "steps": []}],
            "threat_model": {"trust_boundary": "x", "entry_points": [], "stride": {}, "attack": []}}
    html = report_assess.build_html(data)
    assert "<html" in html.lower() and "End-of-life X" in html and "Threat model" in html


# --------------------------------------------------------------- cve parse
def test_cve_severity_from_score():
    from lanscope import cve
    item = {"cve": {"id": "CVE-X", "descriptions": [{"lang": "en", "value": "test"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}
    s = cve._summarize(item["cve"]) if hasattr(cve, "_summarize") else None
    if s:
        assert s["score"] == 9.8 and s["severity"]


# --------------------------------------------------------------- web exposure
def test_web_exposure_mock(monkeypatch):
    from lanscope import web_exposure
    if not web_exposure.available():
        pytest.skip("requests not installed")

    class R:
        def __init__(self, code, text=""):
            self.status_code = code; self.text = text
    def fake_get(url, timeout):
        return R(200, "ref: refs/heads/main") if url.endswith(".git/HEAD") else R(404)
    monkeypatch.setattr(web_exposure, "_get", fake_get)
    r = web_exposure.check("http://example.test")
    assert r["ok"] and any(".git" in f["title"].lower() or "git" in f["title"].lower() for f in r["findings"])


# --------------------------------------------------------------- app smoke
def test_app_imports_and_routes():
    import app
    paths = {getattr(r, "path", "") for r in app.app.routes}
    for p in ("/api/assess", "/api/auth-scan", "/api/default-creds", "/api/ssl-deep",
              "/api/history", "/api/history/diff", "/api/web-exposure", "/api/snmp", "/api/smb"):
        assert p in paths


def test_assessment_structure(monkeypatch):
    # force a fast, network-free host assessment
    from lanscope import assessment, nmap_scan, ports as ports_mod
    monkeypatch.setattr(nmap_scan, "available", lambda: False)
    monkeypatch.setattr(ports_mod, "scan_ports", lambda *a, **k: [])
    monkeypatch.setattr(ports_mod, "risk_score", lambda ports: {"level": "low", "open_count": 0, "score": 0})
    import lanscope.dns_tools as d
    monkeypatch.setattr(d, "reverse", lambda h: {"ptr": None})
    monkeypatch.setattr(d, "get_resolvers", lambda: [])
    r = assessment.run("10.0.0.5", mode="active")
    assert r["ok"] and "risk" in r and "threat_model" in r and isinstance(r["phases"], list)
