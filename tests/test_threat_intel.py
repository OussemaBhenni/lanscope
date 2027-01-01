"""Offline tests for KEV/EPSS exploitability prioritisation.

No real network: parsing is fed fixtures and fetching an injected fetcher.
Run:  python -m pytest -q
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lanscope import cve, risk, threat_intel

KEV_FIXTURE = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "count": 2,
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache",
         "product": "Log4j2", "dateAdded": "2021-12-10",
         "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2023-12345", "vendorProject": "Example",
         "product": "Widget", "dateAdded": "2023-05-01",
         "dueDate": "2023-05-22", "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "", "dateAdded": "2023-01-01"},  # junk row, skipped
    ],
}

EPSS_FIXTURE = {
    "status": "OK",
    "data": [
        {"cve": "CVE-2021-44228", "epss": "0.97412", "percentile": "0.99987",
         "date": "2026-12-30"},
        {"cve": "CVE-2024-99999", "epss": "0.42000", "percentile": "0.97000",
         "date": "2026-12-30"},
        {"cve": "CVE-2024-11111", "epss": "not-a-number", "percentile": "0.1"},
    ],
}


def fake_fetcher(url, timeout):
    if "known_exploited" in url:
        return KEV_FIXTURE
    if "epss" in url:
        return EPSS_FIXTURE
    raise AssertionError(f"unexpected URL {url}")


def offline_fetcher(url, timeout):
    raise OSError("network unreachable")


# ------------------------------------------------------------------- parsing
def test_parse_kev():
    kev = threat_intel.parse_kev(KEV_FIXTURE)
    assert set(kev) == {"CVE-2021-44228", "CVE-2023-12345"}
    assert kev["CVE-2021-44228"]["date_added"] == "2021-12-10"
    assert kev["CVE-2021-44228"]["ransomware"] is True
    assert kev["CVE-2023-12345"]["ransomware"] is False
    assert threat_intel.parse_kev({}) == {}
    assert threat_intel.parse_kev(None) == {}


def test_parse_epss():
    epss = threat_intel.parse_epss(EPSS_FIXTURE)
    assert epss["CVE-2021-44228"]["epss"] == 0.97412
    assert epss["CVE-2021-44228"]["percentile"] == 0.99987
    assert "CVE-2024-11111" not in epss  # unparseable score dropped
    assert threat_intel.parse_epss({}) == {}


# ---------------------------------------------------------------- enrichment
def test_enrich_sort_kev_then_epss_then_cvss():
    cves = [
        {"id": "CVE-2024-00001", "score": 9.8},   # critical, no intel hit
        {"id": "CVE-2024-99999", "score": 5.0},   # EPSS 0.42
        {"id": "CVE-2021-44228", "score": 7.5},   # KEV + EPSS 0.97
        {"id": "CVE-2023-12345", "score": 4.0},   # KEV, no EPSS row
    ]
    out = threat_intel.enrich_cves(cves, fetcher=fake_fetcher)
    assert [c["id"] for c in out] == [
        "CVE-2021-44228", "CVE-2023-12345",   # KEV first (EPSS breaks tie)
        "CVE-2024-99999",                      # then EPSS
        "CVE-2024-00001",                      # then CVSS alone
    ]
    top = out[0]
    assert top["kev"] is True and top["kev_date_added"] == "2021-12-10"
    assert top["kev_ransomware"] is True
    assert top["epss"] == 0.97412 and top["priority"].startswith("P1")
    assert out[2]["kev"] is False and out[2]["priority"].startswith("P2")
    assert "intel_note" not in top
    assert "kev" not in cves[0]  # inputs not mutated


def test_enrich_offline_degrades_gracefully():
    cves = [{"id": "CVE-2021-44228", "score": 10.0, "summary": "log4shell"},
            {"id": "CVE-2024-00001", "score": 5.0}]
    out = threat_intel.enrich_cves(cves, fetcher=offline_fetcher)
    # original data preserved, intel honestly unknown, CVSS order kept
    assert [c["id"] for c in out] == ["CVE-2021-44228", "CVE-2024-00001"]
    assert out[0]["summary"] == "log4shell"
    for c in out:
        assert c["kev"] is None and c["epss"] is None
        assert "unavailable" in c["intel_note"]
        assert c["priority"]  # still explainable


def test_enrich_partial_failure():
    def kev_down(url, timeout):
        if "known_exploited" in url:
            raise OSError("down")
        return EPSS_FIXTURE
    out = threat_intel.enrich_cves([{"id": "CVE-2024-99999", "score": 5.0}],
                                   fetcher=kev_down)
    assert out[0]["kev"] is None           # unknown, not "not exploited"
    assert out[0]["epss"] == 0.42          # EPSS still applied
    assert "KEV unavailable" in out[0]["intel_note"]


def test_enrich_empty():
    assert threat_intel.enrich_cves([], fetcher=offline_fetcher) == []


def test_kev_cache(monkeypatch):
    threat_intel.clear_cache()
    calls = []
    monkeypatch.setattr(threat_intel, "_fetch_json",
                        lambda url, timeout: calls.append(url) or KEV_FIXTURE)
    assert threat_intel.get_kev()["CVE-2021-44228"]["ransomware"] is True
    threat_intel.get_kev()
    assert len(calls) == 1  # second call served from cache
    threat_intel.clear_cache()


# ------------------------------------------------------------ cve integration
def test_cve_search_enriches(monkeypatch):
    nvd = {"vulnerabilities": [
        {"cve": {"id": "CVE-2024-00001", "descriptions": [],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}},
        {"cve": {"id": "CVE-2021-44228", "descriptions": [],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}},
    ]}
    monkeypatch.setattr(cve, "_get", lambda url, timeout: nvd)
    monkeypatch.setattr(threat_intel, "_fetch_json", fake_fetcher)
    threat_intel.clear_cache()
    r = cve.search("log4j")
    threat_intel.clear_cache()
    # KEV-listed 7.5 outranks the unexploited 9.8
    assert [c["id"] for c in r["cves"]] == ["CVE-2021-44228", "CVE-2024-00001"]
    assert r["cves"][0]["kev"] is True


# ---------------------------------------------------------------- risk boost
def test_risk_kev_boost():
    base = {"severity": "high", "title": "CVE on http (port 80)"}
    plain = risk.score_findings([dict(base)], "lan")["findings"][0]
    kev = risk.score_findings([dict(base, kev=True)], "lan")["findings"][0]
    assert kev["risk"] > plain["risk"]
    assert kev["intel_boost"] == 1.5 and kev["risk_factors"]
    assert "intel_boost" not in plain  # no intel -> score untouched


def test_risk_epss_boost_and_order():
    fs = [{"severity": "critical", "title": "severe, no exploit signal"},
          {"severity": "medium", "title": "known exploited", "kev": True},
          {"severity": "medium", "title": "likely exploited", "epss": 0.6}]
    r = risk.score_findings(fs, "lan")
    by_title = {f["title"]: f for f in r["findings"]}
    assert by_title["known exploited"]["risk"] > \
        by_title["likely exploited"]["risk"] > 16 * 1.6  # above unboosted
    # unknown intel (None) must not boost nor crash
    f = risk.score_findings(
        [{"severity": "high", "title": "x", "kev": None, "epss": None}],
        "lan")["findings"][0]
    assert f["risk"] == round(28 * 1.6)
