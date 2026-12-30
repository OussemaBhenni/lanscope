"""Deep TLS/SSL analysis using sslyze (optional dependency).

This is the same engine class that commercial scanners use for the SSL/TLS
family of checks: deprecated protocols, Heartbleed, ROBOT, CCS injection,
CRIME (compression), weak cipher suites, and certificate trust/hostname
validation. It only connects and reads; it sends no attack payload.

If sslyze is not installed, available() returns False and the rest of
LanScope keeps working with the lightweight tls_inspect module.
"""

from __future__ import annotations

from typing import List

try:
    from sslyze import (
        Scanner, ServerScanRequest, ServerNetworkLocation, ScanCommand,
        ServerScanStatusEnum, ScanCommandAttemptStatusEnum, RobotScanResultEnum,
    )
    _OK = True
except Exception:
    _OK = False

# cipher substrings that are weak/broken wherever they are still accepted
_WEAK_CIPHER = ("RC4", "_DES_", "3DES", "DES_CBC", "NULL", "EXPORT", "MD5", "anon")
_DEPRECATED = {
    ScanCommand.SSL_2_0_CIPHER_SUITES: ("SSLv2", "critical"),
    ScanCommand.SSL_3_0_CIPHER_SUITES: ("SSLv3", "high"),
    ScanCommand.TLS_1_0_CIPHER_SUITES: ("TLS 1.0", "medium"),
    ScanCommand.TLS_1_1_CIPHER_SUITES: ("TLS 1.1", "medium"),
} if _OK else {}


def available() -> bool:
    return _OK


def _done(attempt):
    return attempt is not None and attempt.status == ScanCommandAttemptStatusEnum.COMPLETED and attempt.result is not None


def scan(host: str, port: int = 443, timeout: float = 20.0) -> dict:
    """Run the deep TLS checks against one host:port. Authorized targets only."""
    if not _OK:
        return {"ok": False, "error": "sslyze not installed (pip install sslyze)"}
    try:
        request = ServerScanRequest(
            server_location=ServerNetworkLocation(hostname=host, port=port),
            scan_commands={
                ScanCommand.CERTIFICATE_INFO,
                ScanCommand.SSL_2_0_CIPHER_SUITES, ScanCommand.SSL_3_0_CIPHER_SUITES,
                ScanCommand.TLS_1_0_CIPHER_SUITES, ScanCommand.TLS_1_1_CIPHER_SUITES,
                ScanCommand.TLS_1_2_CIPHER_SUITES, ScanCommand.TLS_1_3_CIPHER_SUITES,
                ScanCommand.HEARTBLEED, ScanCommand.ROBOT,
                ScanCommand.OPENSSL_CCS_INJECTION, ScanCommand.TLS_COMPRESSION,
            },
        )
        scanner = Scanner()
        scanner.queue_scans([request])
        result = next(iter(scanner.get_results()), None)
    except Exception as exc:
        return {"ok": False, "error": f"sslyze scan failed: {exc}"}

    if result is None:
        return {"ok": False, "error": "no result"}
    if result.scan_status == ServerScanStatusEnum.ERROR_NO_CONNECTIVITY:
        return {"ok": False, "error": "could not connect for TLS scan"}

    r = result.scan_result
    findings: List[dict] = []
    protocols: dict = {}

    # Protocol versions accepted
    for cmd, (label, sev) in _DEPRECATED.items():
        att = getattr(r, cmd.name.lower(), None)
        if _done(att):
            accepted = att.result.accepted_cipher_suites
            protocols[label] = len(accepted)
            if accepted:
                findings.append({"severity": sev, "title": f"Deprecated protocol {label} enabled",
                                 "detail": f"{len(accepted)} cipher suite(s) accepted over {label}. Disable it."})
    for cmd, label in ((ScanCommand.TLS_1_2_CIPHER_SUITES, "TLS 1.2"),
                       (ScanCommand.TLS_1_3_CIPHER_SUITES, "TLS 1.3")):
        att = getattr(r, cmd.name.lower(), None)
        if _done(att):
            protocols[label] = len(att.result.accepted_cipher_suites)

    # Weak cipher suites across all accepted
    weak = set()
    for cmd in (ScanCommand.TLS_1_0_CIPHER_SUITES, ScanCommand.TLS_1_1_CIPHER_SUITES,
                ScanCommand.TLS_1_2_CIPHER_SUITES, ScanCommand.SSL_3_0_CIPHER_SUITES):
        att = getattr(r, cmd.name.lower(), None)
        if _done(att):
            for acc in att.result.accepted_cipher_suites:
                name = acc.cipher_suite.name
                if acc.cipher_suite.is_anonymous or any(w in name for w in _WEAK_CIPHER):
                    weak.add(name)
    if weak:
        findings.append({"severity": "medium", "title": f"Weak cipher suites accepted ({len(weak)})",
                         "detail": ", ".join(sorted(weak)[:8]) + ("…" if len(weak) > 8 else "")})

    # Heartbleed
    if _done(r.heartbleed) and r.heartbleed.result.is_vulnerable_to_heartbleed:
        findings.append({"severity": "critical", "title": "Vulnerable to Heartbleed (CVE-2014-0160)",
                         "detail": "Server leaks memory via the TLS heartbeat extension. Patch OpenSSL."})
    # ROBOT
    if _done(r.robot):
        rr = r.robot.result.robot_result
        if rr in (RobotScanResultEnum.VULNERABLE_WEAK_ORACLE, RobotScanResultEnum.VULNERABLE_STRONG_ORACLE):
            findings.append({"severity": "high", "title": "Vulnerable to ROBOT",
                             "detail": "RSA decryption oracle (Bleichenbacher). Disable RSA key exchange."})
    # CCS injection
    if _done(r.openssl_ccs_injection) and r.openssl_ccs_injection.result.is_vulnerable_to_ccs_injection:
        findings.append({"severity": "high", "title": "Vulnerable to OpenSSL CCS injection (CVE-2014-0224)",
                         "detail": "ChangeCipherSpec can be injected. Patch OpenSSL."})
    # Compression (CRIME)
    if _done(r.tls_compression) and r.tls_compression.result.supports_compression:
        findings.append({"severity": "medium", "title": "TLS compression enabled (CRIME)",
                         "detail": "Disable TLS-level compression."})

    # Certificate trust / hostname
    cert_summary = {}
    if _done(r.certificate_info):
        dep = r.certificate_info.result.certificate_deployments
        if dep:
            d0 = dep[0]
            pvs = d0.path_validation_results or []
            trusted = bool(pvs) and all(getattr(pv, "validation_error", None) is None for pv in pvs)
            cert_summary = {"trusted": trusted,
                            "valid_order": d0.received_chain_has_valid_order,
                            "sha1_in_chain": d0.verified_chain_has_sha1_signature}
            if not trusted:
                errs = [pv.validation_error for pv in d0.path_validation_results if pv.validation_error]
                findings.append({"severity": "high", "title": "Certificate not trusted",
                                 "detail": (errs[0] if errs else "Chain did not validate against trust stores.")})
            if d0.verified_chain_has_sha1_signature:
                findings.append({"severity": "medium", "title": "SHA-1 signature in certificate chain",
                                 "detail": "A certificate in the chain uses SHA-1. Reissue with SHA-256."})

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 9))
    return {"ok": True, "host": host, "port": port, "protocols": protocols,
            "certificate": cert_summary, "findings": findings,
            "summary": f"{len(findings)} TLS finding(s)"}
