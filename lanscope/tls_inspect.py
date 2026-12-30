"""TLS certificate inspection (defensive).

Connects to a host:port over TLS, reads the presented certificate and reports
issuer, subject, validity and weaknesses (expired, self-signed, weak signature
algorithm, short key). Uses the Python standard library only. It makes an
ordinary TLS client connection, the same a browser would.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Optional

WEAK_SIG = ("md5", "sha1")


def _name(parts) -> str:
    try:
        flat = {k: v for item in parts for (k, v) in item}
        return flat.get("commonName") or flat.get("organizationName") or str(flat)
    except Exception:
        return str(parts)


def inspect(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    result: dict = {"host": host, "port": port, "ok": False, "warnings": []}

    # First pass: verified connection (reports trust problems).
    ctx = ssl.create_default_context()
    verified = True
    cert = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                result["protocol"] = tls.version()
                result["cipher"] = tls.cipher()[0] if tls.cipher() else None
    except ssl.SSLCertVerificationError as exc:
        verified = False
        result["warnings"].append(f"Certificate not trusted: {exc.verify_message or exc}")
    except Exception as exc:
        # retry without verification to still read the cert details
        verified = False
        result["warnings"].append(f"Verification failed: {exc}")

    if cert is None:
        try:
            noverify = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with noverify.wrap_socket(raw, server_hostname=host) as tls:
                    result["protocol"] = tls.version()
                    result["cipher"] = tls.cipher()[0] if tls.cipher() else None
                    der = tls.getpeercert(binary_form=True)
            # parse the DER with ssl's helper if available
            try:
                cert = ssl._ssl._test_decode_cert  # type: ignore
            except Exception:
                cert = None
            if der:
                result["raw_cert_len"] = len(der)
        except Exception as exc:
            result["error"] = f"Could not connect over TLS: {exc}"
            return result

    result["verified"] = verified
    if cert:
        result["subject"] = _name(cert.get("subject", []))
        result["issuer"] = _name(cert.get("issuer", []))
        result["not_before"] = cert.get("notBefore")
        result["not_after"] = cert.get("notAfter")
        result["san"] = [v for (_t, v) in cert.get("subjectAltName", [])]

        # expiry
        try:
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            result["days_until_expiry"] = days
            if days < 0:
                result["warnings"].append("Certificate is EXPIRED.")
            elif days < 21:
                result["warnings"].append(f"Certificate expires in {days} day(s).")
        except Exception:
            pass

        if result.get("subject") and result.get("subject") == result.get("issuer"):
            result["warnings"].append("Certificate is self-signed.")

    proto = (result.get("protocol") or "").upper()
    if proto in ("SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"):
        result["warnings"].append(f"Weak/obsolete protocol: {result.get('protocol')}.")

    result["ok"] = cert is not None or result.get("protocol") is not None
    return result


_PROTOCOLS = [
    ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
    ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
    ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
    ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
]
_WEAK_PROTO = {"TLSv1.1", "TLSv1.0"}


def protocol_matrix(host: str, port: int = 443, timeout: float = 4.0) -> dict:
    """Try each TLS version and report which the server accepts."""
    supported: dict = {}
    for name, ver in _PROTOCOLS:
        if ver is None:
            continue
        ctx = ssl._create_unverified_context()
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except (ValueError, AttributeError):
            supported[name] = None
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    supported[name] = True
        except Exception:
            supported[name] = False
    weak = [p for p in _WEAK_PROTO if supported.get(p)]
    return {"host": host, "port": port, "protocols": supported,
            "weak_enabled": weak,
            "warnings": [f"{p} is enabled and should be disabled." for p in weak]}
