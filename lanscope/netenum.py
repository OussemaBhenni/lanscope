"""SNMP and SMB enumeration (read-only).

SNMP: checks whether the device answers the default read community "public"
(and a couple of other common ones) and reads sysDescr/sysName. An agent that
answers "public" is a real misconfiguration finding.

SMB: attempts a null/guest session and lists shares. An anonymously listable
share set is a finding. No files are read or written.

Both backends are optional (pysnmp / smbprotocol). Authorized targets only.
"""

from __future__ import annotations

from typing import List

try:
    from pysnmp.hlapi import (SnmpEngine, CommunityData, UdpTransportTarget,
                              ContextData, ObjectType, ObjectIdentity)
    try:
        from pysnmp.hlapi import get_cmd as getCmd      # pysnmp >= 6
    except Exception:
        from pysnmp.hlapi import getCmd                 # older pysnmp
    _SNMP = True
except Exception:
    _SNMP = False
try:
    import smbclient  # provided by the smbprotocol package
    _SMB = True
except Exception:
    _SMB = False

_COMMUNITIES = ["public", "private", "community"]
_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
_SYS_NAME = "1.3.6.1.2.1.1.5.0"


def available() -> dict:
    return {"snmp": _SNMP, "smb": _SMB}


def _snmp_get(host, community, oid, port=161, timeout=2):
    it = getCmd(SnmpEngine(), CommunityData(community, mpModel=1),
               UdpTransportTarget((host, port), timeout=timeout, retries=0),
               ContextData(), ObjectType(ObjectIdentity(oid)))
    errI, errS, errX, binds = next(it)
    if errI or errS:
        return None
    for _, val in binds:
        return str(val)
    return None


def snmp_check(host: str, port: int = 161, timeout: float = 2.0) -> dict:
    if not _SNMP:
        return {"ok": False, "error": "pysnmp not installed", "findings": []}
    findings: List[dict] = []
    info = {}
    for community in _COMMUNITIES:
        try:
            descr = _snmp_get(host, community, _SYS_DESCR, port, int(timeout))
        except Exception:
            descr = None
        if descr:
            name = None
            try:
                name = _snmp_get(host, community, _SYS_NAME, port, int(timeout))
            except Exception:
                pass
            info = {"community": community, "sysDescr": descr[:300], "sysName": name}
            sev = "high" if community == "public" else "critical"
            findings.append({"severity": sev, "title": f"SNMP answers community '{community}'",
                             "detail": f"Device exposes SNMP with a common community string. sysDescr: {descr[:120]}. Restrict SNMP or use SNMPv3."})
            break
    return {"ok": True, "host": host, "info": info, "findings": findings,
            "summary": f"{len(findings)} SNMP finding(s)"}


def smb_check(host: str, timeout: float = 5.0) -> dict:
    if not _SMB:
        return {"ok": False, "error": "smbprotocol not installed", "findings": []}
    findings: List[dict] = []
    shares: List[str] = []
    try:
        import smbclient
        # null/guest session
        smbclient.register_session(host, username="", password="", connection_timeout=int(timeout))
        try:
            shares = [s.name for s in smbclient.scandir(fr"\\{host}\IPC$")] if False else []
        except Exception:
            shares = []
        # listing shares requires the server service; try common ones read-only
        for sh in ("C$", "ADMIN$", "shared", "public", "data"):
            try:
                smbclient.listdir(fr"\\{host}\{sh}")
                shares.append(sh)
            except Exception:
                continue
        if shares:
            findings.append({"severity": "high", "title": "SMB shares listable without authentication",
                             "detail": "Anonymous/guest access listed: " + ", ".join(shares) + ". Disable anonymous SMB access."})
    except Exception as exc:
        return {"ok": False, "error": f"SMB: {exc}", "findings": []}
    finally:
        try:
            smbclient.delete_session(host)
        except Exception:
            pass
    return {"ok": True, "host": host, "shares": shares, "findings": findings,
            "summary": f"{len(findings)} SMB finding(s)"}
