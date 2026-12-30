"""Lightweight threat modeling from assessment data.

Turns the raw findings/phases of an assessment into an analyst-style view:

  entry points   : the reachable services an attacker could target
  trust boundary : a one-line classification of where the target sits
  STRIDE         : findings grouped into Spoofing / Tampering / Repudiation /
                   Information disclosure / Denial of service / Elevation
  ATT&CK         : the MITRE technique each finding maps to

It does not attack anything; it only reasons over what the scan already found,
to help a pentester frame "what matters here and why".
"""

from __future__ import annotations

from typing import List

# keyword -> STRIDE category
_STRIDE = [
    (("spoof", "arp", "certificate not trusted", "default cred", "snmp", "hostname"), "Spoofing"),
    (("tamper", "world-writable", "compression", "ccs injection", "integrity"), "Tampering"),
    (("log", "audit", "repudiation"), "Repudiation"),
    (("exposed", "disclosure", ".git", ".env", "backup", "directory listing", "heartbleed",
      "cipher", "tls", "ssl", "phpinfo", "server-status", "snmp answers"), "Information disclosure"),
    (("dos", "denial", "amplification"), "Denial of service"),
    (("root", "uid 0", "privilege", "elevation", "end-of-life", "missing patch", "cve-",
      "robot", "guest account", "smbv1"), "Elevation of privilege"),
]

# keyword -> (ATT&CK id, name, tactic)
_ATTACK = [
    (("default cred", "guest account"), ("T1078.001", "Valid Accounts: Default Accounts", "Persistence")),
    (("end-of-life", "missing patch", "cve-", "outdated"), ("T1190", "Exploit Public-Facing Application", "Initial Access")),
    (("smbv1",), ("T1210", "Exploitation of Remote Services", "Lateral Movement")),
    (("tls", "ssl", "cipher", "heartbleed", "robot", "certificate"), ("T1040", "Network Sniffing", "Credential Access")),
    ((".git", ".env", "backup", "exposed", "directory listing", "phpinfo"), ("T1592", "Gather Victim Host Information", "Reconnaissance")),
    (("snmp",), ("T1078.001", "Valid Accounts: Default Accounts", "Persistence")),
    (("attack surface", "open ports"), ("T1046", "Network Service Discovery", "Discovery")),
    (("world-writable", "uid 0", "aslr", "cron"), ("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation")),
]


def _stride_of(title: str) -> str:
    t = title.lower()
    for keys, cat in _STRIDE:
        if any(k in t for k in keys):
            return cat
    return "Information disclosure"


def _attack_of(title: str):
    t = title.lower()
    for keys, info in _ATTACK:
        if any(k in t for k in keys):
            return info
    return None


def _entry_points(data: dict) -> List[dict]:
    pts = []
    for ph in data.get("phases", []):
        for s in ph.get("steps", []):
            if s.get("name") in ("TCP connect scan", "nmap -sV") or "ports" in ph:
                pass
        if "ports" in ph:  # enum phase carries the port list
            for p in ph["ports"]:
                pts.append({"service": p.get("service") or "tcp", "port": p.get("port"),
                            "product": p.get("product"), "version": p.get("version")})
    return pts


def build(data: dict) -> dict:
    findings = data.get("findings", [])
    is_url = data.get("type") == "url"
    # trust boundary
    if is_url:
        boundary = "Internet-facing web service (public attack surface)."
    else:
        boundary = "Networked host (LAN/internal attack surface)."
    # STRIDE + ATT&CK per finding
    stride: dict = {}
    attack: dict = {}
    for f in findings:
        cat = _stride_of(f.get("title", ""))
        stride.setdefault(cat, 0)
        stride[cat] += 1
        info = _attack_of(f.get("title", ""))
        if info:
            tid, name, tactic = info
            attack.setdefault(tid, {"id": tid, "technique": name, "tactic": tactic, "count": 0})
            attack[tid]["count"] += 1
    entry = _entry_points(data)
    # top risks already ranked by risk model
    top = [{"priority": f.get("priority"), "risk": f.get("risk"),
            "severity": f.get("severity"), "title": f.get("title")} for f in findings[:5]]
    return {"trust_boundary": boundary, "entry_points": entry,
            "stride": stride, "attack": list(attack.values()),
            "top_risks": top,
            "summary": f"{len(entry)} entry point(s), {len(findings)} finding(s) across {len(stride)} STRIDE categor(ies)"}
