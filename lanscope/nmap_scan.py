"""nmap integration (ACTIVE).

Runs the real `nmap` binary for accurate service/version and OS detection, then
parses its XML. This sends probe packets to the target, so it is ACTIVE and must
only be run inside your authorized scope. LanScope does not reimplement nmap; it
calls the installed tool and reads its output.
"""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import List, Optional


def available() -> bool:
    return shutil.which("nmap") is not None


def _parse(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    hosts = []
    for host in root.findall("host"):
        addr = None
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
        osmatch = host.find("os/osmatch")
        os_name = osmatch.get("name") if osmatch is not None else None
        ports = []
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            product = svc.get("product") if svc is not None else None
            version = svc.get("version") if svc is not None else None
            name = svc.get("name") if svc is not None else None
            keyword = None
            if product:
                keyword = (product + " " + version).strip() if version else product
            scripts = [{"id": s.get("id"), "output": (s.get("output") or "").strip()[:800]}
                       for s in p.findall("script")]
            ports.append({
                "port": int(p.get("portid")),
                "protocol": p.get("protocol"),
                "service": name,
                "product": product,
                "version": version,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "keyword": keyword,
                "scripts": scripts,
            })
        host_scripts = [{"id": s.get("id"), "output": (s.get("output") or "").strip()[:800]}
                        for s in host.findall("hostscript/script")]
        hosts.append({"ip": addr, "os": os_name, "ports": ports,
                      "scripts": host_scripts})
    return {"hosts": hosts}


def scan(target: str, ports: Optional[str] = None, os_detect: bool = False,
         vuln_scripts: bool = False, timeout: int = 180) -> dict:
    if not available():
        return {"ok": False, "error": "nmap is not installed. Get it at https://nmap.org/download.html"}
    # -Pn: skip host discovery. Many hosts (HTB labs, hardened servers) block
    # ICMP, so without this nmap reports "host down" and scans nothing.
    cmd = ["nmap", "-sV", "-T4", "-Pn", "-oX", "-"]
    if os_detect:
        cmd.append("-O")  # needs admin/root
    if vuln_scripts:
        cmd += ["--script", "vuln"]
        timeout = max(timeout, 600)  # vuln scripts are much slower
    if ports:
        cmd += ["-p", ports]
    cmd.append(target)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"nmap timed out after {timeout}s."}
    except Exception as exc:
        return {"ok": False, "error": f"nmap failed to run: {exc}"}
    if not proc.stdout.strip():
        return {"ok": False, "error": proc.stderr.strip() or "nmap produced no output."}
    try:
        result = _parse(proc.stdout)
    except ET.ParseError as exc:
        return {"ok": False, "error": f"Could not parse nmap output: {exc}"}
    result["ok"] = True
    result["command"] = " ".join(cmd)
    return result
