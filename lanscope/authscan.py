"""Authenticated (credentialed) host inspection, read-only.

Logs into a target you own/are authorized to audit and reads it from the
inside: OS, installed packages/patches, listening services, and a handful of
common misconfigurations. The accurate installed-version list is then fed to
the EOL and CVE engines, so results are precise instead of banner-guessed.

  Linux/Unix : SSH (paramiko). A normal user is enough for most reads.
  Windows    : WinRM (pywinrm). A local administrator is needed for full data.

Read-only by design: it runs inspection commands only (no changes). Credentials
are used for the single request and never written to disk; prefer an SSH key.
Both backends are optional: available() reports what is installed.
"""

from __future__ import annotations

import re
from typing import List, Optional

from . import cve, eol, patchmap

try:
    import paramiko
    _SSH = True
except Exception:
    _SSH = False
try:
    import winrm
    _WINRM = True
except Exception:
    _WINRM = False


def available() -> dict:
    return {"ssh": _SSH, "winrm": _WINRM}


def _sev_from(score, eol_status):
    if eol_status == "eol":
        return "high"
    if isinstance(score, (int, float)):
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return "info"


# --------------------------------------------------------------------- Linux
def _ssh_run(client, cmd, timeout=15):
    try:
        _, out, err = client.exec_command(cmd, timeout=timeout)
        return out.read().decode("utf-8", "replace").strip()
    except Exception:
        return ""


def _parse_os_release(text):
    d = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k] = v.strip().strip('"')
    return {"name": d.get("PRETTY_NAME") or d.get("NAME"), "id": d.get("ID"),
            "version": d.get("VERSION_ID")}


def _linux_packages(client, limit=400):
    """Return [(name, version)] from dpkg or rpm."""
    pkgs = []
    out = _ssh_run(client, "dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null")
    if out:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                ver = re.sub(r"^\d+:", "", parts[1]).split("-")[0].split("+")[0]
                pkgs.append((parts[0], ver))
    else:
        out = _ssh_run(client, "rpm -qa --qf '%{NAME} %{VERSION}\\n' 2>/dev/null")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                pkgs.append((parts[0], parts[1]))
    return pkgs[:limit]


def _linux_misconfig(client) -> List[dict]:
    f = []
    sshd = _ssh_run(client, "sshd -T 2>/dev/null || cat /etc/ssh/sshd_config 2>/dev/null")
    low = sshd.lower()
    if "permitrootlogin yes" in low:
        f.append({"severity": "high", "title": "SSH permits root login",
                  "detail": "PermitRootLogin is yes. Set it to 'no' or 'prohibit-password'."})
    if "passwordauthentication yes" in low:
        f.append({"severity": "medium", "title": "SSH password authentication enabled",
                  "detail": "Prefer key-based authentication (PasswordAuthentication no)."})
    fw = _ssh_run(client, "(ufw status 2>/dev/null; iptables -S 2>/dev/null; nft list ruleset 2>/dev/null) | head -5")
    if not fw or "inactive" in fw.lower():
        f.append({"severity": "medium", "title": "No active host firewall detected",
                  "detail": "No ufw/iptables/nft rules found. Enable a host firewall."})
    empty = _ssh_run(client, "awk -F: '($2==\"\"){print $1}' /etc/shadow 2>/dev/null")
    if empty:
        f.append({"severity": "critical", "title": "Account(s) with empty password",
                  "detail": "Accounts without a password: " + empty.replace("\n", ", ")})
    ww = _ssh_run(client, "find /etc /usr/local/bin -perm -0002 -type f 2>/dev/null | head -5")
    if ww:
        f.append({"severity": "medium", "title": "World-writable files in sensitive paths",
                  "detail": ww.replace("\n", ", ")})
    # extra CIS-style checks
    uid0 = _ssh_run(client, "awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null | grep -v '^root$'")
    if uid0:
        f.append({"severity": "high", "title": "Non-root account with UID 0",
                  "detail": "Accounts with root-equivalent UID 0: " + uid0.replace("\n", ", ")})
    if "x11forwarding yes" in low:
        f.append({"severity": "low", "title": "SSH X11 forwarding enabled",
                  "detail": "Disable X11Forwarding unless required."})
    aslr = _ssh_run(client, "cat /proc/sys/kernel/randomize_va_space 2>/dev/null")
    if aslr.strip() == "0":
        f.append({"severity": "medium", "title": "ASLR disabled",
                  "detail": "kernel.randomize_va_space is 0. Set it to 2."})
    cronww = _ssh_run(client, "find /etc/cron* -perm -0002 -type f 2>/dev/null | head -3")
    if cronww:
        f.append({"severity": "high", "title": "World-writable cron file(s)",
                  "detail": cronww.replace("\n", ", ")})
    return f


def ssh_audit(host: str, username: str, password: Optional[str] = None,
              key_path: Optional[str] = None, port: int = 22, timeout: float = 15.0) -> dict:
    if not _SSH:
        return {"ok": False, "error": "paramiko not installed (pip install paramiko)"}
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        kw = {"hostname": host, "port": port, "username": username, "timeout": timeout,
              "allow_agent": False, "look_for_keys": False}
        if key_path:
            kw["key_filename"] = key_path
        if password:
            kw["password"] = password
        client.connect(**kw)
    except Exception as exc:
        return {"ok": False, "error": f"SSH connection failed: {exc}"}
    patch = {}
    try:
        osr = _parse_os_release(_ssh_run(client, "cat /etc/os-release 2>/dev/null"))
        kernel = _ssh_run(client, "uname -r")
        pkgs = _linux_packages(client)
        listening = _ssh_run(client, "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
        findings = _linux_misconfig(client)
        # OS end-of-life
        if osr.get("id") and osr.get("version"):
            sup = eol.assess(osr["id"], osr["version"])
            if sup.get("status") in ("eol", "outdated"):
                findings.append({"severity": "high" if sup["status"] == "eol" else "low",
                                 "title": f"OS {sup['status']}: {osr.get('name')}",
                                 "detail": sup.get("message", "")})
        pkg_findings = _audit_packages(pkgs)
        findings = pkg_findings + findings
        # patch-level cross-reference via distro security advisories (OSV)
        patch = patchmap.assess_packages(osr.get("id"), pkgs)
        if patch.get("findings"):
            findings = patch["findings"] + findings
    finally:
        client.close()
    return {"ok": True, "host": host, "method": "ssh", "os": osr, "kernel": kernel,
            "packages_checked": len(pkgs), "listening": listening[:2000],
            "advisories": patch.get("advisories", 0) if isinstance(patch, dict) else 0,
            "findings": _sort(findings), "summary": f"{len(findings)} finding(s)"}


# ------------------------------------------------------------------- Windows
def _winrm_ps(session, script):
    try:
        r = session.run_ps(script)
        if r.status_code == 0:
            return r.std_out.decode("utf-8", "replace").strip()
    except Exception:
        pass
    return ""


def _winrm_probe(session):
    """Run the first command and return (output, error_hint). The hint explains
    common WinRM failures instead of swallowing the real exception."""
    try:
        r = session.run_ps("(Get-CimInstance Win32_OperatingSystem).Caption + ' build ' + (Get-CimInstance Win32_OperatingSystem).BuildNumber")
        if r.status_code == 0:
            out = r.std_out.decode("utf-8", "replace").strip()
            if out:
                return out, None
            err = r.std_err.decode("utf-8", "replace").strip()
            return "", f"command returned empty (stderr: {err[:200]})" if err else "command returned empty output"
        return "", r.std_err.decode("utf-8", "replace").strip()[:200] or f"non-zero status {r.status_code}"
    except Exception as exc:
        msg = str(exc)
        low = msg.lower()
        if "401" in msg or "authentication" in low or "unauthorized" in low:
            hint = ("authentication failed. For a LOCAL admin account over WinRM, set on the target: "
                    "New-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System "
                    "-Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force. "
                    "Also confirm the username/password and that the user is in Administrators.")
        elif "connection" in low or "refused" in low or "timed out" in low or "no route" in low:
            hint = ("cannot reach WinRM. On the target run 'Enable-PSRemoting -Force', ensure port 5985 is open, "
                    "and that the host is reachable.")
        elif "ntlm" in low or "negotiate" in low:
            hint = "NTLM transport error. Ensure the account is local or DOMAIN\\user, and WinRM allows Negotiate/NTLM."
        else:
            hint = msg[:300]
        return "", hint


def winrm_audit(host: str, username: str, password: str,
                port: int = 5985, use_ssl: bool = False, timeout: float = 20.0) -> dict:
    if not _WINRM:
        return {"ok": False, "error": "pywinrm not installed (pip install pywinrm)"}
    scheme = "https" if use_ssl else "http"
    try:
        session = winrm.Session(f"{scheme}://{host}:{port}/wsman",
                                auth=(username, password), transport="ntlm",
                                server_cert_validation="ignore")
    except Exception as exc:
        return {"ok": False, "error": f"WinRM session failed: {exc}"}

    os_name, hint = _winrm_probe(session)
    if not os_name:
        return {"ok": False, "error": f"WinRM: {hint}"}
    hotfix = _winrm_ps(session, "(Get-HotFix | Measure-Object).Count")
    last_patch = _winrm_ps(session, "(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn")
    progs = _winrm_ps(session, "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName,DisplayVersion | Where-Object {$_.DisplayName} | ForEach-Object {$_.DisplayName + '|' + $_.DisplayVersion}")
    listening = _winrm_ps(session, "Get-NetTCPConnection -State Listen | Select-Object -First 40 LocalPort | ForEach-Object {$_.LocalPort}")

    findings: List[dict] = []
    # Misconfiguration checks
    smb1 = _winrm_ps(session, "(Get-SmbServerConfiguration).EnableSMB1Protocol")
    if smb1.strip().lower() == "true":
        findings.append({"severity": "high", "title": "SMBv1 enabled",
                         "detail": "Legacy SMBv1 is enabled (WannaCry/EternalBlue surface). Disable it."})
    rdp_nla = _winrm_ps(session, "(Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').UserAuthentication")
    if rdp_nla.strip() == "0":
        findings.append({"severity": "medium", "title": "RDP without Network Level Authentication",
                         "detail": "Enable NLA for RDP."})
    av = _winrm_ps(session, "try{(Get-MpComputerStatus).RealTimeProtectionEnabled}catch{'unknown'}")
    if av.strip().lower() == "false":
        findings.append({"severity": "medium", "title": "Defender real-time protection off",
                         "detail": "Real-time antivirus protection is disabled."})
    guest = _winrm_ps(session, "(Get-LocalUser -Name Guest -ErrorAction SilentlyContinue).Enabled")
    if guest.strip().lower() == "true":
        findings.append({"severity": "medium", "title": "Guest account enabled",
                         "detail": "The built-in Guest account is enabled. Disable it."})
    # Windows version end-of-life + patch recency
    import re as _re
    m = _re.search(r"Windows (Server )?(\d+)", os_name)
    if m:
        sup = eol.assess("windows-server" if m.group(1) else "windows", m.group(2))
        if sup.get("status") in ("eol", "outdated"):
            findings.append({"severity": "high" if sup["status"] == "eol" else "low",
                             "title": f"Windows {sup['status']}: {os_name}", "detail": sup.get("message", "")})
    if last_patch:
        try:
            from datetime import datetime
            dt = datetime.strptime(last_patch.split("T")[0][:10], "%m/%d/%Y") if "/" in last_patch else datetime.fromisoformat(last_patch[:10])
            if (datetime.now() - dt).days > 90:
                findings.append({"severity": "medium", "title": "No Windows update in over 90 days",
                                 "detail": f"Most recent hotfix installed {last_patch}. Apply pending updates."})
        except Exception:
            pass

    # Installed software -> EOL/CVE
    pkgs = []
    for line in (progs or "").splitlines():
        if "|" in line:
            name, _, ver = line.partition("|")
            if name.strip():
                pkgs.append((name.strip(), (ver.strip() or "").split()[0] if ver.strip() else ""))
    findings = _audit_packages([(n, v) for n, v in pkgs if v]) + findings

    return {"ok": True, "host": host, "method": "winrm", "os": {"name": os_name},
            "hotfixes": hotfix, "last_patch": last_patch, "packages_checked": len(pkgs),
            "listening": listening[:2000], "findings": _sort(findings),
            "summary": f"{len(findings)} finding(s)"}


# --------------------------------------------------------------------- shared
def _audit_packages(pkgs) -> List[dict]:
    """Run EOL + CVE over (name, version) pairs; cap lookups to stay responsive."""
    findings: List[dict] = []
    seen = {}
    for name, ver in pkgs:
        if not ver:
            continue
        sup = eol.assess(name, ver)
        if sup.get("status") == "eol":
            findings.append({"severity": "high", "title": f"End-of-life: {name} {ver}",
                             "detail": sup.get("message", "")})
        key = f"{name}|{ver}"
        if key in seen:
            continue
        seen[key] = True
        if len(seen) > 60:  # keep the pass bounded
            continue
        res = cve.search_product(name, ver, 3)
        for c in res.get("cves", []):
            # only material CVEs from a big package list — but a known-
            # exploited (KEV) or likely-exploited (EPSS) CVE is material
            # whatever its CVSS score says
            if (c.get("score") or 0) >= 7 or c.get("kev") or (c.get("epss") or 0) >= 0.1:
                findings.append({"severity": _sev_from(c.get("score"), None),
                                 "title": f"{c['id']} — {name} {ver}",
                                 "detail": f"CVSS {c.get('score')} · "
                                           f"{c.get('priority', '')}: {c.get('summary')}",
                                 "cve_id": c.get("id"), "kev": c.get("kev"),
                                 "epss": c.get("epss")})
    return findings


_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sort(findings):
    return sorted(findings, key=lambda f: _RANK.get(f.get("severity"), 9))
