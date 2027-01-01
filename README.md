<h1 align="center">🛡️ LanScope</h1>

<p align="center"><b>An open-source, defensive network &amp; vulnerability-analysis console for systems you own.</b></p>

<p align="center">
  <a href="https://github.com/OussemaBhenni/lanscope/actions/workflows/ci.yml"><img src="https://github.com/OussemaBhenni/lanscope/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/scope-blue--team%20%2F%20defensive-2ea44f" alt="Defensive">
  <img src="https://img.shields.io/badge/interface-web%20%2B%20CLI-8957e5" alt="Web + CLI">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-555" alt="Cross-platform">
</p>

LanScope discovers what is on your network, inspects each host and service,
finds weaknesses (outdated/end-of-life software, known CVEs, weak TLS, exposed
files, default credentials, misconfigurations), and tells you what to fix first.
It runs a full, phased assessment from a single target, and can log into hosts
you own to audit them from the inside.

> **Read-only and defensive by design.** LanScope observes, analyses and reports.
> It does **not** block, throttle, redirect or disconnect any device, it contains
> no ARP-spoofing or traffic-interference code, and it performs **no exploitation
> or post-exploitation**. Those steps are left to a human on an authorized
> engagement. Only scan systems you own or are explicitly authorized to test.

## Screenshots

| Guided assessment | Authenticated scan |
|---|---|
| ![Assessment](docs/screens/desktop-assessment.png) | ![Authenticated scan](docs/screens/desktop-auth.png) |

| Light theme | Tablet |
|---|---|
| ![Light](docs/screens/desktop-light.png) | ![Tablet](docs/screens/tablet-assessment.png) |

| Mobile | Mobile menu |
|---|---|
| ![Mobile](docs/screens/mobile-assessment.png) | ![Mobile menu](docs/screens/mobile-menu.png) |

The interface is fully responsive: on phones and tablets the sidebar becomes a
slide-in menu (tap ☰). A **light / dark theme** toggle (🌙 / ☀️) sits in the top
bar and remembers your choice.

---

## Table of contents

- [Quick start](#quick-start)
- [What it can do](#what-it-can-do)
- [The guided assessment (PTES-style)](#the-guided-assessment-ptes-style)
- [Authenticated scanning](#authenticated-scanning)
- [Command line](#command-line)
- [Optional external tools](#optional-external-tools)
- [Tests](#tests)
- [Project layout](#project-layout)
- [Scope, safety and legal](#scope-safety-and-legal)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

---

## Quick start

Requirements: **Python 3.10+**.

```bash
# 1. get the code
git clone https://github.com/OussemaBhenni/lanscope.git
cd lanscope

# 2. install dependencies (one step)
pip install -r requirements.txt           # on Windows, add --user if needed

# 3. run the web console
python -m uvicorn app:app --reload
```

Then open **http://127.0.0.1:8000** in your browser.

Tip: during development use `--reload`; after editing, hard-refresh the page
with **Ctrl+F5** so the browser loads the new UI.

The interface works on desktop and mobile (a slide-in menu appears on small
screens).

---

## What it can do

Every feature is labelled **PASSIVE** (observes only) or **ACTIVE** (sends
traffic, authorized scope only) in the dashboard.

| Area | What it does |
|------|--------------|
| **Guided assessment** | One target (IP or URL) → recon, scan, vulnerability analysis, threat model and a ranked report. |
| **Devices** | Discover hosts (IP, MAC, hostname, vendor); auto-detects the subnet mask. |
| **ARP / MITM monitor** | Flags spoofing signs (changed gateway MAC, one MAC on many IPs); maps to MITRE ATT&CK. |
| **Passive mode** | Listen-only capture (ARP/mDNS/DHCP). Sends nothing. |
| **Ports** | TCP connect scan with service/banner and an attack-surface risk score. |
| **TLS / certificates** | Certificate and protocol checks, plus a deep engine (sslyze): Heartbleed, ROBOT, CCS, weak ciphers, trust. |
| **DNS** | Records, resolver and DNSSEC. |
| **Website check / exposure** | Security headers, and a GET-only scan for exposed `.git`/`.env`/backups, directory listing and known panels. |
| **CVE lookup** | Search the NVD database by product and version (version-accurate matching), prioritised by real-world exploitability (CISA KEV + FIRST EPSS). |
| **EOL detection** | Flags end-of-life / unsupported software versions (endoflife.date + offline fallback). |
| **Authenticated scan** | Log into a host (SSH/WinRM), read packages, patches and config from the inside, with distro patch cross-reference (OSV). |
| **Default credentials** | Audit services for documented vendor defaults, plus open-without-auth services (Redis/MongoDB/Elasticsearch/Memcached). |
| **SNMP / SMB** | Default community strings and anonymous share listing (read-only). |
| **Honeypot** | A decoy port that only logs who connects. |
| **History & diff** | Every scan is saved locally; compare the two latest runs (new vs resolved). |
| **External tools** | Drives nmap, OWASP ZAP, OpenVAS/Greenbone and Nessus and reads their results. |

### Exploitability prioritisation (KEV + EPSS)

CVSS alone ranks by theoretical severity, so a critical-but-never-exploited
CVE can bury the one attackers are actually using. LanScope therefore
enriches every CVE result with two free, keyless public feeds:

- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**
  — CVEs confirmed exploited in the wild (with date added and known
  ransomware use). The catalogue is cached in memory for 12 hours.
- **[FIRST EPSS](https://www.first.org/epss/)** — the probability (0–100%)
  that a CVE will be exploited in the next 30 days, plus its percentile.

CVEs are sorted **KEV first, then EPSS, then CVSS**, each with an explainable
priority (e.g. `P1 · KEV — known exploited in the wild, patch first`), and
the risk model boosts known/likely-exploited findings accordingly. If the
feeds are unreachable (offline), results are still returned with the intel
marked unknown — never silently treated as "not exploited".

---

## The guided assessment (PTES-style)

Give one IP, hostname, or website URL, choose a mode, and LanScope runs the
phases for you:

1. **Reconnaissance** (passive) — DNS, reverse DNS, certificate.
2. **Enumeration & scanning** (active) — ports, service/version, attack surface.
3. **Vulnerability analysis** — EOL + CVE per version, nmap vuln scripts (optional),
   deep TLS, web exposure.
4. **Reporting** — all findings ranked by severity, a **risk score** (exposure ×
   severity, priorities P1–P4) and a **threat model** (entry points, trust
   boundary, STRIDE, MITRE ATT&CK).

Modes: **passive** (recon only, no probes) or **active** (full scan, authorized
scope only). Export the result as a printable **HTML report**, **JSON** or **CSV**.
Exploitation is intentionally not automated.

---

## Authenticated scanning

Logs into a host you own and reads it from the inside (read-only):

- **Linux / Unix — SSH.** A normal user is enough for most reads (key preferred).
  Reads OS, packages, listening services and misconfigurations (root login, no
  firewall, empty passwords, world-writable files, UID-0 accounts, ASLR, cron),
  and cross-references installed packages to distro security advisories
  (USN / DSA / Alpine via OSV) for a missing-patch view.
- **Windows — WinRM.** Reads OS/build, hotfixes, installed programs and
  misconfigurations (SMBv1, RDP NLA, Defender, Guest). For a **local** admin
  account use the username form `.\username`, and on the target set:

  ```powershell
  Enable-PSRemoting -Force
  New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
    -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force
  ```

Credentials are used only for the request and are never written to disk.

---

## Command line

The web UI is optional; the core also runs from the terminal:

```bash
python -m lanscope.cli scan                 # list devices on the LAN
python -m lanscope.cli ports 192.168.1.10   # scan a host's TCP ports
python -m lanscope.cli tls example.com      # inspect a TLS certificate
python -m lanscope.cli dns example.com      # DNS records
python -m lanscope.cli assess 192.168.1.10  # full phased assessment
python -m lanscope.cli assess https://example.com --mode passive
```

---

## Optional external tools

These are driven if present; LanScope never reimplements them and ships no
attack engine of its own:

- **nmap** — precise service/version and OS detection, and `--script vuln`.
- **OWASP ZAP** — passive crawl or active web-app scan (you launch it).
- **OpenVAS / Greenbone** — vulnerability scanning (`python-gvm`).
- **Nessus** — vulnerability scanning (REST API; works natively on Windows).

Install them separately. The dashboard shows which are available.

---

## Tests

A deterministic, offline test suite covers the analysis engines and the app:

```bash
python -m pytest -q
```

---

## Project layout

```
app.py                 FastAPI app and API routes
lanscope/
  scanner.py           LAN discovery
  arp_monitor.py       ARP/MITM monitoring
  passive.py           listen-only capture
  ports.py             port scan + risk score
  tls_inspect.py       TLS certificate/protocol
  ssl_deep.py          deep TLS via sslyze
  dns_tools.py         DNS + DNSSEC
  http_headers.py      security headers
  web_check.py         website posture
  web_exposure.py      exposed files / panels (GET-only)
  cve.py               NVD CVE correlation
  threat_intel.py      KEV + EPSS exploitability prioritisation
  eol.py               end-of-life detection
  authscan.py          authenticated SSH/WinRM audit
  patchmap.py          distro patch cross-reference (OSV)
  defaultcreds.py      default-credential audit
  netenum.py           SNMP / SMB enumeration
  risk.py              risk prioritisation model
  threatmodel.py       STRIDE + entry points + ATT&CK
  assessment.py        PTES-style orchestrator
  report_assess.py     printable HTML report
  history.py           scan history + diff
  honeypot.py          decoy listener
  scope.py             authorized scope + audit log
  settings.py          persisted settings
  cli.py               command-line interface
static/index.html      single-page dashboard
tests/                 offline test suite
```

---

## Scope, safety and legal

LanScope is a blue-team / self-assessment tool. Use it only on networks and
systems you own or are explicitly authorized to test. The authorized-scope list
and audit log in Settings exist to keep active checks inside what you allow.
LanScope does not disrupt, exploit or attack; interpreting findings and any
follow-up testing on an authorized engagement is the operator's responsibility.

> **Disclaimer.** This software is provided for defensive security, education and
> authorized testing only. Scanning or probing systems without the owner's
> permission may be illegal. You are solely responsible for how you use it. The
> authors accept no liability for misuse or damage.

---

## Contributing

Contributions are welcome! To get started:

1. Fork the repo and create a branch: `git checkout -b feature/my-improvement`.
2. Install dev deps and run the tests: `pip install -r requirements.txt && python -m pytest -q`.
3. Keep it **defensive** — LanScope stays read-only/observational; no exploitation,
   ARP-spoofing or traffic-interference code in this repository.
4. Open a pull request describing the change.

Ideas, bug reports and feature requests are also welcome via the issue tracker.

---

## Security

Found a vulnerability in LanScope itself? Please **do not** open a public issue.
Report it privately through GitHub Security Advisories (Security → Report a
vulnerability) or by contacting the maintainer. Responsible disclosure is
appreciated.

---

## License

Released under the **MIT License** — see [LICENSE](LICENSE). You are free to use,
modify and distribute it, including commercially, with attribution and without
warranty.

Built by [Oussema Bhenni](https://github.com/OussemaBhenni).

