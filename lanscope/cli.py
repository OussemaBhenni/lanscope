"""Command-line interface for LanScope."""

from __future__ import annotations

import argparse

from . import dns_tools, ports as ports_mod, tls_inspect, assessment
from .scanner import scan


def _fmt(value, width):
    value = str(value) if value not in (None, "") else "-"
    if len(value) > width:
        value = value[: width - 1] + "\u2026"
    return value.ljust(width)


def cmd_scan(args) -> None:
    print("Scanning the network, please wait...\n")
    result = scan(prefix=args.prefix, method=args.method,
                  resolve_names=not args.no_names, vendors=not args.no_vendors,
                  full=args.full)
    print(f"Local IP : {result.local_ip}")
    print(f"Gateway  : {result.gateway or 'unknown'}")
    print(f"Network  : {result.network}  ({result.hosts_scanned} host(s) probed)")
    if result.note:
        print(f"Note     : {result.note}")
    print()
    header = _fmt("IP", 16) + _fmt("MAC", 19) + _fmt("HOSTNAME", 26) + _fmt("VENDOR", 22) + "NOTE"
    print(header)
    print("-" * len(header))
    for d in result.devices:
        note = "this device" if d.is_self else ("gateway" if d.is_gateway else "")
        print(_fmt(d.ip, 16) + _fmt(d.mac, 19) + _fmt(d.hostname, 26) + _fmt(d.vendor, 22) + note)
    print(f"\n{len(result.devices)} device(s) found.")


def cmd_ports(args) -> None:
    plist = ports_mod.parse_ports(args.ports) if args.ports else None
    print(f"Scanning ports on {args.host}...\n")
    for p in ports_mod.scan_ports(args.host, plist, args.timeout):
        print(f"  {p['port']:>6}/tcp  {_fmt(p.get('service'), 12)}  {p.get('banner') or ''}")


def cmd_tls(args) -> None:
    r = tls_inspect.inspect(args.host, args.port)
    for k in ("subject", "issuer", "protocol", "cipher", "not_after", "days_until_expiry", "verified"):
        if k in r:
            print(f"{k:>18}: {r[k]}")
    for w in r.get("warnings", []):
        print(f"  [!] {w}")


def cmd_dns(args) -> None:
    r = dns_tools.lookup(args.domain)
    print(f"Resolver(s): {', '.join(r.get('resolver', [])) or 'unknown'}")
    print(f"DNSSEC     : {r.get('dnssec')}")
    for rtype, vals in r.get("records", {}).items():
        for v in (vals if isinstance(vals, list) else [vals]):
            print(f"  {rtype:<6} {v}")


def cmd_assess(args) -> None:
    print(f"Assessing {args.target} ({args.mode})...\n")
    d = assessment.run(args.target, args.mode, args.vuln)
    if not d.get("ok"):
        print("Error:", d.get("error")); return
    rk = d.get("risk", {})
    print(f"Target : {d['target']}  ({d['type']}, {d['mode']} mode)")
    print(f"Risk   : {rk.get('overall','?').upper()}  (top {rk.get('max_risk','?')}/100)")
    print(f"Counts : {d.get('counts')}\n")
    print(_fmt('PRIO', 6) + _fmt('SEV', 10) + _fmt('FINDING', 48) + 'PHASE')
    print('-' * 90)
    for f in d.get("findings", []):
        print(_fmt(f.get('priority'), 6) + _fmt(f.get('severity'), 10)
              + _fmt(f.get('title'), 48) + str(f.get('phase') or ''))
    tm = d.get("threat_model", {})
    if tm.get("attack"):
        print("\nATT&CK:", ", ".join(f"{a['id']} ({a['count']})" for a in tm["attack"]))
    print(f"\n{len(d.get('findings', []))} finding(s).")


def main() -> None:
    parser = argparse.ArgumentParser(prog="lanscope",
                                     description="LAN inventory and defensive analysis.")
    sub = parser.add_subparsers(dest="command")

    sp = sub.add_parser("scan", help="list devices on the network")
    sp.add_argument("-p", "--prefix", type=int, default=None)
    sp.add_argument("-m", "--method", choices=["arp", "scapy"], default="arp")
    sp.add_argument("--full", action="store_true")
    sp.add_argument("--no-names", action="store_true")
    sp.add_argument("--no-vendors", action="store_true")
    sp.set_defaults(func=cmd_scan)

    pp = sub.add_parser("ports", help="scan TCP ports on a host")
    pp.add_argument("host")
    pp.add_argument("--ports", default=None, help="e.g. 22,80,443 or 1-1024")
    pp.add_argument("--timeout", type=float, default=1.0)
    pp.set_defaults(func=cmd_ports)

    tp = sub.add_parser("tls", help="inspect a TLS certificate")
    tp.add_argument("host")
    tp.add_argument("--port", type=int, default=443)
    tp.set_defaults(func=cmd_tls)

    dp = sub.add_parser("dns", help="look up DNS records")
    dp.add_argument("domain")
    dp.set_defaults(func=cmd_dns)

    ap = sub.add_parser("assess", help="run a full phased assessment on an IP or URL")
    ap.add_argument("target", help="an IP/host or a website URL")
    ap.add_argument("-m", "--mode", choices=["active", "passive"], default="active")
    ap.add_argument("--vuln", action="store_true", help="also run nmap vuln scripts")
    ap.set_defaults(func=cmd_assess)

    args = parser.parse_args()
    if not getattr(args, "command", None):
        # default: scan with defaults
        args = parser.parse_args(["scan"])
    args.func(args)


if __name__ == "__main__":
    main()
