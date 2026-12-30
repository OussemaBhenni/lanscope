"""Generate a self-contained HTML report from a scan result."""

from __future__ import annotations

import html
from datetime import datetime


def _row(cells) -> str:
    return "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in cells) + "</tr>"


def build_html(scan_result: dict, arp_events: list | None = None) -> str:
    devices = scan_result.get("devices", [])
    gen = datetime.now().strftime("%Y-%m-%d %H:%M")
    rows = "".join(_row([d.get("ip", ""), d.get("mac", ""),
                         d.get("hostname") or "-", d.get("vendor") or "-",
                         "self" if d.get("is_self") else ("gateway" if d.get("is_gateway") else "")])
                   for d in devices)
    ev_rows = ""
    for ev in (arp_events or [])[:50]:
        at = ev.get("attack", {})
        ev_rows += _row([ev.get("timestamp", ""), ev.get("severity", ""),
                         ev.get("type", ""), ev.get("message", ""),
                         at.get("technique_id", "")])
    ev_section = f"""
    <h2>ARP / security events</h2>
    <table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Message</th><th>ATT&amp;CK</th></tr></thead>
    <tbody>{ev_rows or '<tr><td colspan=5>No events.</td></tr>'}</tbody></table>
    """ if arp_events is not None else ""

    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>LanScope report {gen}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:32px;color:#1a1a1a}}
h1{{font-size:22px}} h2{{font-size:16px;margin-top:28px}}
table{{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}}
th,td{{border:1px solid #ddd;padding:7px 10px;text-align:left}}
th{{background:#f4f6fa}} .muted{{color:#777;font-size:12px}}
</style></head><body>
<h1>LanScope report</h1>
<p class="muted">Generated {gen} &middot; network {html.escape(str(scan_result.get('network','')))}
&middot; {len(devices)} device(s) &middot; gateway {html.escape(str(scan_result.get('gateway','')))}</p>
<h2>Devices</h2>
<table><thead><tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Vendor</th><th>Note</th></tr></thead>
<tbody>{rows or '<tr><td colspan=5>No devices.</td></tr>'}</tbody></table>
{ev_section}
<p class="muted">LanScope is read-only inventory and passive monitoring. No device was altered or blocked.</p>
</body></html>"""
