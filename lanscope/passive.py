"""Passive network monitor (listen only, sends nothing).

Sniffs background traffic (ARP, mDNS, DHCP) to discover devices and to spot
ARP-spoofing live, without ever transmitting a packet. Because it emits
nothing, it does not appear in scans/IDS and does not touch any host. On a
switched LAN you only see your own traffic plus broadcasts unless you control
a mirror/SPAN port, which keeps this naturally scoped to your own segment.

Requires Scapy (and Npcap on Windows) plus the privileges needed to capture.
If Scapy is missing it fails cleanly with a message instead of raising.
"""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timezone
from threading import RLock
from typing import Dict, Optional

from .arp_monitor import monitor as arp_monitor


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class PassiveMonitor:
    def __init__(self) -> None:
        self._lock = RLock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._devices: Dict[str, dict] = {}   # mac -> {ip, mac, first_seen, last_seen, names}
        self._events: deque = deque(maxlen=500)
        self._error: Optional[str] = None
        self._iface: Optional[str] = None
        self._dhcp_servers: Dict[str, str] = {}  # server_ip -> mac

    def available(self) -> bool:
        try:
            import scapy  # noqa: F401
            return True
        except Exception:
            return False

    def _record(self, mac: str, ip: str = "", name: str = "") -> None:
        mac = mac.lower()
        with self._lock:
            dev = self._devices.get(mac)
            if dev is None:
                dev = {"mac": mac, "ip": ip, "names": [], "first_seen": _now(),
                       "last_seen": _now()}
                self._devices[mac] = dev
                self._events.appendleft({"time": _now(), "type": "passive_new_device",
                                         "mac": mac, "ip": ip})
            dev["last_seen"] = _now()
            if ip:
                dev["ip"] = ip
            if name and name not in dev["names"]:
                dev["names"].append(name)

    def _handle(self, pkt) -> None:
        try:
            from scapy.layers.l2 import ARP, Ether
            from scapy.layers.dhcp import DHCP
            from scapy.layers.inet import IP, UDP
        except Exception:
            return
        try:
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                ip, mac = str(arp.psrc), str(arp.hwsrc).lower()
                if ip and ip != "0.0.0.0" and mac:
                    self._record(mac, ip)
                    # feed the shared ARP monitor (conflict / spoofing detection)
                    res = arp_monitor.observe({ip: mac})
                    for ev in res.get("new_events", []):
                        self._events.appendleft(ev)
            elif pkt.haslayer(DHCP):
                # DHCP OFFER(2)/ACK(5) come from a DHCP server; several servers = rogue.
                mtype = None
                for opt in pkt[DHCP].options:
                    if isinstance(opt, tuple) and opt[0] == "message-type":
                        mtype = opt[1]
                if mtype in (2, 5) and pkt.haslayer(IP) and pkt.haslayer(Ether):
                    sip = str(pkt[IP].src)
                    smac = str(pkt[Ether].src).lower()
                    if sip not in self._dhcp_servers:
                        self._dhcp_servers[sip] = smac
                        self._record(smac, sip, "dhcp-server")
                        if len(self._dhcp_servers) > 1:
                            ev = {"timestamp": _now(), "type": "rogue_dhcp",
                                  "severity": "critical",
                                  "message": "More than one DHCP server seen; possible rogue DHCP.",
                                  "ip": sip, "mac": smac,
                                  "servers": list(self._dhcp_servers)}
                            from .attack_map import enrich
                            enrich(ev)
                            self._events.appendleft(ev)
            elif pkt.haslayer(Ether) and pkt.haslayer("DNS") and pkt.haslayer(UDP) \
                    and pkt[UDP].dport == 5353:  # mDNS
                mac = str(pkt[Ether].src).lower()
                ip = str(pkt[IP].src) if pkt.haslayer(IP) else ""
                self._record(mac, ip, "mdns")
        except Exception as exc:
            self._error = str(exc)

    def start(self, iface: Optional[str] = None) -> dict:
        with self._lock:
            if self._running:
                return {"ok": True, "running": True, "message": "Already running."}
            if not self.available():
                return {"ok": False, "running": False,
                        "error": "Scapy not installed. pip install scapy (and Npcap on Windows)."}
            self._running = True
            self._error = None
            self._iface = iface

        def run():
            try:
                from scapy.all import sniff
                sniff(iface=iface or None, store=False, prn=self._handle,
                      filter="arp or (udp and (port 5353 or port 67 or port 68))",
                      stop_filter=lambda _p: not self._running)
            except Exception as exc:
                self._error = str(exc)
                self._running = False

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()
        return {"ok": True, "running": True,
                "message": "Passive capture started (listen only, no packets sent)."}

    def stop(self) -> dict:
        with self._lock:
            self._running = False
        return {"ok": True, "running": False, "message": "Stop requested."}

    def status(self) -> dict:
        with self._lock:
            return {"running": self._running, "error": self._error,
                    "iface": self._iface, "device_count": len(self._devices),
                    "scapy_available": self.available()}

    def devices(self) -> list:
        with self._lock:
            return sorted(self._devices.values(), key=lambda d: d.get("ip") or "")

    def events(self, limit: int = 100) -> list:
        with self._lock:
            return list(self._events)[: max(1, min(int(limit), 500))]


passive = PassiveMonitor()
