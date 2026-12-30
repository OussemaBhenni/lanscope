"""ARP-cache change monitor (passive, defensive).

Reads IP-to-MAC mappings (from the OS ARP cache or from passively observed
ARP traffic) and raises events when something looks like
Adversary-in-the-Middle activity:

* a new device appears,
* an IP-to-MAC mapping changes,
* the gateway's MAC changes,
* one MAC claims several IPs (classic ARP-spoofing footprint).

It never crafts ARP packets, poisons tables, forwards traffic or disconnects
hosts. A flagged change is a signal to investigate, not proof of an attack
(DHCP, roaming and NIC swaps also cause changes). Events are tagged with the
matching MITRE ATT&CK technique.
"""

from __future__ import annotations

import json
import os
from collections import deque
from datetime import datetime, timezone
from threading import RLock
from typing import Dict, List, Optional

from .attack_map import enrich

STATE_FILE = os.environ.get(
    "LANSCOPE_ARP_STATE",
    os.path.join(os.path.expanduser("~"), ".lanscope_arp_state.json"),
)


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _norm(mac: str) -> str:
    return str(mac).lower().replace("-", ":")


class ArpMonitor:
    def __init__(self, history_limit: int = 1000):
        self._lock = RLock()
        self._known: Dict[str, str] = {}
        self._baseline: Dict[str, str] = {}
        self._history: deque = deque(maxlen=history_limit)
        self._last_checked: Optional[str] = None
        self._gateway: Optional[str] = None
        self._initialized = False
        self._conflict_sigs: set = set()
        self._load()

    # ------------------------------------------------------------------ state
    def _load(self) -> None:
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self._baseline = {k: _norm(v) for k, v in data.get("baseline", {}).items()}
            self._known = dict(self._baseline)
            for ev in data.get("history", [])[-self._history.maxlen:]:
                self._history.append(ev)
            self._initialized = bool(self._baseline)
        except Exception:
            pass

    def _save(self) -> None:
        try:
            with open(STATE_FILE, "w", encoding="utf-8") as fh:
                json.dump(
                    {"baseline": self._baseline, "history": list(self._history)[-200:]},
                    fh,
                )
        except Exception:
            pass

    # ------------------------------------------------------------------ events
    def _emit(self, etype: str, severity: str, message: str, **fields) -> dict:
        event = {"timestamp": _now(), "type": etype, "severity": severity,
                 "message": message, **fields}
        enrich(event)
        self._history.appendleft(event)
        return event

    def set_gateway(self, gateway: Optional[str]) -> None:
        with self._lock:
            self._gateway = gateway

    # ------------------------------------------------------------- observation
    def observe(self, table: dict, gateway: Optional[str] = None) -> dict:
        """Feed a fresh {ip: mac} snapshot and return the diff + any events."""
        clean = {str(ip): _norm(mac) for ip, mac in table.items() if ip and mac}
        events: List[dict] = []
        with self._lock:
            if gateway:
                self._gateway = gateway
            first_run = not self._initialized

            if first_run:
                self._known = dict(clean)
                if not self._baseline:
                    self._baseline = dict(clean)
                self._initialized = True
            else:
                for ip, mac in clean.items():
                    old = self._known.get(ip)
                    if old is None:
                        events.append(self._emit(
                            "new_device", "info",
                            "New device appeared on the network.",
                            ip=ip, mac=mac))
                    elif old != mac:
                        sev = "critical" if ip == self._gateway else "warning"
                        etype = ("gateway_mac_changed" if ip == self._gateway
                                 else "arp_mapping_changed")
                        events.append(self._emit(
                            etype, sev,
                            "Gateway MAC changed; possible AiTM." if ip == self._gateway
                            else "IP-to-MAC mapping changed; verify DHCP/roaming.",
                            ip=ip, old_mac=old, new_mac=mac))
                self._known.update(clean)

            # Spoofing footprint: a NON-gateway MAC answering for several IPs.
            # Many managed/Wi-Fi networks (campus, hotel, student residence) use
            # PROXY ARP: the gateway legitimately answers for lots of IPs with its
            # own MAC. That is normal, so the gateway's MAC is never flagged. Only
            # a different MAC claiming several IPs is suspicious. Deduplicated so a
            # steady state is reported once, not on every packet.
            gw_mac = self._known.get(self._gateway) if self._gateway else None
            by_mac: Dict[str, List[str]] = {}
            for ip, mac in self._known.items():
                by_mac.setdefault(mac, []).append(ip)
            for mac, ips in by_mac.items():
                if mac == gw_mac or len(ips) < 3:
                    continue
                sig = mac + "|" + ",".join(sorted(ips))
                if sig in self._conflict_sigs:
                    continue
                self._conflict_sigs.add(sig)
                events.append(self._emit(
                    "arp_conflict", "critical",
                    f"A non-gateway MAC ({mac}) answers for {len(ips)} IPs; possible ARP spoofing.",
                    mac=mac, ips=sorted(ips)))

            self._last_checked = _now()
            changed = [
                {"ip": ip, "baseline_mac": mac, "current_mac": clean.get(ip)}
                for ip, mac in self._baseline.items()
                if ip in clean and clean[ip] != mac
            ]
            self._save()
            return {
                "checked_at": self._last_checked,
                "known_count": len(self._known),
                "current_count": len(clean),
                "changed_count": len(changed),
                "changes": changed,
                "new_events": events,
                "initialized": self._initialized,
            }

    def set_baseline(self, table: dict) -> dict:
        clean = {str(ip): _norm(mac) for ip, mac in table.items() if ip and mac}
        with self._lock:
            self._baseline = dict(clean)
            self._known.update(clean)
            self._initialized = True
            self._last_checked = _now()
            self._emit("baseline_set", "info",
                       f"Baseline saved with {len(clean)} device(s).")
            self._save()
            return {"ok": True, "baseline_count": len(clean),
                    "created_at": self._last_checked}

    def status(self) -> dict:
        with self._lock:
            return {
                "initialized": self._initialized,
                "baseline_count": len(self._baseline),
                "known_count": len(self._known),
                "gateway": self._gateway,
                "last_checked": self._last_checked,
                "history_count": len(self._history),
                "baseline": dict(self._baseline),
            }

    def history(self, limit: int = 100) -> list:
        with self._lock:
            return list(self._history)[: max(1, min(int(limit), 1000))]

    def reset(self) -> dict:
        with self._lock:
            self._known.clear()
            self._baseline.clear()
            self._history.clear()
            self._conflict_sigs.clear()
            self._initialized = False
            self._save()
            return {"ok": True}


monitor = ArpMonitor()
