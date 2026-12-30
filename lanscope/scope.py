"""Authorized scope and audit trail.

Keeps the list of subnets you are allowed to actively probe. Active features
(port scan, TLS inspect) check a target against this scope before running, so
the tool stays on your own network / an authorized perimeter. Every active
action is written to an audit log. This mirrors the legal framing of the
course: act only within an agreed perimeter.
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections import deque
from datetime import datetime, timezone
from threading import RLock
from typing import List, Optional

SCOPE_FILE = os.environ.get(
    "LANSCOPE_SCOPE",
    os.path.join(os.path.expanduser("~"), ".lanscope_scope.json"),
)


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Scope:
    def __init__(self) -> None:
        self._lock = RLock()
        self._subnets: List[str] = []
        self._enforce = False
        self._audit: deque = deque(maxlen=1000)
        self._load()

    def _load(self) -> None:
        try:
            with open(SCOPE_FILE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self._subnets = data.get("subnets", [])
            self._enforce = bool(data.get("enforce", False))
        except Exception:
            pass

    def _save(self) -> None:
        try:
            with open(SCOPE_FILE, "w", encoding="utf-8") as fh:
                json.dump({"subnets": self._subnets, "enforce": self._enforce}, fh)
        except Exception:
            pass

    def set_scope(self, subnets: List[str], enforce: bool = True) -> dict:
        valid = []
        for s in subnets:
            try:
                valid.append(str(ipaddress.ip_network(s, strict=False)))
            except ValueError:
                return {"ok": False, "error": f"Invalid subnet: {s}"}
        with self._lock:
            self._subnets = valid
            self._enforce = enforce
            self._save()
            return {"ok": True, "subnets": valid, "enforce": enforce}

    def allowed(self, ip: str) -> bool:
        with self._lock:
            if not self._enforce or not self._subnets:
                return True
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return False
            return any(addr in ipaddress.ip_network(s) for s in self._subnets)

    def audit(self, action: str, target: str, allowed: bool) -> None:
        with self._lock:
            self._audit.appendleft({"time": _now(), "action": action,
                                    "target": target, "allowed": allowed})

    def status(self) -> dict:
        with self._lock:
            return {"subnets": list(self._subnets), "enforce": self._enforce,
                    "audit_count": len(self._audit)}

    def audit_log(self, limit: int = 100) -> list:
        with self._lock:
            return list(self._audit)[: max(1, min(int(limit), 1000))]


scope = Scope()


class ScopeError(Exception):
    pass


def require(action: str, ip: str) -> None:
    ok = scope.allowed(ip)
    scope.audit(action, ip, ok)
    if not ok:
        raise ScopeError(f"{ip} is outside the authorized scope.")
