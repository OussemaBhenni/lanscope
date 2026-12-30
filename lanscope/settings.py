"""Simple, clear settings for LanScope.

Plain preferences stored in one small JSON file. No secrets, no services,
nothing hidden: just the defaults the dashboard and CLI use.
"""

from __future__ import annotations

import json
import os
from threading import RLock

SETTINGS_FILE = os.environ.get(
    "LANSCOPE_SETTINGS", os.path.join(os.path.expanduser("~"), ".lanscope_settings.json")
)

DEFAULTS = {
    "scan_method": "arp",        # arp | scapy
    "scan_prefix": "auto",       # auto | a number as string
    "scan_full": False,          # sweep whole subnet even if large
    "resolve_names": True,       # reverse-DNS hostnames
    "lookup_vendors": True,      # MAC vendor lookup
    "passive_iface": "",         # network interface for passive mode (blank = auto)
    "honeypot_port": 2222,       # port the honeypot listens on
    # external tool integrations (optional; tools run on your machine)
    "zap_api_url": "http://127.0.0.1:8080",
    "zap_api_key": "",
    "zap_path": "",              # path to zap.bat/zap.sh (blank = auto-detect)
    "openvas_host": "127.0.0.1",
    "openvas_port": 9390,
    "openvas_user": "",
    "openvas_password": "",
    "nessus_url": "https://127.0.0.1:8834",
    "nessus_access_key": "",
    "nessus_secret_key": "",
}

_lock = RLock()


def load() -> dict:
    data = dict(DEFAULTS)
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as fh:
            saved = json.load(fh)
        for k in DEFAULTS:
            if k in saved:
                data[k] = saved[k]
    except Exception:
        pass
    return data


def save(updates: dict) -> dict:
    with _lock:
        data = load()
        for k, v in updates.items():
            if k in DEFAULTS:
                data[k] = v
        try:
            with open(SETTINGS_FILE, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
        except Exception:
            pass
        return data
