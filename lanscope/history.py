"""Scan history and diff.

Persists each assessment / authenticated scan as a small JSON record so you can
see how a target evolves and what changed between two runs (new vs resolved
findings). Stored locally in one JSON file next to the settings file. No network,
no secrets: credentials are never part of a saved record.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from threading import RLock

HISTORY_FILE = os.environ.get(
    "LANSCOPE_HISTORY", os.path.join(os.path.expanduser("~"), ".lanscope_history.json")
)
_MAX = 200  # keep the most recent N records
_lock = RLock()


def _load() -> list:
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def _save(records: list) -> None:
    tmp = HISTORY_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(records[-_MAX:], f)
    os.replace(tmp, HISTORY_FILE)


def _fingerprint(f: dict) -> str:
    """Stable key for a finding so we can match it across scans."""
    return (f.get("title") or "").split(" fixed in ")[0].strip().lower()


def record(kind: str, target: str, data: dict) -> dict:
    """Save a scan. kind: 'assessment' | 'auth'. Returns the stored summary."""
    findings = data.get("findings", [])
    entry = {
        "id": uuid.uuid4().hex[:12],
        "ts": time.time(),
        "kind": kind,
        "target": target,
        "mode": data.get("mode"),
        "counts": data.get("counts"),
        "risk": data.get("risk"),
        "findings": [{"severity": f.get("severity"), "title": f.get("title"),
                      "priority": f.get("priority"), "risk": f.get("risk")} for f in findings],
    }
    with _lock:
        recs = _load()
        recs.append(entry)
        _save(recs)
    return {"id": entry["id"], "ts": entry["ts"], "target": target,
            "kind": kind, "findings": len(findings)}


def list_scans(target: str | None = None, limit: int = 50) -> list:
    with _lock:
        recs = _load()
    if target:
        recs = [r for r in recs if r.get("target") == target]
    # sort by timestamp, with file order as a stable tie-breaker
    recs = [r for _, r in sorted(enumerate(recs), key=lambda t: (t[1].get("ts", 0), t[0]), reverse=True)][:limit]
    return [{"id": r["id"], "ts": r["ts"], "target": r["target"], "kind": r["kind"],
             "mode": r.get("mode"), "count": len(r.get("findings", [])),
             "risk": (r.get("risk") or {}).get("overall")} for r in recs]


def get(scan_id: str) -> dict | None:
    with _lock:
        for r in _load():
            if r["id"] == scan_id:
                return r
    return None


def diff(target: str) -> dict:
    """Compare the two most recent scans of a target: new vs resolved findings."""
    with _lock:
        recs = [r for r in _load() if r.get("target") == target]
    recs = [r for _, r in sorted(enumerate(recs), key=lambda t: (t[1].get("ts", 0), t[0]), reverse=True)]
    if len(recs) < 2:
        return {"ok": False, "error": "need at least two scans of this target to diff"}
    cur, prev = recs[0], recs[1]
    cur_map = {_fingerprint(f): f for f in cur.get("findings", [])}
    prev_map = {_fingerprint(f): f for f in prev.get("findings", [])}
    new = [cur_map[k] for k in cur_map if k not in prev_map]
    resolved = [prev_map[k] for k in prev_map if k not in cur_map]
    unchanged = [cur_map[k] for k in cur_map if k in prev_map]
    return {"ok": True, "target": target,
            "current": {"id": cur["id"], "ts": cur["ts"], "count": len(cur_map)},
            "previous": {"id": prev["id"], "ts": prev["ts"], "count": len(prev_map)},
            "new": new, "resolved": resolved, "unchanged_count": len(unchanged)}
