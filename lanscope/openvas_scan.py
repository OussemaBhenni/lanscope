"""OpenVAS / Greenbone (GVM) integration (ACTIVE vulnerability scanning).

Talks to a running Greenbone/GVM manager (gvmd) through the GMP protocol using
python-gvm. OpenVAS actively probes targets for vulnerabilities, so this is
ACTIVE and for authorized scope only. LanScope does not scan by itself here; it
drives your Greenbone instance and reads its tasks and results.

Set the connection (host/port/user/password) in Settings, and have gvmd running.
Creating targets and scan configs is best done once in the Greenbone web UI;
LanScope lists tasks, starts them and reads results.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Optional

from . import settings as settings_mod

try:
    from gvm.connections import TLSConnection  # type: ignore
    from gvm.protocols.gmp import Gmp  # type: ignore
    import xml.etree.ElementTree as ET
    _HAVE_GVM = True
except Exception:
    _HAVE_GVM = False


def available() -> dict:
    if not _HAVE_GVM:
        return {"ok": False, "error": "python-gvm not installed. pip install python-gvm, and run Greenbone/gvmd."}
    return {"ok": True}


@contextmanager
def _session():
    """Open an authenticated GMP session. Gmp must be used as a context manager
    before `authenticate` is available."""
    s = settings_mod.load()
    conn = TLSConnection(hostname=s.get("openvas_host", "127.0.0.1"),
                         port=int(s.get("openvas_port", 9390)))
    with Gmp(connection=conn) as gmp:
        gmp.authenticate(s.get("openvas_user", ""), s.get("openvas_password", ""))
        yield gmp


def list_tasks() -> dict:
    chk = available()
    if not chk.get("ok"):
        return chk
    try:
        with _session() as gmp:
            xml = gmp.get_tasks()
        root = ET.fromstring(xml)
        tasks = []
        for t in root.findall("task"):
            status = t.find("status")
            prog = t.find("progress")
            tasks.append({
                "id": t.get("id"),
                "name": t.findtext("name"),
                "status": status.text if status is not None else None,
                "progress": prog.text if prog is not None else None,
            })
        return {"ok": True, "tasks": tasks}
    except Exception as exc:
        return {"ok": False, "error": f"GVM error: {exc}"}


def start_task(task_id: str) -> dict:
    chk = available()
    if not chk.get("ok"):
        return chk
    try:
        with _session() as gmp:
            gmp.start_task(task_id)
        return {"ok": True, "started": task_id}
    except Exception as exc:
        return {"ok": False, "error": f"GVM error: {exc}"}


def results(task_id: Optional[str] = None, limit: int = 100) -> dict:
    chk = available()
    if not chk.get("ok"):
        return chk
    try:
        with _session() as gmp:
            kwargs = {"filter_string": f"rows={limit} sort-reverse=severity"}
            if task_id:
                kwargs["task_id"] = task_id
            xml = gmp.get_results(**kwargs)
        root = ET.fromstring(xml)
        out = []
        for r in root.findall("result"):
            out.append({
                "name": r.findtext("name"),
                "host": r.findtext("host"),
                "port": r.findtext("port"),
                "severity": r.findtext("severity"),
                "threat": r.findtext("threat"),
                "description": (r.findtext("description") or "")[:300],
            })
        return {"ok": True, "results": out}
    except Exception as exc:
        return {"ok": False, "error": f"GVM error: {exc}"}
