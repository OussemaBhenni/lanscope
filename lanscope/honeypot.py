"""Honeypot / canary (defensive).

Opens a listening TCP socket on an unused port and logs every connection
attempt (who connected, when). It never attacks back: it reads a little, logs
it and closes. A hit means something on your network is probing that port,
which is a strong, low-noise signal of a scanner or an intruder.
"""

from __future__ import annotations

import socket
import threading
from collections import deque
from datetime import datetime, timezone
from threading import RLock
from typing import Optional

from .attack_map import enrich


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Honeypot:
    def __init__(self) -> None:
        self._lock = RLock()
        self._running = False
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._port: Optional[int] = None
        self._hits: deque = deque(maxlen=500)
        self._error: Optional[str] = None

    def _serve(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                self._sock.settimeout(1.0)
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                try:
                    data = conn.recv(128)
                except Exception:
                    data = b""
                event = {"timestamp": _now(), "type": "honeypot_hit",
                         "severity": "warning", "src_ip": addr[0], "src_port": addr[1],
                         "dst_port": self._port,
                         "message": f"Connection to honeypot port {self._port} from {addr[0]}.",
                         "data_preview": data.decode("latin-1", "replace")[:80] if data else ""}
                enrich(event)
                with self._lock:
                    self._hits.appendleft(event)
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    def start(self, port: int = 2222, bind: str = "0.0.0.0") -> dict:
        with self._lock:
            if self._running:
                return {"ok": True, "running": True, "port": self._port}
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((bind, int(port)))
                sock.listen(16)
            except Exception as exc:
                return {"ok": False, "error": f"Could not bind port {port}: {exc}"}
            self._sock = sock
            self._port = int(port)
            self._running = True
            self._error = None
            self._thread = threading.Thread(target=self._serve, daemon=True)
            self._thread.start()
            return {"ok": True, "running": True, "port": self._port,
                    "message": f"Honeypot listening on {bind}:{port} (logs connections only)."}

    def stop(self) -> dict:
        with self._lock:
            self._running = False
            if self._sock:
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None
        return {"ok": True, "running": False}

    def status(self) -> dict:
        with self._lock:
            return {"running": self._running, "port": self._port,
                    "hit_count": len(self._hits), "error": self._error}

    def hits(self, limit: int = 100) -> list:
        with self._lock:
            return list(self._hits)[: max(1, min(int(limit), 500))]


honeypot = Honeypot()
