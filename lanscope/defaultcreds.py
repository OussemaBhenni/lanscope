"""Default-credential audit (bounded, authorized scope only).

Checks whether a service still accepts well-known VENDOR DEFAULT credentials,
the same "default account" check a vulnerability scanner performs. This is NOT
a brute-forcer: it tries a short, fixed list of documented defaults per service,
stops at the first that works, and never iterates a password list or targets a
real user account.

Supported: SSH, FTP, Telnet, HTTP Basic auth, Redis (no-auth), and MySQL /
PostgreSQL when their drivers are installed. Run only against systems you own
or are authorized to test.
"""

from __future__ import annotations

import socket
from typing import List, Optional

# Documented vendor defaults. A short curated list per service (not a password
# list): this is a default-account audit, not a brute-forcer.
DEFAULTS = {
    "ssh": [("root", "root"), ("root", "toor"), ("root", "admin"), ("root", "password"),
            ("admin", "admin"), ("admin", "password"), ("admin", "1234"),
            ("pi", "raspberry"), ("ubuntu", "ubuntu"), ("user", "user"),
            ("test", "test"), ("oracle", "oracle"), ("vagrant", "vagrant"),
            ("cisco", "cisco"), ("ubnt", "ubnt")],
    "ftp": [("anonymous", ""), ("anonymous", "anonymous"), ("ftp", "ftp"),
            ("admin", "admin"), ("admin", "password"), ("root", "root"),
            ("user", "user"), ("test", "test")],
    "telnet": [("root", "root"), ("root", ""), ("admin", "admin"), ("admin", ""),
               ("admin", "1234"), ("admin", "password"), ("cisco", "cisco"),
               ("user", "user"), ("ubnt", "ubnt")],
    "http": [("admin", "admin"), ("admin", "password"), ("admin", ""), ("admin", "1234"),
             ("admin", "admin123"), ("administrator", "administrator"),
             ("tomcat", "tomcat"), ("manager", "manager"), ("user", "user"),
             ("root", "root"), ("guest", "guest")],
    "mysql": [("root", ""), ("root", "root"), ("root", "password"), ("root", "mysql"),
              ("root", "toor"), ("admin", "admin"), ("mysql", "mysql")],
    "postgres": [("postgres", "postgres"), ("postgres", ""), ("postgres", "password"),
                 ("postgres", "admin"), ("admin", "admin")],
}
_DEFAULT_PORT = {"ssh": 22, "ftp": 21, "telnet": 23, "http": 80, "https": 443,
                 "mysql": 3306, "postgres": 5432, "redis": 6379,
                 "elasticsearch": 9200, "memcached": 11211, "mongodb": 27017}
# services that are a finding when they answer WITHOUT any authentication
_NOAUTH = ("redis", "elasticsearch", "memcached", "mongodb")


def _try_ssh(host, port, user, pw, timeout):
    import paramiko
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect(hostname=host, port=port, username=user, password=pw,
                  timeout=timeout, allow_agent=False, look_for_keys=False)
        return True
    except Exception:
        return False
    finally:
        try: c.close()
        except Exception: pass


def _try_ftp(host, port, user, pw, timeout):
    from ftplib import FTP
    try:
        f = FTP(); f.connect(host, port, timeout=timeout); f.login(user, pw); f.quit()
        return True
    except Exception:
        return False


def _try_http(host, port, user, pw, timeout, use_ssl=False):
    import requests
    scheme = "https" if (use_ssl or port == 443) else "http"
    try:
        r = requests.get(f"{scheme}://{host}:{port}/", auth=(user, pw),
                         timeout=timeout, verify=False, allow_redirects=False)
        # only meaningful if the page actually challenged for Basic auth
        return r.status_code in (200, 301, 302) and "www-authenticate" not in r.headers
    except Exception:
        return False


def _try_telnet(host, port, user, pw, timeout):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        s.recv(1024)
        s.sendall((user + "\r\n").encode()); s.recv(1024)
        s.sendall((pw + "\r\n").encode())
        data = s.recv(1024).decode("latin-1", "replace").lower()
        s.close()
        return any(tok in data for tok in ("$", "#", ">", "welcome", "last login"))
    except Exception:
        return False


def _try_mysql(host, port, user, pw, timeout):
    try:
        import pymysql
        conn = pymysql.connect(host=host, port=port, user=user, password=pw,
                               connect_timeout=int(timeout))
        conn.close(); return True
    except Exception:
        return False


def _try_postgres(host, port, user, pw, timeout):
    try:
        import psycopg2
        conn = psycopg2.connect(host=host, port=port, user=user, password=pw,
                                connect_timeout=int(timeout), dbname="postgres")
        conn.close(); return True
    except Exception:
        return False


def _redis_noauth(host, port, timeout):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"PING\r\n")
        data = s.recv(128); s.close()
        return b"PONG" in data  # answered without AUTH -> open
    except Exception:
        return False


def _memcached_noauth(host, port, timeout):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"stats\r\n")
        data = s.recv(256); s.close()
        return b"STAT " in data  # returns stats without auth -> open
    except Exception:
        return False


def _elasticsearch_noauth(host, port, timeout):
    try:
        import requests
        r = requests.get(f"http://{host}:{port}/_cat/indices", timeout=timeout)
        return r.status_code == 200  # cluster data without auth -> open
    except Exception:
        return False


def _mongodb_noauth(host, port, timeout):
    try:
        from pymongo import MongoClient
        c = MongoClient(host, port, serverSelectionTimeoutMS=int(timeout * 1000))
        c.list_database_names()  # succeeds without auth -> open
        c.close(); return True
    except Exception:
        return False


_NOAUTH_FN = {"redis": _redis_noauth, "memcached": _memcached_noauth,
              "elasticsearch": _elasticsearch_noauth, "mongodb": _mongodb_noauth}
_NOAUTH_MSG = {
    "redis": "Redis answered without AUTH. Require a password or bind to localhost.",
    "memcached": "Memcached exposes stats without auth. Bind to localhost / enable SASL.",
    "elasticsearch": "Elasticsearch returns cluster data without auth. Enable security.",
    "mongodb": "MongoDB lists databases without auth. Enable authorization.",
}


_TRIERS = {"ssh": _try_ssh, "ftp": _try_ftp, "telnet": _try_telnet,
           "http": _try_http, "mysql": _try_mysql, "postgres": _try_postgres}


def check(host: str, service: str, port: Optional[int] = None, timeout: float = 6.0) -> dict:
    service = service.lower()
    port = port or _DEFAULT_PORT.get(service)
    if service in _NOAUTH:
        fn = _NOAUTH_FN[service]
        if fn(host, port, timeout):
            return {"ok": True, "service": service, "port": port, "found": [["(no auth)", ""]],
                    "tried": 1, "finding": {"severity": "high",
                                            "title": f"{service} open with no authentication (port {port})",
                                            "detail": _NOAUTH_MSG[service]}}
        return {"ok": True, "service": service, "port": port, "found": [], "tried": 1}
    trier = _TRIERS.get(service)
    if not trier:
        return {"ok": False, "error": f"unsupported service '{service}'"}
    pairs = DEFAULTS.get(service, [])
    found: List[list] = []
    tried = 0
    for user, pw in pairs:
        tried += 1
        try:
            if trier(host, port, user, pw, timeout):
                found.append([user, pw or "(empty)"])
                break  # stop at first working default; this is an audit, not a sweep
        except Exception:
            continue
    out = {"ok": True, "service": service, "port": port, "found": found, "tried": tried}
    if found:
        out["finding"] = {"severity": "critical",
                          "title": f"Default credentials accepted on {service} (port {port})",
                          "detail": f"Logged in with a documented default: {found[0][0]}/{found[0][1]}. Change it immediately."}
    return out


# every service this module can check
ALL_SERVICES = list(DEFAULTS.keys()) + list(_NOAUTH)


def check_all(host: str, timeout: float = 4.0) -> dict:
    """Run every supported check against its default port and aggregate results."""
    results = []
    findings = []
    for svc in ALL_SERVICES:
        try:
            r = check(host, svc, None, timeout)
        except Exception as exc:
            r = {"ok": False, "service": svc, "error": str(exc)}
        results.append({"service": svc, "port": r.get("port"),
                        "hit": bool(r.get("found")), "tried": r.get("tried", 0),
                        "error": r.get("error")})
        if r.get("finding"):
            findings.append(r["finding"])
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: rank.get(f["severity"], 9))
    return {"ok": True, "host": host, "services": results, "findings": findings,
            "summary": f"{len(findings)} issue(s) across {len(ALL_SERVICES)} service(s)"}
