import json
import logging
import os
import re
import time
from pathlib import Path

BASE = Path(os.environ.get("AIRDP_HOME", Path.home() / ".airdp"))

_debug_logger = None


def debug_log(msg, *args, exc_info=False):
    if not os.environ.get("AIRDP_DEBUG"):
        return
    global _debug_logger
    if _debug_logger is None:
        _debug_logger = logging.getLogger("airdp.debug")
        _debug_logger.setLevel(logging.DEBUG)
        log_dir = BASE / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_dir / "debug.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(message)s", datefmt="%H:%M:%S"))
        _debug_logger.addHandler(fh)
    _debug_logger.debug(msg, *args, exc_info=exc_info)
SESSIONS = BASE / "sessions"
PROJECT_DIR = Path(__file__).resolve().parent.parent
AGENT_EXE = PROJECT_DIR / "tools" / "agent.exe"


def sanitize_target(target):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", target)


def parse_target(target):
    if "@" not in target:
        raise ValueError("target must look like user@host[:port] or DOMAIN\\user@host[:port]")
    user_domain, hostpart = target.rsplit("@", 1)
    host = hostpart
    port = 3389
    if hostpart.count(":") == 1:
        h, p = hostpart.rsplit(":", 1)
        if p.isdigit():
            host = h
            port = int(p)
    domain = None
    if "\\" in user_domain:
        domain, user = user_domain.split("\\", 1)
    else:
        user = user_domain
    if not user or not host:
        raise ValueError("invalid target")
    return {
        "target": target,
        "user": user,
        "domain": domain,
        "host": host,
        "port": port,
    }


def session_dir(target):
    return SESSIONS / sanitize_target(target)


def ensure_dirs(target):
    d = session_dir(target)
    share = d / "share"
    for p in [
        share / "ctl" / "req",
        share / "ctl" / "resp",
        share / "ctl" / "chan" / "resp",
        share / "xfer",
        share / "tools",
        d / "logs",
    ]:
        p.mkdir(parents=True, exist_ok=True)
    return d, share


def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return default


def write_json_atomic(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def last_target():
    p = BASE / "last"
    if p.exists():
        value = p.read_text().strip()
        if value:
            return value
    return None


def set_last_target(target):
    BASE.mkdir(parents=True, exist_ok=True)
    (BASE / "last").write_text(target)


def pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def tail(path, n=40):
    try:
        lines = Path(path).read_text(errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except Exception:
        return ""


def read_config():
    return read_json(BASE / "config.json", {}) or {}


def get_config(key, default=None):
    return read_config().get(key, default)


def set_config(key, value):
    cfg = read_config()
    cfg[key] = value
    write_json_atomic(BASE / "config.json", cfg)
    return cfg


def ps_quote(value):
    """Échappe une valeur pour insertion dans une chaîne PowerShell single-quoted."""
    return "'" + str(value).replace("'", "''") + "'"


def sleep(seconds):
    time.sleep(seconds)
