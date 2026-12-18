import json
import logging
import logging.handlers
import os
import re
import socket
import sys
import threading
import time
import uuid
from pathlib import Path

COMPRESSED_EXT = {".zip", ".7z", ".rar", ".gz", ".xz", ".bz2", ".png", ".jpg", ".jpeg", ".gif", ".mp4", ".mkv", ".mp3", ".pdf", ".docx", ".xlsx", ".pptx"}

BASE = Path(os.environ.get("AIRDP_HOME", Path.home() / ".airdp"))
try:
    BASE.mkdir(parents=True, exist_ok=True)
    os.chmod(BASE, 0o700)
except Exception:
    pass

_debug_logger = None


def setup_logging(verbose=False, debug=False):
    if verbose:
        os.environ["AIRDP_VERBOSE"] = "1"
    if debug:
        os.environ["AIRDP_DEBUG"] = "1"
        os.environ["AIRDP_VERBOSE"] = "1"
    if verbose or debug:
        info_log("logging initialisé verbose=%s debug=%s", verbose, debug)


def _get_logger():
    global _debug_logger
    if _debug_logger is None:  # noqa: F821
        log_dir = BASE / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "debug.log"
        try:
            os.chmod(log_dir, 0o700)
        except Exception:
            pass
        logger = logging.getLogger("airdp.debug")
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        if not logger.handlers:
            fh = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
            )
            fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
            logger.addHandler(fh)
            try:
                os.chmod(log_file, 0o600)
            except Exception:
                pass
        _debug_logger = logger
    return _debug_logger


def debug_log(msg, *args, exc_info=False):
    if not (os.environ.get("AIRDP_DEBUG") or os.environ.get("AIRDP_VERBOSE")):
        return
    try:
        _get_logger().debug(msg, *args, exc_info=exc_info)
    except Exception:
        pass


def info_log(msg, *args, exc_info=False):
    if not (os.environ.get("AIRDP_VERBOSE") or os.environ.get("AIRDP_DEBUG")):
        return
    try:
        _get_logger().info(msg, *args, exc_info=exc_info)
    except Exception:
        pass


def warn_log(msg, *args, exc_info=False):
    if not (os.environ.get("AIRDP_VERBOSE") or os.environ.get("AIRDP_DEBUG")):
        return
    try:
        _get_logger().warning(msg, *args, exc_info=exc_info)
    except Exception:
        pass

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
    if port <= 0 or port > 65535:
        raise ValueError("invalid port")
    for part in (user, domain or "", host):
        if any(ord(ch) < 32 or ch.isspace() for ch in part):
            raise ValueError("invalid target: control or whitespace character")
    if not re.match(r"^[A-Za-z0-9_.:\[\]-]+$", host):
        raise ValueError("invalid host")
    return {
        "target": target,
        "user": user,
        "domain": domain,
        "host": host,
        "port": port,
    }


def session_dir(target):
    return SESSIONS / sanitize_target(target)


def loot_dir(target=None, create=True):
    root = BASE / "loot"
    if not target:
        return root
    raw = str(target).strip()
    # Conserve le nom lisible de la session (ex: us\studentuser42@192.168.100.42)
    # tout en neutralisant les séparateurs de chemin et caractères de contrôle.
    name = raw.replace("/", "_")
    name = re.sub(r"[\x00-\x1f]", "_", name)
    if name in ("", ".", ".."):
        name = sanitize_target(raw)
    d = root / name
    if create:
        try:
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        except Exception:
            pass
    return d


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
        try:
            os.chmod(p, 0o700)
        except Exception:
            pass
    for p in (d, share):
        try:
            os.chmod(p, 0o700)
        except Exception:
            pass
    return d, share


def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return default


def write_json_atomic(path, obj, mode=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}")
    try:
        if mode is not None:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(obj, f)
            try:
                os.chmod(tmp, mode)
            except Exception:
                pass
        else:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(obj, f)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except Exception:
            pass
        raise


def last_target():
    p = BASE / "last"
    if p.exists():
        value = p.read_text().strip()
        if value:
            return value
    return None


def set_last_target(target):
    BASE.mkdir(parents=True, exist_ok=True)
    (BASE / "last").write_text(target, encoding="utf-8")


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


def detect_kali_ip(target):
    env = os.environ.get("AIRDP_KALI_IP")
    if env:
        return env
    info = parse_target(target)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((info["host"], info["port"]))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def ps_quote(value):
    """Échappe une valeur pour insertion dans une chaîne PowerShell single-quoted."""
    return "'" + str(value).replace("'", "''") + "'"


def sleep(seconds):
    time.sleep(seconds)


def _proc_ipv4_hex(ip):
    try:
        packed = socket.inet_aton(str(ip))
        return packed[::-1].hex().upper()
    except Exception:
        return ""


def _same_uid_peer(conn):
    """Fail-closed Linux check that the TCP peer socket belongs to the current UID."""
    if not sys.platform.startswith("linux"):
        return True
    try:
        local = conn.getsockname()
        remote = conn.getpeername()
    except Exception:
        return False
    try:
        local_ip, local_port = str(local[0]), int(local[1])
        remote_ip, remote_port = str(remote[0]), int(remote[1])
        lhex = _proc_ipv4_hex(local_ip)
        rhex = _proc_ipv4_hex(remote_ip)
        if not lhex or not rhex:
            return False
        want_local = f"{rhex}:{remote_port:04X}"
        want_rem = f"{lhex}:{local_port:04X}"
        euid = os.geteuid()
        for _attempt in range(25):
            try:
                with open("/proc/net/tcp", "r", encoding="ascii", errors="replace") as f:
                    next(f, None)
                    for line in f:
                        parts = line.split()
                        if len(parts) < 8:
                            continue
                        if parts[1].upper() == want_local and parts[2].upper() == want_rem:
                            return int(parts[7]) == euid
            except Exception:
                return False
            time.sleep(0.02)
        return False
    except Exception:
        return False
