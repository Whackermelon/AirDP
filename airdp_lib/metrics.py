import atexit
import json
import threading
import time
from contextlib import contextmanager

from .util import BASE, read_json, write_json_atomic

_LOCK = threading.Lock()
_CACHE = None
_DIRTY = False
_LAST_FLUSH = 0.0


def metrics_file():
    return BASE / "metrics.json"


def _load():
    global _CACHE
    if _CACHE is None:
        data = read_json(metrics_file(), {}) or {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("counters", {})
        data.setdefault("values", {})
        data.setdefault("max", {})
        data.setdefault("bytes", {})
        data.setdefault("started", time.time())
        data.setdefault("updated", time.time())
        _CACHE = data
    return _CACHE


def _save(data, force=False):
    global _DIRTY, _LAST_FLUSH
    data["updated"] = time.time()
    now = time.time()
    if not force and (now - _LAST_FLUSH < 1.0):
        _DIRTY = True
        return
    try:
        write_json_atomic(metrics_file(), data, mode=0o600)
        _DIRTY = False
        _LAST_FLUSH = time.time()
    except Exception:
        pass


def _flush():
    with _LOCK:
        if _CACHE is not None and _DIRTY:
            _save(_CACHE, force=True)


atexit.register(_flush)


def inc(name, n=1):
    with _LOCK:
        data = _load()
        data["counters"][name] = int(data["counters"].get(name, 0)) + int(n)
        _save(data)


def observe_ms(name, ms):
    with _LOCK:
        data = _load()
        cur = int(data["counters"].get(name + ".count", 0)) + 1
        data["counters"][name + ".count"] = cur
        data["values"][name + ".sum_ms"] = float(data["values"].get(name + ".sum_ms", 0.0)) + float(ms)
        data["max"][name + ".max_ms"] = max(float(data["max"].get(name + ".max_ms", 0.0)), float(ms))
        _save(data)


def add_bytes(direction, n):
    with _LOCK:
        data = _load()
        d = data["bytes"].setdefault(direction, 0)
        data["bytes"][direction] = int(d) + int(n or 0)
        _save(data)


@contextmanager
def timer(name):
    t0 = time.time()
    try:
        yield
    finally:
        observe_ms(name, (time.time() - t0) * 1000.0)


def snapshot():
    with _LOCK:
        data = _load()
        if _DIRTY:
            _save(data, force=True)
        return json.loads(json.dumps(data))


def reset():
    global _CACHE, _DIRTY, _LAST_FLUSH
    with _LOCK:
        _CACHE = {
            "counters": {},
            "values": {},
            "max": {},
            "bytes": {},
            "started": time.time(),
            "updated": time.time(),
        }
        _DIRTY = False
        _LAST_FLUSH = 0.0
        _save(_CACHE, force=True)


def summary_lines(data=None):
    data = data or snapshot()
    lines = ["=== Métriques AirDP ==="]
    if data.get("started"):
        lines.append(f"depuis: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(data['started'])))}")
    for k in sorted(data.get("counters") or {}):
        if k.endswith(".count"):
            base = k[:-6]
            cnt = int(data["counters"].get(k, 0))
            total = float((data.get("values") or {}).get(base + ".sum_ms", 0.0))
            mx = float((data.get("max") or {}).get(base + ".max_ms", 0.0))
            avg = total / cnt if cnt else 0.0
            lines.append(f"{base}: {cnt} appel(s), avg={avg:.1f}ms max={mx:.1f}ms")
        else:
            lines.append(f"{k}: {data['counters'][k]}")
    for k, v in sorted((data.get("bytes") or {}).items()):
        lines.append(f"bytes.{k}: {v}")
    return lines
