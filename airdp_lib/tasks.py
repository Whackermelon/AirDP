import os
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import time
import traceback

from .util import PROJECT_DIR, read_json, session_dir, write_json_atomic


def tasks_dir(target):
    d = session_dir(target) / "tasks"
    d.mkdir(parents=True, exist_ok=True)
    return d


def task_file(target, tid):
    return tasks_dir(target) / f"{tid}.json"


def log_file(target, tid):
    return tasks_dir(target) / f"{tid}.log"


class TaskWriter:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self._f = open(path, "a", encoding="utf-8", errors="replace", buffering=1)

    def write(self, s):
        if s is None:
            return
        try:
            with self.lock:
                self._f.write(str(s))
                self._f.flush()
        except Exception:
            pass

    def close(self):
        try:
            with self.lock:
                self._f.flush()
                self._f.close()
        except Exception:
            pass


def _write_meta(target, meta):
    write_json_atomic(task_file(target, meta["id"]), meta)


def submit(target, name, fn):
    """Lance fn(out=writer) dans un thread hôte et retourne les métadonnées de tâche."""
    tid = f"t_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
    tdir = tasks_dir(target)
    tdir.mkdir(parents=True, exist_ok=True)
    lp = tdir / f"{tid}.log"
    writer = TaskWriter(lp)
    meta = {
        "id": tid,
        "target": target,
        "name": str(name),
        "status": "running",
        "rc": None,
        "error": "",
        "started": time.time(),
        "ended": None,
        "owner_pid": os.getpid(),
        "log": str(lp),
    }
    _write_meta(target, meta)
    try:
        from . import security

        security.audit_log("task_started", target=target, task=tid, name=str(name))
    except Exception:
        pass

    def runner():
        code = 1
        err = ""
        try:
            writer.write(f"[*] démarrage tâche {tid}: {name}\n")
            ret = fn(out=writer.write)
            if ret is None:
                code = 0
            elif isinstance(ret, bool):
                code = int(ret)
            elif isinstance(ret, int):
                code = ret
            elif isinstance(ret, str) and ret.strip().lstrip("-").isdigit():
                code = int(ret.strip())
            else:
                code = 0
        except BaseException as e:
            err = str(e)
            try:
                writer.write(f"\n[!] échec tâche {name}: {e}\n")
            except Exception:
                pass
            try:
                writer.write(traceback.format_exc())
            except Exception:
                pass
            code = 1
        finally:
            writer.write(f"\n[*] fin tâche {tid}: rc={code}\n")
            writer.close()
            meta.update({"status": "done" if not err else "failed", "rc": code, "error": err, "ended": time.time()})
            try:
                _write_meta(target, meta)
            except Exception:
                pass
            try:
                from . import security

                security.audit_log("task_finished", target=target, task=tid, name=str(name), rc=code, error=err)
            except Exception:
                pass

    th = threading.Thread(target=runner, name=f"airdp-{tid}", daemon=True)
    th.start()
    return meta


def list_tasks(target, include_done=True):
    d = session_dir(target) / "tasks"
    if not d.is_dir():
        return []
    out = []
    for f in sorted(d.glob("*.json")):
        meta = read_json(f, {}) or {}
        if not meta:
            continue
        if not include_done and meta.get("status") != "running":
            continue
        if meta.get("status") == "running":
            owner = meta.get("owner_pid")
            alive = True
            if owner:
                try:
                    os.kill(int(owner), 0)
                except ProcessLookupError:
                    alive = False
                except PermissionError:
                    alive = True
                except Exception:
                    alive = True
            if owner and not alive:
                meta["status"] = "stale"
        out.append(meta)
    out.sort(key=lambda m: float(m.get("started") or 0), reverse=True)
    return out


def get_task(target, tid):
    for m in list_tasks(target):
        if m.get("id") == tid:
            return m
    return None


def attach_task(target, tid, out=None, max_wait=3600.0):
    from . import color

    use_color = out is None
    out = out or (lambda s: (sys.stdout.write(s), sys.stdout.flush()))
    lc = color.LineColorizer(out) if (use_color and color.is_enabled()) else None

    def emit(text):
        if not text:
            return
        if lc is not None:
            lc.feed(text)
        else:
            out(text)

    meta = get_task(target, tid)
    if not meta:
        raise RuntimeError(f"tâche inconnue: {tid}")
    lp = log_file(target, tid)
    pos = 0
    dec = None
    import codecs

    dec = codecs.getincrementaldecoder("utf-8")("replace")
    last = time.time()

    def drain():
        nonlocal pos, last
        if not lp.exists():
            return
        try:
            size = lp.stat().st_size
            if size > pos:
                with open(lp, "rb") as f:
                    f.seek(pos)
                    data = f.read()
                pos += len(data)
                text = dec.decode(data)
                if text:
                    emit(text)
                last = time.time()
        except Exception:
            pass

    try:
        while True:
            drain()
            meta = get_task(target, tid) or meta
            if meta.get("status") != "running":
                time.sleep(0.05)
                drain()
                try:
                    tail = dec.decode(b"", final=True)
                    if tail:
                        emit(tail)
                    if lc is not None:
                        lc.finish()
                except Exception:
                    pass
                return meta.get("rc", 0)
            if max_wait and time.time() - last > max_wait:
                emit(f"\n[!] timeout: tâche {tid} toujours active (utilisez 'tasks' pour suivre)\n")
                return None
            time.sleep(0.25)
    except KeyboardInterrupt:
        emit("\n[*] attach interrompu (la tâche continue en arrière-plan)\n")
        return None


def running_tasks(target):
    return [m for m in list_tasks(target, include_done=True) if m.get("status") == "running"]


def _terminal_argv(exe, title, script_path):
    base = os.path.basename(str(exe)).lower()
    if "qterminal" in base or "x-terminal-emulator" in base:
        return [exe, "-e", str(script_path)]
    if "gnome-terminal" in base:
        return [exe, "--title", title, "--", str(script_path)]
    if "konsole" in base:
        return [exe, "--title", title, "-e", str(script_path)]
    if "xfce4-terminal" in base:
        return [exe, "--title", title, "-x", str(script_path)]
    if "xterm" in base:
        return [exe, "-T", title, "-e", str(script_path)]
    if "alacritty" in base:
        return [exe, "--title", title, "-e", str(script_path)]
    if "kitty" in base:
        return [exe, "--title", title, str(script_path)]
    return [exe, "-e", str(script_path)]


def open_terminal(target, tid):
    """Ouvre une fenêtre terminal Kali qui suit la tâche en direct."""
    if os.environ.get("AIRDP_NO_TERM", "").strip().lower() in ("1", "true", "yes", "on"):
        return False
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    if not sys.stdin.isatty():
        return False
    meta = get_task(target, tid) or {}
    title = f"AirDP - {meta.get('name') or tid} [{tid}]"
    try:
        script = tasks_dir(target) / f"follow_{tid}.sh"
        cmd = shlex.join([sys.executable, str(PROJECT_DIR / "airdp"), "_task-follow", str(target), str(tid)])
        script_text = (
            "#!/bin/sh\n"
            + "printf '\\033]0;%s\\007' " + shlex.quote(title) + "\n"
            + "exec " + cmd + "\n"
        )
        script.write_text(script_text, encoding="utf-8")
        try:
            os.chmod(script, 0o700)
        except Exception:
            pass
    except Exception:
        return False
    exe = os.environ.get("AIRDP_TERMINAL") or ""
    if not exe:
        for cand in ("x-terminal-emulator", "qterminal", "gnome-terminal", "konsole", "xfce4-terminal", "xterm", "alacritty", "kitty"):
            found = shutil.which(cand)
            if found:
                exe = found
                break
    if not exe:
        return False
    argv = _terminal_argv(exe, title, script)
    try:
        env = os.environ.copy()
        subprocess.Popen(
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            th = threading.Thread(target=_resize_terminal_window, args=(env, tid), daemon=True)
            th.start()
        except Exception:
            pass
        return True
    except Exception:
        return False


def _resize_terminal_window(env, tid):
    """Redimensionne la nouvelle fenêtre (sans prendre tout l'écran), si xdotool est disponible."""
    try:
        geom = os.environ.get("AIRDP_TERM_GEOMETRY", "1000x620+80+80")
        if str(geom).lower() in ("0", "none", "off", ""):
            return
        import re

        m = re.match(r"^(\d+)x(\d+)(?:([+-]\d+)([+-]\d+))?$", str(geom))
        if not m:
            w, h, x, y = 1000, 620, 80, 80
        else:
            w, h = int(m.group(1)), int(m.group(2))
            x = int(m.group(3)) if m.group(3) else None
            y = int(m.group(4)) if m.group(4) else None
        xdo = shutil.which("xdotool")
        if not xdo:
            return
        wid = None
        for _ in range(10):
            try:
                r = subprocess.run(
                    [xdo, "search", "--onlyvisible", "--name", str(tid)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
                if r.returncode == 0 and r.stdout.strip():
                    wid = r.stdout.strip().splitlines()[-1].strip()
                    break
            except Exception:
                pass
            time.sleep(0.2)
        if not wid:
            return
        try:
            subprocess.run([xdo, "windowsize", "--sync", wid, str(w), str(h)], env=env, capture_output=True, timeout=3)
            if x is not None and y is not None:
                subprocess.run([xdo, "windowmove", "--sync", wid, str(x), str(y)], env=env, capture_output=True, timeout=3)
        except Exception:
            pass
    except Exception:
        pass
