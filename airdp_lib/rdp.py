import gzip
import hashlib
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from .util import PROJECT_DIR, ensure_dirs, get_config, pid_alive, read_json, session_dir, tail, write_json_atomic

FREERDP = os.environ.get("AIRDP_FREERDP") or shutil.which("xfreerdp3") or shutil.which("xfreerdp") or "xfreerdp3"


def _free_display():
    for n in range(80, 140):
        if not Path(f"/tmp/.X11-unix/X{n}").exists() and not Path(f"/tmp/.X{n}-lock").exists():
            return f":{n}"
    raise RuntimeError("no free X display available")


def _copy_if_changed(src, dst):
    src = Path(src)
    dst = Path(dst)
    if not src.exists():
        return
    try:
        if dst.exists():
            ss = src.stat()
            ds = dst.stat()
            if ss.st_size == ds.st_size and int(ss.st_mtime) <= int(ds.st_mtime):
                return
    except Exception:
        pass
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def _ensure_tool_gz(name):
    tools = PROJECT_DIR / "tools"
    src = tools / name
    gz = tools / (name + ".gz")
    if not src.exists():
        return None, None
    try:
        need = (not gz.exists()) or gz.stat().st_mtime < src.stat().st_mtime
    except Exception:
        need = True
    if need:
        tmp = gz.with_name(gz.name + f".tmp{os.getpid()}")
        try:
            with open(src, "rb") as fi, gzip.open(tmp, "wb", compresslevel=6) as fo:
                shutil.copyfileobj(fi, fo, 1024 * 1024)
            os.replace(tmp, gz)
        except Exception:
            try:
                tmp.unlink()
            except Exception:
                pass
    try:
        h = hashlib.sha256()
        with open(src, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        digest = h.hexdigest()
    except Exception:
        digest = ""
    return gz, digest


def _ensure_agent_gz():
    return _ensure_tool_gz("airdp-agentd.exe")

def _stage_agent_files(share):
    win = PROJECT_DIR / "windows"
    for name in ["airdp-launch.ps1", "airdp-psworker.ps1", "airdp-bootstrap.cmd"]:
        _copy_if_changed(win / name, share / name)
    tools = PROJECT_DIR / "tools"
    tools_dst = share / "tools"
    tools_dst.mkdir(parents=True, exist_ok=True)
    for tool_name in ("airdp-agentd.exe", "airdp-native.exe"):
        gz, digest = _ensure_tool_gz(tool_name)
        if gz is not None and gz.exists():
            _copy_if_changed(gz, tools_dst / (tool_name + ".gz"))
            if digest:
                sha_path = tools_dst / (tool_name + ".sha256")
                try:
                    cur = sha_path.read_text().strip() if sha_path.exists() else ""
                except Exception:
                    cur = ""
                if cur != digest:
                    sha_path.write_text(digest + "\n", encoding="ascii")
    relay = tools / "airdp-relay.exe"
    if relay.exists():
        _copy_if_changed(relay, tools_dst / "airdp-relay.exe")
    dll = tools / "InvisiShellProfiler.dll"
    if dll.exists():
        _copy_if_changed(dll, share / "InvisiShellProfiler.dll")
    modsrc = tools / "modules"
    moddst = share / "modules"
    if modsrc.is_dir():
        moddst.mkdir(parents=True, exist_ok=True)
        try:
            for old in moddst.glob("*.ps1"):
                old.unlink()
        except Exception:
            pass
        for f in modsrc.glob("*.ps1"):
            gz = f.with_name(f.name + ".gz")
            try:
                need = (not gz.exists()) or gz.stat().st_mtime < f.stat().st_mtime
            except Exception:
                need = True
            if need:
                tmp = gz.with_name(gz.name + f".tmp{os.getpid()}")
                try:
                    with open(f, "rb") as fi, gzip.open(tmp, "wb", compresslevel=6) as fo:
                        shutil.copyfileobj(fi, fo, 1024 * 1024)
                    os.replace(tmp, gz)
                except Exception:
                    try:
                        tmp.unlink()
                    except Exception:
                        pass
            if gz.exists():
                _copy_if_changed(gz, moddst / gz.name)

def _prepare_share(target):
    d, share = ensure_dirs(target)
    for sub in ["ctl/req", "ctl/resp", "ctl/chan"]:
        p = share / sub
        if p.exists():
            for f in p.rglob("*"):
                if f.is_file():
                    try:
                        f.unlink()
                    except Exception:
                        pass
    for name in ["hb.txt", "agent.json"]:
        try:
            (share / "ctl" / name).unlink()
        except Exception:
            pass
    try:
        (share / "agent.json").unlink()
    except Exception:
        pass
    _stage_agent_files(share)
    try:
        stage = os.environ.get("AIRDP_WIN_STAGE") or get_config("win_stage", "%TEMP%\\airdp")
        (share / "stage.txt").write_text(str(stage), encoding="utf-8")
    except Exception:
        pass
    return d, share


def _start_keepalive(target, existing=None):
    if existing and existing.get("keepalive_pid") and pid_alive(existing.get("keepalive_pid")):
        return existing["keepalive_pid"]
    kp = subprocess.Popen(
        [sys.executable, str(PROJECT_DIR / "airdp"), "_keepalive", target],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return kp.pid


def _spawn_detached(cmd, env, logfile):
    log = open(logfile, "ab", buffering=0)
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=log,
        start_new_session=True,
    )
    return proc, log


def start_session(target, password, domain=None, gui=False, size="1280x800", extra_args="", port=None):
    from .util import parse_target

    info = parse_target(target)
    d, share = _prepare_share(target)
    logs = d / "logs"
    session_file = d / "session.json"

    old = read_json(session_file, {}) or {}
    if old and pid_alive(old.get("pid")) and old.get("display"):
        if not old.get("gui"):
            kp = _start_keepalive(target, old)
            if kp != old.get("keepalive_pid"):
                old["keepalive_pid"] = kp
                write_json_atomic(session_file, old)
        return old, False
    if old and old.get("xvfb_pid") and pid_alive(old.get("xvfb_pid")):
        try:
            os.killpg(int(old["xvfb_pid"]), signal.SIGTERM)
        except Exception:
            try:
                os.kill(int(old["xvfb_pid"]), signal.SIGTERM)
            except Exception:
                pass
    if old and old.get("keepalive_pid") and pid_alive(old.get("keepalive_pid")):
        try:
            os.kill(int(old["keepalive_pid"]), signal.SIGTERM)
        except Exception:
            pass

    width, height = (1280, 800)
    if size and "x" in size.lower():
        try:
            w, h = size.lower().split("x", 1)
            width, height = int(w), int(h)
        except Exception:
            pass

    xvfb_pid = None
    if gui:
        display = os.environ.get("DISPLAY")
        if not display:
            raise RuntimeError("--gui requested but DISPLAY is not set")
        env = os.environ.copy()
    else:
        display = _free_display()
        env = os.environ.copy()
        env["DISPLAY"] = display
        env.pop("XAUTHORITY", None)
        xvfb_log = logs / "xvfb.log"
        cmd = [
            "Xvfb",
            display,
            "-screen",
            "0",
            f"{width}x{height}x24",
            "-ac",
            "-nolisten",
            "tcp",
        ]
        xvfb, _ = _spawn_detached(cmd, env, xvfb_log)
        xvfb_pid = xvfb.pid
        for _ in range(50):
            if Path(f"/tmp/.X11-unix/X{display.lstrip(':')}").exists():
                break
            time.sleep(0.05)

    use_port = port or info["port"]
    use_domain = domain or info["domain"] or ""
    args = [
        f"/v:{info['host']}:{use_port}",
        f"/u:{info['user']}",
        "/cert:ignore",
        "+clipboard",
        f"/drive:airdp,{share}",
        f"/size:{width}x{height}",
        "/bpp:16",
        "+auto-reconnect",
    ]
    if use_domain:
        args.append(f"/d:{use_domain}")
    if password is not None:
        args.append(f"/p:{password}")
    if extra_args:
        args.extend(shlex.split(extra_args))

    env["AIRDP_FREERDP_ARGS"] = "\n".join(args)
    xf_log = logs / "xfreerdp.log"
    xf, _ = _spawn_detached([FREERDP, "/args-from:env:AIRDP_FREERDP_ARGS"], env, xf_log)
    ready_deadline = time.time() + 0.9
    while time.time() < ready_deadline:
        if xf.poll() is not None:
            break
        try:
            txt = tail(xf_log, 80).lower()
        except Exception:
            txt = ""
        if any(k in txt for k in ("connected to", "connection established", "negotiated", "logged on", "freerdp_connect")):
            break
        time.sleep(0.05)
    rc = xf.poll()
    if rc is not None:
        if xvfb_pid:
            try:
                os.kill(xvfb_pid, signal.SIGTERM)
            except Exception:
                pass
        raise RuntimeError("xfreerdp exited early:\n" + tail(xf_log, 30))

    session = {
        "target": target,
        "host": info["host"],
        "user": info["user"],
        "domain": use_domain,
        "port": use_port,
        "pid": xf.pid,
        "xvfb_pid": xvfb_pid,
        "display": display,
        "gui": bool(gui),
        "share": str(share),
        "width": width,
        "height": height,
        "started": time.time(),
        "cwd": "",
    }
    if not gui:
        session["keepalive_pid"] = _start_keepalive(target)
    write_json_atomic(session_file, session)
    return session, True


def capture_screen(target):
    s = get_session(target)
    disp = s.get("display")
    if not disp or not shutil.which("import"):
        return None
    logs = session_dir(target) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    path = logs / "rdp_screen.png"
    try:
        subprocess.run(
            ["import", "-display", disp, "-window", "root", str(path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if path.exists():
            return str(path)
    except Exception:
        pass
    return None


def get_session(target):
    return read_json(session_dir(target) / "session.json", {}) or {}


def is_up(target):
    s = get_session(target)
    return bool(s) and pid_alive(s.get("pid"))


def stop_session(target):
    d = session_dir(target)
    s = get_session(target)
    try:
        from . import broker

        broker.stop_broker(target)
    except Exception:
        pass
    if s:
        for key in ["pid", "xvfb_pid", "keepalive_pid"]:
            pid = s.get(key)
            if pid and pid_alive(pid):
                try:
                    os.killpg(int(pid), signal.SIGTERM)
                except Exception:
                    try:
                        os.kill(int(pid), signal.SIGTERM)
                    except Exception:
                        pass
        time.sleep(0.4)
        for key in ["pid", "xvfb_pid", "keepalive_pid"]:
            pid = s.get(key)
            if pid and pid_alive(pid):
                try:
                    os.killpg(int(pid), signal.SIGKILL)
                except Exception:
                    try:
                        os.kill(int(pid), signal.SIGKILL)
                    except Exception:
                        pass
    try:
        (d / "session.json").unlink()
    except Exception:
        pass


def _xdotool(display, args, timeout=8):
    env = os.environ.copy()
    env["DISPLAY"] = display
    try:
        r = subprocess.run(
            ["xdotool"] + args,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except Exception as e:
        return 1, "", str(e)


def _root_window_id(display):
    env = os.environ.copy()
    env["DISPLAY"] = display
    try:
        r = subprocess.run(["xwininfo", "-root"], env=env, capture_output=True, text=True, timeout=3)
        m = re.search(r"Window id:\s*(0x[0-9a-fA-F]+|\d+)", r.stdout)
        if m:
            return str(int(m.group(1), 0))
    except Exception:
        pass
    return None


def _largest_window(display):
    rc, out, _ = _xdotool(display, ["search", "--onlyvisible", "--class", ".*"])
    if rc != 0 or not out:
        return None
    root = _root_window_id(display)
    best = None
    best_area = -1
    for wid in [x.strip() for x in out.splitlines() if x.strip().isdigit()]:
        if root and wid == root:
            continue
        rc2, geom, _ = _xdotool(display, ["getwindowgeometry", "--shell", wid])
        if rc2 != 0:
            continue
        w = h = 0
        for line in geom.splitlines():
            if line.startswith("WIDTH="):
                try:
                    w = int(line.split("=", 1)[1])
                except Exception:
                    pass
            if line.startswith("HEIGHT="):
                try:
                    h = int(line.split("=", 1)[1])
                except Exception:
                    pass
        area = w * h
        if w >= 100 and h >= 100 and area > best_area:
            best = wid
            best_area = area
    return best


def find_window(display, pid, timeout=12.0, headless=True):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for query in [
            ["search", "--onlyvisible", "--pid", str(pid)],
            ["search", "--onlyvisible", "--class", "freerdp"],
            ["search", "--onlyvisible", "--class", "xfreerdp"],
            ["search", "--onlyvisible", "--name", "FreeRDP"],
        ]:
            rc, out, _ = _xdotool(display, query)
            if rc == 0 and out:
                lines = [x.strip() for x in out.splitlines() if x.strip().isdigit()]
                if lines:
                    return lines[-1]
        if headless:
            wid = _largest_window(display)
            if wid:
                return wid
        time.sleep(0.3)
    return None


def _display_clipboard_get(display):
    try:
        r = subprocess.run(
            ["xclip", "-selection", "clipboard", "-o"],
            env={**os.environ, "DISPLAY": display},
            capture_output=True,
            timeout=2,
        )
        if r.returncode == 0:
            return r.stdout.decode("utf-8", "replace")
    except Exception:
        pass
    return None


def _display_clipboard_set(display, text):
    try:
        subprocess.run(
            ["xclip", "-selection", "clipboard", "-i"],
            env={**os.environ, "DISPLAY": display},
            input=text.encode("utf-8"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        return True
    except Exception:
        return False


def bootstrap_agent(target, timeout=40.0, force=False):
    from . import broker
    from .agent import AgentClient

    s = get_session(target)
    if not s:
        raise RuntimeError("no active session; run 'airdp up' first")
    if not pid_alive(s.get("pid")):
        raise RuntimeError("RDP session process is not running")
    share = Path(s.get("share") or ensure_dirs(target)[1])
    _stage_agent_files(share)
    broker.ensure_broker(target)
    client = AgentClient(target)
    if not force and client.alive():
        return True, "agent already running"
    display = s.get("display")
    if not shutil.which("xdotool"):
        return False, "xdotool not installed"
    wid = find_window(display, s.get("pid"), timeout=min(timeout, 15.0), headless=not s.get("gui"))
    if not wid:
        return False, "xfreerdp window not found (headless display may still be logging in)"

    invisi_cmd = (
        "powershell -NoProfile -ExecutionPolicy Bypass -Sta -WindowStyle Hidden "
        "-File \\\\tsclient\\airdp\\airdp-launch.ps1"
    )
    plain_cmd = (
        "powershell -NoProfile -ExecutionPolicy Bypass -Sta -WindowStyle Hidden "
        "-File \\\\tsclient\\airdp\\airdp-launch.ps1 -Plain"
    )
    cmds = [invisi_cmd, plain_cmd] if (Path(s.get("share") or "") / "airdp-launch.ps1").exists() else [plain_cmd]
    saved_clip = None
    if s.get("gui") and shutil.which("xclip"):
        saved_clip = _display_clipboard_get(display)
    deadline = time.time() + timeout
    attempt = 0
    try:
        while time.time() < deadline:
            attempt += 1
            cmd = cmds[(attempt - 1) % len(cmds)]
            _xdotool(display, ["key", "Escape"])
            time.sleep(0.2)
            _xdotool(display, ["key", "--clearmodifiers", "alt+F4"])
            time.sleep(0.3)
            _xdotool(display, ["key", "Escape"])
            time.sleep(0.2)
            wid = find_window(display, s.get("pid"), timeout=3, headless=not s.get("gui"))
            if wid:
                _xdotool(display, ["windowfocus", "--sync", wid])
            time.sleep(0.1)
            _xdotool(display, ["key", "--clearmodifiers", "super+r"])
            time.sleep(0.8)
            clipd_running = False
            try:
                cf = session_dir(target) / "clipd.pid"
                if cf.exists() and pid_alive(int(cf.read_text().strip())):
                    clipd_running = True
            except Exception:
                clipd_running = False
            use_clip = (attempt % 2 == 1) and shutil.which("xclip") and not clipd_running
            if use_clip:
                if _display_clipboard_set(display, cmd):
                    time.sleep(0.3)
                    _xdotool(display, ["key", "--clearmodifiers", "ctrl+v"])
                else:
                    _xdotool(display, ["type", "--clearmodifiers", "--delay", "12", cmd])
            else:
                _xdotool(display, ["type", "--clearmodifiers", "--delay", "12", cmd])
            time.sleep(0.2)
            _xdotool(display, ["key", "Return"])
            wait_until = min(deadline, time.time() + 15.0)
            while time.time() < wait_until:
                if client.alive():
                    tag = "invisi-shell" if cmd == invisi_cmd else "standard"
                    return True, f"agent started ({tag})"
                time.sleep(0.1)
            if attempt >= 4:
                break
            time.sleep(1.0)
    finally:
        if saved_clip is not None:
            try:
                _display_clipboard_set(display, saved_clip)
            except Exception:
                pass
    return False, "could not detect agent heartbeat; run this once in the RDP session: " + plain_cmd
