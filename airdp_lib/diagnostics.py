import importlib.util
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from . import metrics, redact, security
from .util import BASE, PROJECT_DIR, ensure_dirs, parse_target, read_json, session_dir


def _which(name):
    return shutil.which(name)


def _run(cmd, timeout=5.0):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as e:
        return 1, "", str(e)


def doctor_deep(target=None):
    report = {
        "ts": time.time(),
        "host": platform.node(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "target": target,
        "checks": [],
    }

    def add(name, ok, detail="", severity="error"):
        report["checks"].append({"name": name, "ok": bool(ok), "detail": str(detail), "severity": severity})

    for mod in ("cryptography", "prompt_toolkit", "pexpect", "impacket", "keyring"):
        try:
            m = __import__(mod)
            add("python:" + mod, True, getattr(m, "__version__", "ok"), "warn")
        except Exception as e:
            add("python:" + mod, False, str(e), "warn" if mod in ("prompt_toolkit", "pexpect", "impacket", "keyring") else "error")

    for name, binname in [
        ("xfreerdp", os.environ.get("AIRDP_FREERDP") or _which("xfreerdp3") or _which("xfreerdp")),
        ("Xvfb", _which("Xvfb")),
        ("xdotool", _which("xdotool")),
        ("xclip", _which("xclip")),
        ("import", _which("import")),
        ("socat", _which("socat")),
        ("ip", _which("ip")),
        ("go", _which("go")),
        ("nxc", _which("nxc") or _which("netexec")),
    ]:
        add("bin:" + name, bool(binname), binname or "absent", "warn")

    try:
        rows = security.verify_all_tools()
        bad = [r for r in rows if not r.get("ok")]
        add("tools:manifest", bool(rows) and not bad, f"{len(rows)} fichiers, {len(bad)} invalide(s)", "error")
        if bad:
            report["tools_invalid"] = bad
    except Exception as e:
        add("tools:manifest", False, str(e), "error")

    for path in (BASE, BASE / "secrets.json"):
        if path == BASE:
            ok = path.is_dir()
            mode = oct(path.stat().st_mode & 0o777) if path.exists() else "n/a"
            add("base:dir", ok, f"{path} mode={mode}", "warn")
        else:
            if path.exists():
                mode = oct(path.stat().st_mode & 0o777)
                add("base:secrets", (path.stat().st_mode & 0o077) == 0, f"{path} mode={mode}", "warn")
            else:
                add("base:secrets", True, "absent (optionnel)", "info")

    if target:
        try:
            info = parse_target(target)
            add("target:parsed", True, f"{info['user']}@{info['host']}:{info['port']}", "info")
        except Exception as e:
            add("target:parsed", False, str(e), "error")
            info = None
        if info:
            s = None
            try:
                s = socket.socket()
                s.settimeout(2)
                s.connect((info["host"], info["port"]))
                add("target:tcp", True, f"{info['host']}:{info['port']} joignable", "info")
            except Exception as e:
                add("target:tcp", False, str(e), "error")
            finally:
                try:
                    if s:
                        s.close()
                except Exception:
                    pass
        try:
            from . import rdp

            rdp_up = rdp.is_up(target)
            sess = rdp.get_session(target)
            add("rdp:up", rdp_up, f"display={sess.get('display')} pid={sess.get('pid')}", "error")
            share = Path(sess.get("share") or ensure_dirs(target)[1])
            add("rdp:share", share.is_dir(), str(share), "error")
            add("rdp:xvfb", os.path.exists(f"/tmp/.X11-unix/X{str(sess.get('display') or '').lstrip(':')}") if not sess.get("gui") else True, str(sess.get("display")), "warn")
        except Exception as e:
            add("rdp:check", False, str(e), "error")
        try:
            from .agent import AgentClient

            client = AgentClient(target)
            alive = client.alive(max_age=10.0)
            add("agent:alive", alive, f"heartbeat_age={client.heartbeat_age()}", "error")
            if alive:
                pong = client.ping(timeout=5.0)
                add("agent:ping", bool(pong.get("ok")), pong.get("cwd") or pong.get("err") or "", "error")
                ps = client.exec("$PSVersionTable.PSVersion.ToString()", timeout=10.0)
                add("windows:powershell", bool(ps.get("ok")), (ps.get("out") or ps.get("err") or "").strip()[:120], "error")
                nw = client.exec("echo native-ok", timeout=10.0, engine="native")
                add("windows:native", bool(nw.get("ok")) and "native-ok" in (nw.get("out") or ""), (nw.get("out") or nw.get("err") or "").strip()[:120], "warn")
                clip = client.clip_get(timeout=5.0)
                add("windows:clipboard", bool(clip.get("ok")), "ok" if clip.get("ok") else clip.get("err", ""), "warn")
        except Exception as e:
            add("agent:check", False, str(e), "error")
        try:
            from . import broker

            st = broker.target_status(target, timeout=1.5)
            add("broker:registered", bool(st), f"agent_connected={st.get('agent_connected')}" if st else "absent", "error")
            if st:
                add("broker:agent_connected", bool(st.get("agent_connected")), f"age={st.get('agent_age')}", "error")
        except Exception as e:
            add("broker:check", False, str(e), "error")
        try:
            from . import pivot

            pv = pivot.pivot_status(target)
            if pv:
                add("pivot:status", pv.get("status") == "ready" and bool(pv.get("alive")), f"status={pv.get('status')} mode={pv.get('mode')} alive={pv.get('alive')}", "warn")
            else:
                add("pivot:status", True, "non démarré", "info")
        except Exception as e:
            add("pivot:check", False, str(e), "warn")
        try:
            from .extras import _load_portfwd, socks_pid_file

            fwds = _load_portfwd(target)
            add("extras:portfwd", True, f"{len(fwds)} actif(s)", "info")
            add("extras:socks5", socks_pid_file(target).exists(), "actif" if socks_pid_file(target).exists() else "inactif", "info")
        except Exception as e:
            add("extras:check", False, str(e), "warn")
    report["ok"] = all(c["ok"] for c in report["checks"] if c.get("severity") == "error")
    return report


def print_doctor_report(report, as_json=False):
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return
    print(f"=== AirDP doctor deep ({report.get('ts')}) ===")
    for c in report.get("checks", []):
        tag = "OK" if c.get("ok") else ("INFO" if c.get("severity") == "info" else "WARN")
        print(f"[{tag}] {c.get('name')}: {c.get('detail')}")


def pivot_doctor(target, proxy_bin=None):
    report = {"target": target, "checks": [], "suggested_mode": None, "ok": False}

    def add(name, ok, detail=""):
        report["checks"].append({"name": name, "ok": bool(ok), "detail": str(detail)})

    try:
        from . import pivot

        try:
            p = pivot.find_proxy_bin(proxy_bin)
            add("proxy", True, p)
            add("proxy:exec", os.access(p, os.X_OK), p)
        except Exception as e:
            add("proxy", False, str(e))
        try:
            a = pivot.AGENT_EXE
            ok = a.is_file() and a.stat().st_size > 1024
            add("agent", ok, f"{a} ({a.stat().st_size if a.exists() else 0})" + ("" if ok else " (utilisez 'airdp tools --download-agent')"))
        except Exception as e:
            add("agent", False, str(e))
        try:
            relay = PROJECT_DIR / "tools" / "airdp-relay.exe"
            add("relay", relay.is_file() and relay.stat().st_size > 1024, str(relay))
        except Exception as e:
            add("relay", False, str(e))
        try:
            add("iproute2", bool(_which("ip")), _which("ip") or "absent")
            add("pexpect", bool(importlib.util.find_spec("pexpect")), "present" if importlib.util.find_spec("pexpect") else "absent")
        except Exception:
            pass
        try:
            from .agent import AgentClient

            alive = AgentClient(target).alive(max_age=10.0)
            add("agent_connected", alive, "ok" if alive else "non joignable")
        except Exception as e:
            add("agent_connected", False, str(e))
            alive = False
        try:
            add("sudo_root", os.geteuid() == 0, f"euid={os.geteuid()}")
            add("sudo_nopass", pivot._sudo_passwordless(), "sudo -n")
        except Exception as e:
            add("sudo", False, str(e))
        if alive:
            try:
                ip = pivot.detect_kali_ip(target)
                rev = pivot.probe_reverse(target, ip)
                add("reverse_probe", rev, f"Windows -> {ip}")
                report["suggested_mode"] = "reverse" if rev else "rdp"
            except Exception as e:
                add("reverse_probe", False, str(e))
                report["suggested_mode"] = "rdp"
        else:
            report["suggested_mode"] = "rdp"
        try:
            st = pivot.pivot_status(target)
            add("current_pivot", True, f"status={st.get('status')} alive={st.get('alive')}")
        except Exception as e:
            add("current_pivot", False, str(e))
        try:
            rc, out, err = _run(["ip", "-o", "route", "show"], timeout=3)
            add("routes", rc == 0, out[:200] if rc == 0 else err)
        except Exception as e:
            add("routes", False, str(e))
    except Exception as e:
        add("pivot_doctor", False, str(e))
    report["ok"] = all(c["ok"] for c in report["checks"] if c["name"] in ("proxy", "agent", "agent_connected"))
    return report


def _redacted_snapshot(target=None):
    data = {"generated": time.time(), "version": _version(), "platform": platform.platform()}
    try:
        data["config"] = redact.redact_obj(read_json(BASE / "config.json", {}) or {})
    except Exception:
        data["config"] = {}
    data["metrics"] = redact.redact_obj(metrics.snapshot())
    if target:
        sd = session_dir(target)
        data["session"] = redact.redact_obj(read_json(sd / "session.json", {}) or {})
        data["pivot"] = redact.redact_obj(read_json(sd / "pivot.json", {}) or {})
        data["broker"] = redact.redact_obj(read_json(sd / "broker.json", {}) or {})
        try:
            jp = sd / "journal.jsonl"
            if jp.exists():
                lines = jp.read_text(errors="replace").splitlines()[-500:]
                data["journal"] = [redact.redact_text(x) for x in lines]
        except Exception:
            pass
    return data


def _version():
    p = PROJECT_DIR / "VERSION"
    try:
        return p.read_text().strip()
    except Exception:
        return "0.0.0"


def build_debug_bundle(target=None, output=None):
    bundle_dir = BASE / "bundles"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    if output is None:
        output = bundle_dir / f"airdp-debug-{ts}.zip"
    output = Path(output)
    report = doctor_deep(target) if target else {
        "ts": time.time(), "checks": [], "ok": True, "target": None
    }
    if target:
        try:
            report["pivot_doctor"] = pivot_doctor(target)
        except Exception:
            pass
    snap = _redacted_snapshot(target)
    files = {}

    def add_json(name, obj):
        files[name] = redact.redact_json(obj, extra_secrets=_all_secret_values()).encode("utf-8")

    add_json("report.json", report)
    add_json("snapshot.json", snap)
    try:
        add_json("tools_verification.json", security.verify_all_tools())
    except Exception:
        pass
    try:
        files["manifest_sha256sums.txt"] = security.manifest_path().read_text(errors="replace").encode("utf-8")
    except Exception:
        pass
    for log_dir in [BASE / "logs", BASE / "sessions"]:
        if not log_dir.exists():
            continue
        for p in log_dir.rglob("*.log"):
            try:
                if p.stat().st_size > 2 * 1024 * 1024:
                    continue
                rel = str(p.resolve().relative_to(BASE))
                files["logs/" + rel] = redact.redact_text(p.read_text(errors="replace"), extra_secrets=_all_secret_values()).encode("utf-8")
            except Exception:
                continue
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(output.name + ".tmp")
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    os.replace(tmp, output)
    try:
        os.chmod(output, 0o600)
    except Exception:
        pass
    return output


def _all_secret_values():
    vals = []
    for k, v in os.environ.items():
        up = k.upper()
        if v and any(t in up for t in ("PASS", "PASSWORD", "SECRET", "TOKEN", "HASH")):
            vals.append(v)
    return vals
