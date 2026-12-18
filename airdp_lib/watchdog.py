import os
import signal
import subprocess
import sys
import threading
import time

from . import metrics
from .util import info_log, pid_alive, session_dir


def watchdog_pid_file(target):
    return session_dir(target) / "watchdog.pid"


def watchdog_log_file(target):
    return session_dir(target) / "logs" / "watchdog.log"


def run_watchdog(target, interval=15.0):
    pf = watchdog_pid_file(target)
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(str(os.getpid()), encoding="utf-8")
    stop = threading.Event()

    def handler(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)
    log_path = watchdog_log_file(target)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(msg):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n"
        try:
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            pass
        info_log("watchdog %s: %s", target, msg)

    log(f"start pid={os.getpid()} interval={interval}")
    backoff = 0.0
    grace = 0
    try:
        max_grace = int(os.environ.get("AIRDP_WATCHDOG_GRACE", "6") or 6)
    except Exception:
        max_grace = 6
    try:
        while not stop.is_set():
            from . import rdp

            if not rdp.is_up(target):
                try:
                    from . import resilience

                    ok_rec, msg_rec = resilience.try_auto_reconnect(target)
                except Exception as e:
                    ok_rec, msg_rec = False, str(e)
                if ok_rec:
                    log("RDP session reconnectée automatiquement")
                    metrics.inc("watchdog.rdp_reconnected")
                    grace = 0
                    backoff = 0.0
                    continue
                grace += 1
                if grace > max(0, max_grace):
                    log(f"RDP session absente ({msg_rec}), arrêt du watchdog")
                    break
                log(f"RDP session absente ({grace}/{max_grace}) {msg_rec}, attente")
                stop.wait(interval)
                continue
            grace = 0
            try:
                from .agent import AgentClient

                client = AgentClient(target)
                if not client.alive(max_age=10.0):
                    backoff = min(60.0, max(interval, backoff * 1.5 if backoff else interval))
                    metrics.inc("watchdog.agent_down")
                    log("agent absent -> tentative de bootstrap")
                    ok = False
                    for attempt in range(2):
                        try:
                            ok, msg = rdp.bootstrap_agent(target, timeout=25.0, force=True)
                            log(f"bootstrap attempt={attempt+1} ok={ok} msg={msg}")
                            if ok:
                                metrics.inc("watchdog.agent_restarted")
                                backoff = 0.0
                                break
                        except Exception as e:
                            log(f"bootstrap error: {e}")
                        if stop.wait(2.0):
                            break
                    if not ok:
                        stop.wait(backoff)
                else:
                    backoff = 0.0
                    try:
                        from . import resilience

                        resilience.cleanup_xfer(target)
                    except Exception:
                        pass
            except Exception as e:
                log(f"watchdog erreur: {e}")
            stop.wait(interval)
    finally:
        try:
            if pf.exists() and pf.read_text().strip() == str(os.getpid()):
                pf.unlink()
        except Exception:
            pass
        log("stop")


def start_watchdog(target, interval=15.0):
    pf = watchdog_pid_file(target)
    try:
        if pf.exists():
            pid = int(pf.read_text().strip())
            if pid_alive(pid):
                return pid
    except Exception:
        pass
    proc = subprocess.Popen(
        [sys.executable, _main_script(), "_watchdog", target, str(interval)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    time.sleep(0.2)
    return proc.pid


def _main_script():
    from .util import PROJECT_DIR

    return str(PROJECT_DIR / "airdp")


def stop_watchdog(target):
    pf = watchdog_pid_file(target)
    try:
        pid = int(pf.read_text().strip())
    except Exception:
        return False
    if pid_alive(pid):
        try:
            os.killpg(pid, signal.SIGTERM)
        except Exception:
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        for _ in range(20):
            if not pid_alive(pid):
                break
            time.sleep(0.1)
        if pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
    try:
        pf.unlink()
    except Exception:
        pass
    return True
