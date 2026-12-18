import os
import shutil
import signal
import subprocess
import sys
import threading
import time

from .agent import AgentClient
from .util import BASE, PROJECT_DIR, pid_alive, session_dir

MAIN = PROJECT_DIR / "airdp"


def _local_available():
    return bool(os.environ.get("DISPLAY")) and bool(shutil.which("xclip"))


def get_local_clipboard():
    if _local_available():
        try:
            r = subprocess.run(
                ["xclip", "-selection", "clipboard", "-o"],
                capture_output=True,
                timeout=2,
            )
            if r.returncode == 0:
                return r.stdout.decode("utf-8", "replace")
        except Exception:
            pass
    try:
        return (BASE / "clipboard.txt").read_text(errors="replace")
    except Exception:
        return ""


def set_local_clipboard(text):
    if _local_available():
        try:
            subprocess.run(
                ["xclip", "-selection", "clipboard", "-i"],
                input=text.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            return
        except Exception:
            pass
    BASE.mkdir(parents=True, exist_ok=True)
    (BASE / "clipboard.txt").write_text(text, encoding="utf-8")


def sync_pid_file(target):
    return session_dir(target) / "clipd.pid"


def start_sync(target, interval=0.8):
    pf = sync_pid_file(target)
    try:
        pid = int(pf.read_text().strip())
        if pid_alive(pid):
            return pid
    except Exception:
        pass
    proc = subprocess.Popen(
        [sys.executable, str(MAIN), "_clipd", target, str(interval)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return proc.pid


def stop_sync(target):
    pf = sync_pid_file(target)
    try:
        pid = int(pf.read_text().strip())
    except Exception:
        return False
    if pid_alive(pid):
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


def run_sync(target, interval=0.8):
    pf = sync_pid_file(target)
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(str(os.getpid()), encoding="utf-8")
    stop_event = threading.Event()

    def handler(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)
    client = AgentClient(target)
    last_local = None
    last_remote = None
    try:
        while not stop_event.is_set():
            if not client.alive(max_age=8.0):
                time.sleep(interval)
                continue
            try:
                remote = client.clip_get(timeout=4.0)["out"]
            except Exception:
                time.sleep(interval)
                continue
            local = get_local_clipboard()
            if last_local is None:
                last_local, last_remote = local, remote
            else:
                lc = local != last_local
                rc = remote != last_remote
                if lc and not rc:
                    if local != remote:
                        try:
                            client.clip_set(local, timeout=4.0)
                        except Exception:
                            pass
                        remote = local
                elif rc and not lc:
                    if remote != local:
                        set_local_clipboard(remote)
                        local = remote
                elif lc and rc:
                    if local != remote:
                        try:
                            client.clip_set(local, timeout=4.0)
                        except Exception:
                            pass
                        remote = local
                last_local, last_remote = local, remote
            time.sleep(interval)
    finally:
        try:
            if pf.read_text().strip() == str(os.getpid()):
                pf.unlink()
        except Exception:
            pass
