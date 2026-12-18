import os
import signal
import subprocess
import threading

from .util import pid_alive, read_json, session_dir


def run_keepalive(target, interval=5.0):
    stop_event = threading.Event()

    def handler(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)
    sfile = session_dir(target) / "session.json"
    while not stop_event.is_set():
        s = read_json(sfile, {}) or {}
        if not s or not pid_alive(s.get("pid")):
            break
        if not s.get("gui"):
            disp = s.get("display")
            if disp and s.get("pid"):
                env = os.environ.copy()
                env["DISPLAY"] = disp
                try:
                    subprocess.run(
                        ["xdotool", "mousemove_relative", "--", "1", "0"],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=2,
                    )
                    subprocess.run(
                        ["xdotool", "mousemove_relative", "--", "-1", "0"],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=2,
                    )
                except Exception:
                    pass
        stop_event.wait(interval)
