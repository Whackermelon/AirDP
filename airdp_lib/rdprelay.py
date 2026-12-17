import os
import re
import shutil
import socket
import threading
import time
from pathlib import Path

SEGMENT_SIZE = 1024 * 1024
MAX_SEGMENTS = 16
BUF_SIZE = 131072


def _count_segments(directory):
    try:
        return sum(1 for n in os.listdir(directory) if n.endswith(".dat"))
    except Exception:
        return 0


def _open_segment(directory, seq, stop_ev):
    if seq > 0:
        while not stop_ev.is_set() and _count_segments(directory) >= MAX_SEGMENTS:
            time.sleep(0.003)
    return open(Path(directory) / f"{seq:010d}.dat", "wb")


class RdpTcpRelay:
    def __init__(self, rt_dir, proxy_host, proxy_port, log=None):
        self.rt_dir = Path(rt_dir)
        self.proxy_host = proxy_host
        self.proxy_port = int(proxy_port)
        self.log = log or (lambda msg: None)
        self.stop_event = threading.Event()
        self.watch_thread = None
        self.session_stop = None
        self.sock = None
        self.sid = None
        self.threads = []

    def start(self):
        self.rt_dir.mkdir(parents=True, exist_ok=True)
        self.watch_thread = threading.Thread(target=self._watch, daemon=True)
        self.watch_thread.start()

    def stop(self):
        self.stop_event.set()
        self._stop_session()
        if self.watch_thread:
            self.watch_thread.join(timeout=2.0)

    def _current_sid(self):
        p = self.rt_dir / "current.txt"
        try:
            value = p.read_text(errors="replace").strip()
        except Exception:
            return None
        if re.match(r"^[A-Za-z0-9_.-]+$", value or ""):
            return value
        return None

    def _cleanup_old_dirs(self, keep):
        try:
            for entry in self.rt_dir.iterdir():
                if entry.is_dir() and entry.name != keep and entry.name.startswith("s_"):
                    shutil.rmtree(entry, ignore_errors=True)
        except Exception:
            pass

    def _watch(self):
        handled = None
        while not self.stop_event.is_set():
            sid = self._current_sid()
            if sid and sid != handled:
                handled = sid
                self._start_session(sid)
            time.sleep(0.01)
        self._stop_session()

    def _start_session(self, sid):
        self._stop_session()
        self.sid = sid
        self.session_stop = threading.Event()
        sdir = self.rt_dir / sid
        w2k = sdir / "w2k"
        k2w = sdir / "k2w"
        try:
            w2k.mkdir(parents=True, exist_ok=True)
            k2w.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            self.log(f"relay: cannot create session dir: {e}")
            return
        sock = None
        deadline = time.time() + 15.0
        while not self.stop_event.is_set() and not self.session_stop.is_set() and time.time() < deadline:
            if self._current_sid() != sid:
                return
            try:
                sock = socket.create_connection((self.proxy_host, self.proxy_port), timeout=1.0)
                break
            except Exception:
                time.sleep(0.05)
        if sock is None:
            self.log(f"relay: cannot connect to ligolo proxy at {self.proxy_host}:{self.proxy_port}")
            return
        sock.settimeout(0.2)
        self.sock = sock
        self.log(f"relay: bridging session {sid} to ligolo proxy {self.proxy_host}:{self.proxy_port}")
        t1 = threading.Thread(target=self._proxy_to_files, args=(sid, sock, k2w, self.session_stop), daemon=True)
        t2 = threading.Thread(target=self._files_to_proxy, args=(sid, sock, w2k, self.session_stop), daemon=True)
        self.threads = [t1, t2]
        t1.start()
        t2.start()
        self._cleanup_old_dirs(keep=sid)

    def _stop_session(self):
        if self.session_stop:
            self.session_stop.set()
        sock = self.sock
        self.sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        for t in list(self.threads):
            t.join(timeout=1.0)
        self.threads = []
        self.session_stop = None

    def _proxy_to_files(self, sid, sock, k2w, stop_ev):
        seq = 0
        f = None
        written = 0
        try:
            f = _open_segment(k2w, seq, stop_ev)
            while not stop_ev.is_set() and not self.stop_event.is_set():
                try:
                    data = sock.recv(BUF_SIZE)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    try:
                        (k2w / "eof").write_bytes(b"")
                    except Exception:
                        pass
                    break
                if written >= SEGMENT_SIZE:
                    f.close()
                    seq += 1
                    f = _open_segment(k2w, seq, stop_ev)
                    written = 0
                try:
                    f.write(data)
                    f.flush()
                except Exception:
                    break
                written += len(data)
        finally:
            try:
                if f:
                    f.close()
            except Exception:
                pass

    def _files_to_proxy(self, sid, sock, w2k, stop_ev):
        seq = 0
        offset = 0
        while not stop_ev.is_set() and not self.stop_event.is_set():
            path = w2k / f"{seq:010d}.dat"
            try:
                size = path.stat().st_size
            except Exception:
                size = 0
            if size > offset:
                try:
                    with open(path, "rb") as f:
                        f.seek(offset)
                        chunk = f.read(min(BUF_SIZE, size - offset))
                    if chunk:
                        try:
                            sock.sendall(chunk)
                        except OSError:
                            stop_ev.set()
                            return
                        offset += len(chunk)
                        continue
                except Exception:
                    pass
            next_path = w2k / f"{seq + 1:010d}.dat"
            if next_path.exists() and size <= offset:
                try:
                    path.unlink()
                except Exception:
                    pass
                seq += 1
                offset = 0
                continue
            if (w2k / "eof").exists() and size <= offset:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            time.sleep(0.004)
