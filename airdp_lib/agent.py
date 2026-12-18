import base64
import codecs
import json
import os
import socket
import threading
import time
import uuid

from . import metrics, proto
from .util import debug_log, ensure_dirs, read_json, write_json_atomic

_CONN_LOCK = threading.Lock()
_CONN_CACHE = {}
_CLIENT_ID = None


def _client_id():
    global _CLIENT_ID
    if _CLIENT_ID is None:
        _CLIENT_ID = f"p{os.getpid()}_{int(time.time() * 1000)}"
    return _CLIENT_ID


class _RequestState:
    def __init__(self, stream_cb=None):
        self.lock = threading.Lock()
        self.chunks = []
        self.final = None
        self.error = None
        self.event = threading.Event()
        self.stream_cb = stream_cb
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace") if stream_cb else None


class _ClientConn:
    def __init__(self, api_port):
        self.api_port = int(api_port)
        self.sock = socket.create_connection(("127.0.0.1", self.api_port), timeout=4.0)
        self.sock.settimeout(None)
        proto.configure_socket(self.sock)
        self.reader = proto.FrameReader(self.sock)
        self.send_lock = threading.Lock()
        self.pending = {}
        self.pending_lock = threading.Lock()
        self.alive = True
        self.thread = threading.Thread(target=self._read_loop, daemon=True)
        self.thread.start()

    def _read_loop(self):
        err = None
        try:
            while True:
                typ, payload = self.reader.read()
                if typ == proto.FRAME_DATA:
                    try:
                        fid, data = proto.decode_data_payload(payload)
                    except Exception:
                        debug_log("data payload decode error", exc_info=True)
                        continue
                    with self.pending_lock:
                        st = self.pending.get(fid)
                    if st is not None:
                        text = None
                        with st.lock:
                            st.chunks.append(data)
                            if st.decoder is not None:
                                text = st.decoder.decode(data)
                        if st.stream_cb is not None and text:
                            try:
                                st.stream_cb(text)
                            except Exception:
                                pass
                elif typ == proto.FRAME_JSON:
                    try:
                        obj = json.loads(payload.decode("utf-8", "replace"))
                    except Exception:
                        continue
                    fid = str(obj.get("id") or "")
                    with self.pending_lock:
                        st = self.pending.get(fid)
                    if st is not None:
                        with st.lock:
                            st.final = obj
                        st.event.set()
        except Exception as e:
            err = e
        finally:
            with self.pending_lock:
                states = list(self.pending.values())
                self.alive = False
                self.pending.clear()
            for st in states:
                with st.lock:
                    if st.final is None:
                        st.error = ConnectionError("broker connection closed" + (f": {err}" if err else ""))
                st.event.set()
            try:
                self.sock.close()
            except Exception:
                pass

    def request(self, payload, timeout=30.0, stream_cb=None):
        rid = str(payload.get("id"))
        st = _RequestState(stream_cb)
        with self.pending_lock:
            if not self.alive:
                raise ConnectionError("broker connection is closed")
            self.pending[rid] = st
        try:
            proto.send_json(self.sock, self.send_lock, payload)
        except Exception:
            debug_log("agent send_json failed", exc_info=True)
            with self.pending_lock:
                self.pending.pop(rid, None)
            self.alive = False
            try:
                self.sock.close()
            except Exception:
                pass
            raise
        if not st.event.wait(timeout):
            with self.pending_lock:
                self.pending.pop(rid, None)
            raise TimeoutError("agent request timed out")
        with self.pending_lock:
            self.pending.pop(rid, None)
        if st.error is not None:
            raise st.error
        if st.decoder is not None:
            try:
                tail = st.decoder.decode(b"", final=True)
            except Exception:
                tail = ""
            if tail and st.stream_cb is not None:
                try:
                    st.stream_cb(tail)
                except Exception:
                    pass
        return st.final or {}, st.chunks


def _get_conn(api_port):
    key = int(api_port)
    with _CONN_LOCK:
        dead_keys = [k for k, c in _CONN_CACHE.items() if not c.alive and k != key]
        for k in dead_keys:
            old = _CONN_CACHE.pop(k, None)
            if old:
                try:
                    old.sock.close()
                except Exception:
                    pass
        conn = _CONN_CACHE.get(key)
        if conn is not None and conn.alive:
            return conn
        if conn is not None:
            try:
                conn.sock.close()
            except Exception:
                pass
        conn = _ClientConn(key)
        _CONN_CACHE[key] = conn
        return conn


class AgentClient:
    def __init__(self, target):
        self.target = target
        self.dir, self.share = ensure_dirs(target)
        self.ctl = self.share / "ctl"
        self.chan = self.ctl / "chan"
        self.resp_dir = self.chan / "resp"
        self.req_file = self.chan / "req.dat"
        self.client_id = _client_id()
        self.resp_file = self.resp_dir / (self.client_id + ".dat")
        self.hb_file = self.ctl / "hb.txt"
        self.session_file = self.dir / "session.json"

    def state(self):
        return read_json(self.session_file, {}) or {}

    def heartbeat_age(self):
        try:
            return max(0.0, time.time() - self.hb_file.stat().st_mtime)
        except Exception:
            return None

    def alive(self, max_age=5.0):
        age = self.heartbeat_age()
        if age is None or age > max_age:
            return False
        try:
            from . import broker

            st = broker.target_status(self.target, timeout=min(1.5, max(0.3, max_age)))
            if not st:
                return False
            if not st.get("agent_connected"):
                return False
            agent_age = st.get("agent_age")
            if agent_age is not None and float(agent_age) > max_age:
                return False
            return True
        except Exception:
            return False

    def _next_id(self):
        return f"{time.time_ns():020d}_{uuid.uuid4().hex[:8]}"

    def _api_connect(self, timeout=4.0):
        from . import broker

        info = broker.ensure_broker(self.target)
        port = int(info["api_port"])
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        proto.configure_socket(sock)
        return info, sock

    def request(self, payload, timeout=30.0, stream_cb=None):
        from . import broker

        info = broker.ensure_broker(self.target)
        rid = self._next_id()
        payload = dict(payload)
        payload["id"] = rid
        payload["target"] = self.target
        rtype = str(payload.get("type") or "request")
        t0 = time.time()
        try:
            try:
                conn = _get_conn(info["api_port"])
                final_msg, chunks = conn.request(payload, timeout=timeout, stream_cb=stream_cb)
            except KeyboardInterrupt:
                try:
                    self.cancel(rid)
                except Exception:
                    pass
                raise
            return self._decode(final_msg, chunks=chunks, streamed=bool(final_msg.get("streamed")))
        finally:
            try:
                metrics.inc("requests." + rtype)
                metrics.observe_ms("request." + rtype, (time.time() - t0) * 1000.0)
            except Exception:
                pass

    def cancel(self, rid, timeout=3.0):
        resp = self.request({"type": "cancel", "target_id": rid}, timeout=timeout)
        return bool(resp.get("cancelled"))

    def _decode(self, data, chunks=None, streamed=False):
        if streamed:
            out = b"".join(chunks or []).decode("utf-8", "replace")
        else:
            try:
                out = base64.b64decode(data.get("out") or "").decode("utf-8", "replace")
            except Exception:
                out = str(data.get("out") or "")
        try:
            err = base64.b64decode(data.get("err") or "").decode("utf-8", "replace")
        except Exception:
            err = str(data.get("err") or "")
        res = {
            "id": data.get("id"),
            "ok": bool(data.get("ok", True)),
            "rc": int(data.get("rc") or 0),
            "out": out,
            "err": err,
            "cwd": data.get("cwd") or "",
        }
        if data.get("cancelled"):
            res["cancelled"] = True
        for key in ("exists", "size", "is_dir", "path", "bytes", "offset", "host", "port", "entries", "sep"):
            if key in data:
                res[key] = data[key]
        if res["cwd"]:
            st = self.state()
            if st.get("cwd") != res["cwd"]:
                st["cwd"] = res["cwd"]
                write_json_atomic(self.session_file, st)
        return res

    def exec(self, cmd, timeout=60.0, stream_cb=None, parallel=False, engine="powershell"):
        payload = {"type": "exec", "cmd": cmd}
        if parallel:
            payload["parallel"] = True
        if engine and engine != "powershell":
            payload["engine"] = str(engine).lower()
        return self.request(payload, timeout=timeout, stream_cb=stream_cb)

    def exec_parallel(self, cmd, timeout=60.0, stream_cb=None):
        return self.exec(cmd, timeout=timeout, stream_cb=stream_cb, parallel=True)

    def exec_native(self, cmd, timeout=60.0, stream_cb=None):
        return self.exec(cmd, timeout=timeout, stream_cb=stream_cb, engine="native")

    def exec_auto(self, cmd, timeout=60.0, stream_cb=None):
        return self.exec(cmd, timeout=timeout, stream_cb=stream_cb, engine="auto")

    def ping(self, timeout=8.0):
        return self.request({"type": "ping"}, timeout=timeout)

    def clip_get(self, timeout=8.0):
        return self.request({"type": "clip_get"}, timeout=timeout)

    def clip_set(self, text, timeout=8.0):
        return self.request({"type": "clip_set", "text": text}, timeout=timeout)

    def clip_files_get(self, timeout=8.0):
        return self.request({"type": "clip_files_get"}, timeout=timeout)

    def clip_files_set(self, text, timeout=8.0):
        return self.request({"type": "clip_files_set", "text": text}, timeout=timeout)
