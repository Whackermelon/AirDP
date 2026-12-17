import json
import socket
import threading
import time
import uuid

from . import proto


class TunnelError(RuntimeError):
    pass


def _decode_error(obj):
    if isinstance(obj, dict):
        if obj.get("error"):
            return str(obj.get("error"))
        err = obj.get("err")
        if err:
            try:
                return __import__("base64").b64decode(err).decode("utf-8", "replace")
            except Exception:
                return str(err)
    return "tunnel error"


class Tunnel:
    def __init__(self, target, sock, tunnel_id, mode, meta=None, initial_buf=None):
        self.target = target
        self.sock = sock
        self.tunnel_id = tunnel_id
        self.mode = mode
        self.meta = meta or {}
        self.reader = proto.FrameReader(sock)
        if initial_buf:
            self.reader.buf.extend(initial_buf)
        self._send_lock = threading.Lock()
        self._closed = threading.Event()
        self._close_event = threading.Event()
        self.close_info = None
        self._error = None
        self._ack_cond = threading.Condition()
        self._acked = 0
        self._sent = 0
        self.window = int(self.meta.get("window") or 0) if mode == "fswrite" else 0
        self._bg_reader = None
        try:
            self.sock.settimeout(None)
            proto.configure_socket(self.sock)
        except Exception:
            pass
        if mode == "fswrite" and self.window > 0:
            self._bg_reader = threading.Thread(target=self._background_reader, daemon=True)
            self._bg_reader.start()

    def _send_json(self, obj):
        proto.send_json(self.sock, self._send_lock, obj)

    def _send_data(self, data):
        proto.send_data(self.sock, self._send_lock, self.tunnel_id, data)

    def _background_reader(self):
        try:
            while True:
                typ, payload = self.reader.read()
                if typ != proto.FRAME_JSON:
                    continue
                try:
                    obj = json.loads(payload.decode("utf-8", "replace"))
                except Exception:
                    continue
                rtype = obj.get("type")
                if rtype == "tunnel_ack":
                    with self._ack_cond:
                        self._acked = max(self._acked, int(obj.get("bytes") or 0))
                        self._ack_cond.notify_all()
                elif rtype == "tunnel_close":
                    self.close_info = obj
                    ok = bool(obj.get("ok", True))
                    if not ok:
                        self._error = _decode_error(obj)
                    self._closed.set()
                    self._close_event.set()
                    with self._ack_cond:
                        self._ack_cond.notify_all()
                    try:
                        self.sock.close()
                    except Exception:
                        pass
                    return
        except Exception as e:
            if self._error is None:
                self._error = f"tunnel connection closed: {e}"
            self._closed.set()
            self._close_event.set()
            with self._ack_cond:
                self._ack_cond.notify_all()
            try:
                self.sock.close()
            except Exception:
                pass

    def recv(self, timeout=None):
        while True:
            try:
                typ, payload = self.reader.read_timeout(timeout)
            except (EOFError, OSError, ValueError):
                self._closed.set()
                return b""
            if typ == proto.FRAME_DATA:
                try:
                    _fid, data = proto.decode_data_payload(payload)
                except Exception:
                    continue
                return data
            if typ == proto.FRAME_JSON:
                try:
                    obj = json.loads(payload.decode("utf-8", "replace"))
                except Exception:
                    continue
                rtype = obj.get("type")
                if rtype == "tunnel_close":
                    self.close_info = obj
                    ok = bool(obj.get("ok", True))
                    self._closed.set()
                    try:
                        self.sock.close()
                    except Exception:
                        pass
                    if not ok:
                        raise TunnelError(_decode_error(obj))
                    return b""
                continue

    def sendall(self, data):
        if not data:
            return
        data = bytes(data)
        for i in range(0, len(data), 131072):
            chunk = data[i : i + 131072]
            if self.mode == "fswrite" and self.window > 0:
                with self._ack_cond:
                    while self._error is None and not self._closed.is_set() and (self._sent + len(chunk) - self._acked) > self.window:
                        self._ack_cond.wait(0.5)
                    if self._error is not None:
                        raise TunnelError(self._error)
                    if self._closed.is_set():
                        raise TunnelError("tunnel closed")
                    self._sent += len(chunk)
                try:
                    self._send_data(chunk)
                except Exception as e:
                    with self._ack_cond:
                        self._sent -= len(chunk)
                        self._error = str(e)
                        self._ack_cond.notify_all()
                    raise
            else:
                try:
                    self._send_data(chunk)
                except Exception as e:
                    self._error = str(e)
                    raise TunnelError(str(e))

    def close(self, wait=False, timeout=10.0):
        if self._closed.is_set() and self.close_info is not None:
            try:
                self.sock.close()
            except Exception:
                pass
            return self.close_info
        try:
            self._send_json({"type": "tunnel_close", "tunnel_id": self.tunnel_id})
        except Exception:
            pass
        if wait and self._bg_reader is not None:
            self._close_event.wait(timeout)
            if self._error is not None:
                self._closed.set()
                try:
                    self.sock.close()
                except Exception:
                    pass
                raise TunnelError(self._error)
        elif wait:
            deadline = time.time() + timeout
            try:
                while True:
                    remaining = max(0.05, deadline - time.time())
                    typ, payload = self.reader.read_timeout(remaining)
                    if typ != proto.FRAME_JSON:
                        continue
                    obj = json.loads(payload.decode("utf-8", "replace"))
                    if obj.get("type") == "tunnel_close":
                        self.close_info = obj
                        if not bool(obj.get("ok", True)):
                            self._error = _decode_error(obj)
                        break
            except Exception as e:
                if self._error is None:
                    self._error = str(e)
        self._closed.set()
        self._close_event.set()
        with self._ack_cond:
            self._ack_cond.notify_all()
        try:
            self.sock.close()
        except Exception:
            pass
        if wait and self._error is not None:
            raise TunnelError(self._error)
        return self.close_info


def _open_tunnel_request(client, req_type, tunnel_mode, timeout=15.0, **fields):
    info, sock = client._api_connect(timeout=min(5.0, timeout))
    sock.settimeout(None)
    proto.configure_socket(sock)
    reader = proto.FrameReader(sock)
    rid = client._next_id()
    tid = "t_" + uuid.uuid4().hex
    payload = {"type": req_type, "id": rid, "tunnel_id": tid, "target": client.target}
    payload.update(fields)
    try:
        proto.send_json(sock, threading.Lock(), payload)
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError("tunnel open timed out")
            typ, raw = reader.read_timeout(remaining)
            if typ != proto.FRAME_JSON:
                continue
            try:
                obj = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                continue
            if str(obj.get("id") or "") != rid:
                continue
            if not bool(obj.get("ok")):
                raise TunnelError(_decode_error(obj))
            tun = Tunnel(client.target, sock, tid, tunnel_mode, meta=obj, initial_buf=bytes(reader.buf))
            return tun
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def open_tcp(client, host, port, timeout=15.0):
    return _open_tunnel_request(client, "tcp_open", "tcp", timeout=timeout, host=str(host), port=int(port))


def open_fs_read(client, path, offset=0, timeout=15.0, compress=False):
    return _open_tunnel_request(
        client,
        "fs_open",
        "fsread",
        timeout=timeout,
        mode="read",
        path=str(path),
        offset=int(offset),
        compress=bool(compress),
    )


def open_fs_write(client, path, offset=0, timeout=15.0, compress=False, window=4 * 1024 * 1024):
    return _open_tunnel_request(
        client,
        "fs_open",
        "fswrite",
        timeout=timeout,
        mode="write",
        path=str(path),
        offset=int(offset),
        compress=bool(compress),
        window=int(window),
    )


def fs_stat(client, path, timeout=10.0):
    return client.request({"type": "fs_stat", "path": str(path)}, timeout=timeout)

def fs_list(client, path, timeout=3.0):
    return client.request({"type": "fs_list", "path": str(path)}, timeout=timeout)

