import json
import select
import socket
import struct
import time

from .util import debug_log

FRAME_JSON = 1
FRAME_DATA = 2
MAX_FRAME = 64 * 1024 * 1024
HEADER = struct.Struct("!IB")


def encode_json_frame(obj):
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return HEADER.pack(len(payload), FRAME_JSON) + payload


def encode_data_payload(frame_id, data):
    ib = str(frame_id).encode("utf-8")
    return struct.pack("!I", len(ib)) + ib + bytes(data)


def encode_data_frame(frame_id, data):
    payload = encode_data_payload(frame_id, data)
    return HEADER.pack(len(payload), FRAME_DATA) + payload


def decode_data_payload(payload):
    if len(payload) < 4:
        raise ValueError("short data frame")
    n = struct.unpack("!I", payload[:4])[0]
    if n > len(payload) - 4:
        raise ValueError("invalid data frame id length")
    frame_id = payload[4 : 4 + n].decode("utf-8", "replace")
    return frame_id, payload[4 + n :]


def encode_raw_frame(typ, payload):
    if len(payload) > MAX_FRAME:
        raise ValueError("frame too large")
    return HEADER.pack(len(payload), int(typ)) + payload


def send_json(sock, lock, obj):
    raw = encode_json_frame(obj)
    with lock:
        sock.sendall(raw)


def send_data(sock, lock, frame_id, data):
    raw = encode_data_frame(frame_id, data)
    with lock:
        sock.sendall(raw)


def send_raw(sock, lock, typ, payload):
    raw = encode_raw_frame(typ, payload)
    with lock:
        sock.sendall(raw)


class FrameReader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def _buffered_frame_len(self):
        if len(self.buf) < HEADER.size:
            return None
        length, _typ = HEADER.unpack(bytes(self.buf[: HEADER.size]))
        if length > MAX_FRAME:
            raise ValueError("frame too large")
        if len(self.buf) < HEADER.size + length:
            return None
        return HEADER.size + length

    def has_frame(self):
        try:
            return self._buffered_frame_len() is not None
        except Exception:
            return True

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("connection closed")
            self.buf.extend(chunk)
        data = bytes(self.buf[:n])
        del self.buf[:n]
        return data

    def read(self):
        hdr = self._read_exact(HEADER.size)
        length, typ = HEADER.unpack(hdr)
        if length > MAX_FRAME:
            raise ValueError("frame too large")
        payload = self._read_exact(length) if length else b""
        return typ, payload

    def read_timeout(self, timeout):
        if timeout is not None:
            deadline = time.time() + timeout
        else:
            deadline = None
        while not self.has_frame():
            if deadline is not None:
                rem = deadline - time.time()
                if rem <= 0:
                    raise TimeoutError("frame read timed out")
                r, _, _ = select.select([self.sock], [], [], rem)
                if not r:
                    raise TimeoutError("frame read timed out")
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("connection closed")
            self.buf.extend(chunk)
        return self.read()

def configure_socket(sock, keepalive=True):
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        debug_log("configure_socket: setsockopt TCP_NODELAY failed", exc_info=True)
    if keepalive:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except Exception:
            debug_log("configure_socket: setsockopt SO_KEEPALIVE failed", exc_info=True)
        for name, value in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
            attr = getattr(socket, name, None)
            if attr is None:
                continue
            try:
                sock.setsockopt(socket.IPPROTO_TCP, attr, value)
            except Exception:
                debug_log("configure_socket: setsockopt %s failed", name, exc_info=True)
    return sock

