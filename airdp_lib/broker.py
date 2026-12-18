import base64
import hmac
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid

from . import metrics, proto, security
from .rdprelay import RdpTcpRelay
from .util import BASE, PROJECT_DIR, _same_uid_peer, debug_log, ensure_dirs, parse_target, pid_alive, read_json, session_dir, write_json_atomic

_ENS_LOCK = threading.Lock()
_BROKER_PROCS = {}


def broker_file(target):
    return session_dir(target) / "broker.json"


def _b64(text):
    return base64.b64encode(str(text).encode("utf-8")).decode("ascii")


def _local_ip_for(host, port=3389):
    override = os.environ.get("AIRDP_BROKER_HOST")
    if override:
        return override
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((host, int(port)))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def _api_status(port, timeout=1.0):
    s = None
    try:
        s = socket.create_connection(("127.0.0.1", int(port)), timeout=timeout)
        s.settimeout(timeout)
        req = {"type": "status", "id": "ping"}
        s.sendall(proto.encode_json_frame(req))
        reader = proto.FrameReader(s)
        typ, payload = reader.read()
        if typ != proto.FRAME_JSON:
            return None
        obj = json.loads(payload.decode("utf-8", "replace"))
        return obj if obj.get("type") == "status" else None
    except Exception:
        return None
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def _kill_pid(pid):
    if not pid or not pid_alive(pid):
        return
    try:
        os.kill(int(pid), signal.SIGTERM)
    except Exception:
        pass
    deadline = time.time() + 1.5
    while time.time() < deadline and pid_alive(pid):
        time.sleep(0.05)
    if pid_alive(pid):
        try:
            os.kill(int(pid), signal.SIGKILL)
        except Exception:
            pass


def _gateway_file():
    return BASE / "gateway.json"


def _decode_b64(text):
    try:
        return base64.b64decode(text or "").decode("utf-8", "replace")
    except Exception:
        return str(text or "")


def _gateway_request(port, obj, timeout=3.0):
    s = None
    try:
        s = socket.create_connection(("127.0.0.1", int(port)), timeout=timeout)
        s.settimeout(timeout)
        proto.configure_socket(s)
        req = dict(obj)
        rid = str(req.get("id") or uuid.uuid4().hex)
        req["id"] = rid
        s.sendall(proto.encode_json_frame(req))
        reader = proto.FrameReader(s)
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return None
            typ, payload = reader.read_timeout(remaining)
            if typ != proto.FRAME_JSON:
                continue
            resp = json.loads(payload.decode("utf-8", "replace"))
            if str(resp.get("id") or "") == rid:
                return resp
    except Exception:
        return None
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def target_status(target, timeout=1.0):
    gw = read_json(_gateway_file(), {}) or {}
    if not gw or not pid_alive(gw.get("pid")) or not gw.get("api_port"):
        return None
    resp = _gateway_request(
        gw.get("api_port"),
        {"type": "status", "target": target},
        timeout=timeout,
    )
    return resp if isinstance(resp, dict) and resp.get("type") == "status" else None


def _ensure_gateway_locked(timeout=6.0):
    gw = read_json(_gateway_file(), {}) or {}
    if gw and pid_alive(gw.get("pid")) and gw.get("api_port"):
        st = _api_status(gw.get("api_port"))
        if st and st.get("gateway"):
            return gw
        _kill_pid(gw.get("pid"))
    elif gw and gw.get("pid") and pid_alive(gw.get("pid")):
        _kill_pid(gw.get("pid"))
    BASE.mkdir(parents=True, exist_ok=True)
    logp = open(BASE / "gateway.log", "ab", buffering=0)
    try:
        proc = subprocess.Popen(
            [sys.executable, str(PROJECT_DIR / "airdp"), "_gateway"],
            stdin=subprocess.DEVNULL,
            stdout=logp,
            stderr=logp,
            start_new_session=True,
        )
        _BROKER_PROCS["__gateway__"] = proc
    finally:
        logp.close()
    deadline = time.time() + timeout
    while time.time() < deadline:
        gw = read_json(_gateway_file(), {}) or {}
        if gw and pid_alive(gw.get("pid")) and gw.get("api_port"):
            st = _api_status(gw.get("api_port"), timeout=0.5)
            if st and st.get("gateway"):
                return gw
        time.sleep(0.05)
    raise RuntimeError("AirDP broker gateway did not start")


def stop_broker(target):
    gw = read_json(_gateway_file(), {}) or {}
    will_exit = False
    if gw and pid_alive(gw.get("pid")) and gw.get("api_port"):
        resp = _gateway_request(
            gw.get("api_port"),
            {"type": "unregister_target", "target": target},
            timeout=2.0,
        )
        if isinstance(resp, dict):
            will_exit = bool(resp.get("gateway_will_exit"))
    try:
        broker_file(target).unlink()
    except Exception:
        pass
    try:
        d, share = ensure_dirs(target)
        (share / "ctl" / "hb.txt").unlink()
    except Exception:
        pass
    if will_exit:
        proc = _BROKER_PROCS.pop("__gateway__", None)
        if proc is not None:
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
        else:
            pid = gw.get("pid")
            deadline = time.time() + 2.0
            while time.time() < deadline and pid_alive(pid):
                time.sleep(0.05)


def ensure_broker(target, timeout=6.0):
    parse_target(target)
    with _ENS_LOCK:
        gw = _ensure_gateway_locked(timeout=timeout)
        resp = _gateway_request(
            gw.get("api_port"),
            {"type": "register_target", "target": target},
            timeout=min(3.0, max(1.0, timeout)),
        )
        if not isinstance(resp, dict) or not resp.get("ok"):
            err = _decode_b64((resp or {}).get("err") if isinstance(resp, dict) else "gateway unavailable")
            raise RuntimeError("cannot register target on gateway: " + err)
        return resp

class Broker:
    def __init__(self, target):
        self.target = target
        self.info = parse_target(target)
        self.dir, self.share = ensure_dirs(target)
        self.ctl = self.share / "ctl"
        self.rt_dir = self.share / "rt_agent"
        self.hb_file = self.ctl / "hb.txt"
        self.broker_json = broker_file(target)
        self.log_file = self.dir / "logs" / "broker.log"
        self.share.mkdir(parents=True, exist_ok=True)
        self.rt_dir.mkdir(parents=True, exist_ok=True)
        self.log_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.pending_lock = threading.Lock()
        self.pending = {}
        self.tunnel_lock = threading.Lock()
        self.tunnels = {}
        self.agent_conn = None
        self.agent_send_lock = None
        self.last_agent_frame = 0.0
        self.stop_event = threading.Event()
        self.stopping = threading.Event()
        self.api_sock = None
        self.agent_sock = None
        self.relay = None
        self.token = secrets.token_hex(24)
        self.bind_host = os.environ.get("AIRDP_BROKER_BIND", "0.0.0.0")
        self.kali_ip = os.environ.get("AIRDP_BROKER_HOST") or _local_ip_for(self.info["host"], self.info["port"])
        self.api_port = 0
        self.agent_port = 0
        self.pid = os.getpid()
        self.ssl_ctx = None
        self.tls_pin = ""

    def log(self, msg):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [broker {self.target}] {msg}"
        with self.log_lock:
            try:
                self.log_file.parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass

    def _touch_hb(self):
        try:
            self.ctl.mkdir(parents=True, exist_ok=True)
            self.hb_file.write_text(f"{time.time():.3f} {self.pid}\n", encoding="utf-8")
        except Exception:
            pass

    def _remove_hb(self):
        try:
            self.hb_file.unlink()
        except Exception:
            pass

    def _prepare_rt(self):
        try:
            for entry in self.rt_dir.iterdir():
                if entry.is_dir() and entry.name.startswith("s_"):
                    shutil.rmtree(entry, ignore_errors=True)
                elif entry.is_file() and entry.name in ("current.txt", "win.pid", "stop", ".current.tmp"):
                    try:
                        entry.unlink()
                    except Exception:
                        pass
        except Exception:
            pass
        self.rt_dir.mkdir(parents=True, exist_ok=True)

    def _setup_tls(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime
        import hashlib

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "airdp-broker")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("airdp-broker")]), critical=False)
            .sign(key, hashes.SHA256())
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        self.tls_pin = hashlib.sha256(der).hexdigest()
        cert_path = self.dir / "broker_cert.pem"
        key_path = self.dir / "broker_key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_data = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as kf:
            kf.write(key_data)
        try:
            os.chmod(key_path, 0o600)
            os.chmod(cert_path, 0o644)
        except Exception:
            pass
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self.ssl_ctx = ctx

    def _bind(self):
        self.agent_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.agent_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.agent_sock.bind((self.bind_host, 0))
        self.agent_sock.listen(16)
        self.agent_port = self.agent_sock.getsockname()[1]
        self.api_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.api_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.api_sock.bind(("127.0.0.1", 0))
        self.api_sock.listen(64)
        self.api_port = self.api_sock.getsockname()[1]

    def _write_state(self):
        info = {
            "target": self.target,
            "pid": self.pid,
            "api_port": self.api_port,
            "agent_port": self.agent_port,
            "bind_host": self.bind_host,
            "kali_ip": self.kali_ip,
            "token": self.token,
            "tls_pin": self.tls_pin,
            "share": str(self.share),
            "rt_dir": str(self.rt_dir),
            "started": time.time(),
        }
        write_json_atomic(self.broker_json, info, mode=0o600)
        cfg = {
            "connect": f"{self.kali_ip}:{self.agent_port}",
            "rdp_share": r"\\tsclient\airdp\rt_agent",
            "rdp_listen": "127.0.0.1:0",
            "token": self.token,
            "tls_pin": self.tls_pin,
            "direct_tries": 2,
            "rdp_fallback": True,
            "segment_size": 1048576,
            "max_segments": 16,
            "chunk": 131072,
            "heartbeat_secs": 2,
            "parallel_workers": 3,
            "worker": "",
            "powershell": "powershell.exe",
        }
        write_json_atomic(self.share / "agent.json", cfg, mode=0o600)
        return info

    def start(self):
        self._prepare_rt()
        self._setup_tls()
        self._bind()
        try:
            self.relay = RdpTcpRelay(self.rt_dir, "127.0.0.1", self.agent_port, log=lambda m: self.log(m))
            self.relay.start()
        except Exception as e:
            self.log(f"relay start failed: {e}")
            self.relay = None
        self._write_state()
        self.log(
            f"started pid={self.pid} api=127.0.0.1:{self.api_port} agent={self.bind_host}:{self.agent_port} "
            f"kali_ip={self.kali_ip} share={self.share}"
        )
        threading.Thread(target=self._accept_api, daemon=True).start()
        threading.Thread(target=self._accept_agent, daemon=True).start()
        threading.Thread(target=self._hb_loop, daemon=True).start()
        try:
            def _signal_stop(signum, frame):
                self.stop_event.set()

            signal.signal(signal.SIGTERM, _signal_stop)
            signal.signal(signal.SIGINT, _signal_stop)
        except Exception:
            pass
        try:
            while not self.stop_event.is_set():
                time.sleep(0.25)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
        return 0

    def stop(self):
        if self.stopping.is_set():
            return
        self.stopping.set()
        self.stop_event.set()
        self.log("stopping")
        for s in (self.api_sock, self.agent_sock):
            try:
                if s:
                    s.close()
            except Exception:
                pass
        try:
            if self.relay:
                self.relay.stop()
        except Exception:
            pass
        with self.state_lock:
            conn = self.agent_conn
            self.agent_conn = None
            self.agent_send_lock = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        self._remove_hb()
        try:
            cur = read_json(self.broker_json, {}) or {}
            if cur.get("pid") == self.pid:
                self.broker_json.unlink()
        except Exception:
            pass

    def _hb_loop(self):
        while not self.stop_event.is_set():
            now = time.time()
            with self.state_lock:
                conn = self.agent_conn
                age = now - self.last_agent_frame
            if conn is not None:
                if age <= 15.0:
                    self._touch_hb()
                elif age > 18.0:
                    self.log(f"agent heartbeat stale ({age:.1f}s), closing connection")
                    try:
                        conn.close()
                    except Exception:
                        pass
            expired = []
            with self.pending_lock:
                for rid, val in list(self.pending.items()):
                    if now - val[2] > 120.0:
                        expired.append((rid, val[0], val[1], val[3]))
                        self.pending.pop(rid, None)
            for rid, c, lock, tunnel_id in expired:
                if tunnel_id:
                    with self.tunnel_lock:
                        self.tunnels.pop(tunnel_id, None)
                try:
                    self._send_json(
                        c,
                        lock,
                        {"id": rid, "ok": False, "rc": 1, "out": "", "err": _b64("request timed out"), "cwd": "", "streamed": True},
                    )
                except Exception:
                    pass
            time.sleep(1.0)

    def _accept_api(self):
        while not self.stop_event.is_set():
            try:
                conn, addr = self.api_sock.accept()
            except Exception:
                if self.stop_event.is_set():
                    return
                time.sleep(0.05)
                continue
            proto.configure_socket(conn)
            threading.Thread(target=self._handle_api, args=(conn,), daemon=True).start()

    def _accept_agent(self):
        while not self.stop_event.is_set():
            try:
                conn, addr = self.agent_sock.accept()
            except Exception:
                if self.stop_event.is_set():
                    return
                time.sleep(0.05)
                continue
            proto.configure_socket(conn)
            threading.Thread(target=self._handle_agent, args=(conn, addr), daemon=True).start()

    @staticmethod
    def _send_json(conn, lock, obj):
        proto.send_json(conn, lock, obj)

    def _api_conn_lock(self, conn, locks):
        lock = locks.get(conn)
        if lock is None:
            lock = threading.Lock()
            locks[conn] = lock
        return lock

    def _handle_api(self, conn):
        locks = {}
        try:
            peer = conn.getpeername()
        except Exception:
            peer = None
        if not _same_uid_peer(conn):
            self.log("api reject: peer UID differs")
            try:
                security.audit_log("api_reject", service="broker", target=self.target, peer=str(peer), reason="uid")
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
            return
        try:
            security.audit_log("api_accept", service="broker", target=self.target, peer=str(peer))
        except Exception:
            pass
        try:
            conn.settimeout(None)
            reader = proto.FrameReader(conn)
            while not self.stop_event.is_set():
                try:
                    typ, payload = reader.read()
                except (EOFError, OSError):
                    break
                except Exception:
                    continue
                send_lock = self._api_conn_lock(conn, locks)
                if typ == proto.FRAME_DATA:
                    owned = False
                    try:
                        fid, _data = proto.decode_data_payload(payload)
                        with self.pending_lock:
                            ent = self.pending.get(fid)
                            owned = ent is not None and ent[0] is conn
                        if not owned:
                            with self.tunnel_lock:
                                ent = self.tunnels.get(fid)
                                owned = ent is not None and ent[0] is conn
                    except Exception:
                        owned = False
                    if not owned:
                        continue
                    with self.state_lock:
                        agent_conn = self.agent_conn
                        agent_lock = self.agent_send_lock
                    if agent_conn is not None and agent_lock is not None:
                        try:
                            proto.send_raw(agent_conn, agent_lock, typ, payload)
                        except Exception:
                            pass
                    continue
                if typ != proto.FRAME_JSON:
                    continue
                try:
                    obj = json.loads(payload.decode("utf-8", "replace"))
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                rid = str(obj.get("id") or uuid.uuid4().hex)
                obj["id"] = rid
                rtype = str(obj.get("type") or "exec")
                if rtype == "status":
                    with self.state_lock:
                        connected = self.agent_conn is not None
                        age = time.time() - self.last_agent_frame if connected else None
                    self._send_json(
                        conn,
                        send_lock,
                        {
                            "id": rid,
                            "type": "status",
                            "ok": True,
                            "rc": 0,
                            "out": "",
                            "err": "",
                            "agent_connected": connected,
                            "agent_age": age,
                            "api_port": self.api_port,
                            "agent_port": self.agent_port,
                            "pid": self.pid,
                            "kali_ip": self.kali_ip,
                        },
                    )
                    continue
                if rtype == "tunnel_close":
                    with self.state_lock:
                        agent_conn = self.agent_conn
                        agent_lock = self.agent_send_lock
                    if agent_conn is not None and agent_lock is not None:
                        try:
                            self._send_json(agent_conn, agent_lock, obj)
                        except Exception:
                            pass
                    continue
                tunnel_id = None
                if rtype in ("tcp_open", "fs_open"):
                    tunnel_id = str(obj.get("tunnel_id") or rid)
                    obj["tunnel_id"] = tunnel_id
                with self.pending_lock:
                    if rid in self.pending:
                        duplicate = True
                    else:
                        duplicate = False
                        self.pending[rid] = (conn, send_lock, time.time(), tunnel_id)
                if duplicate:
                    self._send_json(
                        conn,
                        send_lock,
                        {"id": rid, "ok": False, "rc": 1, "out": "", "err": _b64("duplicate request id"), "cwd": "", "streamed": True},
                    )
                    continue
                with self.state_lock:
                    agent_conn = self.agent_conn
                    agent_lock = self.agent_send_lock
                if agent_conn is None or agent_lock is None:
                    with self.pending_lock:
                        self.pending.pop(rid, None)
                    self._send_json(
                        conn,
                        send_lock,
                        {"id": rid, "ok": False, "rc": 1, "out": "", "err": _b64("Windows agent is not connected"), "cwd": "", "streamed": True},
                    )
                    continue
                if tunnel_id:
                    with self.tunnel_lock:
                        self.tunnels[tunnel_id] = (conn, send_lock)
                try:
                    self._send_json(agent_conn, agent_lock, obj)
                except Exception as e:
                    with self.pending_lock:
                        self.pending.pop(rid, None)
                    if tunnel_id:
                        with self.tunnel_lock:
                            self.tunnels.pop(tunnel_id, None)
                    with self.state_lock:
                        if self.agent_conn is agent_conn:
                            self.agent_conn = None
                            self.agent_send_lock = None
                    try:
                        agent_conn.close()
                    except Exception:
                        pass
                    self._send_json(
                        conn,
                        send_lock,
                        {"id": rid, "ok": False, "rc": 1, "out": "", "err": _b64(f"cannot reach Windows agent: {e}"), "cwd": "", "streamed": True},
                    )
        except Exception as e:
            self.log(f"api handler error: {e}")
        finally:
            try:
                conn.close()
            except Exception:
                pass
            with self.pending_lock:
                for rid in [k for k, v in self.pending.items() if v[0] is conn]:
                    self.pending.pop(rid, None)
            with self.tunnel_lock:
                for tid in [k for k, v in self.tunnels.items() if v[0] is conn]:
                    self.tunnels.pop(tid, None)

    def _handle_agent(self, conn, addr):
        if self.ssl_ctx is not None:
            try:
                conn.settimeout(10.0)
                conn = self.ssl_ctx.wrap_socket(conn, server_side=True)
                conn.settimeout(None)
            except Exception as e:
                debug_log("agent TLS handshake failed from %s: %s", addr, e, exc_info=True)
                self.log(f"agent TLS handshake failed from {addr}: {e}")
                try:
                    conn.close()
                except Exception:
                    pass
                return
        reader = proto.FrameReader(conn)
        hello = None
        try:
            conn.settimeout(8.0)
            typ, payload = reader.read()
            conn.settimeout(None)
            if typ == proto.FRAME_JSON:
                hello = json.loads(payload.decode("utf-8", "replace"))
        except Exception:
            hello = None
        if not isinstance(hello, dict) or hello.get("type") != "hello":
            self.log(f"agent reject from {addr}: missing hello")
            try:
                conn.close()
            except Exception:
                pass
            return
        if not hmac.compare_digest(str(hello.get("token") or ""), self.token):
            self.log(f"agent reject from {addr}: bad token")
            try:
                conn.close()
            except Exception:
                pass
            return
        send_lock = threading.Lock()
        with self.state_lock:
            old = self.agent_conn
            self.agent_conn = conn
            self.agent_send_lock = send_lock
            self.last_agent_frame = time.time()
        try:
            metrics.inc("agent.connected")
            if old is not None:
                metrics.inc("agent.reconnect")
        except Exception:
            pass
        if old is not None and old is not conn:
            try:
                old.close()
            except Exception:
                pass
        self.log(f"agent connected from {addr} host={hello.get('host')} pid={hello.get('pid')} version={hello.get('version')}")
        try:
            security.audit_log("agent_connect", service="broker", target=self.target, addr=str(addr))
        except Exception:
            pass
        self._touch_hb()
        try:
            while not self.stop_event.is_set():
                try:
                    typ, payload = reader.read()
                except (EOFError, OSError):
                    break
                except Exception as e:
                    self.log(f"agent frame error: {e}")
                    continue
                with self.state_lock:
                    self.last_agent_frame = time.time()
                if typ == proto.FRAME_DATA:
                    self._route_agent_data(payload)
                    continue
                if typ != proto.FRAME_JSON:
                    continue
                try:
                    obj = json.loads(payload.decode("utf-8", "replace"))
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                rtype = str(obj.get("type") or "")
                if rtype == "heartbeat":
                    self._touch_hb()
                    continue
                if rtype == "hello":
                    continue
                self._route_agent_frame(obj)
        except Exception as e:
            self.log(f"agent connection error: {e}")
        finally:
            was_current = False
            with self.state_lock:
                if self.agent_conn is conn:
                    was_current = True
                    self.agent_conn = None
                    self.agent_send_lock = None
            try:
                conn.close()
            except Exception:
                pass
            if was_current:
                try:
                    metrics.inc("agent.disconnected")
                except Exception:
                    pass
                self._remove_hb()
                self._fail_pending("Windows agent disconnected")
                self._fail_tunnels("Windows agent disconnected")
            self.log(f"agent disconnected from {addr}")

    def _route_agent_data(self, payload):
        try:
            fid, _data = proto.decode_data_payload(payload)
        except Exception:
            return
        with self.pending_lock:
            entry = self.pending.get(fid)
        if entry is None:
            with self.tunnel_lock:
                entry = self.tunnels.get(fid)
        if entry is None:
            return
        conn, lock = entry[0], entry[1]
        try:
            proto.send_raw(conn, lock, proto.FRAME_DATA, payload)
        except Exception:
            with self.pending_lock:
                self.pending.pop(fid, None)

    def _route_agent_frame(self, obj):
        rtype = str(obj.get("type") or "")
        if rtype in ("tunnel_data", "tunnel_close", "tunnel_ack"):
            tid = str(obj.get("tunnel_id") or "")
            with self.tunnel_lock:
                entry = self.tunnels.get(tid)
                if rtype == "tunnel_close":
                    self.tunnels.pop(tid, None)
            if entry is None:
                return
            conn, lock = entry
            try:
                self._send_json(conn, lock, obj)
            except Exception:
                with self.tunnel_lock:
                    self.tunnels.pop(tid, None)
            return
        rid = str(obj.get("id") or "")
        if not rid:
            return
        with self.pending_lock:
            entry = self.pending.get(rid)
            if entry is None:
                return
            self.pending.pop(rid, None)
        if rtype == "tunnel_open" and not bool(obj.get("ok")):
            tid = str(obj.get("tunnel_id") or "")
            with self.tunnel_lock:
                self.tunnels.pop(tid, None)
        conn, lock = entry[0], entry[1]
        try:
            self._send_json(conn, lock, obj)
        except Exception:
            with self.pending_lock:
                self.pending.pop(rid, None)

    def _fail_tunnels(self, message):
        with self.tunnel_lock:
            items = list(self.tunnels.items())
            self.tunnels.clear()
        for tid, (conn, lock) in items:
            try:
                self._send_json(
                    conn,
                    lock,
                    {"type": "tunnel_close", "tunnel_id": tid, "ok": False, "error": message},
                )
            except Exception:
                pass

    def _fail_pending(self, message):
        with self.pending_lock:
            items = list(self.pending.items())
            self.pending.clear()
        err_b64 = _b64(message)
        for rid, (conn, lock, _ts, _tunnel_id) in items:
            try:
                self._send_json(
                    conn,
                    lock,
                    {"id": rid, "ok": False, "rc": 1, "out": "", "err": err_b64, "cwd": "", "streamed": True},
                )
            except Exception:
                pass


def run_broker(target):
    return Broker(target).start()
