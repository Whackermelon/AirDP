import base64
import hmac
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import threading
import time
import uuid

from . import metrics, proto, security
from .rdprelay import RdpTcpRelay
from .util import BASE, _same_uid_peer, debug_log, ensure_dirs, parse_target, read_json, session_dir, write_json_atomic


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


def gateway_file():
    return BASE / "gateway.json"


def gateway_last_file():
    return BASE / "gateway.last.json"


def gateway_tokens_file():
    return BASE / "gateway_tokens.json"


def _load_token_store():
    data = read_json(gateway_tokens_file(), {}) or {}
    return data if isinstance(data, dict) else {}


def _save_token_store(data):
    try:
        write_json_atomic(gateway_tokens_file(), data, mode=0o600)
    except Exception:
        pass


class TargetState:
    def __init__(self, gw, target):
        self.gw = gw
        self.target = target
        self.info = parse_target(target)
        self.dir, self.share = ensure_dirs(target)
        self.ctl = self.share / "ctl"
        self.rt_dir = self.share / "rt_agent"
        self.hb_file = self.ctl / "hb.txt"
        self.broker_json = session_dir(target) / "broker.json"
        self.log_file = self.dir / "logs" / "broker.log"
        self.token = secrets.token_hex(24)
        self.token_history = []
        self.state_lock = threading.Lock()
        self.pending_lock = threading.Lock()
        self.pending = {}
        self.tunnel_lock = threading.Lock()
        self.tunnels = {}
        self.agent_conn = None
        self.agent_send_lock = None
        self.last_agent_frame = 0.0
        self.relay = None
        self.started = time.time()
        self.last_rotate = time.time()
        self.kali_ip = _local_ip_for(self.info["host"], self.info["port"])

    def log(self, msg):
        self.gw.log(f"[{self.target}] {msg}")

    def touch_hb(self):
        try:
            self.ctl.mkdir(parents=True, exist_ok=True)
            self.hb_file.write_text(f"{time.time():.3f} {self.gw.pid}\n", encoding="utf-8")
        except Exception:
            pass

    def remove_hb(self):
        try:
            self.hb_file.unlink()
        except Exception:
            pass

    def prepare_rt(self):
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

    def info_dict(self):
        return {
            "target": self.target,
            "pid": self.gw.pid,
            "api_port": self.gw.api_port,
            "agent_port": self.gw.agent_port,
            "bind_host": self.gw.bind_host,
            "kali_ip": self.kali_ip,
            "token": self.token,
            "valid_tokens": [self.token] + [t for t in self.token_history if t != self.token],
            "tls_pin": self.gw.tls_pin,
            "share": str(self.share),
            "rt_dir": str(self.rt_dir),
            "started": self.started,
            "gateway": True,
        }

    def write_state(self):
        data = self.info_dict()
        write_json_atomic(self.broker_json, data, mode=0o600)
        cfg = {
            "connect": f"{self.kali_ip}:{self.gw.agent_port}",
            "rdp_share": r"\\tsclient\airdp\rt_agent",
            "rdp_listen": "127.0.0.1:0",
            "token": self.token,
            "valid_tokens": [self.token] + [t for t in self.token_history if t != self.token],
            "tls_pin": self.gw.tls_pin,
            "direct_tries": 2,
            "rdp_fallback": True,
            "segment_size": 1048576,
            "max_segments": 16,
            "chunk": 131072,
            "heartbeat_secs": 2,
            "parallel_workers": 3,
            "worker": "",
            "native_worker": "",
            "powershell": "powershell.exe",
        }
        write_json_atomic(self.share / "agent.json", cfg, mode=0o600)
        return data


class Gateway:
    def __init__(self):
        self.log_file = BASE / "gateway.log"
        self.log_lock = threading.Lock()
        self.targets = {}
        self.token_map = {}
        self.targets_lock = threading.RLock()
        self.stop_event = threading.Event()
        self.api_sock = None
        self.agent_sock = None
        self.api_port = 0
        self.agent_port = 0
        self.bind_host = os.environ.get("AIRDP_BROKER_BIND", "0.0.0.0")
        self.pid = os.getpid()
        self.ssl_ctx = None
        self.tls_pin = ""
        try:
            self.rotate_secs = float(os.environ.get("AIRDP_TOKEN_ROTATE_SECS", "300"))
        except Exception:
            self.rotate_secs = 300.0
        self.stopping = threading.Event()

    def log(self, msg):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [gateway {self.pid}] {msg}"
        with self.log_lock:
            try:
                self.log_file.parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass

    def _setup_tls(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime
        import hashlib

        BASE.mkdir(parents=True, exist_ok=True)
        cert_path = BASE / "gateway_cert.pem"
        key_path = BASE / "gateway_key.pem"
        if cert_path.exists() and key_path.exists():
            try:
                cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
                der = cert.public_bytes(serialization.Encoding.DER)
                self.tls_pin = hashlib.sha256(der).hexdigest()
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
                self.ssl_ctx = ctx
                return
            except Exception:
                pass
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "airdp-gateway")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("airdp-gateway")]), critical=False)
            .sign(key, hashes.SHA256())
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        self.tls_pin = hashlib.sha256(der).hexdigest()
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
        prev = read_json(gateway_file(), {}) or read_json(gateway_last_file(), {}) or {}
        prev_agent = int(prev.get("agent_port") or 0)
        prev_api = int(prev.get("api_port") or 0)
        self.agent_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.agent_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if not (prev_agent and self._try_bind(self.agent_sock, (self.bind_host, prev_agent))):
            self.agent_sock.bind((self.bind_host, 0))
        self.agent_sock.listen(64)
        self.agent_port = self.agent_sock.getsockname()[1]
        self.api_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.api_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if not (prev_api and self._try_bind(self.api_sock, ("127.0.0.1", prev_api))):
            self.api_sock.bind(("127.0.0.1", 0))
        self.api_sock.listen(128)
        self.api_port = self.api_sock.getsockname()[1]

    @staticmethod
    def _try_bind(sock, addr):
        try:
            sock.bind(addr)
            return True
        except Exception:
            return False

    def _write_gateway_state(self):
        data = {
            "pid": self.pid,
            "api_port": self.api_port,
            "agent_port": self.agent_port,
            "bind_host": self.bind_host,
            "tls_pin": self.tls_pin,
            "started": time.time(),
            "version": 1,
        }
        write_json_atomic(gateway_file(), data)
        write_json_atomic(gateway_last_file(), data)

    def start(self):
        BASE.mkdir(parents=True, exist_ok=True)
        self._setup_tls()
        self._bind()
        self._write_gateway_state()
        self.log(f"started pid={self.pid} api=127.0.0.1:{self.api_port} agent={self.bind_host}:{self.agent_port}")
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
                time.sleep(0.1)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
        return 0

    def _request_stop(self):
        self.stop_event.set()

    def stop(self):
        if self.stopping.is_set():
            return
        self.stopping.set()
        self.log("stopping")
        with self.targets_lock:
            states = list(self.targets.values())
            self.targets.clear()
            self.token_map.clear()
        for st in states:
            try:
                if st.relay:
                    st.relay.stop()
            except Exception:
                pass
            with st.state_lock:
                conn = st.agent_conn
                st.agent_conn = None
                st.agent_send_lock = None
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            st.remove_hb()
            try:
                st.broker_json.unlink()
            except Exception:
                pass
        for s in (self.api_sock, self.agent_sock):
            try:
                if s:
                    s.close()
            except Exception:
                pass
        try:
            cur = read_json(gateway_file(), {}) or {}
            if cur.get("pid") == self.pid:
                gateway_file().unlink()
        except Exception:
            pass

    def register_target(self, target):
        parse_target(target)
        with self.targets_lock:
            existing = self.targets.get(target)
            if existing is not None:
                return existing.write_state()
            st = TargetState(self, target)
            try:
                old_cfg = read_json(st.share / "agent.json", {}) or {}
                old_broker = read_json(st.broker_json, {}) or {}
                store = _load_token_store()
                persisted = store.get(target) or {}
                cands = []
                for src in (persisted, old_cfg, old_broker):
                    if not isinstance(src, dict):
                        continue
                    tok = src.get("token") or src.get("current")
                    if tok and str(tok) not in cands:
                        cands.append(str(tok))
                    for t in src.get("valid_tokens") or []:
                        if t and str(t) not in cands:
                            cands.append(str(t))
                if cands:
                    st.token = cands[0]
                    st.token_history = [t for t in cands[1:] if t != st.token]
            except Exception:
                debug_log("register_target: failed to load existing tokens for %s", target, exc_info=True)
            st.prepare_rt()
            try:
                st.relay = RdpTcpRelay(st.rt_dir, "127.0.0.1", self.agent_port, log=lambda m, st=st: st.log(m))
                st.relay.start()
            except Exception as e:
                st.log(f"relay start failed: {e}")
                st.relay = None
            self.targets[target] = st
            for tok in [st.token] + st.token_history:
                self.token_map[tok] = st
            try:
                store = _load_token_store()
                store[target] = {
                    "current": st.token,
                    "valid_tokens": [st.token] + [t for t in st.token_history if t != st.token],
                    "updated": time.time(),
                }
                _save_token_store(store)
            except Exception:
                pass
            data = st.write_state()
            st.log(f"registered api=127.0.0.1:{self.api_port} agent={self.bind_host}:{self.agent_port} kali_ip={st.kali_ip}")
            return data

    def unregister_target(self, target):
        with self.targets_lock:
            st = self.targets.pop(target, None)
            if st is not None:
                for tok in list(self.token_map.keys()):
                    if self.token_map.get(tok) is st:
                        self.token_map.pop(tok, None)
            remaining = len(self.targets)
        if st is None:
            return False, remaining == 0
        st.log("unregistering")
        try:
            if st.relay:
                st.relay.stop()
        except Exception:
            pass
        with st.state_lock:
            conn = st.agent_conn
            st.agent_conn = None
            st.agent_send_lock = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        self._fail_pending(st, "target unregistered")
        self._fail_tunnels(st, "target unregistered")
        st.remove_hb()
        try:
            st.broker_json.unlink()
        except Exception:
            pass
        return True, remaining == 0

    def _rotate_token(self, st):
        with self.targets_lock:
            old = st.token
            st.token = secrets.token_hex(24)
            hist = [old] + [t for t in st.token_history if t != old]
            st.token_history = hist[:3]
            valid = [st.token] + st.token_history
            st.last_rotate = time.time()
            try:
                store = _load_token_store()
                store[st.target] = {
                    "current": st.token,
                    "valid_tokens": valid,
                    "updated": time.time(),
                }
                _save_token_store(store)
            except Exception:
                pass
            for tok in list(self.token_map.keys()):
                if self.token_map.get(tok) is st and tok not in valid:
                    self.token_map.pop(tok, None)
            for tok in valid:
                self.token_map[tok] = st
        try:
            st.write_state()
            st.log("token rotated")
        except Exception as e:
            st.log(f"token rotation write failed: {e}")

    def _hb_loop(self):
        while not self.stop_event.is_set():
            with self.targets_lock:
                states = list(self.targets.values())
            now = time.time()
            for st in states:
                with st.state_lock:
                    conn = st.agent_conn
                    age = now - st.last_agent_frame if conn is not None else 0
                if conn is not None:
                    if age <= 15.0:
                        st.touch_hb()
                    elif age > 18.0:
                        st.log(f"agent heartbeat stale ({age:.1f}s), closing")
                        try:
                            conn.close()
                        except Exception:
                            pass
                expired = []
                with st.pending_lock:
                    for rid, val in list(st.pending.items()):
                        if now - val[2] > 120.0:
                            expired.append((rid, val[0], val[1], val[3]))
                            st.pending.pop(rid, None)
                for rid, c, lock, tunnel_id in expired:
                    if tunnel_id:
                        with st.tunnel_lock:
                            st.tunnels.pop(tunnel_id, None)
                    try:
                        self._send_json(
                            c,
                            lock,
                            {"id": rid, "ok": False, "rc": 1, "out": "", "err": _b64("request timed out"), "cwd": "", "streamed": True},
                        )
                    except Exception:
                        pass
                if self.rotate_secs > 0 and now - st.last_rotate >= self.rotate_secs:
                    self._rotate_token(st)
            time.sleep(0.5)

    def _accept_api(self):
        while not self.stop_event.is_set():
            try:
                conn, _addr = self.api_sock.accept()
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

    @staticmethod
    def _send_raw(conn, lock, typ, payload):
        proto.send_raw(conn, lock, typ, payload)

    def _handle_api(self, conn):
        send_lock = threading.Lock()
        reader = proto.FrameReader(conn)
        conn_state = None
        conn_tunnels = {}
        if not _same_uid_peer(conn):
            self.log("api reject: peer UID differs")
            try:
                peer = conn.getpeername()
            except Exception:
                peer = None
            try:
                security.audit_log("api_reject", service="gateway", peer=str(peer), reason="uid")
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
            return
        try:
            security.audit_log("api_accept", service="gateway", peer=str(conn.getpeername()))
        except Exception:
            pass
        try:
            conn.settimeout(None)
            while not self.stop_event.is_set():
                try:
                    typ, payload = reader.read()
                except (EOFError, OSError):
                    break
                except Exception:
                    debug_log("api frame read error", exc_info=True)
                    continue
                if typ == proto.FRAME_DATA:
                    st_data = None
                    fid = None
                    try:
                        fid, _data = proto.decode_data_payload(payload)
                        st_data = conn_tunnels.get(fid)
                    except Exception:
                        st_data = None
                    if st_data is None:
                        st_data = conn_state
                    if st_data is None:
                        continue
                    owned = False
                    try:
                        with st_data.pending_lock:
                            ent = st_data.pending.get(fid)
                            owned = ent is not None and ent[0] is conn
                        if not owned:
                            with st_data.tunnel_lock:
                                ent = st_data.tunnels.get(fid)
                                owned = ent is not None and ent[0] is conn
                    except Exception:
                        owned = False
                    if not owned:
                        continue
                    with st_data.state_lock:
                        agent_conn = st_data.agent_conn
                        agent_lock = st_data.agent_send_lock
                    if agent_conn is not None and agent_lock is not None:
                        try:
                            self._send_raw(agent_conn, agent_lock, typ, payload)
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
                    req_target = str(obj.get("target") or "")
                    if req_target:
                        with self.targets_lock:
                            st = self.targets.get(req_target)
                            count = len(self.targets)
                        connected = False
                        age = None
                        tls_ok = st is not None
                        if st is not None:
                            with st.state_lock:
                                connected = st.agent_conn is not None
                                age = time.time() - st.last_agent_frame if connected else None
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
                                "gateway": True,
                                "target": req_target,
                                "registered": tls_ok,
                                "agent_connected": connected,
                                "agent_age": age,
                                "targets": count,
                                "api_port": self.api_port,
                                "agent_port": self.agent_port,
                                "pid": self.pid,
                                "tls_pin": self.tls_pin,
                            },
                        )
                        continue
                    with self.targets_lock:
                        count = len(self.targets)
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
                            "gateway": True,
                            "targets": count,
                            "api_port": self.api_port,
                            "agent_port": self.agent_port,
                            "pid": self.pid,
                            "tls_pin": self.tls_pin,
                        },
                    )
                    continue
                if rtype == "register_target":
                    target = str(obj.get("target") or "")
                    try:
                        data = self.register_target(target)
                        resp = {"id": rid, "type": "gateway", "ok": True, "rc": 0, "out": "", "err": ""}
                        resp.update(data)
                        self._send_json(conn, send_lock, resp)
                    except Exception as e:
                        self._send_json(
                            conn,
                            send_lock,
                            {"id": rid, "type": "gateway", "ok": False, "rc": 1, "out": "", "err": _b64(str(e)), "cwd": ""},
                        )
                    continue
                if rtype == "unregister_target":
                    target = str(obj.get("target") or "")
                    try:
                        existed, will_exit = self.unregister_target(target)
                        resp = {
                            "id": rid,
                            "type": "gateway",
                            "ok": True,
                            "rc": 0,
                            "out": "",
                            "err": "",
                            "existed": existed,
                            "gateway_will_exit": bool(will_exit),
                        }
                        self._send_json(conn, send_lock, resp)
                        if will_exit:
                            threading.Timer(0.15, self._request_stop).start()
                    except Exception as e:
                        self._send_json(
                            conn,
                            send_lock,
                            {"id": rid, "type": "gateway", "ok": False, "rc": 1, "out": "", "err": _b64(str(e)), "cwd": ""},
                        )
                    continue
                target = str(obj.get("target") or "")
                if not target:
                    with self.targets_lock:
                        if len(self.targets) == 1:
                            target = next(iter(self.targets.keys()))
                with self.targets_lock:
                    st = self.targets.get(target)
                if st is None:
                    self._send_json(
                        conn,
                        send_lock,
                        {
                            "id": rid,
                            "ok": False,
                            "rc": 1,
                            "out": "",
                            "err": _b64(f"unknown target: {target or '<missing>'}"),
                            "cwd": "",
                            "streamed": True,
                        },
                    )
                    continue
                if rtype == "tunnel_close":
                    tid = str(obj.get("tunnel_id") or "")
                    if tid:
                        conn_tunnels.pop(tid, None)
                    with st.state_lock:
                        agent_conn = st.agent_conn
                        agent_lock = st.agent_send_lock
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
                with st.pending_lock:
                    if rid in st.pending:
                        duplicate = True
                    else:
                        duplicate = False
                        st.pending[rid] = (conn, send_lock, time.time(), tunnel_id)
                if duplicate:
                    self._send_json(
                        conn,
                        send_lock,
                        {"id": rid, "ok": False, "rc": 1, "out": "", "err": _b64("duplicate request id"), "cwd": "", "streamed": True},
                    )
                    continue
                with st.state_lock:
                    agent_conn = st.agent_conn
                    agent_lock = st.agent_send_lock
                if agent_conn is None or agent_lock is None:
                    with st.pending_lock:
                        st.pending.pop(rid, None)
                    self._send_json(
                        conn,
                        send_lock,
                        {"id": rid, "ok": False, "rc": 1, "out": "", "err": _b64("Windows agent is not connected"), "cwd": "", "streamed": True},
                    )
                    continue
                if tunnel_id:
                    conn_state = st
                    conn_tunnels[tunnel_id] = st
                    with st.tunnel_lock:
                        st.tunnels[tunnel_id] = (conn, send_lock)
                try:
                    self._send_json(agent_conn, agent_lock, obj)
                except Exception as e:
                    with st.pending_lock:
                        st.pending.pop(rid, None)
                    if tunnel_id:
                        with st.tunnel_lock:
                            st.tunnels.pop(tunnel_id, None)
                    with st.state_lock:
                        if st.agent_conn is agent_conn:
                            st.agent_conn = None
                            st.agent_send_lock = None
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
            with self.targets_lock:
                states = list(self.targets.values())
            for st in states:
                with st.pending_lock:
                    for rid in [k for k, v in st.pending.items() if v[0] is conn]:
                        st.pending.pop(rid, None)
                with st.tunnel_lock:
                    for tid in [k for k, v in st.tunnels.items() if v[0] is conn]:
                        st.tunnels.pop(tid, None)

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
        token = str(hello.get("token") or "")
        st = None
        with self.targets_lock:
            for tok, cand in self.token_map.items():
                if hmac.compare_digest(token, tok):
                    st = cand
                    break
        if st is None:
            self.log(f"agent reject from {addr}: bad token")
            try:
                conn.close()
            except Exception:
                pass
            return
        send_lock = threading.Lock()
        with st.state_lock:
            old = st.agent_conn
            st.agent_conn = conn
            st.agent_send_lock = send_lock
            st.last_agent_frame = time.time()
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
        st.log(f"agent connected from {addr} host={hello.get('host')} pid={hello.get('pid')} version={hello.get('version')}")
        try:
            security.audit_log("agent_connect", service="gateway", target=st.target, addr=str(addr))
        except Exception:
            pass
        st.touch_hb()
        try:
            while not self.stop_event.is_set():
                try:
                    typ, payload = reader.read()
                except (EOFError, OSError):
                    break
                except Exception as e:
                    st.log(f"agent frame error: {e}")
                    continue
                with st.state_lock:
                    st.last_agent_frame = time.time()
                if typ == proto.FRAME_DATA:
                    self._route_agent_data(st, payload)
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
                    st.touch_hb()
                    continue
                if rtype == "hello":
                    continue
                self._route_agent_frame(st, obj)
        except Exception as e:
            st.log(f"agent connection error: {e}")
        finally:
            was_current = False
            with st.state_lock:
                if st.agent_conn is conn:
                    was_current = True
                    st.agent_conn = None
                    st.agent_send_lock = None
            try:
                conn.close()
            except Exception:
                pass
            if was_current:
                try:
                    metrics.inc("agent.disconnected")
                except Exception:
                    pass
                st.remove_hb()
                self._fail_pending(st, "Windows agent disconnected")
                self._fail_tunnels(st, "Windows agent disconnected")
            st.log(f"agent disconnected from {addr}")

    def _route_agent_data(self, st, payload):
        try:
            fid, _data = proto.decode_data_payload(payload)
        except Exception:
            return
        with st.pending_lock:
            entry = st.pending.get(fid)
        if entry is None:
            with st.tunnel_lock:
                entry = st.tunnels.get(fid)
        if entry is None:
            return
        conn, lock = entry[0], entry[1]
        try:
            self._send_raw(conn, lock, proto.FRAME_DATA, payload)
        except Exception:
            with st.pending_lock:
                st.pending.pop(fid, None)

    def _route_agent_frame(self, st, obj):
        rtype = str(obj.get("type") or "")
        if rtype in ("tunnel_data", "tunnel_close", "tunnel_ack"):
            tid = str(obj.get("tunnel_id") or "")
            with st.tunnel_lock:
                entry = st.tunnels.get(tid)
                if rtype == "tunnel_close":
                    st.tunnels.pop(tid, None)
            if entry is None:
                return
            conn, lock = entry
            try:
                self._send_json(conn, lock, obj)
            except Exception:
                with st.tunnel_lock:
                    st.tunnels.pop(tid, None)
            return
        rid = str(obj.get("id") or "")
        if not rid:
            return
        with st.pending_lock:
            entry = st.pending.get(rid)
            if entry is None:
                return
            st.pending.pop(rid, None)
        if rtype == "tunnel_open" and not bool(obj.get("ok")):
            tid = str(obj.get("tunnel_id") or "")
            with st.tunnel_lock:
                st.tunnels.pop(tid, None)
        conn, lock = entry[0], entry[1]
        try:
            self._send_json(conn, lock, obj)
        except Exception:
            with st.pending_lock:
                st.pending.pop(rid, None)

    def _fail_tunnels(self, st, message):
        with st.tunnel_lock:
            items = list(st.tunnels.items())
            st.tunnels.clear()
        for tid, (conn, lock) in items:
            try:
                self._send_json(conn, lock, {"type": "tunnel_close", "tunnel_id": tid, "ok": False, "error": message})
            except Exception:
                pass

    def _fail_pending(self, st, message):
        with st.pending_lock:
            items = list(st.pending.items())
            st.pending.clear()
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


def run_gateway():
    return Gateway().start()
