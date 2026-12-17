import hashlib
import http.server
import os
import random
import shutil
import socket
import sys
import threading
import time
import urllib.parse
import uuid
import zlib
from pathlib import Path

from .agent import AgentClient
from .rdprelay import RdpTcpRelay
from .util import PROJECT_DIR, ensure_dirs, parse_target, ps_quote as _ps_quote


def detect_kali_ip(target):
    env = os.environ.get("AIRDP_KALI_IP")
    if env:
        return env
    info = parse_target(target)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((info["host"], info["port"]))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        srv = self.server.owner
        path = urllib.parse.urlparse(self.path).path
        if path == "/ping":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return
        parts = path.strip("/").split("/")
        if len(parts) >= 3 and parts[0] == "f":
            token = parts[1]
            entry = srv.get_map.get(token)
            if not entry:
                self.send_response(404)
                self.end_headers()
                return
            fpath = Path(entry)
            try:
                size = fpath.stat().st_size
                start = 0
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    try:
                        start = int(rng.split("=", 1)[1].split("-", 1)[0])
                    except Exception:
                        start = 0
                if start > size:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.end_headers()
                    return
                if start == size:
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                length = size - start
                self.send_response(206 if start > 0 else 200)
                if start > 0:
                    self.send_header("Content-Range", f"bytes {start}-{size - 1}/{size}")
                self.send_header("Content-Length", str(length))
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                with open(fpath, "rb") as f:
                    f.seek(start)
                    remaining = length
                    while remaining > 0:
                        chunk = f.read(min(131072, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                        with srv.lock:
                            srv.sent_bytes += len(chunk)
            except Exception:
                try:
                    self.send_response(500)
                    self.end_headers()
                except Exception:
                    pass
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        srv = self.server.owner
        path = urllib.parse.urlparse(self.path).path
        parts = path.strip("/").split("/")
        if len(parts) < 2 or parts[0] != "u":
            self.send_response(404)
            self.end_headers()
            return
        token = parts[1]
        entry = srv.put_map.get(token)
        if not entry:
            self.send_response(404)
            self.end_headers()
            return
        dest, event, result, offset = entry
        part = Path(str(dest) + ".airdp.part")
        try:
            length = int(self.headers.get("Content-Length") or "0")
            total_hdr = self.headers.get("X-Total-Size")
            total = int(total_hdr) if total_hdr else (offset + length)
            part.parent.mkdir(parents=True, exist_ok=True)
            with srv.lock:
                srv.total_bytes = total
                srv.recv_bytes = offset
            if offset == 0:
                f = open(part, "wb")
            else:
                if not part.exists():
                    raise RuntimeError("missing partial file")
                f = open(part, "r+b")
                f.seek(offset)
            try:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(131072, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
                    with srv.lock:
                        srv.recv_bytes += len(chunk)
                f.flush()
            finally:
                f.close()
            if remaining != 0:
                raise RuntimeError("incomplete upload")
            if part.stat().st_size == total:
                os.replace(part, dest)
                result["ok"] = True
            else:
                result["ok"] = False
                result["error"] = "partial upload kept for resume"
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
        except Exception as e:
            result["ok"] = False
            result["error"] = str(e)
            try:
                self.send_response(500)
                self.end_headers()
            except Exception:
                pass
        finally:
            event.set()


class HttpTransferServer:
    def __init__(self):
        self.get_map = {}
        self.put_map = {}
        self.sent_bytes = 0
        self.recv_bytes = 0
        self.total_bytes = None
        self.lock = threading.Lock()
        self.httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 0), _Handler)
        self.httpd.owner = self
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.started = False

    def start(self):
        if not self.started:
            self.thread.start()
            self.started = True

    def stop(self):
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass

    def add_get(self, local_file):
        token = uuid.uuid4().hex
        self.get_map[token] = str(Path(local_file))
        with self.lock:
            self.sent_bytes = 0
            self.total_bytes = Path(local_file).stat().st_size
        return f"/f/{token}/{urllib.parse.quote(Path(local_file).name)}"

    def add_post(self, dest_path, offset=0):
        token = uuid.uuid4().hex
        event = threading.Event()
        result = {"ok": False, "error": ""}
        self.put_map[token] = (Path(dest_path), event, result, int(offset))
        with self.lock:
            self.recv_bytes = int(offset)
            self.total_bytes = None
        return f"/u/{token}", event, result


def _run_ps(client, ps, timeout):
    try:
        resp = client.exec(ps, timeout=timeout)
    except Exception as e:
        return False, str(e)
    if not resp.get("ok") or resp.get("rc", 0) != 0:
        return False, (resp.get("err") or resp.get("out") or "ps error")
    return True, resp.get("out", "")


def _start_progress(srv, label):
    stop = threading.Event()
    if not sys.stderr.isatty():
        return stop, None

    def loop():
        while not stop.wait(0.2):
            with srv.lock:
                total = srv.total_bytes
                cur = srv.recv_bytes if label == "pull" else srv.sent_bytes
            if total:
                pct = min(100.0, 100.0 * cur / total)
                sys.stderr.write(f"\r[*] transfert {label} {cur/1048576:.2f}/{total/1048576:.2f} MB ({pct:.0f}%)")
                sys.stderr.flush()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return stop, t


def _stop_progress(stop, t):
    stop.set()
    if t is not None:
        t.join(timeout=1.0)
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()


def _ps_download_resume(url, remote_path, src_hash):
    u = _ps_quote(url)
    dest = _ps_quote(remote_path)
    h = _ps_quote(str(src_hash))
    return (
        "try { "
        "$dest = " + dest + "; "
        "if (-not [System.IO.Path]::IsPathRooted($dest)) { $dest = Join-Path (Get-Location).Path $dest }; "
        "$dir = Split-Path -Parent $dest; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; "
        "$part = $dest + '.airdp.' + " + h + " + '.part'; "
        "$offset = 0L; if (Test-Path -LiteralPath $part) { try { $offset = (Get-Item -LiteralPath $part).Length } catch { $offset = 0L } }; "
        "$req = [System.Net.HttpWebRequest]::Create(" + u + "); $req.Timeout = 8000; $req.ReadWriteTimeout = 600000; "
        "if ($offset -gt 0) { [void]$req.AddRange([long]$offset) }; "
        "$resp = $req.GetResponse(); "
        "$status = [int]$resp.StatusCode; $cr = $resp.Headers['Content-Range']; $clen = $resp.ContentLength; "
        "$in = $resp.GetResponseStream(); "
        "$mode = [System.IO.FileMode]::Create; if ($status -eq 206) { $mode = [System.IO.FileMode]::Append }; "
        "$out = New-Object System.IO.FileStream($part, $mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite); "
        "try { $in.CopyTo($out); $written = $out.Length } finally { $out.Close(); $in.Close(); $resp.Close() }; "
        "$total = 0L; if ($cr -and $cr -match '/(\\d+)$') { $total = [int64]$Matches[1] } elseif ($status -eq 206 -and $clen -ge 0) { $total = $offset + [int64]$clen } else { $total = [int64]$written }; "
        "if ($written -ne $total) { throw ('incomplete ' + $written + '/' + $total) }; "
        "Move-Item -LiteralPath $part -Destination $dest -Force; Write-Output $dest "
        "} catch { throw ('AIRDP_HTTP_FAIL: ' + $_.Exception.Message) }"
    )


def _ps_upload_resume(url, remote_path, offset):
    u = _ps_quote(url)
    src = _ps_quote(remote_path)
    return (
        "try { "
        "$src = " + src + "; if (-not [System.IO.Path]::IsPathRooted($src)) { $src = Join-Path (Get-Location).Path $src }; "
        "$fi = Get-Item -LiteralPath $src; $total = [int64]$fi.Length; $start = " + str(int(offset)) + "L; "
        "if ($start -gt $total) { throw 'partial file larger than source' }; "
        "$remaining = $total - $start; "
        "$req = [System.Net.HttpWebRequest]::Create(" + u + "); $req.Method = 'POST'; $req.ContentLength = $remaining; $req.Timeout = 8000; $req.ReadWriteTimeout = 600000; "
        "$req.Headers.Add('X-Total-Size', [string]$total); "
        "$rs = $req.GetRequestStream(); "
        "if ($remaining -gt 0) { $fs = [System.IO.File]::OpenRead($fi.FullName); [void]$fs.Seek($start, [System.IO.SeekOrigin]::Begin); $buf = New-Object byte[] 131072; while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) { $rs.Write($buf, 0, $n) }; $fs.Close() }; "
        "$rs.Close(); $resp = $req.GetResponse(); $resp.Close(); Write-Output $fi.FullName "
        "} catch { throw ('AIRDP_HTTP_FAIL: ' + $_.Exception.Message) }"
    )


def _file_hash16(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


_COMPRESSED_EXT = {
    ".zip", ".7z", ".rar", ".gz", ".xz", ".bz2", ".png", ".jpg", ".jpeg",
    ".gif", ".mp4", ".mkv", ".mp3", ".pdf", ".docx", ".xlsx", ".pptx",
}


def _should_compress(path, size):
    if int(size or 0) < 4096:
        return False
    return Path(str(path)).suffix.lower() not in _COMPRESSED_EXT


class _AgentProgress:
    def __init__(self, label, total, enabled=True):
        self.label = label
        self.total = int(total or 0)
        self.cur = 0
        self.enabled = bool(enabled and self.total > 0 and sys.stderr.isatty())
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.thread = None

    def start(self):
        if not self.enabled:
            return
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def set(self, value):
        with self.lock:
            self.cur = int(value or 0)

    def add(self, value):
        with self.lock:
            self.cur += int(value or 0)

    def _loop(self):
        while not self.stop.wait(0.15):
            with self.lock:
                cur = self.cur
            pct = min(100.0, 100.0 * cur / self.total) if self.total else 0.0
            sys.stderr.write(
                f"\r[*] transfert {self.label} {cur/1048576:.2f}/{self.total/1048576:.2f} MB ({pct:.0f}%)"
            )
            sys.stderr.flush()

    def finish(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=1.0)
        if self.enabled:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()


def _hash_file_prefix(f, length, hasher, chunk_size=1024 * 1024):
    remaining = int(length or 0)
    f.seek(0)
    buf = bytearray(chunk_size)
    while remaining > 0:
        data = f.read(min(len(buf), remaining))
        if not data:
            break
        hasher.update(data)
        remaining -= len(data)
    return int(length or 0) - remaining


def _agent_push_once(client, target, local_file, remote_path, timeout=600.0, progress=True):
    from . import tunnel

    local_file = Path(local_file).expanduser()
    if not local_file.is_file():
        raise RuntimeError(f"local file not found: {local_file}")
    size = local_file.stat().st_size
    compress = _should_compress(local_file, size)
    if compress:
        try:
            with open(local_file, "rb") as sf:
                sample = sf.read(65536)
            if len(sample) >= 4096 and len(zlib.compress(sample, 1)) >= len(sample) * 0.98:
                compress = False
        except Exception:
            pass
    st0 = tunnel.fs_stat(client, remote_path)
    if not st0.get("ok"):
        raise RuntimeError("cannot resolve remote path: " + (st0.get("err") or ""))
    remote_abs = st0.get("path") or str(remote_path)
    part = remote_abs + ".airdp.part"
    pst = tunnel.fs_stat(client, part)
    offset = int(pst.get("size") or 0) if pst.get("exists") else 0
    if offset > size:
        offset = 0
    tun = tunnel.open_fs_write(client, part, offset=offset, compress=compress)
    part_abs = tun.meta.get("path") or part
    comp = str(tun.meta.get("comp") or "") == "zlib"
    hasher = hashlib.sha256()
    prog = _AgentProgress("push", size, progress)
    prog.set(offset)
    prog.start()
    try:
        with open(local_file, "rb") as f:
            if offset > 0:
                _hash_file_prefix(f, offset, hasher)
                f.seek(offset)
            else:
                hasher.update(f.read(0))
            co = zlib.compressobj(level=4) if comp else None
            while True:
                chunk = f.read(131072)
                if not chunk:
                    break
                hasher.update(chunk)
                if co is not None:
                    out = co.compress(chunk)
                    if out:
                        tun.sendall(out)
                else:
                    tun.sendall(chunk)
                prog.add(len(chunk))
            if co is not None:
                taily = co.flush()
                if taily:
                    tun.sendall(taily)
        info = tun.close(wait=True, timeout=min(timeout, 120.0))
        if isinstance(info, dict):
            if info.get("bytes") is not None and int(info.get("bytes")) != size:
                raise RuntimeError(f"agent upload size mismatch: {info.get('bytes')} != {size}")
            remote_sha = str(info.get("sha256") or "").lower()
            local_sha = hasher.hexdigest()
            if remote_sha and remote_sha != local_sha:
                raise RuntimeError(f"agent upload sha256 mismatch: {remote_sha} != {local_sha}")
    except Exception:
        try:
            tun.close(wait=False)
        except Exception:
            pass
        raise
    finally:
        prog.finish()
    ps = (
        "$src = " + _ps_quote(part_abs) + "; "
        "$dst = " + _ps_quote(remote_abs) + "; "
        "try { Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop; Write-Output $dst } "
        "catch { throw ('AIRDP_MOVE_FAIL: ' + $_.Exception.Message) }"
    )
    ok, out = _run_ps(client, ps, 60.0)
    if not ok:
        raise RuntimeError("agent upload finalize failed: " + out.strip())
    return remote_abs


def _agent_pull_once(client, target, remote_path, local_path, timeout=600.0, progress=True):
    from . import tunnel

    local_path = Path(local_path).expanduser()
    local_path.parent.mkdir(parents=True, exist_ok=True)
    st = tunnel.fs_stat(client, remote_path)
    if not st.get("ok") or not st.get("exists"):
        raise RuntimeError("remote file not found: " + str(remote_path))
    if st.get("is_dir"):
        raise RuntimeError("remote path is a directory")
    remote_abs = st.get("path") or str(remote_path)
    size = int(st.get("size") or 0)
    compress = _should_compress(remote_abs, size)
    part = Path(str(local_path) + ".airdp.part")
    offset = part.stat().st_size if part.exists() else 0
    if offset > size:
        try:
            part.unlink()
        except Exception:
            pass
        offset = 0
    tun = tunnel.open_fs_read(client, remote_abs, offset=offset, compress=compress)
    actual_size = int(tun.meta.get("size") if tun.meta.get("size") is not None else size)
    start_offset = int(tun.meta.get("offset") if tun.meta.get("offset") is not None else offset)
    comp = str(tun.meta.get("comp") or "") == "zlib"
    mode = "ab" if (start_offset > 0 and part.exists()) else "wb"
    hasher = hashlib.sha256()
    prog = _AgentProgress("pull", actual_size, progress)
    prog.start()
    try:
        if start_offset > 0 and part.exists():
            with open(part, "rb") as pf:
                _hash_file_prefix(pf, start_offset, hasher)
            prog.set(start_offset)
        decomp = zlib.decompressobj() if comp else None
        with open(part, mode) as f:
            while True:
                data = tun.recv()
                if not data:
                    break
                raw = decomp.decompress(data) if decomp is not None else data
                if raw:
                    f.write(raw)
                    hasher.update(raw)
                    prog.add(len(raw))
            if decomp is not None:
                tail = decomp.flush()
                if tail:
                    f.write(tail)
                    hasher.update(tail)
                    prog.add(len(tail))
            f.flush()
        info = tun.close_info or {}
        if info.get("bytes") is not None and int(info.get("bytes")) != actual_size:
            raise RuntimeError(f"agent download size mismatch: {info.get('bytes')} != {actual_size}")
        remote_sha = str(info.get("sha256") or "").lower()
        local_sha = hasher.hexdigest()
        if remote_sha and remote_sha != local_sha:
            raise RuntimeError(f"agent download sha256 mismatch: {remote_sha} != {local_sha}")
        got = part.stat().st_size
        if got != actual_size:
            raise RuntimeError(f"agent download incomplete: {got}/{actual_size}")
        os.replace(part, local_path)
    except Exception:
        try:
            tun.close(wait=False)
        except Exception:
            pass
        raise
    finally:
        prog.finish()
        try:
            tun.close(wait=False)
        except Exception:
            pass
    return local_path


def agent_push_file(client, target, local_file, remote_path, timeout=600.0, progress=True):
    last_err = None
    for attempt in range(3):
        try:
            return _agent_push_once(client, target, local_file, remote_path, timeout=timeout, progress=progress)
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(0.5)
    raise last_err


def agent_pull_file(client, target, remote_path, local_path, timeout=600.0, progress=True):
    last_err = None
    for attempt in range(3):
        try:
            return _agent_pull_once(client, target, remote_path, local_path, timeout=timeout, progress=progress)
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(0.5)
    raise last_err


def http_push_file(client, target, local_file, remote_path, kali_ip=None, timeout=300.0, progress=True):
    local_file = Path(local_file).expanduser()
    if not local_file.is_file():
        raise RuntimeError(f"local file not found: {local_file}")
    kali_ip = kali_ip or detect_kali_ip(target)
    srv = HttpTransferServer()
    srv.start()
    st, pt = (_start_progress(srv, "push") if progress else (None, None))
    try:
        url = f"http://{kali_ip}:{srv.port}" + srv.add_get(local_file)
        ps = _ps_download_resume(url, remote_path, _file_hash16(local_file))
        ok, out = _run_ps(client, ps, timeout)
        if not ok:
            raise RuntimeError(out.strip())
        return out.strip()
    finally:
        if st is not None:
            _stop_progress(st, pt)
        srv.stop()


def http_pull_file(client, target, remote_path, local_path, kali_ip=None, timeout=300.0, server=None, progress=True):
    kali_ip = kali_ip or detect_kali_ip(target)
    local_path = Path(local_path).expanduser()
    part = Path(str(local_path) + ".airdp.part")
    offset = part.stat().st_size if part.exists() else 0
    own = server is None
    srv = server or HttpTransferServer()
    if own:
        srv.start()
    st, pt = (_start_progress(srv, "pull") if (progress and own) else (None, None))
    try:
        path_part, event, result = srv.add_post(local_path, offset)
        url = f"http://{kali_ip}:{srv.port}{path_part}"
        ps = _ps_upload_resume(url, remote_path, offset)
        ok, out = _run_ps(client, ps, timeout)
        if not ok:
            raise RuntimeError(out.strip())
        if not event.wait(30.0):
            raise RuntimeError("upload to Kali timed out")
        if not result.get("ok"):
            raise RuntimeError("upload failed: " + result.get("error", ""))
        return local_path
    finally:
        if st is not None:
            _stop_progress(st, pt)
        if own:
            srv.stop()


def win_temp_dir(client):
    ok, out = _run_ps(client, "[System.IO.Path]::GetTempPath()", 10.0)
    if not ok:
        raise RuntimeError("cannot get Windows TEMP: " + out)
    p = out.strip().splitlines()[-1].strip()
    if not p:
        raise RuntimeError("empty Windows TEMP")
    if not p.endswith("\\"):
        p += "\\"
    return p


def _stage_relay_to_share(target):
    d, share = ensure_dirs(target)
    src = PROJECT_DIR / "tools" / "airdp-relay.exe"
    if not src.is_file():
        raise RuntimeError("airdp-relay.exe missing")
    dst = share / "tools" / "airdp-relay.exe"
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not dst.exists() or dst.stat().st_size != src.stat().st_size:
        shutil.copy2(src, dst)
    return src, share


def _ensure_win_relay(client, target, timeout=300.0):
    src, share = _stage_relay_to_share(target)
    win_rel = "\\\\tsclient\\airdp\\tools\\airdp-relay.exe"
    cmd = (
        "$relay = Join-Path $env:TEMP 'airdp-relay.exe'; "
        "$need = $true; if (Test-Path -LiteralPath $relay) { try { if ((Get-Item -LiteralPath $relay).Length -eq " + str(src.stat().st_size) + ") { $need = $false } } catch {} }; "
        "if ($need) { Copy-Item -LiteralPath " + _ps_quote(win_rel) + " -Destination $relay -Force }; "
        "Write-Output $relay"
    )
    ok, out = _run_ps(client, cmd, timeout)
    if not ok:
        raise RuntimeError("cannot upload airdp-relay.exe: " + out.strip())


def _start_win_relay(client, target, rt_token, local_port):
    win_share = "\\\\tsclient\\airdp\\rtx\\" + rt_token
    cmd = (
        "$relay = Join-Path $env:TEMP 'airdp-relay.exe'; "
        "Start-Process -FilePath $relay -WindowStyle Hidden -ArgumentList @("
        "'-listen','127.0.0.1:" + str(local_port) + "','-share',"
        + _ps_quote(win_share) + ",'-segment','1048576','-max-segments','16') -WindowStyle Hidden"
    )
    ok, out = _run_ps(client, cmd, 20.0)
    if not ok:
        raise RuntimeError("cannot start Windows relay: " + out.strip())


def _rdp_stream_transfer(client, target, mode, path_a, path_b, timeout=600.0, progress=True):
    src, share = _stage_relay_to_share(target)
    _ensure_win_relay(client, target)
    token = uuid.uuid4().hex[:12]
    rt_rel = "rtx/" + token
    rt = share / "rtx" / token
    rt.mkdir(parents=True, exist_ok=True)
    srv = HttpTransferServer()
    srv.start()
    relay = RdpTcpRelay(rt, "127.0.0.1", srv.port)
    relay.start()
    local_port = random.randint(25000, 45000)
    st, pt = (_start_progress(srv, "push" if mode == "push" else "pull") if progress else (None, None))
    try:
        if mode == "push":
            pathpart = srv.add_get(path_a)
            ps_url = f"http://127.0.0.1:{local_port}{pathpart}"
            ps = _ps_download_resume(ps_url, path_b, _file_hash16(path_a))
        else:
            part = Path(str(path_b) + ".airdp.part")
            offset = part.stat().st_size if part.exists() else 0
            pathpart, event, result = srv.add_post(path_b, offset)
            ps_url = f"http://127.0.0.1:{local_port}{pathpart}"
            ps = _ps_upload_resume(ps_url, path_a, offset)
        _start_win_relay(client, target, token, local_port)
        deadline = time.time() + 10.0
        while not (rt / "win.pid").exists() and time.time() < deadline:
            time.sleep(0.1)
        if not (rt / "win.pid").exists():
            raise RuntimeError("Windows relay did not start")
        ok, out = _run_ps(client, ps, timeout)
        if not ok:
            raise RuntimeError(out.strip())
        if mode == "pull":
            if not event.wait(30.0):
                raise RuntimeError("upload to Kali timed out")
            if not result.get("ok"):
                raise RuntimeError("upload failed: " + result.get("error", ""))
    finally:
        if st is not None:
            _stop_progress(st, pt)
        try:
            (rt / "stop").write_text("stop")
        except Exception:
            pass
        time.sleep(0.1)
        relay.stop()
        srv.stop()
        shutil.rmtree(rt, ignore_errors=True)


def rdp_http_push_file(client, target, local_file, remote_path, timeout=600.0, progress=True):
    return _rdp_stream_transfer(client, target, "push", str(Path(local_file).expanduser()), remote_path, timeout=timeout, progress=progress)


def rdp_http_pull_file(client, target, remote_path, local_path, timeout=600.0, progress=True):
    return _rdp_stream_transfer(client, target, "pull", remote_path, str(Path(local_path).expanduser()), timeout=timeout, progress=progress)


_SMB_PATHS = {}


def _smb_get_share_path(client, target, share):
    key = (target, share)
    if key in _SMB_PATHS:
        return _SMB_PATHS[key]
    q = (
        "$name = " + _ps_quote(share) + "; $p = ''; "
        "try { $s = Get-CimInstance Win32_Share -Filter (\"Name='\" + $name + \"'\") -ErrorAction Stop; if ($s) { $p = [string]$s.Path } } catch {}; "
        "if (-not $p) { try { $lines = & net share $name 2>$null; foreach ($l in $lines) { if ($l -match '([A-Za-z]:\\\\.*?)(\\s{2,}|$)') { $p = $Matches[1].Trim(); break } } } catch {} }; "
        "if ($p) { Write-Output $p }"
    )
    ok, out = _run_ps(client, q, 15.0)
    if not ok:
        return None
    p = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if p:
        _SMB_PATHS[key] = p
        return p
    return None


def _smb_share_names(conn):
    names = []
    try:
        shares = conn.listShares()
        for sh in shares:
            try:
                if isinstance(sh, dict):
                    name = sh.get("Name") or sh.get("shi1_netname")
                else:
                    try:
                        name = sh["shi1_netname"]
                    except Exception:
                        name = str(sh)
                if isinstance(name, bytes):
                    name = name.decode(errors="replace")
                name = str(name).rstrip("\x00").strip()
                if name:
                    names.append(name)
            except Exception:
                continue
    except Exception:
        pass
    if "shared" not in names:
        names.insert(0, "shared")
    ordered = [n for n in names if n.lower() == "shared"] + [n for n in names if n.lower() != "shared" and not n.endswith("$")]
    return ordered


def _smb_connect(host, user, password, domain=""):
    from impacket.smbconnection import SMBConnection

    conn = SMBConnection(host, host, sess_port=445, timeout=15)
    conn.login(user, password, domain or "")
    return conn


class _FileChunkReader:
    def __init__(self, path):
        self.f = open(path, "rb")

    def __call__(self, size):
        data = self.f.read(size)
        return data

    def close(self):
        try:
            self.f.close()
        except Exception:
            pass


def smb_push_file(client, target, local_file, remote_path, user, password, domain=""):
    local_file = Path(local_file).expanduser()
    if not local_file.is_file():
        raise RuntimeError(f"local file not found: {local_file}")
    info = parse_target(target)
    conn = _smb_connect(info["host"], user, password, domain)
    try:
        last_err = None
        for share in _smb_share_names(conn):
            local_share_path = _smb_get_share_path(client, target, share)
            if not local_share_path:
                continue
            temp_name = f"airdp_smb_{uuid.uuid4().hex[:12]}"
            try:
                cb = _FileChunkReader(local_file)
                try:
                    conn.putFile(share, temp_name, cb)
                finally:
                    cb.close()
                win_temp = local_share_path.rstrip("\\/") + "\\" + temp_name
                ps = (
                    "$src = " + _ps_quote(win_temp) + "; $dst = " + _ps_quote(remote_path) + "; "
                    "if (-not [System.IO.Path]::IsPathRooted($dst)) { $dst = Join-Path (Get-Location).Path $dst }; "
                    "$dir = Split-Path -Parent $dst; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; "
                    "Copy-Item -LiteralPath $src -Destination $dst -Force; Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue; Write-Output $dst"
                )
                ok, out = _run_ps(client, ps, 300.0)
                if not ok:
                    raise RuntimeError(out.strip())
                return out.strip()
            except Exception as e:
                last_err = e
                try:
                    conn.deleteFile(share, temp_name)
                except Exception:
                    pass
                continue
        raise RuntimeError(f"SMB upload failed: {last_err}")
    finally:
        try:
            conn.logoff()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass


def smb_pull_file(client, target, remote_path, local_path, user, password, domain=""):
    local_path = Path(local_path).expanduser()
    info = parse_target(target)
    conn = _smb_connect(info["host"], user, password, domain)
    try:
        last_err = None
        for share in _smb_share_names(conn):
            local_share_path = _smb_get_share_path(client, target, share)
            if not local_share_path:
                continue
            temp_name = f"airdp_smb_{uuid.uuid4().hex[:12]}"
            win_temp = local_share_path.rstrip("\\/") + "\\" + temp_name
            try:
                ps = (
                    "$src = " + _ps_quote(remote_path) + "; "
                    "if (-not [System.IO.Path]::IsPathRooted($src)) { $src = Join-Path (Get-Location).Path $src }; "
                    "Copy-Item -LiteralPath $src -Destination " + _ps_quote(win_temp) + " -Force; Write-Output " + _ps_quote(win_temp)
                )
                ok, out = _run_ps(client, ps, 300.0)
                if not ok:
                    raise RuntimeError(out.strip())
                local_path.parent.mkdir(parents=True, exist_ok=True)
                with open(local_path, "wb") as f:
                    def cb(data):
                        f.write(data)
                    conn.getFile(share, temp_name, cb)
                try:
                    conn.deleteFile(share, temp_name)
                except Exception:
                    pass
                return local_path
            except Exception as e:
                last_err = e
                try:
                    conn.deleteFile(share, temp_name)
                except Exception:
                    pass
                continue
        raise RuntimeError(f"SMB download failed: {last_err}")
    finally:
        try:
            conn.logoff()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
