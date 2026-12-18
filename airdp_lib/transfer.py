import hashlib
import http.server
import os
import secrets
import shutil
import socket
import sys
import threading
import time
import urllib.parse
import uuid
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import metrics
from .rdprelay import RdpTcpRelay
from .util import COMPRESSED_EXT as _COMPRESSED_EXT
from .util import PROJECT_DIR, debug_log, detect_kali_ip, ensure_dirs, parse_target, ps_quote as _ps_quote


class _Throttle:
    def __init__(self, rate_bps=None):
        try:
            self.rate = int(rate_bps or 0)
        except Exception:
            self.rate = 0
        self.t0 = time.time()
        self.amount = 0

    def add(self, n):
        self.amount += int(n or 0)
        if self.rate > 0:
            target = self.amount / float(self.rate)
            delay = target - (time.time() - self.t0)
            if delay > 0:
                time.sleep(delay)


def remote_sha256(client, remote_path, timeout=60.0):
    q = (
        "$p = " + _ps_quote(remote_path) + "; "
        "if (-not [System.IO.Path]::IsPathRooted($p)) { $p = Join-Path (Get-Location).Path $p }; "
        "(Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash"
    )
    ok, out = _run_ps(client, q, timeout)
    if not ok:
        return None
    for line in reversed((out or "").strip().splitlines()):
        line = line.strip()
        if len(line) == 64:
            try:
                int(line, 16)
                return line.lower()
            except Exception:
                pass
    return None


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        srv = self.server.owner
        path = urllib.parse.urlparse(self.path).path
        parts = path.strip("/").split("/")
        if not parts or parts[0] != srv.token:
            self.send_response(403)
            self.end_headers()
            return
        parts = parts[1:]
        if parts == ["ping"]:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return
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
                if start < 0 or start >= size:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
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
                    sent_this = 0
                    t0 = time.time()
                    rl = int(getattr(srv, "rate_limit", 0) or 0)
                    while remaining > 0:
                        chunk = f.read(min(131072, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                        sent_this += len(chunk)
                        with srv.lock:
                            srv.sent_bytes += len(chunk)
                        if rl > 0:
                            delay = (sent_this / float(rl)) - (time.time() - t0)
                            if delay > 0:
                                time.sleep(delay)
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
        if not parts or parts[0] != srv.token:
            self.send_response(403)
            self.end_headers()
            return
        parts = parts[1:]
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
                recv_this = 0
                t0 = time.time()
                rl = int(getattr(srv, "rate_limit", 0) or 0)
                while remaining > 0:
                    chunk = self.rfile.read(min(131072, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
                    recv_this += len(chunk)
                    with srv.lock:
                        srv.recv_bytes += len(chunk)
                    if rl > 0:
                        delay = (recv_this / float(rl)) - (time.time() - t0)
                        if delay > 0:
                            time.sleep(delay)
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
    def __init__(self, bind_host="127.0.0.1", rate_limit=None):
        self.get_map = {}
        self.put_map = {}
        self.token = secrets.token_urlsafe(24)
        try:
            self.rate_limit = int(rate_limit or 0)
        except Exception:
            self.rate_limit = 0
        self.sent_bytes = 0
        self.recv_bytes = 0
        self.total_bytes = None
        self.lock = threading.Lock()
        self.httpd = http.server.ThreadingHTTPServer((bind_host, 0), _Handler)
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
        return f"/{self.token}/f/{token}/{urllib.parse.quote(Path(local_file).name)}"

    def add_post(self, dest_path, offset=0):
        token = uuid.uuid4().hex
        event = threading.Event()
        result = {"ok": False, "error": ""}
        self.put_map[token] = (Path(dest_path), event, result, int(offset))
        with self.lock:
            self.recv_bytes = int(offset)
            self.total_bytes = None
        return f"/{self.token}/u/{token}", event, result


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


def _agent_push_once(client, target, local_file, remote_path, timeout=600.0, progress=True, rate_limit=None):
    from . import tunnel

    throttle = _Throttle(rate_limit)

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
            debug_log("_agent_push_once: compression sample check failed", exc_info=True)
    st0 = tunnel.fs_stat(client, remote_path)
    if not st0.get("ok"):
        raise RuntimeError("cannot resolve remote path: " + (st0.get("err") or ""))
    remote_abs = st0.get("path") or str(remote_path)
    part = remote_abs + ".airdp.part"
    pst = tunnel.fs_stat(client, part)
    offset = int(pst.get("size") or 0) if pst.get("exists") else 0
    if compress:
        offset = 0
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
                throttle.add(len(chunk))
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
    try:
        metrics.add_bytes("upload", size)
    except Exception:
        pass
    return remote_abs


def _agent_pull_once(client, target, remote_path, local_path, timeout=600.0, progress=True, rate_limit=None):
    from . import tunnel

    throttle = _Throttle(rate_limit)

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
                throttle.add(len(data))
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
        try:
            metrics.add_bytes("download", actual_size)
        except Exception:
            pass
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


def agent_push_file(client, target, local_file, remote_path, timeout=600.0, progress=True, rate_limit=None):
    last_err = None
    for attempt in range(3):
        try:
            return _agent_push_once(client, target, local_file, remote_path, timeout=timeout, progress=progress, rate_limit=rate_limit)
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(0.5)
    raise last_err


def agent_pull_file(client, target, remote_path, local_path, timeout=600.0, progress=True, rate_limit=None):
    last_err = None
    for attempt in range(3):
        try:
            return _agent_pull_once(client, target, remote_path, local_path, timeout=timeout, progress=progress, rate_limit=rate_limit)
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(0.5)
    raise last_err


def _url_host(ip):
    value = str(ip or "")
    if ":" in value and not value.startswith("["):
        return f"[{value}]"
    return value


def verify_sha256_pair(client, local_path, remote_path):
    from .security import sha256_file

    try:
        local_sha = sha256_file(local_path)
    except Exception as e:
        return False, "", "", f"sha256 local indisponible: {e}"
    remote_sha = remote_sha256(client, remote_path)
    if not remote_sha:
        return False, local_sha, "", "sha256 distant indisponible"
    if local_sha.lower() != remote_sha.lower():
        return False, local_sha, remote_sha, f"sha256 mismatch local={local_sha} remote={remote_sha}"
    return True, local_sha, remote_sha, "sha256 OK"


def _chunk_ranges(size, chunks):
    n = max(1, int(chunks or 1))
    if size <= 0:
        return []
    cs = max(1, (size + n - 1) // n)
    ranges = []
    start = 0
    while start < size:
        end = min(size, start + cs)
        ranges.append((start, end))
        start = end
    return ranges


def agent_push_file_parallel(client, target, local_file, remote_path, chunks=4, timeout=600.0, progress=True, rate_limit=None):
    from . import tunnel
    from .agent import AgentClient

    local_file = Path(local_file).expanduser()
    if not local_file.is_file():
        raise RuntimeError(f"local file not found: {local_file}")
    size = local_file.stat().st_size
    if int(chunks or 1) <= 1 or size < 256 * 1024:
        return agent_push_file(client, target, local_file, remote_path, timeout=timeout, progress=progress, rate_limit=rate_limit)
    st0 = tunnel.fs_stat(client, remote_path)
    if not st0.get("ok"):
        raise RuntimeError("cannot resolve remote path: " + (st0.get("err") or ""))
    remote_abs = st0.get("path") or str(remote_path)
    tag = uuid.uuid4().hex[:10]
    ranges = _chunk_ranges(size, chunks)
    part_paths = [remote_abs + f".airdp.part{i}.{tag}" for i in range(len(ranges))]
    per_rate = (int(rate_limit) // max(1, len(ranges))) if rate_limit else None
    prog = _AgentProgress("push", size, progress)
    prog.start()

    def upload_one(idx, start, end):
        c = AgentClient(target)
        part = part_paths[idx]
        tun = tunnel.open_fs_write(c, part, offset=0, compress=False)
        sent = 0
        throttle = _Throttle(per_rate)
        try:
            with open(local_file, "rb") as f:
                f.seek(start)
                remaining = end - start
                while remaining > 0:
                    data = f.read(min(131072, remaining))
                    if not data:
                        raise RuntimeError("local read truncated")
                    tun.sendall(data)
                    throttle.add(len(data))
                    sent += len(data)
                    remaining -= len(data)
            info = tun.close(wait=True, timeout=min(timeout, 120.0))
            if isinstance(info, dict) and info.get("bytes") is not None and int(info.get("bytes")) != sent:
                raise RuntimeError(f"chunk {idx} size mismatch: {info.get('bytes')} != {sent}")
            prog.add(sent)
        except Exception:
            try:
                tun.close(wait=False)
            except Exception:
                pass
            raise

    try:
        with ThreadPoolExecutor(max_workers=min(max(1, int(chunks)), len(ranges))) as ex:
            futs = [ex.submit(upload_one, i, a, b) for i, (a, b) in enumerate(ranges)]
            for fut in futs:
                fut.result()
        parts_expr = ", ".join(_ps_quote(p) for p in part_paths)
        ps = (
            "$dst = " + _ps_quote(remote_abs) + "; "
            "if (-not [System.IO.Path]::IsPathRooted($dst)) { $dst = Join-Path (Get-Location).Path $dst }; "
            "$dir = Split-Path -Parent $dst; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; "
            "$out = [System.IO.File]::Open($dst, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write); "
            "try { foreach ($p in @(" + parts_expr + ")) { $in = [System.IO.File]::OpenRead($p); try { $in.CopyTo($out) } finally { $in.Close() }; Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } } "
            "finally { $out.Close() }; Write-Output $dst"
        )
        ok, out = _run_ps(client, ps, min(timeout, 600.0))
        if not ok:
            raise RuntimeError("parallel upload combine failed: " + out.strip())
        ok_sha, ls, rs, msg = verify_sha256_pair(client, local_file, remote_abs)
        if rs and not ok_sha:
            raise RuntimeError(msg)
        try:
            metrics.add_bytes("upload", size)
        except Exception:
            pass
        return remote_abs
    except Exception:
        try:
            clean = "$ErrorActionPreference='SilentlyContinue'; @(" + ", ".join(_ps_quote(p) for p in part_paths) + ") | ForEach-Object { Remove-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue }"
            _run_ps(client, clean, 30.0)
        except Exception:
            pass
        raise
    finally:
        prog.finish()


def agent_pull_file_parallel(client, target, remote_path, local_path, chunks=4, timeout=600.0, progress=True, rate_limit=None):
    from . import tunnel
    from .agent import AgentClient

    local_path = Path(local_path).expanduser()
    local_path.parent.mkdir(parents=True, exist_ok=True)
    st = tunnel.fs_stat(client, remote_path)
    if not st.get("ok") or not st.get("exists"):
        raise RuntimeError("remote file not found: " + str(remote_path))
    if st.get("is_dir"):
        raise RuntimeError("remote path is a directory")
    remote_abs = st.get("path") or str(remote_path)
    size = int(st.get("size") or 0)
    if int(chunks or 1) <= 1 or size < 256 * 1024:
        return agent_pull_file(client, target, remote_abs, local_path, timeout=timeout, progress=progress, rate_limit=rate_limit)
    tag = uuid.uuid4().hex[:10]
    ranges = _chunk_ranges(size, chunks)
    remote_parts = [remote_abs + f".airdp.chunk{i}.{tag}" for i in range(len(ranges))]
    cmd = ["$in = [System.IO.File]::OpenRead(" + _ps_quote(remote_abs) + ")", "$buf = New-Object byte[] 1048576", "try {"]
    for idx, (start, end) in enumerate(ranges):
        length = end - start
        cmd.append(
            "  $out = [System.IO.File]::Open(" + _ps_quote(remote_parts[idx]) + ", [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write); "
            "try { $in.Seek(" + str(start) + ", [System.IO.SeekOrigin]::Begin) | Out-Null; $rem = " + str(length) + "; "
            "while ($rem -gt 0) { $n = $in.Read($buf, 0, [Math]::Min($buf.Length, $rem)); if ($n -le 0) { throw 'short read' }; $out.Write($buf, 0, $n); $rem -= $n } } finally { $out.Close() }"
        )
    cmd.append("} finally { $in.Close() }; Write-Output 'SPLIT_OK'")
    ok, out = _run_ps(client, "\n".join(cmd), min(timeout, 600.0))
    if not ok or "SPLIT_OK" not in (out or ""):
        try:
            clean = "$ErrorActionPreference='SilentlyContinue'; @(" + ", ".join(_ps_quote(p) for p in remote_parts) + ") | ForEach-Object { Remove-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue }"
            _run_ps(client, clean, 30.0)
        except Exception:
            pass
        raise RuntimeError("parallel pull split failed: " + (out or "").strip())
    local_parts = [local_path.with_name(f".{local_path.name}.chunk{i}.{tag}.part") for i in range(len(ranges))]
    per_rate = (int(rate_limit) // max(1, len(ranges))) if rate_limit else None
    prog = _AgentProgress("pull", size, progress)
    prog.start()

    def download_one(idx, start, end):
        c = AgentClient(target)
        lp = local_parts[idx]
        res = agent_pull_file(c, target, remote_parts[idx], lp, timeout=timeout, progress=False, rate_limit=per_rate)
        if lp.stat().st_size != (end - start):
            raise RuntimeError(f"chunk {idx} size mismatch")
        prog.add(end - start)
        return res

    try:
        with ThreadPoolExecutor(max_workers=min(max(1, int(chunks)), len(ranges))) as ex:
            futs = [ex.submit(download_one, i, a, b) for i, (a, b) in enumerate(ranges)]
            for fut in futs:
                fut.result()
        tmp_out = local_path.with_name(local_path.name + f".airdp.tmp{tag}")
        with open(tmp_out, "wb") as out_f:
            for lp in local_parts:
                with open(lp, "rb") as in_f:
                    shutil.copyfileobj(in_f, out_f, 1024 * 1024)
        os.replace(tmp_out, local_path)
        for lp in local_parts:
            try:
                lp.unlink()
            except Exception:
                pass
        ok_sha, ls, rs, msg = verify_sha256_pair(client, local_path, remote_abs)
        if rs and not ok_sha:
            raise RuntimeError(msg)
        try:
            metrics.add_bytes("download", size)
        except Exception:
            pass
        return local_path
    except Exception:
        for lp in local_parts:
            try:
                if lp.exists():
                    lp.unlink()
            except Exception:
                pass
        raise
    finally:
        prog.finish()
        try:
            clean = "$ErrorActionPreference='SilentlyContinue'; @(" + ", ".join(_ps_quote(p) for p in remote_parts) + ") | ForEach-Object { Remove-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue }"
            _run_ps(client, clean, 30.0)
        except Exception:
            pass


def agent_pull_direct(client, target, remote_path, local_path, timeout=600.0):
    from . import tunnel

    return tunnel.fs_download_direct(client, remote_path, local_path, timeout=timeout)


def http_push_file(client, target, local_file, remote_path, kali_ip=None, timeout=300.0, progress=True, rate_limit=None):
    local_file = Path(local_file).expanduser()
    if not local_file.is_file():
        raise RuntimeError(f"local file not found: {local_file}")
    kali_ip = kali_ip or detect_kali_ip(target)
    srv = HttpTransferServer(bind_host="0.0.0.0", rate_limit=rate_limit)
    srv.start()
    st, pt = (_start_progress(srv, "push") if progress else (None, None))
    try:
        url = f"http://{_url_host(kali_ip)}:{srv.port}" + srv.add_get(local_file)
        ps = _ps_download_resume(url, remote_path, _file_hash16(local_file))
        ok, out = _run_ps(client, ps, timeout)
        if not ok:
            raise RuntimeError(out.strip())
        return out.strip()
    finally:
        if st is not None:
            _stop_progress(st, pt)
        srv.stop()


def http_pull_file(client, target, remote_path, local_path, kali_ip=None, timeout=300.0, server=None, progress=True, rate_limit=None):
    kali_ip = kali_ip or detect_kali_ip(target)
    local_path = Path(local_path).expanduser()
    part = Path(str(local_path) + ".airdp.part")
    offset = part.stat().st_size if part.exists() else 0
    own = server is None
    srv = server or HttpTransferServer(bind_host="0.0.0.0", rate_limit=rate_limit)
    if own:
        srv.start()
    st, pt = (_start_progress(srv, "pull") if (progress and own) else (None, None))
    try:
        path_part, event, result = srv.add_post(local_path, offset)
        url = f"http://{_url_host(kali_ip)}:{srv.port}{path_part}"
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
    try:
        from . import security

        security.verify_tool(src)
    except Exception:
        raise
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
    rt = share / "rtx" / token
    rt.mkdir(parents=True, exist_ok=True)
    srv = HttpTransferServer()
    srv.start()
    relay = RdpTcpRelay(rt, "127.0.0.1", srv.port)
    relay.start()
    _tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _tmp_sock.bind(("127.0.0.1", 0))
    local_port = _tmp_sock.getsockname()[1]
    _tmp_sock.close()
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
            (rt / "stop").write_text("stop", encoding="utf-8")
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


def _verify_upload_result(client, local_path, remote_path):
    try:
        ok_sha, _ls, rs, msg = verify_sha256_pair(client, local_path, remote_path)
        if rs and not ok_sha:
            raise RuntimeError(msg)
    except RuntimeError:
        raise
    except Exception:
        return


def upload_with_fallback(client, target, local_path, remote_path, creds=None, out=None, progress=True, rate_limit=None, parallel=1):
    """Upload un fichier vers Windows en essayant tous les canaux disponibles.
    Retourne le chemin remote final ou lève RuntimeError si tout échoue."""
    errors = []
    try:
        if int(parallel or 1) > 1 and Path(local_path).is_file() and Path(local_path).stat().st_size >= 256 * 1024:
            res = agent_push_file_parallel(client, target, local_path, remote_path, chunks=int(parallel), progress=progress, rate_limit=rate_limit)
        else:
            res = agent_push_file(client, target, local_path, remote_path, progress=progress, rate_limit=rate_limit)
        _verify_upload_result(client, local_path, res or remote_path)
        if out:
            out("[+] Fichier uploadé (canal agent)\n")
        return res
    except Exception as e:
        errors.append(("agent", e))
        debug_log("upload_with_fallback: agent_push_file failed: %s", e, exc_info=True)
    try:
        res = http_push_file(client, target, local_path, remote_path, progress=progress, rate_limit=rate_limit)
        _verify_upload_result(client, local_path, res or remote_path)
        if out:
            out("[+] Fichier uploadé (HTTP direct)\n")
        return res
    except Exception as e:
        errors.append(("http", e))
        debug_log("upload_with_fallback: http_push_file failed: %s", e, exc_info=True)
    if creds:
        try:
            res = smb_push_file(client, target, local_path, remote_path, creds[0], creds[1], creds[2])
            _verify_upload_result(client, local_path, res or remote_path)
            if out:
                out("[+] Fichier uploadé (SMB direct)\n")
            return res
        except Exception as e:
            errors.append(("smb", e))
            debug_log("upload_with_fallback: smb_push_file failed: %s", e, exc_info=True)
    try:
        res = rdp_http_push_file(client, target, local_path, remote_path, progress=progress)
        _verify_upload_result(client, local_path, res or remote_path)
        if out:
            out("[+] Fichier uploadé (flux RDP rapide)\n")
        return res
    except Exception as e:
        errors.append(("rdp", e))
        debug_log("upload_with_fallback: rdp_http_push_file failed: %s", e, exc_info=True)
    try:
        _d, share = ensure_dirs(target)
        lp = Path(local_path).expanduser()
        try:
            share_rel = str(lp.resolve().relative_to(share.resolve())).replace("\\", "/")
            staged = lp
        except Exception:
            staged = share / "xfer" / f"airdp_up_{uuid.uuid4().hex[:12]}_{lp.name}"
            staged.parent.mkdir(parents=True, exist_ok=True)
            if not staged.exists() or staged.stat().st_size != lp.stat().st_size:
                shutil.copy2(lp, staged)
            share_rel = str(staged.resolve().relative_to(share.resolve())).replace("\\", "/")
        win_src = "\\\\tsclient\\airdp\\" + share_rel.replace("/", "\\")
        ps = (
            "$src = " + _ps_quote(win_src) + "; "
            "$dst = " + _ps_quote(remote_path) + "; "
            "if (-not [System.IO.Path]::IsPathRooted($dst)) { $dst = Join-Path (Get-Location).Path $dst }; "
            "$dir = Split-Path -Parent $dst; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; "
            "Copy-Item -LiteralPath $src -Destination $dst -Force; Write-Output $dst"
        )
        ok, out_text = _run_ps(client, ps, 300.0)
        if not ok:
            raise RuntimeError(out_text.strip())
        lines = [ln.strip() for ln in (out_text or "").splitlines() if ln.strip()]
        res = lines[-1] if lines else remote_path
        _verify_upload_result(client, local_path, res or remote_path)
        if out:
            out("[+] Fichier uploadé (partage RDP)\n")
        return res
    except Exception as e:
        errors.append(("rdp_share", e))
        debug_log("upload_with_fallback: partage RDP failed: %s", e, exc_info=True)
    raise RuntimeError("upload failed on all channels: " + "; ".join(f"{n}: {e}" for n, e in errors))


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
        debug_log("_smb_share_names: listShares failed", exc_info=True)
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
