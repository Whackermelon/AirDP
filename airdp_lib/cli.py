import argparse
import getpass
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import time
from pathlib import Path

from . import clipboard as clipmod
from . import metrics
from . import pivot as pivotmod
from . import rdp
from . import redact
from . import security
from .agent import AgentClient
from .util import (
    SESSIONS,
    ensure_dirs,
    last_target,
    parse_target,
    ps_quote as _ps_quote,
    read_json,
    session_dir,
    set_last_target,
    tail,
)
from .util import COMPRESSED_EXT as _COMPRESSED_EXT


def _local_sha256(path):
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _remote_sha256(client, remote):
    q = (
        "try { $p = " + _ps_quote(remote) + "; if (-not [System.IO.Path]::IsPathRooted($p)) { $p = Join-Path (Get-Location).Path $p }; "
        "(Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash } catch { '' }"
    )
    try:
        r = client.exec(q, timeout=30.0)
        for line in reversed((r.get("out") or "").strip().splitlines()):
            line = line.strip()
            if len(line) == 64:
                return line.lower()
    except Exception:
        pass
    return None


def _env_creds():
    user = os.environ.get("AIRDP_WIN_USER")
    pw = os.environ.get("AIRDP_WIN_PASS")
    dom = os.environ.get("AIRDP_WIN_DOMAIN", "")
    return (user, pw, dom) if user and pw else None


def _speed_text(nbytes, elapsed):
    if elapsed <= 0:
        return ""
    mb = nbytes / (1024 * 1024)
    speed = mb / elapsed
    return f" ({mb:.2f} MB en {elapsed:.1f}s, {speed:.1f} MB/s)"


def _looks_target(tok):
    if "@" not in tok:
        return False
    if re.match(r"^[A-Za-z]:[\\/]", tok):
        return False
    if tok.startswith(("/", "./", "../", ".\\", "..\\", "\\\\")):
        return False
    return True


def _resolve_target(tokens, allow_none=False, prefer_file=False):
    target = None
    if (
        tokens
        and _looks_target(tokens[0])
        and tokens[0] not in ("get", "set", "sync", "stop", "up", "down", "status", "log")
        and not (prefer_file and Path(tokens[0]).expanduser().exists())
    ):
        target = tokens.pop(0)
    if target is None:
        target = last_target()
    if not target:
        if allow_none:
            return None
        raise RuntimeError("no target specified and no last session; run 'airdp connect user@host'")
    parse_target(target)
    set_last_target(target)
    return target


def _add_conn_options(p):
    p.add_argument("-p", "--password", default=None)
    p.add_argument("--password-env", default="AIRDP_PASSWORD")
    p.add_argument("--domain", default=None)
    p.add_argument("--gui", action="store_true")
    p.add_argument("--size", default="1280x800")
    p.add_argument("--extra", default="")
    p.add_argument("--no-bootstrap", action="store_true")
    p.add_argument("--no-clip-sync", action="store_true")
    p.add_argument("--bootstrap-timeout", type=float, default=40.0)


def _do_up(ns, target):
    parse_target(target)
    set_last_target(target)
    password = ns.password
    if password is None:
        password = os.environ.get(ns.password_env)
    if password is None:
        if sys.stdin.isatty():
            password = getpass.getpass(f"Password for {target}: ")
        else:
            password = ""
    session, new = rdp.start_session(
        target,
        password,
        domain=ns.domain,
        gui=ns.gui,
        size=ns.size,
        extra_args=ns.extra,
    )
    if new:
        print(f"[+] RDP session started: {target} display={session['display']} pid={session['pid']}")
        print(f"[*] shared drive: \\\\tsclient\\airdp -> {session['share']}")
    else:
        print(f"[*] RDP session already running: {target} display={session['display']}")
    client = AgentClient(target)
    if not ns.no_bootstrap:
        ok, msg = rdp.bootstrap_agent(target, timeout=ns.bootstrap_timeout)
        if ok:
            print(f"[+] {msg}")
        else:
            print(f"[!] {msg}", file=sys.stderr)
    if client.alive():
        try:
            rdp.clean_edge_via_agent(client)
        except Exception:
            pass
        try:
            pong = client.ping()
            if pong.get("cwd"):
                print(f"[*] Windows shell ready, cwd={pong['cwd']}")
        except Exception:
            pass
        if not ns.no_clip_sync:
            pid = clipmod.start_sync(target)
            print(f"[*] clipboard sync daemon pid={pid}")
    else:
        print("[!] Windows agent heartbeat missing; see 'airdp bootstrap' if needed", file=sys.stderr)
    return 0 if (ns.no_bootstrap or client.alive()) else 1


def cmd_up(ns):
    return _do_up(ns, ns.target)


def cmd_connect(ns):
    rc = _do_up(ns, ns.target)
    if rc != 0:
        return rc
    try:
        return run_shell(ns.target)
    finally:
        try:
            from .interactive import _cleanup_target_session

            _cleanup_target_session(ns.target)
            print(f"[+] Session arrêtée et connexion RDP fermée : {ns.target}")
        except Exception:
            pass


def cmd_bootstrap(ns):
    tokens = list(ns.args)
    force = False
    if "--force" in tokens:
        tokens.remove("--force")
        force = True
    target = _resolve_target(tokens)
    if not rdp.is_up(target):
        raise RuntimeError("RDP session is not running; run 'airdp up user@host' first")
    ok, msg = rdp.bootstrap_agent(target, timeout=ns.timeout, force=force)
    print(("[+] " if ok else "[!] ") + msg)
    if ok and not ns.no_clip_sync:
        pid = clipmod.start_sync(target)
        print(f"[*] clipboard sync daemon pid={pid}")
    return 0 if ok else 1


def _stream_stdout(text):
    try:
        sys.stdout.write(redact.redact_text(text))
        sys.stdout.flush()
    except Exception:
        pass


def _print_exec_result(resp, echo_no_newline=True, include_out=True, include_err=True):
    if include_out and resp.get("out"):
        out = redact.redact_text(resp["out"])
        sys.stdout.write(out)
        if echo_no_newline and not out.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
    if include_err and resp.get("err"):
        err = redact.redact_text(resp["err"])
        sys.stderr.write(err)
        if not err.endswith("\n"):
            sys.stderr.write("\n")
        sys.stderr.flush()


def cmd_exec(ns):
    tokens = list(ns.args)
    if tokens and tokens[0] == "--":
        tokens.pop(0)
    target = _resolve_target(tokens)
    cmd = " ".join(tokens)
    if not cmd:
        raise RuntimeError("missing command")
    if not rdp.is_up(target):
        raise RuntimeError("RDP session is not running; run 'airdp up user@host' first")
    client = AgentClient(target)
    if not client.alive(max_age=10.0):
        raise RuntimeError("Windows agent is not responding; run 'airdp bootstrap' or check the RDP session")
    streamed = {"n": 0}
    json_mode = bool(getattr(ns, "json", False))
    stream_red = redact.StreamRedactor()

    def _cb(text):
        if text:
            streamed["n"] += len(text)
            if not json_mode:
                out = stream_red.feed(text)
                if out:
                    _stream_stdout(out)

    t0 = time.time()
    try:
        resp = client.exec(cmd, timeout=ns.timeout, stream_cb=None if json_mode else _cb, engine="auto")
    except KeyboardInterrupt:
        print("\n[!] commande annulée", file=sys.stderr)
        return 130
    duration_ms = int((time.time() - t0) * 1000)
    if not json_mode:
        tail = stream_red.finish()
        if tail:
            _stream_stdout(tail)
    if json_mode:
        payload = redact.redact_obj({
            "ok": bool(resp.get("ok")),
            "rc": resp.get("rc", 0),
            "out": resp.get("out") or "",
            "err": resp.get("err") or "",
            "cwd": resp.get("cwd") or "",
            "duration_ms": duration_ms,
        })
        print(json.dumps(payload, ensure_ascii=False))
    else:
        if not streamed["n"] and resp.get("out"):
            _stream_stdout(redact.redact_text(resp["out"]))
            if not resp["out"].endswith("\n"):
                _stream_stdout("\n")
        _print_exec_result(resp, include_out=False)
    if not resp.get("ok"):
        return 1
    return resp.get("rc", 0)


def _push_file(target, local, remote=None, creds=None, parallel=1, rate_limit=None):
    local_path = Path(local).expanduser()
    if not local_path.exists():
        raise RuntimeError(f"local path not found: {local_path}")
    if not remote:
        remote = local_path.name
    client = AgentClient(target)
    if not client.alive(max_age=10.0):
        raise RuntimeError("Windows agent is not responding")
    if local_path.is_dir():
        tmpdir = Path(tempfile.mkdtemp(prefix="airdp_zip_"))
        try:
            zbase = tmpdir / "archive"
            zip_path = Path(shutil.make_archive(str(zbase), "zip", root_dir=str(local_path)))
            rdir = remote.rstrip("\\/")
            rzip = rdir + ".airdp.zip"
            _push_file(target, zip_path, rzip, creds=creds, parallel=parallel, rate_limit=rate_limit)
            ps = (
                "$z = " + _ps_quote(rzip) + "; if (-not [System.IO.Path]::IsPathRooted($z)) { $z = Join-Path (Get-Location).Path $z }; "
                "$d = " + _ps_quote(rdir) + "; if (-not [System.IO.Path]::IsPathRooted($d)) { $d = Join-Path (Get-Location).Path $d }; "
                "Expand-Archive -LiteralPath $z -DestinationPath $d -Force; Remove-Item -LiteralPath $z -Force; Write-Output $d"
            )
            resp = client.exec(ps, timeout=300.0)
            if not resp.get("ok") or resp.get("rc", 0) != 0:
                raise RuntimeError("extract failed: " + (resp.get("err") or resp.get("out") or ""))
            print(f"[+] dossier envoyé {local_path} -> {rdir}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        return True
    t0 = time.time()
    nbytes = local_path.stat().st_size
    used = "rdp-share"
    done = False
    try:
        from . import transfer as trmod

        if int(parallel or 1) > 1 and nbytes >= 256 * 1024:
            trmod.agent_push_file_parallel(client, target, local_path, remote, chunks=int(parallel), rate_limit=rate_limit)
        else:
            trmod.agent_push_file(client, target, local_path, remote, rate_limit=rate_limit)
        done = True
        used = "agent tunnel"
    except Exception:
        pass
    if not done:
        try:
            from .transfer import http_push_file

            http_push_file(client, target, local_path, remote, rate_limit=rate_limit)
            done = True
            used = "http direct"
        except Exception:
            pass
    smb_creds = creds or _env_creds()
    if not done and smb_creds:
        try:
            from .transfer import smb_push_file

            smb_push_file(client, target, local_path, remote, smb_creds[0], smb_creds[1], smb_creds[2])
            done = True
            used = "smb direct"
        except Exception:
            pass
    if not done and nbytes >= 256 * 1024:
        try:
            from .transfer import rdp_http_push_file

            if local_path.suffix.lower() not in _COMPRESSED_EXT:
                tmpdir = Path(tempfile.mkdtemp(prefix="airdp_gz_"))
                try:
                    gz_path = tmpdir / "payload.gz"
                    with open(local_path, "rb") as fi, open(gz_path, "wb") as fo:
                        import gzip

                        with gzip.GzipFile(filename="", mode="wb", fileobj=fo, mtime=0) as gz:
                            shutil.copyfileobj(fi, gz, 1024 * 1024)
                    if gz_path.stat().st_size < nbytes:
                        remote_gz = remote + ".airdp.gz"
                        rdp_http_push_file(client, target, gz_path, remote_gz)
                        ps = (
                            "$src = " + _ps_quote(remote_gz) + "; if (-not [System.IO.Path]::IsPathRooted($src)) { $src = Join-Path (Get-Location).Path $src }; "
                            "$dst = " + _ps_quote(remote) + "; if (-not [System.IO.Path]::IsPathRooted($dst)) { $dst = Join-Path (Get-Location).Path $dst }; "
                            "$in = [System.IO.File]::OpenRead($src); $out = [System.IO.File]::Create($dst); "
                            "$gz = New-Object System.IO.Compression.GZipStream($in, [System.IO.Compression.CompressionMode]::Decompress); "
                            "try { $gz.CopyTo($out) } finally { $out.Close(); $gz.Close(); $in.Close() }; "
                            "Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue; Write-Output $dst"
                        )
                        dec = client.exec(ps, timeout=300.0)
                        if dec.get("ok") and dec.get("rc", 0) == 0 and not (dec.get("err") or "").strip():
                            done = True
                            used = "rdp stream (gzip)"
                finally:
                    shutil.rmtree(tmpdir, ignore_errors=True)
            if not done:
                rdp_http_push_file(client, target, local_path, remote)
                done = True
                used = "rdp stream"
        except Exception:
            pass
    if not done:
        d, share = ensure_dirs(target)
        token = f"{time.time_ns()}_{local_path.name}"
        staged = share / "xfer" / token
        shutil.copy2(local_path, staged)
        src_win = "\\\\tsclient\\airdp\\xfer\\" + token
        cmd = f"Copy-Item -LiteralPath {_ps_quote(src_win)} -Destination {_ps_quote(remote)} -Force"
        resp = client.exec(cmd, timeout=600.0)
        ok = resp.get("ok") and resp.get("rc", 0) == 0 and not (resp.get("err") or "").strip()
        try:
            staged.unlink()
        except Exception:
            pass
        if not ok:
            raise RuntimeError("push failed: " + (resp.get("err") or resp.get("out") or "unknown error"))
    elapsed = time.time() - t0
    print(f"[+] pushed {local_path} -> {remote} ({used}){_speed_text(nbytes, elapsed)}")
    try:
        from .transfer import verify_sha256_pair

        ok_sha, h_local, h_remote, msg = verify_sha256_pair(client, local_path, remote)
        if h_remote:
            if ok_sha:
                print("[+] sha256 OK")
            else:
                print(f"[!] SHA256 MISMATCH: {msg}", file=sys.stderr)
                return False
        else:
            print(f"[!] {msg}", file=sys.stderr)
            return True
    except Exception as e:
        print(f"[!] vérification SHA256 impossible: {e}", file=sys.stderr)
        return True
    return True


def _pull_file(target, remote, local=None, creds=None, parallel=1, rate_limit=None, direct=False):
    if not remote:
        raise RuntimeError("missing remote path")
    base = remote.replace("\\", "/").rstrip("/").split("/")[-1] or "download"
    if not local:
        local = base
    local_path = Path(local).expanduser()
    if local_path.is_dir():
        local_path = local_path / base
    client = AgentClient(target)
    if not client.alive(max_age=10.0):
        raise RuntimeError("Windows agent is not responding")
    q = (
        "try { $p = " + _ps_quote(remote) + "; if (-not [System.IO.Path]::IsPathRooted($p)) { $p = Join-Path (Get-Location).Path $p }; "
        "$i = Get-Item -LiteralPath $p; if ($i.PSIsContainer) { 'DIR' } else { 'FILE ' + $i.Length } } catch { 'ERR' }"
    )
    info_resp = client.exec(q, timeout=15.0)
    info = (info_resp.get("out") or "").strip().splitlines()
    info = info[-1].strip() if info else "ERR"
    if info == "DIR":
        ps = (
            "$src = " + _ps_quote(remote) + "; if (-not [System.IO.Path]::IsPathRooted($src)) { $src = Join-Path (Get-Location).Path $src }; "
            "$tmp = Join-Path $env:TEMP " + _ps_quote(f"airdp_dl_{time.time_ns()}.zip") + "; "
            "Compress-Archive -LiteralPath $src -DestinationPath $tmp -Force; Write-Output $tmp"
        )
        r = client.exec(ps, timeout=300.0)
        if not r.get("ok") or r.get("rc", 0) != 0:
            raise RuntimeError("compress failed: " + (r.get("err") or r.get("out") or ""))
        out_lines = (r.get("out") or "").strip().splitlines()
        if not out_lines or not out_lines[-1].strip():
            raise RuntimeError("compress succeeded but no archive path returned")
        win_zip = out_lines[-1].strip()
        tmpdir = Path(tempfile.mkdtemp(prefix="airdp_unzip_"))
        try:
            lzip = tmpdir / "dl.zip"
            _pull_file(target, win_zip, str(lzip), creds=creds, parallel=parallel, rate_limit=rate_limit)
            local_path.mkdir(parents=True, exist_ok=True)
            shutil.unpack_archive(str(lzip), str(local_path))
            print(f"[+] dossier récupéré {remote} -> {local_path}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
            try:
                client.exec("Remove-Item -LiteralPath " + _ps_quote(win_zip) + " -Force -ErrorAction SilentlyContinue", timeout=10.0)
            except Exception:
                pass
        return
    rsize = 0
    if info.startswith("FILE "):
        try:
            rsize = int(info.split()[1])
        except Exception:
            rsize = 0
    t0 = time.time()
    used = "rdp-share"
    done = False
    try:
        from . import transfer as trmod

        local_path.parent.mkdir(parents=True, exist_ok=True)
        if direct:
            trmod.agent_pull_direct(client, target, remote, local_path)
            used = "agent tunnel (direct)"
        elif int(parallel or 1) > 1 and rsize >= 256 * 1024:
            trmod.agent_pull_file_parallel(client, target, remote, local_path, chunks=int(parallel), rate_limit=rate_limit)
            used = "agent tunnel"
        else:
            trmod.agent_pull_file(client, target, remote, local_path, rate_limit=rate_limit)
            used = "agent tunnel"
        done = True
    except Exception:
        pass
    if not done:
        try:
            from .transfer import http_pull_file

            local_path.parent.mkdir(parents=True, exist_ok=True)
            http_pull_file(client, target, remote, local_path, rate_limit=rate_limit)
            done = True
            used = "http direct"
        except Exception:
            pass
    smb_creds = creds or _env_creds()
    if not done and smb_creds:
        try:
            from .transfer import smb_pull_file

            local_path.parent.mkdir(parents=True, exist_ok=True)
            smb_pull_file(client, target, remote, local_path, smb_creds[0], smb_creds[1], smb_creds[2])
            done = True
            used = "smb direct"
        except Exception:
            pass
    if not done and rsize >= 256 * 1024:
        try:
            import gzip
            import hashlib
            from .transfer import rdp_http_pull_file, win_temp_dir

            if Path(base).suffix.lower() not in _COMPRESSED_EXT:
                tok = hashlib.sha1(remote.encode()).hexdigest()[:12]
                win_gz = win_temp_dir(client) + f"airdp_dl_{tok}.gz"
                ps = (
                    "$src = " + _ps_quote(remote) + "; if (-not [System.IO.Path]::IsPathRooted($src)) { $src = Join-Path (Get-Location).Path $src }; "
                    "$dst = " + _ps_quote(win_gz) + "; "
                    "$in = [System.IO.File]::OpenRead($src); $out = [System.IO.File]::Create($dst); "
                    "$gz = New-Object System.IO.Compression.GZipStream($out, [System.IO.Compression.CompressionMode]::Compress); "
                    "try { $in.CopyTo($gz) } finally { $gz.Close(); $out.Close(); $in.Close() }; Write-Output $dst"
                )
                gr = client.exec(ps, timeout=300.0)
                if gr.get("ok") and gr.get("rc", 0) == 0 and not (gr.get("err") or "").strip():
                    local_path.parent.mkdir(parents=True, exist_ok=True)
                    local_gz = local_path.with_name(local_path.name + ".airdp.gz.tmp")
                    try:
                        rdp_http_pull_file(client, target, win_gz, str(local_gz))
                        with gzip.open(local_gz, "rb") as fi, open(local_path, "wb") as fo:
                            shutil.copyfileobj(fi, fo, 1024 * 1024)
                        done = True
                        used = "rdp stream (gzip)"
                    finally:
                        try:
                            if local_gz.exists():
                                local_gz.unlink()
                        except Exception:
                            pass
                        try:
                            client.exec("Remove-Item -LiteralPath " + _ps_quote(win_gz) + " -Force -ErrorAction SilentlyContinue", timeout=10.0)
                        except Exception:
                            pass
            if not done:
                local_path.parent.mkdir(parents=True, exist_ok=True)
                rdp_http_pull_file(client, target, remote, local_path)
                done = True
                used = "rdp stream"
        except Exception:
            pass
    if not done:
        d, share = ensure_dirs(target)
        token = f"{time.time_ns()}_{base}"
        staged = share / "xfer" / token
        dst_win = "\\\\tsclient\\airdp\\xfer\\" + token
        cmd = f"Copy-Item -LiteralPath {_ps_quote(remote)} -Destination {_ps_quote(dst_win)} -Force"
        resp = client.exec(cmd, timeout=600.0)
        ok = resp.get("ok") and resp.get("rc", 0) == 0 and not (resp.get("err") or "").strip()
        if not ok:
            try:
                staged.unlink()
            except Exception:
                pass
            raise RuntimeError("pull failed: " + (resp.get("err") or resp.get("out") or "unknown error"))
        for _ in range(50):
            if staged.exists():
                break
            time.sleep(0.1)
        if not staged.exists():
            raise RuntimeError("pull failed: file did not appear on shared drive")
        local_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(staged, local_path)
        try:
            staged.unlink()
        except Exception:
            pass
    elapsed = time.time() - t0
    if local_path.exists():
        nbytes = local_path.stat().st_size
        print(f"[+] pulled {remote} -> {local_path} ({used}){_speed_text(nbytes, elapsed)}")
        try:
            from .transfer import verify_sha256_pair

            ok_sha, h_local, h_remote, msg = verify_sha256_pair(client, local_path, remote)
            if h_remote:
                if ok_sha:
                    print("[+] sha256 OK")
                    return True
                print(f"[!] SHA256 MISMATCH: {msg}", file=sys.stderr)
                return False
            print(f"[!] {msg}", file=sys.stderr)
            return True
        except Exception as e:
            print(f"[!] vérification SHA256 impossible: {e}", file=sys.stderr)
            return True
    print(f"[+] pulled {remote} -> {local_path}")
    return True


def _rate_bytes(ns):
    r = getattr(ns, "rate_limit", None)
    if not r:
        return None
    try:
        return max(1, int(float(r) * 1024))
    except Exception:
        return None


def cmd_push(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens, prefer_file=True)
    if not tokens:
        raise RuntimeError("usage: airdp push [target] <local> [remote]")
    local = tokens[0]
    remote = tokens[1] if len(tokens) > 1 else None
    ok = _push_file(target, local, remote, parallel=getattr(ns, "parallel", 1), rate_limit=_rate_bytes(ns))
    return 0 if ok is not False else 2


def cmd_pull(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    if not tokens:
        raise RuntimeError("usage: airdp pull [target] <remote> [local]")
    remote = tokens[0]
    local = tokens[1] if len(tokens) > 1 else None
    ok = _pull_file(
        target,
        remote,
        local,
        parallel=getattr(ns, "parallel", 1),
        rate_limit=_rate_bytes(ns),
        direct=bool(getattr(ns, "direct", False)),
    )
    return 0 if ok is not False else 2


def cmd_clip(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    if not tokens:
        raise RuntimeError("usage: airdp clip [target] get|set|sync|stop")
    action = tokens.pop(0)
    client = AgentClient(target)
    if action == "get":
        resp = client.clip_get(timeout=10.0)
        text = resp.get("out") or ""
        sys.stdout.write(text)
        if text and not text.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
        return 0
    if action == "set":
        text = " ".join(tokens) if tokens else sys.stdin.read()
        resp = client.clip_set(text, timeout=10.0)
        if not resp.get("ok"):
            raise RuntimeError("clipboard set failed: " + (resp.get("err") or ""))
        print("[+] clipboard updated on remote")
        return 0
    if action == "sync":
        interval = 0.8
        if tokens:
            try:
                interval = float(tokens[0])
            except Exception:
                pass
        pid = clipmod.start_sync(target, interval=interval)
        print(f"[+] clipboard sync running (pid={pid}, interval={interval}s)")
        return 0
    if action == "stop":
        clipmod.stop_sync(target)
        print("[+] clipboard sync stopped")
        return 0
    raise RuntimeError("unknown clip action: " + action)


def _handle_shell_builtin(target, line, client, cwd):
    parts = line[1:].strip()
    if not parts:
        return True, cwd
    try:
        toks = shlex.split(parts)
    except Exception:
        toks = parts.split()
    head = toks[0].lower()
    if head in ("help", "?"):
        print("!help                 show this help")
        print("!up <local> [remote]  upload a file via the RDP shared drive")
        print("!down <remote> [local] download a file via the RDP shared drive")
        print("!clip get|set <text>  read/set the Windows clipboard")
        print("exit / quit           leave the shell")
        return True, cwd
    if head in ("up", "upload"):
        if len(toks) < 2:
            print("usage: !up <local> [remote]")
            return True, cwd
        try:
            _push_file(target, toks[1], toks[2] if len(toks) > 2 else None)
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
        return True, cwd
    if head in ("down", "download"):
        if len(toks) < 2:
            print("usage: !down <remote> [local]")
            return True, cwd
        try:
            _pull_file(target, toks[1], toks[2] if len(toks) > 2 else None)
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
        return True, cwd
    if head == "clip":
        if len(toks) < 2:
            print("usage: !clip get | !clip set <text>")
            return True, cwd
        sub = toks[1].lower()
        try:
            if sub == "get":
                resp = client.clip_get(timeout=10.0)
                text = resp.get("out") or ""
                sys.stdout.write(text)
                if text and not text.endswith("\n"):
                    sys.stdout.write("\n")
                sys.stdout.flush()
            elif sub == "set":
                text = parts.split(None, 2)[2] if len(parts.split(None, 2)) > 2 else ""
                client.clip_set(text, timeout=10.0)
                print("[+] clipboard updated on remote")
            else:
                print("usage: !clip get | !clip set <text>")
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
        return True, cwd
    print(f"[!] unknown local command: !{head}", file=sys.stderr)
    return True, cwd


def run_shell(target):
    if not rdp.is_up(target):
        raise RuntimeError("RDP session is not running; run 'airdp connect user@host' or 'airdp up user@host'")
    client = AgentClient(target)
    if not client.alive(max_age=10.0):
        raise RuntimeError("Windows agent is not responding; run 'airdp bootstrap' or check the RDP session")
    session = rdp.get_session(target)
    cwd = session.get("cwd") or ""
    try:
        pong = client.ping()
        if pong.get("cwd"):
            cwd = pong["cwd"]
    except Exception:
        pass
    print(f"[*] AirDP shell {target} (type !help for local commands, exit to leave)")
    use_ptk = sys.stdin.isatty() and sys.stdout.isatty()
    ps = None
    rl = None
    hist = session_dir(target) / "shell_history"
    try:
        hist.parent.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    if use_ptk:
        try:
            from prompt_toolkit import PromptSession
            from prompt_toolkit.history import FileHistory

            from .interactive import AirDPCompleter

            ps = PromptSession(
                history=FileHistory(str(hist)),
                completer=AirDPCompleter(target),
                complete_while_typing=True,
            )
        except Exception:
            ps = None
            use_ptk = False
    if not use_ptk:
        try:
            from .interactive import _enable_readline

            rl = _enable_readline(target, hist)
        except Exception:
            rl = None
    while True:
        prompt = f"PS {cwd or '?'}> "
        try:
            if use_ptk:
                line = ps.prompt(prompt)
            else:
                line = input(prompt)
                if rl is not None and line.strip():
                    try:
                        rl.write_history_file(str(hist))
                    except Exception:
                        pass
        except KeyboardInterrupt:
            print("\n^C")
            break
        except EOFError:
            break
        line = line.strip("\r\n")
        if not line.strip():
            continue
        if line.strip().lower() in ("exit", "quit"):
            break
        if line.startswith("!"):
            try:
                _, cwd = _handle_shell_builtin(target, line, client, cwd)
            except Exception as e:
                print(f"[!] {e}", file=sys.stderr)
            continue
        streamed = {"n": 0}
        stream_red = redact.StreamRedactor()

        def _cb(text):
            if text:
                streamed["n"] += len(text)
                out = stream_red.feed(text)
                if out:
                    _stream_stdout(out)

        try:
            resp = client.exec(line, timeout=300.0, stream_cb=_cb, engine="auto")
        except KeyboardInterrupt:
            print("\n[!] commande annulée", file=sys.stderr)
            continue
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            continue
        tail = stream_red.finish()
        if tail:
            _stream_stdout(tail)
        if not streamed["n"] and resp.get("out"):
            _stream_stdout(resp["out"])
            if not resp["out"].endswith("\n"):
                _stream_stdout("\n")
        _print_exec_result(resp, echo_no_newline=True, include_out=False)
        if resp.get("cwd"):
            cwd = resp["cwd"]
        if not resp.get("ok"):
            continue
        if resp.get("rc", 0) != 0:
            print(f"[rc={resp.get('rc')}]", file=sys.stderr)
    return 0


def cmd_shell(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    return run_shell(target)


def _status_dict(target):
    s = rdp.get_session(target) or {}
    up = rdp.is_up(target)
    client = AgentClient(target)
    age = client.heartbeat_age()
    alive = False
    try:
        alive = client.alive(max_age=10.0) if age is not None else False
    except Exception:
        alive = False
    pv = pivotmod.pivot_status(target)
    return {
        "target": target,
        "rdp": {
            "up": bool(up),
            "display": s.get("display"),
            "pid": s.get("pid"),
            "gui": bool(s.get("gui")),
            "share": s.get("share"),
            "cwd": s.get("cwd") or "",
        },
        "agent": {
            "alive": bool(alive),
            "heartbeat_age": age,
        },
        "pivot": pv or None,
    }


def cmd_status(ns):
    tokens = list(ns.args)
    full = ns.full or ("--full" in tokens)
    tokens = [t for t in tokens if t != "--full"]
    target = _resolve_target(tokens, allow_none=True)
    as_json = bool(getattr(ns, "json", False))
    if not target:
        targets = _all_targets()
        if as_json:
            print(json.dumps([_status_dict(t) for t in targets], ensure_ascii=False, default=str))
            return 0
        if not targets:
            print("no sessions")
            return 0
        for t in targets:
            if full:
                _print_status_full(t)
            else:
                _print_status(t)
        return 0
    if as_json:
        print(json.dumps(_status_dict(target), ensure_ascii=False, default=str))
    elif full:
        _print_status_full(target)
    else:
        _print_status(target)
    return 0


def _all_targets():
    out = []
    if not SESSIONS.is_dir():
        return out
    for d in sorted(SESSIONS.iterdir()):
        if not d.is_dir():
            continue
        st = read_json(d / "session.json", {}) or {}
        if st.get("target"):
            out.append(st["target"])
        else:
            pv = read_json(d / "pivot.json", {}) or {}
            if pv.get("target"):
                out.append(pv["target"])
    return out


def _print_status(target):
    s = rdp.get_session(target)
    up = rdp.is_up(target)
    client = AgentClient(target)
    age = client.heartbeat_age()
    pv = pivotmod.pivot_status(target)
    print(f"target: {target}")
    print(f"  rdp:   {'up' if up else 'down'}" + (f" display={s.get('display')} pid={s.get('pid')} gui={s.get('gui')}" if s else ""))
    if age is None:
        print("  agent: no heartbeat")
    else:
        print(f"  agent: {'up' if client.alive(10.0) else 'stale'} (heartbeat {age:.1f}s ago)" + (f" cwd={s.get('cwd')}" if s.get("cwd") else ""))
    if pv and pv.get("status"):
        print(f"  pivot: {pv.get('status', '?')} alive={pv.get('alive')} mode={pv.get('mode')} iface={pv.get('interface')} via={pv.get('kali_ip')}:{pv.get('port')}" + (f" error={pv.get('error')}" if pv.get("error") else ""))
    else:
        print("  pivot: none")


def _print_status_full(target):
    _print_status(target)
    try:
        from .extras import _load_portfwd, socks_pid_file
        fwds = _load_portfwd(target)
        if fwds:
            print(f"  portfwd: {len(fwds)} actif(s)")
            for e in fwds:
                print(f"    127.0.0.1:{e['lport']} -> {e['dest']}")
        spf = socks_pid_file(target)
        if spf.exists():
            print("  socks5: actif")
    except Exception:
        pass
    try:
        from . import vault as vaultmod
        pw = os.environ.get("AIRDP_VAULT_PASSWORD") or vaultmod._KEY_CACHE.get("password")
        if pw and vaultmod.VAULT.exists():
            disc = vaultmod.vault_discovered(password=pw)
            cred_count = len(disc) if disc else 0
            active = vaultmod.get_active_cred(target, password=pw)
            pbs = [p for p in vaultmod.list_playbooks(target, password=pw) if not p.get("done")]
            print(f"  vault: {cred_count} cred(s) découvert(s)" + (f", actif={active.get('user')}" if active else ""))
            if pbs:
                print(f"  playbooks: {len(pbs)} en attente")
    except Exception:
        pass
    try:
        from .playbook import list_bg_jobs
        jobs = list_bg_jobs(target)
        running = [j for j in jobs if j.get("status") == "running"]
        done = [j for j in jobs if j.get("status") == "done"]
        if jobs:
            print(f"  jobs: {len(running)} en cours, {len(done)} terminé(s)")
    except Exception:
        pass
    try:
        from .extras import loot_files
        files = loot_files()
        if files:
            print(f"  loot: {len(files)} fichier(s)")
    except Exception:
        pass


def cmd_doctor(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens, allow_none=True)
    if getattr(ns, "deep", False) or getattr(ns, "json", False):
        from .diagnostics import doctor_deep, print_doctor_report

        rep = doctor_deep(target)
        print_doctor_report(rep, as_json=bool(getattr(ns, "json", False)))
        return 0 if rep.get("ok") else 1
    from .extras import doctor

    doctor(target)
    return 0


def cmd_spray(ns):
    from .nxc import run_spray

    targets = ns.targets
    users = ns.users if isinstance(ns.users, list) else [ns.users]
    passwords = ns.passwords if isinstance(ns.passwords, list) else [ns.passwords]
    run_spray(
        targets,
        users,
        passwords,
        protocol=ns.protocol,
        delay=ns.delay,
        jitter=ns.jitter,
    )
    return 0


def cmd_kerberoast(ns):
    from .ad import run_kerberoast

    tokens = list(ns.args)
    target = _resolve_target(tokens)
    run_kerberoast(target)
    return 0


def cmd_asreproast(ns):
    from .ad import run_asreproast

    tokens = list(ns.args)
    target = _resolve_target(tokens)
    run_asreproast(target)
    return 0


def cmd_enum(ns):
    from .ad import run_enum

    tokens = list(ns.args)
    target = _resolve_target(tokens)
    modules = tokens if tokens else None
    run_enum(target, modules=modules)
    return 0


def cmd_completion(ns):
    shell = ns.shell
    if shell == "bash":
        print(_bash_completion())
    elif shell == "zsh":
        print(_zsh_completion())
    else:
        print(f"unsupported shell: {shell}", file=sys.stderr)
        return 1
    return 0


def _bash_completion():
    cmds = [
        "up", "connect", "shell", "exec", "push", "pull", "upload", "download",
        "clip", "pivot", "status", "down", "sessions", "interactive", "doctor",
        "tools", "bootstrap", "spray", "kerberoast", "asreproast", "enum", "completion",
    ]
    return f'''# bash completion for airdp
_airdp() {{
    local cur prev cmds
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    cmds="{' '.join(cmds)}"

    if [[ $COMP_CWORD -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
        return 0
    fi

    case "${{COMP_WORDS[1]}}" in
        push|upload)
            COMPREPLY=( $(compgen -f -- "$cur") )
            ;;
        pull|download)
            COMPREPLY=()
            ;;
        pivot)
            COMPREPLY=( $(compgen -W "up down status log" -- "$cur") )
            ;;
        clip)
            COMPREPLY=( $(compgen -W "get set sync stop files putfile getfiles" -- "$cur") )
            ;;
        enum)
            COMPREPLY=( $(compgen -W "users groups computers trusts acls gpos spns" -- "$cur") )
            ;;
        spray)
            case "$prev" in
                --protocol) COMPREPLY=( $(compgen -W "smb ldap winrm rdp" -- "$cur") ) ;;
                *) COMPREPLY=() ;;
            esac
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh" -- "$cur") )
            ;;
        *)
            COMPREPLY=()
            ;;
    esac
    return 0
}}
complete -F _airdp airdp
'''


def _zsh_completion():
    return '''#compdef airdp
_airdp() {
    local -a subcmds
    subcmds=(
        'up:start RDP session and bootstrap agent'
        'connect:start RDP and open interactive shell'
        'shell:interactive Windows shell'
        'exec:execute a command on Windows'
        'push:upload a file'
        'pull:download a file'
        'clip:clipboard operations'
        'pivot:ligolo-ng pivot'
        'status:show session status'
        'down:stop session'
        'sessions:list sessions'
        'interactive:guided interactive console'
        'doctor:check environment'
        'tools:show helper binaries'
        'spray:password spraying via nxc'
        'kerberoast:extract TGS hashes'
        'asreproast:extract AS-REP hashes'
        'enum:AD enumeration via PowerView'
        'completion:generate shell completion'
    )

    if (( CURRENT == 2 )); then
        _describe 'subcommand' subcmds
        return
    fi

    case ${words[2]} in
        pivot)
            _values 'action' up down status log
            ;;
        clip)
            _values 'action' get set sync stop files putfile getfiles
            ;;
        enum)
            _values 'module' users groups computers trusts acls gpos spns
            ;;
        completion)
            _values 'shell' bash zsh
            ;;
        push|upload)
            _files
            ;;
        spray)
            _arguments \\
                '--protocol[protocol]:protocol:(smb ldap winrm rdp)' \\
                '--delay[delay between attempts]:seconds:' \\
                '--jitter[jitter]:seconds:' \\
                '*:targets:'
            ;;
    esac
}
_airdp "$@"
'''


def cmd_down(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    try:
        from .extras import stop_all_portfwd, stop_socks5

        stop_all_portfwd(target)
        stop_socks5(target)
    except Exception:
        pass
    try:
        clipmod.stop_sync(target)
    except Exception:
        pass
    try:
        pivotmod.pivot_down(target)
    except Exception:
        pass
    rdp.stop_session(target)
    print(f"[+] session stopped: {target}")
    return 0


def cmd_sessions(ns):
    targets = _all_targets()
    if not targets:
        print("no sessions")
        return 0
    for t in targets:
        _print_status(t)
    return 0


def cmd_tools(ns):
    args = [str(x).lower() for x in (getattr(ns, "args", None) or [])]
    if "verify" in args:
        ns.verify = True
    if "rebuild-manifest" in args or "rebuild" in args:
        ns.rebuild_manifest = True
    if "download-agent" in args:
        ns.download_agent = True
    if getattr(ns, "rebuild_manifest", False):
        try:
            p = security.generate_manifest()
            print(f"[+] manifeste régénéré: {p}")
        except Exception as e:
            print(f"[!] manifeste: {e}", file=sys.stderr)
            return 1
    if getattr(ns, "verify", False):
        rows = security.verify_all_tools()
        if getattr(ns, "json", False):
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            for r in rows:
                tag = "OK" if r.get("ok") else "FAIL"
                print(f"[{tag}] {r.get('path')}: {r.get('reason') or r.get('actual', '')[:16]}")
        return 0 if all(r.get("ok") for r in rows) else 1
    if getattr(ns, "download_agent", False):
        try:
            p = pivotmod.ensure_agent_exe()
            print(f"[+] ligolo windows agent: {p} ({p.stat().st_size} bytes)")
        except Exception as e:
            print(f"[!] agent.exe: {e}", file=sys.stderr)
            return 1
    else:
        p = pivotmod.AGENT_EXE
        if p.is_file() and p.stat().st_size > 0:
            print(f"[+] ligolo windows agent: {p} ({p.stat().st_size} bytes)")
        else:
            print(f"[WARN] agent.exe absent: {p} (utilisez --download-agent)", file=sys.stderr)
    try:
        print(f"[+] ligolo proxy: {pivotmod.find_proxy_bin()}")
    except Exception as e:
        print(f"[!] proxy: {e}", file=sys.stderr)
    return 0


def cmd_pivot(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    if not tokens:
        raise RuntimeError("usage: airdp pivot [target] up|down|status|log")
    action = tokens.pop(0).lower()
    if action in ("up", "start"):
        st = pivotmod.pivot_up(
            target,
            interface=ns.interface,
            port=ns.port,
            laddr=ns.laddr,
            kali_ip=ns.kali_ip,
            agent_timeout=ns.agent_timeout,
            proxy_bin=ns.proxy_bin,
            agent_exe=ns.agent_exe,
            mode=ns.mode,
            bind_port=ns.bind_port,
        )
        print(f"[+] pivot status: {st.get('status')}")
        return 0
    if action in ("down", "stop"):
        stopped = pivotmod.pivot_down(target)
        print("[+] pivot stopped" if stopped else "[*] pivot was not running")
        return 0
    if action == "status":
        st = pivotmod.pivot_status(target)
        if not st:
            print("pivot: none")
            return 0
        for k in ["status", "alive", "mode", "interface", "kali_ip", "port", "laddr", "bind_port", "agent_id", "pid", "log", "error"]:
            if k in st:
                print(f"{k}: {st[k]}")
        return 0
    if action == "log":
        print(tail(pivotmod.pivot_paths(target)["log"], 80))
        return 0
    if action == "doctor":
        from .diagnostics import pivot_doctor

        rep = pivot_doctor(target, ns.proxy_bin)
        if getattr(ns, "json", False):
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            for c in rep.get("checks", []):
                print(f"[{'OK' if c.get('ok') else 'WARN'}] {c.get('name')}: {c.get('detail')}")
            if rep.get("suggested_mode"):
                print(f"[i] mode suggéré: {rep['suggested_mode']}")
        return 0 if rep.get("ok") else 1
    raise RuntimeError("unknown pivot action: " + action)




def cmd_reconnect(ns):
    target = ns.target or last_target()
    if not target:
        raise RuntimeError("aucune cible spécifiée")
    parse_target(target)
    set_last_target(target)
    password = ns.password
    if password is None:
        password = os.environ.get(ns.password_env)
    if password is None:
        try:
            from . import resilience

            password = resilience.find_rdp_password(target)
        except Exception:
            password = None
    if password is None and sys.stdin.isatty():
        password = getpass.getpass(f"Password for {target}: ")
    session, new = rdp.reconnect_target(
        target,
        password=password,
        domain=ns.domain,
        gui=ns.gui,
        size=ns.size,
        extra_args=ns.extra,
        timeout=ns.bootstrap_timeout,
    )
    print(f"[+] session reconnectée: {target} display={session.get('display')} new={new} cwd={session.get('cwd') or ''}")
    try:
        from . import resilience

        post = resilience.post_connect(target)
        resumed = resilience.resume_interrupted_jobs(target) if new else []
        if post.get("clipboard_pid"):
            print(f"[*] clipboard sync daemon pid={post.get('clipboard_pid')}")
        if resumed:
            print(f"[*] {len(resumed)} job(s) interrompu(s) relancé(s)")
    except Exception:
        pass
    client = AgentClient(target)
    if client.alive(max_age=10.0) and not ns.no_clip_sync:
        try:
            pid = clipmod.start_sync(target)
            print(f"[*] clipboard sync daemon pid={pid}")
        except Exception:
            pass
    return 0 if client.alive(max_age=10.0) else 1


def cmd_script(ns):
    from . import automation

    target = ns.target
    if target:
        parse_target(target)
        set_last_target(target)
    else:
        try:
            target = last_target()
        except Exception:
            target = None
    out = None if ns.quiet else (lambda s: (sys.stdout.write(s), sys.stdout.flush()))
    res = automation.run_script(
        target=target,
        script_path=ns.script_file,
        text=ns.text,
        resume=bool(ns.resume),
        as_json=bool(ns.json),
        quiet=bool(ns.quiet),
        out=out,
        creds=_env_creds(),
        timeout=ns.timeout,
    )
    if ns.json:
        print(json.dumps(redact.redact_obj(res), ensure_ascii=False, default=str))
    elif not res.get("ok"):
        print(f"[!] script échoué: {res.get('error')}", file=sys.stderr)
    else:
        print(f"[+] script terminé ({res.get('steps')} étapes)")
    if not res.get("ok"):
        return int(res.get("rc") or 1)
    try:
        return int(res.get("rc") or 0)
    except Exception:
        return 0


def cmd_jobs(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    from .playbook import list_bg_jobs

    jobs = list_bg_jobs(target)
    if ns.json:
        print(json.dumps(jobs, ensure_ascii=False, default=str))
    else:
        if not jobs:
            print("aucun job")
        for j in jobs:
            extra = f" rc={j.get('rc')}" if j.get("status") == "done" else ""
            print(f"{j.get('id')}  {j.get('status')}{extra}  {str(j.get('command'))[:120]}")
    return 0


def cmd_loot(ns):
    from .extras import loot_files

    files = loot_files()
    rows = []
    for f in files:
        try:
            st = f.stat()
            rows.append({"name": f.name, "path": str(f), "size": st.st_size, "mtime": st.st_mtime})
        except Exception:
            continue
    if ns.json:
        print(json.dumps(rows, ensure_ascii=False))
    else:
        if not rows:
            print("loot vide")
        for r in rows:
            print(f"{r['size']:>10}  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['mtime']))}  {r['path']}")
    return 0


def cmd_creds(ns):
    from . import vault as vaultmod

    tokens = list(ns.args)
    target = _resolve_target(tokens, allow_none=True)
    sub = tokens[0].lower() if tokens else "list"
    try:
        items = vaultmod.vault_discovered()
    except Exception as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1
    if sub in ("clear", "none", "reset"):
        if target:
            vaultmod.clear_active_cred(target)
        print("[+] contexte d'authentification effacé")
        return 0
    if sub in ("use", "select", "set"):
        if not target or len(tokens) < 2:
            raise RuntimeError("usage: airdp creds [target] use <n|id>")
        arg = tokens[1]
        chosen = None
        if arg.isdigit() and 1 <= int(arg) <= len(items):
            chosen = items[int(arg) - 1]
        else:
            chosen = next((e for e in items if e.get("id") == arg), None)
        if not chosen:
            print("[!] identifiant introuvable", file=sys.stderr)
            return 1
        vaultmod.set_active_cred(target, chosen.get("id"))
        login = (f"{chosen.get('domain')}\\" if chosen.get("domain") else "") + str(chosen.get("user") or "")
        print(f"[+] contexte d'auth actif: {login} ({chosen.get('kind', 'cred')})")
        return 0
    active = None
    if target:
        try:
            active = vaultmod.get_active_cred(target)
        except Exception:
            active = None
    reveal_all = bool(sub in ("show", "reveal", "--show", "-s"))
    reveal_idx = None
    if reveal_all and len(tokens) > 1:
        try:
            reveal_idx = int(tokens[1])
        except Exception:
            reveal_idx = None
    rows = []
    for i, e in enumerate(items, 1):
        reveal = reveal_all and (reveal_idx is None or reveal_idx == i)
        secret = e.get("password") or e.get("hash") or ""
        if secret and not reveal:
            secret = "***"
        rows.append({
            "index": i,
            "id": e.get("id"),
            "domain": e.get("domain", ""),
            "user": e.get("user", ""),
            "kind": e.get("kind", "cred"),
            "secret": secret,
            "host": e.get("host", ""),
            "protocol": e.get("protocol", ""),
            "pwned": bool(e.get("pwned")),
            "active": bool(active and e.get("id") == active.get("id")),
        })
    if ns.json:
        print(json.dumps(rows, ensure_ascii=False))
    else:
        if not rows:
            print("aucun identifiant découvert dans le coffre")
        for r in rows:
            login = (f"{r['domain']}\\" if r["domain"] else "") + r["user"]
            mark = "*" if r["active"] else " "
            tag = " (Pwn3d!)" if r["pwned"] else ""
            print(f"[{r['index']}]{mark} {r['kind']:<8} {login}:{r['secret']} [{r['protocol']} {r['host']}]{tag}".rstrip())
    return 0


def cmd_playbook(ns):
    from . import vault as vaultmod

    tokens = list(ns.args)
    target = _resolve_target(tokens, allow_none=True)
    if not target:
        raise RuntimeError("aucune cible définie")
    sub = tokens[0].lower() if tokens else "list"
    try:
        all_entries = vaultmod.list_playbooks(target, include_done=True)
    except Exception as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1
    if sub in ("list", "ls", "playbooks", "playbook") or not tokens:
        if ns.json:
            print(json.dumps(all_entries, ensure_ascii=False, default=str))
        else:
            if not all_entries:
                print("aucun playbook pour cette cible")
            for i, e in enumerate(all_entries, 1):
                state = "OK" if e.get("done") else "  "
                print(f"[{i}] [{state}] {e.get('id')}  {e.get('command')}  — {e.get('reason', '')}")
        return 0
    if sub in ("done", "undo"):
        if len(tokens) < 2:
            raise RuntimeError("usage: airdp playbook [target] done|undo <n|id>")
        arg = tokens[1]
        entry = None
        if arg.isdigit() and 1 <= int(arg) <= len(all_entries):
            entry = all_entries[int(arg) - 1]
        else:
            entry = next((e for e in all_entries if e.get("id") == arg), None)
        if not entry:
            print("[!] playbook introuvable", file=sys.stderr)
            return 1
        vaultmod.mark_playbook_done(entry.get("id"), sub == "done")
        print(f"[+] playbook {'marqué terminé' if sub == 'done' else 'réouvert'}: {entry.get('command')}")
        return 0
    if sub == "run":
        if len(tokens) < 2:
            raise RuntimeError("usage: airdp playbook [target] run <n|id|all> [--yes]")
        arg = tokens[1]
        selected = []
        if arg.lower() in ("all", "--all"):
            selected = [e for e in all_entries if not e.get("done")]
            if selected and "--yes" not in tokens and "-y" not in tokens:
                if not sys.stdin.isatty():
                    print("[!] exécution non interactive refusée : ajoutez --yes", file=sys.stderr)
                    return 1
                ans = input(f"Exécuter {len(selected)} playbook(s) en attente ? [y/N] ").strip().lower()
                if ans not in ("y", "yes", "o", "oui"):
                    print("[*] exécution annulée")
                    return 0
        elif arg.isdigit() and 1 <= int(arg) <= len(all_entries):
            selected = [all_entries[int(arg) - 1]]
        else:
            selected = [e for e in all_entries if e.get("id") == arg]
        if not selected:
            print("[*] aucun playbook à exécuter")
            return 0
        from .interactive import AirDPConsole

        ec = _env_creds()
        win_user, win_pass, win_domain = (ec[0], ec[1], ec[2]) if ec else ("", "", "")
        win_login = f"{win_domain}\\{win_user}" if win_domain else win_user
        console = AirDPConsole(target, "", "", win_login, win_domain, win_user, win_pass)
        failed = 0
        for e in selected:
            print(f"[*] playbook: {e.get('command')} — {e.get('reason', '')}")
            try:
                rc = console._playbook_execute(e)
            except KeyboardInterrupt:
                print("\n[!] playbook interrompu", file=sys.stderr)
                return 130
            except Exception as ex:
                print(f"[!] {ex}", file=sys.stderr)
                failed += 1
                continue
            if rc in (0, None):
                vaultmod.mark_playbook_done(e.get("id"), True)
                print(f"[+] playbook terminé: {e.get('command')}")
            else:
                failed += 1
                print(f"[!] playbook rc={rc} (laissé en attente)", file=sys.stderr)
        return 1 if failed else 0
    raise RuntimeError("unknown playbook action: " + sub)


def cmd_metrics(ns):
    if getattr(ns, "reset", False):
        metrics.reset()
        print("[+] métriques réinitialisées")
        return 0
    data = metrics.snapshot()
    if getattr(ns, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        for line in metrics.summary_lines(data):
            print(line)
    return 0


def cmd_journal(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens, allow_none=True)
    if not target:
        raise RuntimeError("aucune cible définie")
    sub = tokens[0].lower() if tokens else "show"
    from . import journal as journalmod

    if sub in ("export", "html", "md", "markdown", "json") or getattr(ns, "html", False) or getattr(ns, "md", False) or getattr(ns, "json", False):
        if getattr(ns, "html", False) or sub == "html":
            fmt = "html"
        elif getattr(ns, "md", False) or sub in ("md", "markdown"):
            fmt = "md"
        elif getattr(ns, "json", False) or sub == "json":
            fmt = "json"
        else:
            fmt = tokens[1] if len(tokens) > 1 else "md"
        out_path = getattr(ns, "output", None) or (tokens[2] if len(tokens) > 2 else None)
        content, count = journalmod.export_journal(target, fmt=fmt, output=out_path)
        if out_path:
            print(f"[+] journal exporté: {out_path} ({count} entrées)")
        else:
            print(content)
        return 0
    if sub == "show":
        content, count = journalmod.export_journal(target, fmt="md")
        print(content)
        return 0
    if sub in ("encrypt", "chiffrer"):
        from .extras import encrypt_journal

        ok, nbytes, path = encrypt_journal(target, delete_plain=("--delete" in tokens))
        print(f"[+] journal chiffré: {path} ({nbytes} octets)" if ok else "[*] aucun journal en clair")
        return 0
    if sub in ("decrypt", "dechiffrer"):
        from .extras import decrypt_journal_text

        text = decrypt_journal_text(target)
        if text is None:
            print("[*] aucun journal chiffré")
        else:
            print(text)
        return 0
    if sub in ("search", "grep"):
        term = " ".join(tokens[1:]).lower()
        content, _count = journalmod.export_journal(target, fmt="jsonl")
        matches = [ln for ln in content.splitlines() if term and term in ln.lower()]
        print("\n".join(matches[-100:]))
        return 0
    raise RuntimeError("unknown journal action: " + sub)


def cmd_memexec(ns):
    from . import catalog

    target = ns.target or last_target()
    if not target:
        raise RuntimeError("aucune cible définie (utilisez --target ou connectez une session)")
    parse_target(target)
    set_last_target(target)
    rc = catalog.run_tool(
        target,
        ns.tool,
        getattr(ns, "args", None),
        assembly_type=getattr(ns, "type", None),
        method=getattr(ns, "method", None),
    )
    return 0 if rc in (0, None) else int(rc)


def cmd_catalog(ns):
    from . import catalog

    rows = catalog.list_tools()
    if getattr(ns, "json", False):
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    for r in rows:
        tag = "OK" if r.get("available") else "WARN"
        hint = f"  [{r.get('args_hint')}]" if r.get("args_hint") else ""
        print(f"[{tag}] {r.get('name'):<12} {r.get('kind'):<18} {r.get('description', '')}{hint}")
    return 0


def cmd_report(ns):
    from . import report as reportmod

    tokens = list(getattr(ns, "args", None) or [])
    fmt = getattr(ns, "format", None)
    if fmt is None:
        for cand in list(tokens):
            if cand.lower() in ("md", "markdown", "html", "htm", "json"):
                fmt = cand.lower()
                tokens.remove(cand)
                break
    target = _resolve_target(tokens, allow_none=True)
    if not target:
        raise RuntimeError("aucune cible définie pour le rapport")
    path, data = reportmod.generate_report(target, fmt=fmt or "md", output=getattr(ns, "output", None))
    print(f"[+] rapport généré: {path} ({len(data.get('loot') or [])} loot, {len(data.get('credentials') or [])} creds)")
    return 0


def cmd_bundle(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens, allow_none=True)
    from .diagnostics import build_debug_bundle

    out = build_debug_bundle(target=target, output=getattr(ns, "output", None))
    if getattr(ns, "json", False):
        print(json.dumps({"bundle": str(out)}, ensure_ascii=False))
    else:
        print(f"[+] bundle de debug: {out}")
    return 0


def cmd_secret(ns):
    tokens = list(ns.args)
    sub = tokens[0].lower() if tokens else "list"
    if sub in ("set", "add"):
        if len(tokens) < 3:
            raise RuntimeError("usage: airdp secret set <KEY> <VALUE>")
        security.secret_set(tokens[1], " ".join(tokens[2:]))
        print(f"[+] secret {tokens[1]} enregistré dans {security.secrets_file()}")
        return 0
    if sub in ("delete", "del", "rm"):
        if len(tokens) < 2:
            raise RuntimeError("usage: airdp secret delete <KEY>")
        ok = security.secret_delete(tokens[1])
        print("[+] secret supprimé" if ok else "[*] secret introuvable")
        return 0
    rows = security.secret_list(reveal=bool(getattr(ns, "reveal", False)))
    if getattr(ns, "json", False):
        print(json.dumps(rows, ensure_ascii=False))
    else:
        if not rows:
            print("aucun secret protégé")
        for r in rows:
            print(f"{r['key']}={r['value']}")
    return 0


def cmd_vault(ns):
    from . import vault as vaultmod

    tokens = list(ns.args)
    sub = tokens[0].lower() if tokens else "status"
    if sub == "lock":
        vaultmod.lock_vault()
        print("[+] coffre verrouillé (mot de passe oublié de la mémoire)")
        return 0
    if sub == "unlock":
        target = _resolve_target(tokens[1:], allow_none=True)
        try:
            if target:
                vaultmod.vault_get(target)
            else:
                vaultmod.vault_discovered()
            print("[+] coffre déverrouillé")
            return 0
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            return 1
    if sub == "keyring":
        act = tokens[1].lower() if len(tokens) > 1 else "status"
        from .util import set_config

        if act in ("set", "enable"):
            pw = os.environ.get("AIRDP_VAULT_PASSWORD") or getpass.getpass("Mot de passe maître : ")
            ok = vaultmod._keyring_set(pw)
            if ok:
                set_config("vault_keyring", True)
            print("[+] clé stockée dans le keyring système (opt-in activé)" if ok else "[!] keyring indisponible")
            return 0 if ok else 1
        if act in ("clear", "delete", "disable"):
            ok = vaultmod._keyring_clear()
            set_config("vault_keyring", False)
            print("[+] entrée keyring supprimée et keyring désactivé" if ok else "[!] keyring indisponible/absente (désactivé)")
            return 0 if ok else 1
        have = bool(vaultmod._keyring_get()) if vaultmod._keyring_enabled() else False
        print(f"keyring: {'actif' if have else 'inactif/aucune entrée'} (opt-in={'oui' if vaultmod._keyring_enabled() else 'non'})")
        return 0
    print(f"vault: fichier={'oui' if vaultmod.VAULT.exists() else 'non'} cache={'oui' if vaultmod._KEY_CACHE.get('password') else 'non'}")
    return 0


def cmd_config(ns):
    from .util import read_config, set_config

    tokens = list(ns.args)
    sub = tokens[0].lower() if tokens else "list"
    if sub == "set":
        if len(tokens) < 3:
            raise RuntimeError("usage: airdp config set <clé> <valeur>")
        set_config(tokens[1], " ".join(tokens[2:]))
        print(f"[+] config {tokens[1]} = {' '.join(tokens[2:])}")
        return 0
    if sub == "get":
        if len(tokens) < 2:
            raise RuntimeError("usage: airdp config get <clé>")
        val = read_config().get(tokens[1])
        if getattr(ns, "json", False):
            print(json.dumps({"key": tokens[1], "value": val}, ensure_ascii=False))
        else:
            print(val if val is not None else "")
        return 0
    cfg = read_config()
    if getattr(ns, "json", False):
        print(json.dumps(cfg, ensure_ascii=False, indent=2, default=str))
    else:
        for k, v in cfg.items():
            print(f"{k} = {v}")
    return 0


def cmd_sync(ns):
    from . import filesync

    tokens = list(ns.args)
    target = _resolve_target(tokens, prefer_file=True)
    if len(tokens) < 2:
        raise RuntimeError("usage: airdp sync [target] <local_dir> <remote_dir> [--direction up|down]")
    local_dir, remote_dir = tokens[0], tokens[1]
    client = AgentClient(target)
    if not client.alive(max_age=10.0):
        raise RuntimeError("Windows agent is not responding")
    excludes = getattr(ns, "exclude", None) or []
    rate = _rate_bytes(ns) if hasattr(ns, "rate_limit") else None
    res = filesync.sync_directory(
        client,
        target,
        local_dir,
        remote_dir,
        direction=getattr(ns, "direction", "up"),
        excludes=excludes,
        dry_run=bool(getattr(ns, "dry_run", False)),
        force=bool(getattr(ns, "force", False)),
        parallel=int(getattr(ns, "parallel", 1)),
        rate_limit=rate,
        progress=not bool(getattr(ns, "json", False)),
        use_mtime=bool(getattr(ns, "use_mtime", False)),
        checksum=bool(getattr(ns, "checksum", False)),
    )
    if getattr(ns, "json", False):
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    elif res.get("dry_run"):
        print(f"[*] dry-run: {res.get('count')} action(s)")
        for a in res.get("actions") or []:
            print(f"  {a['action']:<8} {a['path']} ({a['size']} octets)")
    else:
        print(f"[+] sync {res.get('direction')}: {res.get('done')} OK, {res.get('failed')} erreur(s), {res.get('bytes')} octets")
        for e in res.get("errors") or []:
            print(f"[!] {e.get('path')}: {e.get('error')}", file=sys.stderr)
    return 0 if not res.get("failed") else 1


def cmd_diff(ns):
    from . import filesync

    tokens = list(ns.args)
    target = _resolve_target(tokens, prefer_file=True)
    if len(tokens) < 2:
        raise RuntimeError("usage: airdp diff [target] <local_dir> <remote_dir>")
    client = AgentClient(target)
    if not client.alive(max_age=10.0):
        raise RuntimeError("Windows agent is not responding")
    res = filesync.diff_directory(
        client,
        tokens[0],
        tokens[1],
        excludes=getattr(ns, "exclude", None) or [],
        use_mtime=bool(getattr(ns, "use_mtime", False)),
        checksum=bool(getattr(ns, "checksum", False)),
    )
    if getattr(ns, "json", False):
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    else:
        s = res["summary"]
        print(f"added={s['added']} changed={s['changed']} removed={s['removed']} same={s['same']} excluded={len(res['excluded'])}")
        for a in res["added"]:
            print(f"  + {a['path']} ({a['size']} octets)")
        for c in res["changed"]:
            print(f"  ~ {c['path']} ({c['local_size']} -> {c['remote_size']} octets)")
        for r in res["removed"]:
            print(f"  - {r['path']} ({r['size']} octets)")
    return 0


def cmd_version(ns):
    from . import release

    ver = release.get_version()
    if getattr(ns, "json", False):
        print(json.dumps({"version": ver}, ensure_ascii=False))
    else:
        print(ver)
    return 0


def cmd_release(ns):
    from . import release

    res = release.build_release(output_dir=getattr(ns, "output", None), version=getattr(ns, "version", None))
    if getattr(ns, "json", False):
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"[+] release {res['version']}: {res['archive']}")
        print(f"    sha256: {res['sha256']}")
        print(f"    sums: {res['sums']}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="airdp",
        description="AirDP: RDP as a CLI session (agent over RDP shared drive, clipboard, ligolo pivot)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    up = sub.add_parser("up", help="start RDP session in background and bootstrap Windows agent")
    up.add_argument("target", help="user@host[:port] or DOMAIN\\user@host[:port]")
    _add_conn_options(up)

    con = sub.add_parser("connect", help="start RDP session and open an interactive shell")
    con.add_argument("target")
    _add_conn_options(con)

    bs = sub.add_parser("bootstrap", help="(re)start the Windows agent in the running RDP session")
    bs.add_argument("args", nargs="*")
    bs.add_argument("--timeout", type=float, default=40.0)
    bs.add_argument("--no-clip-sync", action="store_true")

    sh = sub.add_parser("shell", help="interactive Windows shell over the RDP session")
    sh.add_argument("args", nargs="*")

    ex = sub.add_parser("exec", help="execute a command on the Windows host")
    ex.add_argument("args", nargs="*")
    ex.add_argument("--timeout", type=float, default=60.0)
    ex.add_argument("--json", action="store_true")

    cl = sub.add_parser("clip", help="clipboard get/set/sync/stop")
    cl.add_argument("args", nargs="*")

    def _transfer_opts(sp):
        sp.add_argument("--parallel", type=int, default=1, help="transfert multi-chunks (N chunks)")
        sp.add_argument("--rate-limit", type=float, default=None, help="limite de bande passante en Ko/s")
        sp.add_argument("--direct", action="store_true", help="téléchargement direct via tunnel sans fichier temporaire")

    pu = sub.add_parser("push", help="upload a local file through the RDP shared drive")
    pu.add_argument("args", nargs="*")
    _transfer_opts(pu)

    pl = sub.add_parser("pull", help="download a remote file through the RDP shared drive")
    pl.add_argument("args", nargs="*")
    _transfer_opts(pl)

    upld = sub.add_parser("upload", help="upload a local file (alias of push)")
    upld.add_argument("args", nargs="*")
    _transfer_opts(upld)

    dnld = sub.add_parser("download", help="download a remote file (alias of pull)")
    dnld.add_argument("args", nargs="*")
    _transfer_opts(dnld)

    pv = sub.add_parser("pivot", help="ligolo-ng pivot through the RDP host")
    pv.add_argument("args", nargs="*")
    pv.add_argument("--interface", default="airdp")
    pv.add_argument("--port", type=int, default=11601)
    pv.add_argument("--laddr", default=None)
    pv.add_argument("--kali-ip", default=None)
    pv.add_argument("--agent-timeout", type=int, default=45)
    pv.add_argument("--proxy-bin", default=None)
    pv.add_argument("--agent-exe", default=None)
    pv.add_argument("--mode", choices=["auto", "reverse", "bind", "rdp"], default="auto")
    pv.add_argument("--bind-port", type=int, default=11443)
    pv.add_argument("--json", action="store_true")

    st = sub.add_parser("status", help="show session status")
    st.add_argument("args", nargs="*")
    st.add_argument("--full", action="store_true", help="detailed dashboard view")
    st.add_argument("--json", action="store_true")

    dn = sub.add_parser("down", help="stop the RDP session, clipboard sync and pivot")
    dn.add_argument("args", nargs="*")

    sub.add_parser("sessions", help="list sessions")

    sub.add_parser("interactive", help="guided interactive setup + AirDP console")

    doc = sub.add_parser("doctor", help="check environment, tools and session state")
    doc.add_argument("args", nargs="*")
    doc.add_argument("--deep", action="store_true")
    doc.add_argument("--json", action="store_true")

    tl = sub.add_parser("tools", help="show/fetch helper binaries")
    tl.add_argument("args", nargs="*")
    tl.add_argument("--download-agent", action="store_true")
    tl.add_argument("--verify", action="store_true")
    tl.add_argument("--rebuild-manifest", action="store_true")
    tl.add_argument("--json", action="store_true")

    rc = sub.add_parser("reconnect", help="reconnect RDP/agent en conservant l'état de session")
    rc.add_argument("target", nargs="?")
    _add_conn_options(rc)

    sc = sub.add_parser("script", help="exécuter un script AirDP automatisé")
    sc.add_argument("target", nargs="?", default=None)
    sc.add_argument("-f", "--file", dest="script_file", default=None)
    sc.add_argument("--text", default=None)
    sc.add_argument("--resume", action="store_true")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--quiet", action="store_true")
    sc.add_argument("--timeout", type=float, default=300.0)
    rn = sub.add_parser("run", help="alias de script")
    rn.add_argument("target", nargs="?", default=None)
    rn.add_argument("-f", "--file", dest="script_file", default=None)
    rn.add_argument("--text", default=None)
    rn.add_argument("--resume", action="store_true")
    rn.add_argument("--json", action="store_true")
    rn.add_argument("--quiet", action="store_true")
    rn.add_argument("--timeout", type=float, default=300.0)

    jb = sub.add_parser("jobs", help="lister les jobs Windows en arrière-plan")
    jb.add_argument("args", nargs="*")
    jb.add_argument("--json", action="store_true")

    lt = sub.add_parser("loot", help="lister les fichiers récupérés")
    lt.add_argument("args", nargs="*")
    lt.add_argument("--json", action="store_true")

    cr = sub.add_parser("creds", help="gérer les identifiants découverts")
    cr.add_argument("args", nargs="*")
    cr.add_argument("--json", action="store_true")

    pb = sub.add_parser("playbook", help="gérer les playbooks")
    pb.add_argument("args", nargs="*")
    pb.add_argument("--json", action="store_true")

    mt = sub.add_parser("metrics", help="afficher les métriques")
    mt.add_argument("--json", action="store_true")
    mt.add_argument("--reset", action="store_true")

    jr = sub.add_parser("journal", help="journal d'audit (export/show/encrypt/decrypt/search)")
    jr.add_argument("args", nargs="*")
    jr.add_argument("--output", default=None)
    jr.add_argument("--html", action="store_true")
    jr.add_argument("--md", "--markdown", dest="md", action="store_true")
    jr.add_argument("--json", action="store_true")

    mx = sub.add_parser("memexec", help="exécuter un outil .NET/PS1 en mémoire (catalogue ou chemin)")
    mx.add_argument("tool", help="nom du catalogue ou chemin local")
    mx.add_argument("args", nargs=argparse.REMAINDER, help="arguments de l'outil")
    mx.add_argument("--target", default=None)
    mx.add_argument("--type", default=None, help="type .NET explicite (pour DLL)")
    mx.add_argument("--method", default=None, help="méthode .NET explicite (pour DLL)")

    ct = sub.add_parser("catalog", help="lister les outils mémoire disponibles")
    ct.add_argument("--json", action="store_true")

    rp = sub.add_parser("report", help="générer un rapport de mission HTML/Markdown/JSON")
    rp.add_argument("args", nargs="*")
    rp.add_argument("--format", choices=["md", "markdown", "html", "htm", "json"], default=None)
    rp.add_argument("--output", default=None)

    bd = sub.add_parser("bundle", help="générer un bundle de diagnostic")
    bd.add_argument("args", nargs="*")
    bd.add_argument("--output", default=None)
    bd.add_argument("--json", action="store_true")

    sec = sub.add_parser("secret", help="gérer les secrets protégés (~/.airdp/secrets.json)")
    sec.add_argument("args", nargs="*")
    sec.add_argument("--reveal", action="store_true")
    sec.add_argument("--json", action="store_true")

    va = sub.add_parser("vault", help="verrouiller/déverrouiller le coffre et keyring")
    va.add_argument("args", nargs="*")

    cf = sub.add_parser("config", help="lire/modifier la configuration")
    cf.add_argument("args", nargs="*")
    cf.add_argument("--json", action="store_true")

    sy = sub.add_parser("sync", help="synchroniser un répertoire local/distant")
    sy.add_argument("args", nargs="*")
    sy.add_argument("--direction", choices=["up", "down"], default="up")
    sy.add_argument("--exclude", action="append", default=[])
    sy.add_argument("--dry-run", action="store_true")
    sy.add_argument("--force", action="store_true")
    sy.add_argument("--use-mtime", action="store_true")
    sy.add_argument("--checksum", action="store_true")
    sy.add_argument("--parallel", type=int, default=1)
    sy.add_argument("--rate-limit", type=float, default=None)
    sy.add_argument("--json", action="store_true")

    df = sub.add_parser("diff", help="comparer un répertoire local et distant")
    df.add_argument("args", nargs="*")
    df.add_argument("--exclude", action="append", default=[])
    df.add_argument("--use-mtime", action="store_true")
    df.add_argument("--checksum", action="store_true")
    df.add_argument("--json", action="store_true")

    vr = sub.add_parser("version", help="afficher la version")
    vr.add_argument("--json", action="store_true")

    rl = sub.add_parser("release", help="construire une release reproductible")
    rl.add_argument("--output", default=None)
    rl.add_argument("--version", default=None)
    rl.add_argument("--json", action="store_true")

    sp = sub.add_parser("spray", help="password spraying via nxc")
    sp.add_argument("targets", nargs="+", help="target host(s) or CIDR")
    sp.add_argument("-u", "--users", nargs="+", required=True, help="username(s)")
    sp.add_argument("-p", "--passwords", nargs="+", required=True, help="password(s)")
    sp.add_argument("--protocol", default="smb", choices=["smb", "ldap", "winrm", "rdp"])
    sp.add_argument("--delay", type=float, default=0, help="delay between attempts (seconds)")
    sp.add_argument("--jitter", type=float, default=0, help="random jitter (seconds)")

    kr = sub.add_parser("kerberoast", help="extract Kerberos TGS hashes")
    kr.add_argument("args", nargs="*")

    ar = sub.add_parser("asreproast", help="extract AS-REP hashes")
    ar.add_argument("args", nargs="*")

    en = sub.add_parser("enum", help="AD enumeration via PowerView")
    en.add_argument("args", nargs="*", help="modules: users groups computers trusts acls gpos spns")

    comp = sub.add_parser("completion", help="generate shell completion script")
    comp.add_argument("shell", choices=["bash", "zsh"])

    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    verbose = "--verbose" in argv
    debug = "--debug" in argv
    if verbose or debug:
        argv = [a for a in argv if a not in ("--verbose", "--debug")]
    try:
        security.load_protected_secrets()
        redact.register_env_secrets()
        from .util import setup_logging

        setup_logging(verbose=verbose, debug=debug)
    except Exception:
        pass
    try:
        if not argv or argv[0] in ("interactive", "menu"):
            from .interactive import run_interactive

            return run_interactive()
        if argv and argv[0] == "_task-follow":
            if len(argv) < 3:
                return 2
            from . import tasks

            target, tid = argv[1], argv[2]
            meta = tasks.get_task(target, tid) or {}
            print(f"[*] AirDP - tâche {tid} ({meta.get('name', '')})")
            rc = tasks.attach_task(target, tid)
            print(f"\n[+] Tâche terminée (rc={rc})")
            if sys.stdin.isatty():
                try:
                    input("Appuyez sur Entrée pour fermer cette fenêtre...")
                except (EOFError, KeyboardInterrupt):
                    pass
            return 0 if rc in (0, None) else int(rc)
        if argv and argv[0] == "_watchdog":
            from .watchdog import run_watchdog

            interval = float(argv[2]) if len(argv) > 2 else 15.0
            run_watchdog(argv[1], interval)
            return 0
        if argv and argv[0] == "_socksd":
            from .extras import run_socks5

            port = int(argv[2]) if len(argv) > 2 else 1080
            run_socks5(argv[1], port)
            return 0
        if argv and argv[0] == "_portfwd":
            from .extras import run_portfwd

            if len(argv) < 5:
                return 1
            run_portfwd(argv[1], int(argv[2]), argv[3], int(argv[4]))
            return 0
        if argv and argv[0] == "_gateway":
            from .gateway import run_gateway

            return run_gateway()
        if argv and argv[0] == "_broker":
            from .broker import run_broker

            return run_broker(argv[1])
        if argv and argv[0] == "_keepalive":
            from .keepalive import run_keepalive

            interval = float(argv[2]) if len(argv) > 2 else 5.0
            run_keepalive(argv[1], interval)
            return 0
        if argv and argv[0] == "_clipd":
            target = argv[1]
            interval = float(argv[2]) if len(argv) > 2 else 0.8
            clipmod.run_sync(target, interval)
            return 0
        if argv and argv[0] == "_pivotd":
            hp = argparse.ArgumentParser(add_help=False)
            hp.add_argument("--target", required=True)
            hp.add_argument("--interface", required=True)
            hp.add_argument("--laddr", required=True)
            hp.add_argument("--port", type=int, required=True)
            hp.add_argument("--kali-ip", required=True)
            hp.add_argument("--agent-timeout", type=int, default=45)
            hp.add_argument("--proxy-bin", default=None)
            hp.add_argument("--agent-exe", default=None)
            hp.add_argument("--sudo-mode", default="root")
            hp.add_argument("--mode", default="reverse")
            hp.add_argument("--bind-port", type=int, default=11443)
            hns = hp.parse_args(argv[1:])
            pivotmod.PivotDaemon(hns).run()
            return 0
        parser = build_parser()
        ns = parser.parse_args(argv)
        dispatch = {
            "up": cmd_up,
            "connect": cmd_connect,
            "bootstrap": cmd_bootstrap,
            "shell": cmd_shell,
            "exec": cmd_exec,
            "clip": cmd_clip,
            "push": cmd_push,
            "pull": cmd_pull,
            "upload": cmd_push,
            "download": cmd_pull,
            "pivot": cmd_pivot,
            "status": cmd_status,
            "down": cmd_down,
            "doctor": cmd_doctor,
            "sessions": cmd_sessions,
            "tools": cmd_tools,
            "spray": cmd_spray,
            "kerberoast": cmd_kerberoast,
            "asreproast": cmd_asreproast,
            "enum": cmd_enum,
            "completion": cmd_completion,
            "reconnect": cmd_reconnect,
            "script": cmd_script,
            "run": cmd_script,
            "jobs": cmd_jobs,
            "loot": cmd_loot,
            "creds": cmd_creds,
            "playbook": cmd_playbook,
            "metrics": cmd_metrics,
            "journal": cmd_journal,
            "memexec": cmd_memexec,
            "catalog": cmd_catalog,
            "report": cmd_report,
            "bundle": cmd_bundle,
            "secret": cmd_secret,
            "vault": cmd_vault,
            "config": cmd_config,
            "sync": cmd_sync,
            "diff": cmd_diff,
            "version": cmd_version,
            "release": cmd_release,
            "interactive": lambda ns: __import__("airdp_lib.interactive", fromlist=["run_interactive"]).run_interactive(),
        }
        return dispatch[ns.cmd](ns)
    except KeyboardInterrupt:
        return 130
    except (RuntimeError, TimeoutError, ValueError, OSError) as e:
        print(f"[-] {e}", file=sys.stderr)
        return 1
