import argparse
import getpass
import os
import shlex
import shutil
import sys
import time
from pathlib import Path

from . import clipboard as clipmod
from . import pivot as pivotmod
from . import rdp
from .agent import AgentClient
from .util import (
    BASE,
    SESSIONS,
    ensure_dirs,
    last_target,
    parse_target,
    pid_alive,
    ps_quote as _ps_quote,
    read_json,
    session_dir,
    set_last_target,
    tail,
    write_json_atomic,
)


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


_COMPRESSED_EXT = {".zip", ".7z", ".rar", ".gz", ".xz", ".bz2", ".png", ".jpg", ".jpeg", ".gif", ".mp4", ".mkv", ".mp3", ".pdf", ".docx", ".xlsx", ".pptx"}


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
    return "@" in tok


def _resolve_target(tokens, allow_none=False):
    target = None
    if tokens and _looks_target(tokens[0]) and tokens[0] not in ("get", "set", "sync", "stop", "up", "down", "status", "log"):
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
        sys.stdout.write(text)
        sys.stdout.flush()
    except Exception:
        pass


def _print_exec_result(resp, echo_no_newline=True, include_out=True, include_err=True):
    if include_out and resp.get("out"):
        sys.stdout.write(resp["out"])
        if echo_no_newline and not resp["out"].endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
    if include_err and resp.get("err"):
        sys.stderr.write(resp["err"])
        if not resp["err"].endswith("\n"):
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
    try:
        resp = client.exec(cmd, timeout=ns.timeout, stream_cb=_stream_stdout, engine="auto")
    except KeyboardInterrupt:
        print("\n[!] commande annulée", file=sys.stderr)
        return 130
    _print_exec_result(resp, include_out=False)
    if not resp.get("ok"):
        return 1
    return resp.get("rc", 0)


def _push_file(target, local, remote=None, creds=None):
    import tempfile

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
            _push_file(target, zip_path, rzip, creds=creds)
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
        return
    t0 = time.time()
    nbytes = local_path.stat().st_size
    used = "rdp-share"
    done = False
    try:
        from .transfer import agent_push_file

        agent_push_file(client, target, local_path, remote)
        done = True
        used = "agent tunnel"
    except Exception:
        pass
    if not done:
        try:
            from .transfer import http_push_file

            http_push_file(client, target, local_path, remote)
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
            import tempfile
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
    h_local = _local_sha256(local_path)
    h_remote = _remote_sha256(client, remote)
    print(f"[+] pushed {local_path} -> {remote} ({used}){_speed_text(nbytes, elapsed)}")
    if h_remote:
        if h_remote == h_local:
            print("[+] sha256 OK")
        else:
            print(f"[!] sha256 différent local={h_local} remote={h_remote}", file=sys.stderr)


def _pull_file(target, remote, local=None, creds=None):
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
        import tempfile

        ps = (
            "$src = " + _ps_quote(remote) + "; if (-not [System.IO.Path]::IsPathRooted($src)) { $src = Join-Path (Get-Location).Path $src }; "
            "$tmp = Join-Path $env:TEMP " + _ps_quote(f"airdp_dl_{time.time_ns()}.zip") + "; "
            "Compress-Archive -LiteralPath $src -DestinationPath $tmp -Force; Write-Output $tmp"
        )
        r = client.exec(ps, timeout=300.0)
        if not r.get("ok") or r.get("rc", 0) != 0:
            raise RuntimeError("compress failed: " + (r.get("err") or r.get("out") or ""))
        win_zip = (r.get("out") or "").strip().splitlines()[-1].strip()
        tmpdir = Path(tempfile.mkdtemp(prefix="airdp_unzip_"))
        try:
            lzip = tmpdir / "dl.zip"
            _pull_file(target, win_zip, str(lzip), creds=creds)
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
        from .transfer import agent_pull_file

        local_path.parent.mkdir(parents=True, exist_ok=True)
        agent_pull_file(client, target, remote, local_path)
        done = True
        used = "agent tunnel"
    except Exception:
        pass
    if not done:
        try:
            from .transfer import http_pull_file

            local_path.parent.mkdir(parents=True, exist_ok=True)
            http_pull_file(client, target, remote, local_path)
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
                    rdp_http_pull_file(client, target, win_gz, str(local_gz))
                    with gzip.open(local_gz, "rb") as fi, open(local_path, "wb") as fo:
                        shutil.copyfileobj(fi, fo, 1024 * 1024)
                    try:
                        local_gz.unlink()
                    except Exception:
                        pass
                    try:
                        client.exec("Remove-Item -LiteralPath " + _ps_quote(win_gz) + " -Force -ErrorAction SilentlyContinue", timeout=10.0)
                    except Exception:
                        pass
                    done = True
                    used = "rdp stream (gzip)"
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
        h_local = _local_sha256(local_path)
        h_remote = _remote_sha256(client, remote)
        print(f"[+] pulled {remote} -> {local_path} ({used}){_speed_text(nbytes, elapsed)}")
        if h_remote:
            if h_remote == h_local:
                print("[+] sha256 OK")
            else:
                print(f"[!] sha256 différent local={h_local} remote={h_remote}", file=sys.stderr)
    else:
        print(f"[+] pulled {remote} -> {local_path}")


def cmd_push(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    if not tokens:
        raise RuntimeError("usage: airdp push [target] <local> [remote]")
    local = tokens[0]
    remote = tokens[1] if len(tokens) > 1 else None
    _push_file(target, local, remote)
    return 0


def cmd_pull(ns):
    tokens = list(ns.args)
    target = _resolve_target(tokens)
    if not tokens:
        raise RuntimeError("usage: airdp pull [target] <remote> [local]")
    remote = tokens[0]
    local = tokens[1] if len(tokens) > 1 else None
    _pull_file(target, remote, local)
    return 0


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
    if use_ptk:
        try:
            from prompt_toolkit import PromptSession
            from prompt_toolkit.history import FileHistory

            from .interactive import AirDPCompleter

            hist = session_dir(target) / "shell_history"
            ps = PromptSession(
                history=FileHistory(str(hist)),
                completer=AirDPCompleter(target),
                complete_while_typing=True,
            )
        except Exception:
            ps = None
            use_ptk = False
    else:
        ps = None
    while True:
        prompt = f"PS {cwd or '?'}> "
        try:
            if use_ptk:
                line = ps.prompt(prompt)
            else:
                line = input(prompt)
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
        try:
            resp = client.exec(line, timeout=300.0, stream_cb=_stream_stdout, engine="auto")
        except KeyboardInterrupt:
            print("\n[!] commande annulée", file=sys.stderr)
            continue
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            continue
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
    try:
        return run_shell(target)
    finally:
        try:
            from .interactive import _cleanup_target_session

            _cleanup_target_session(target)
            print(f"[+] Session arrêtée et connexion RDP fermée : {target}")
        except Exception:
            pass


def cmd_status(ns):
    tokens = list(ns.args)
    full = ns.full or ("--full" in tokens)
    tokens = [t for t in tokens if t != "--full"]
    target = _resolve_target(tokens, allow_none=True)
    if not target:
        targets = _all_targets()
        if not targets:
            print("no sessions")
            return 0
        for t in targets:
            if full:
                _print_status_full(t)
            else:
                _print_status(t)
        return 0
    if full:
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
    try:
        p = pivotmod.ensure_agent_exe()
        print(f"[+] ligolo windows agent: {p} ({p.stat().st_size} bytes)")
    except Exception as e:
        print(f"[!] agent.exe: {e}", file=sys.stderr)
        return 1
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
    raise RuntimeError("unknown pivot action: " + action)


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

    cl = sub.add_parser("clip", help="clipboard get/set/sync/stop")
    cl.add_argument("args", nargs="*")

    pu = sub.add_parser("push", help="upload a local file through the RDP shared drive")
    pu.add_argument("args", nargs="*")

    pl = sub.add_parser("pull", help="download a remote file through the RDP shared drive")
    pl.add_argument("args", nargs="*")

    upld = sub.add_parser("upload", help="upload a local file (alias of push)")
    upld.add_argument("args", nargs="*")

    dnld = sub.add_parser("download", help="download a remote file (alias of pull)")
    dnld.add_argument("args", nargs="*")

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

    st = sub.add_parser("status", help="show session status")
    st.add_argument("args", nargs="*")
    st.add_argument("--full", action="store_true", help="detailed dashboard view")

    dn = sub.add_parser("down", help="stop the RDP session, clipboard sync and pivot")
    dn.add_argument("args", nargs="*")

    sub.add_parser("sessions", help="list sessions")

    sub.add_parser("interactive", help="guided interactive setup + AirDP console")

    doc = sub.add_parser("doctor", help="check environment, tools and session state")
    doc.add_argument("args", nargs="*")

    tl = sub.add_parser("tools", help="show/fetch helper binaries")
    tl.add_argument("--download-agent", action="store_true")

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
    try:
        if not argv or argv[0] in ("interactive", "menu"):
            from .interactive import run_interactive

            return run_interactive()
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
            "interactive": lambda ns: __import__("airdp_lib.interactive", fromlist=["run_interactive"]).run_interactive(),
        }
        return dispatch[ns.cmd](ns)
    except KeyboardInterrupt:
        return 130
    except (RuntimeError, TimeoutError, ValueError) as e:
        print(f"[-] {e}", file=sys.stderr)
        return 1
