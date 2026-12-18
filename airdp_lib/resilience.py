import os
import time

from .util import ensure_dirs, session_dir


def recovery_log_file(target):
    return session_dir(target) / "logs" / "recovery.log"


def log_recovery(target, message, **details):
    rec = {"ts": time.time(), "event": message}
    rec.update(details)
    p = recovery_log_file(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(p, "a", encoding="utf-8") as f:
            f.write(str(rec) + "\n")
    except Exception:
        pass
    return rec


def cleanup_xfer(target, age_seconds=3600, keep=()):
    try:
        max_age = float(os.environ.get("AIRDP_XFER_RETENTION", str(age_seconds)) or age_seconds)
    except Exception:
        max_age = float(age_seconds)
    d, share = ensure_dirs(target)
    xdir = share / "xfer"
    keep = set(keep or [])
    # Ne jamais supprimer les fichiers appartenant à un job encore en cours.
    try:
        jd = session_dir(target) / "jobs"
        if jd.is_dir():
            from .util import read_json

            for jf in jd.glob("*.json"):
                meta = read_json(jf, {}) or {}
                done_name = str(meta.get("done") or "")
                if done_name and not (xdir / done_name).exists():
                    for k in ("wrapper", "log", "done"):
                        if meta.get(k):
                            keep.add(str(meta[k]))
    except Exception:
        pass
    removed = []
    if not xdir.is_dir():
        return removed
    now = time.time()
    for p in sorted(xdir.iterdir()):
        if not p.is_file() or p.name in keep:
            continue
        try:
            if max_age > 0 and now - p.stat().st_mtime < max_age:
                continue
            p.unlink()
            removed.append(p.name)
        except Exception:
            continue
    return removed


def _vault_rdp_password(target):
    try:
        from . import vault as vaultmod

        if not vaultmod.VAULT.exists():
            return None
        pw = os.environ.get("AIRDP_VAULT_PASSWORD") or vaultmod._cached_password()
        if pw is None and vaultmod._keyring_enabled():
            pw = vaultmod._keyring_get()
        if pw is None:
            return None
        creds = vaultmod.vault_get(target, password=pw) or {}
        return creds.get("rdp_password")
    except Exception:
        return None


def find_rdp_password(target, password=None):
    if password:
        return password
    for key in ("AIRDP_PASSWORD", "AIRDP_RDP_PASSWORD"):
        v = os.environ.get(key)
        if v:
            return v
    try:
        from . import credstore

        creds = credstore.load_creds(target)
        if creds and creds.get("rdp_password"):
            return creds["rdp_password"]
    except Exception:
        pass
    return _vault_rdp_password(target)


def post_connect(target, clean_stale=True, clean_remote=True):
    """Après connexion/reconnexion : clipboard, nettoyage local/cible, log."""
    info = {"ts": time.time(), "target": target}
    removed = []
    if clean_stale:
        try:
            removed = cleanup_xfer(target)
        except Exception:
            removed = []
    info["stale_xfer_removed"] = len(removed)
    if clean_remote:
        try:
            from . import extras

            extras.clean_windows(target, clean_all=False)
            info["remote_clean"] = True
        except Exception as e:
            info["remote_clean_error"] = str(e)
    try:
        from . import clipboard as clipmod

        info["clipboard_pid"] = clipmod.start_sync(target)
    except Exception as e:
        info["clipboard_error"] = str(e)
    try:
        from . import rdp

        info["rdp_up"] = bool(rdp.is_up(target))
    except Exception:
        info["rdp_up"] = False
    try:
        from .agent import AgentClient

        info["agent_up"] = bool(AgentClient(target).alive(max_age=5.0))
    except Exception:
        info["agent_up"] = False
    try:
        from . import pivot as pivotmod

        st = pivotmod.pivot_status(target) or {}
        info["pivot_status"] = st.get("status")
    except Exception:
        pass
    log_recovery(target, "post_connect", **{k: v for k, v in info.items() if k != "target"})
    return info


def recover_session(target, password=None, timeout=40.0, clean_stale=True):
    """Reconnecte RDP/agent si nécessaire et rejoue les étapes de reprise."""
    from . import rdp

    info = {"target": target, "reconnected": False, "bootstrapped": False}
    if not rdp.is_up(target):
        pw = find_rdp_password(target, password=password)
        if not pw:
            log_recovery(target, "reconnect_impossible", reason="no_rdp_password")
            raise RuntimeError(
                "session RDP absente et aucun mot de passe disponible "
                "(AIRDP_PASSWORD/AIRDP_RDP_PASSWORD ou coffre déverrouillé)"
            )
        session, new = rdp.reconnect_target(target, password=pw, timeout=timeout)
        info["reconnected"] = bool(new)
        info["display"] = session.get("display")
        info["pid"] = session.get("pid")
    try:
        from .agent import AgentClient

        client = AgentClient(target)
        if not client.alive(max_age=8.0):
            ok, msg = rdp.bootstrap_agent(target, timeout=timeout, force=True)
            info["bootstrapped"] = bool(ok)
            info["bootstrap_msg"] = msg
        else:
            info["bootstrapped"] = False
    except Exception as e:
        info["agent_error"] = str(e)
    post = post_connect(target, clean_stale=clean_stale)
    info["post_connect"] = post
    if info.get("reconnected") or info.get("bootstrapped"):
        try:
            resumed = resume_interrupted_jobs(target)
            info["jobs_resumed"] = len(resumed)
        except Exception as e:
            info["jobs_resume_error"] = str(e)
    log_recovery(target, "recover_session", **{k: v for k, v in info.items() if k != "target"})
    return info


def resume_interrupted_jobs(target, out=None):
    """Relance les jobs d'arrière-plan non terminés après reconnexion et marque les anciens interrompus."""
    try:
        from .playbook import list_bg_jobs, start_bg_job
        from .util import ensure_dirs
    except Exception:
        return []
    d, share = ensure_dirs(target)
    resumed = []
    try:
        jobs = list_bg_jobs(target)
    except Exception:
        return []
    for j in jobs:
        if j.get("status") != "running":
            continue
        cmd = j.get("command")
        if not cmd:
            continue
        old_done = share / "xfer" / str(j.get("done") or "")
        old_log = share / "xfer" / str(j.get("log") or "")
        still_active = False
        try:
            if old_log.exists():
                age = time.time() - old_log.stat().st_mtime
                if age < 30:
                    still_active = True
        except Exception:
            pass
        if still_active:
            log_recovery(target, "job_still_active", old=j.get("id"), command=cmd)
            continue
        try:
            if old_done.parent.is_dir() and not old_done.exists():
                old_done.write_text("-2", encoding="utf-8")
        except Exception:
            pass
        try:
            meta = start_bg_job(target, cmd, out=(out or (lambda _s: None)))
            info = {"old": j.get("id"), "new": meta.get("id"), "command": cmd}
            log_recovery(target, "job_resumed", **info)
            resumed.append(info)
        except Exception as e:
            log_recovery(target, "job_resume_failed", old=j.get("id"), error=str(e))
    return resumed


def try_auto_reconnect(target):
    """Tentative silencieuse utilisée par le watchdog."""
    from . import rdp

    if rdp.is_up(target):
        return False, "rdp already up"
    pw = find_rdp_password(target)
    if not pw:
        return False, "no_rdp_password"
    try:
        recover_session(target, password=pw)
        return True, "reconnected"
    except Exception as e:
        log_recovery(target, "auto_reconnect_failed", error=str(e))
        return False, str(e)


def cleanup_opsec(target, clean_all=False, age_seconds=0):
    from . import extras

    removed = cleanup_xfer(target, age_seconds=age_seconds)
    remote = False
    if target:
        try:
            extras.clean_windows(target, clean_all=clean_all)
            remote = True
        except Exception as e:
            log_recovery(target, "cleanup_remote_failed", error=str(e))
    log_recovery(target, "cleanup_opsec", local_removed=len(removed), remote=remote, clean_all=clean_all)
    return {"xfer_removed": removed, "remote_clean": remote}
