import fnmatch
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import metrics, security, transfer


def _excluded(rel, patterns):
    rel = rel.replace("\\", "/")
    name = rel.rsplit("/", 1)[-1]
    for pat in patterns or []:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat):
            return True
    return False


def _local_files(root, excludes=None):
    root = Path(root).expanduser().resolve()
    files = {}
    excluded = []
    if not root.is_dir():
        raise RuntimeError(f"local directory not found: {root}")
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace("\\", "/")
        dirnames[:] = sorted(d for d in dirnames if not _excluded((rel_dir + "/" + d).lstrip("/"), excludes))
        for fn in sorted(filenames):
            rel = (rel_dir + "/" + fn).lstrip("/")
            full = Path(dirpath) / fn
            if _excluded(rel, excludes):
                excluded.append(rel)
                continue
            try:
                st = full.stat()
            except Exception:
                continue
            files[rel] = {"path": full, "size": int(st.st_size), "mtime": float(st.st_mtime)}
    return root, files, excluded


def _fs_list_all(client, path, timeout=10.0):
    from . import tunnel

    first = tunnel.fs_list(client, path, timeout=timeout, offset=0)
    if not first.get("ok"):
        return None
    entries = list(first.get("entries") or [])
    offset = first.get("next_offset")
    guard = 0
    while offset is not None and guard < 100000:
        guard += 1
        nxt = tunnel.fs_list(client, path, timeout=timeout, offset=int(offset))
        if not nxt.get("ok"):
            break
        entries.extend(nxt.get("entries") or [])
        offset = nxt.get("next_offset")
    first["entries"] = entries
    first["truncated"] = False
    return first


def _remote_list(client, remote_root, excludes=None):
    root_list = _fs_list_all(client, remote_root)
    if not root_list or not root_list.get("ok"):
        return {}, [], "\\"
    sep = str(root_list.get("sep") or "\\")
    base = str(root_list.get("path") or remote_root)
    files = {}
    excluded = []
    queue = [("", root_list)]
    while queue:
        rel_dir, listing = queue.pop(0)
        for e in listing.get("entries") or []:
            if not isinstance(e, dict):
                continue
            name = str(e.get("name") or "")
            if not name:
                continue
            rel = (rel_dir + "/" + name).lstrip("/") if rel_dir else name
            if _excluded(rel, excludes):
                excluded.append(rel)
                continue
            is_dir = bool(e.get("is_dir"))
            if is_dir:
                sub_path = str(listing.get("path") or base).rstrip(sep) + sep + name
                sub = _fs_list_all(client, sub_path)
                if sub:
                    queue.append((rel, sub))
            else:
                p = str(listing.get("path") or base).rstrip(sep) + sep + name
                files[rel] = {"path": p, "size": int(e.get("size") or 0), "mtime": float(e.get("mtime") or 0)}
    return files, excluded, sep


def _changed(client, lmeta, rmeta, force=False, use_mtime=False, checksum=False):
    if rmeta is None:
        return True
    if force:
        return True
    if int(lmeta.get("size") or 0) != int(rmeta.get("size") or 0):
        return True
    if use_mtime:
        lm = float(lmeta.get("mtime") or 0)
        rm = float(rmeta.get("mtime") or 0)
        if lm and rm and abs(lm - rm) > 2.0:
            return True
    if checksum:
        try:
            local_sha = security.sha256_file(lmeta["path"])
            remote_sha = transfer.remote_sha256(client, rmeta["path"])
            if remote_sha and local_sha.lower() != remote_sha.lower():
                return True
        except Exception:
            pass
    return False


def diff_directory(client, local_dir, remote_dir, excludes=None, force=False, use_mtime=False, checksum=False):
    _root, local_files, local_ex = _local_files(local_dir, excludes)
    remote_files, remote_ex, sep = _remote_list(client, remote_dir, excludes)
    added = []
    changed = []
    same = []
    for rel, meta in sorted(local_files.items()):
        r = remote_files.get(rel)
        if r is None:
            added.append({"path": rel, "size": meta["size"]})
        elif _changed(client, meta, r, force=force, use_mtime=use_mtime, checksum=checksum):
            changed.append({"path": rel, "local_size": meta["size"], "remote_size": int(r.get("size") or 0)})
        else:
            same.append({"path": rel, "size": meta["size"]})
    removed = [{"path": rel, "size": meta.get("size")} for rel, meta in sorted(remote_files.items()) if rel not in local_files]
    return {
        "local_dir": str(local_dir),
        "remote_dir": remote_dir,
        "sep": sep,
        "added": added,
        "changed": changed,
        "removed": removed,
        "same": same,
        "excluded": sorted(set(local_ex) | set(remote_ex)),
        "summary": {
            "added": len(added),
            "changed": len(changed),
            "removed": len(removed),
            "same": len(same),
        },
    }

def sync_directory(client, target, local_dir, remote_dir, direction="up", excludes=None, dry_run=False, force=False, parallel=1, rate_limit=None, progress=True, use_mtime=False, checksum=False):
    parallel = max(1, int(parallel or 1))
    if direction not in ("up", "down"):
        raise RuntimeError("direction must be up or down")
    if direction == "down" and not Path(local_dir).expanduser().is_dir():
        local_files = {}
    else:
        _root, local_files, _local_ex = _local_files(local_dir, excludes)
    remote_files, _remote_ex, sep = _remote_list(client, remote_dir, excludes)
    actions = []
    if direction == "up":
        for rel, meta in sorted(local_files.items()):
            r = remote_files.get(rel)
            if _changed(client, meta, r, force=force, use_mtime=use_mtime, checksum=checksum):
                remote_path = str(remote_dir).rstrip("\\/") + sep + rel.replace("/", sep)
                actions.append((rel, "upload", meta, remote_path))
    else:
        lroot = Path(local_dir).expanduser()
        lroot.mkdir(parents=True, exist_ok=True)
        for rel, rmeta in sorted(remote_files.items()):
            lmeta = local_files.get(rel)
            rcheck = dict(rmeta)
            if lmeta is not None:
                rcheck = dict(rmeta)
                rcheck["path"] = rmeta.get("path")
            if _changed(client, lmeta or {"path": lroot / rel, "size": -1, "mtime": 0}, rmeta, force=force, use_mtime=use_mtime, checksum=checksum):
                local_path = lroot / rel
                actions.append((rel, "download", rmeta, local_path))
    if dry_run:
        return {
            "direction": direction,
            "dry_run": True,
            "actions": [{"path": a[0], "action": a[1], "size": int(a[2].get("size") or 0)} for a in actions],
            "count": len(actions),
        }
    from .agent import AgentClient

    errors = []
    done = 0
    total_bytes = 0
    workers = min(parallel, len(actions)) if actions else 1
    per_rate = (int(rate_limit) // max(1, workers)) if rate_limit else None

    def do_action(a):
        rel, act, meta, dest = a
        c = AgentClient(target)
        if act == "upload":
            src = meta["path"]
            size = int(meta.get("size") or 0)
            if parallel > 1 and size >= 256 * 1024:
                transfer.agent_push_file_parallel(c, target, src, dest, chunks=parallel, progress=False, rate_limit=per_rate)
            else:
                transfer.agent_push_file(c, target, src, dest, progress=False, rate_limit=per_rate)
            return size
        else:
            size = int(meta.get("size") or 0)
            src = meta["path"]
            if parallel > 1 and size >= 256 * 1024:
                transfer.agent_pull_file_parallel(c, target, src, dest, chunks=parallel, progress=False, rate_limit=per_rate)
            else:
                transfer.agent_pull_file(c, target, src, dest, progress=False, rate_limit=per_rate)
            return size

    if parallel > 1 and len(actions) > 1:
        with ThreadPoolExecutor(max_workers=parallel) as ex:
            futs = {ex.submit(do_action, a): a for a in actions}
            for fut in futs:
                a = futs[fut]
                try:
                    n = fut.result()
                    done += 1
                    total_bytes += int(n or 0)
                except Exception as e:
                    errors.append({"path": a[0], "action": a[1], "error": str(e)})
    else:
        for a in actions:
            try:
                n = do_action(a)
                done += 1
                total_bytes += int(n or 0)
            except Exception as e:
                errors.append({"path": a[0], "action": a[1], "error": str(e)})
    if direction == "up":
        metrics.add_bytes("upload", total_bytes)
    else:
        metrics.add_bytes("download", total_bytes)
    return {
        "direction": direction,
        "dry_run": False,
        "done": done,
        "failed": len(errors),
        "bytes": total_bytes,
        "errors": errors,
    }
