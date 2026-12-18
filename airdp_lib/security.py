import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from . import redact
from .util import BASE, PROJECT_DIR, read_json, write_json_atomic

TOOLS_DIR = PROJECT_DIR / "tools"
MANIFEST_NAME = "SHA256SUMS"
TOOL_FILES = [
    "tools/agent.exe",
    "tools/airdp-agentd.exe",
    "tools/airdp-native.exe",
    "tools/airdp-relay.exe",
    "tools/InvisiShellProfiler.dll",
    "tools/airdp-helper.dll",
    "tools/airdp-loader.exe",
    "tools/airdp-loader-native.exe",
    "tools/Loader.exe",
    "tools/NetLoader.exe",
    "tools/Seatbelt.exe",
    "tools/winpeas.exe",
    "tools/sharphound.zip",
    "tools/sharphound-mem.zip",
    "tools/winpeas-mem.zip",
    "tools/seatbelt-mem.zip",
    "tools/modules/PowerView.ps1",
    "tools/modules/PowerUp.ps1",
    "tools/airdp-agentd.exe.gz",
    "tools/airdp-native.exe.gz",
    "tools/modules/PowerView.ps1.gz",
    "tools/modules/PowerUp.ps1.gz",
]


def secrets_file():
    return BASE / "secrets.json"


def load_protected_secrets(override=False):
    try:
        sf = secrets_file()
        if sf.exists():
            os.chmod(sf, 0o600)
    except Exception:
        pass
    data = read_json(secrets_file(), {}) or {}
    if not isinstance(data, dict):
        return {}
    for key, value in data.items():
        if value is None:
            continue
        k = str(key)
        if override or not os.environ.get(k):
            os.environ[k] = str(value)
            redact.register_secret(value)
    return data


def secret_set(key, value):
    key = str(key).strip()
    if not key:
        raise RuntimeError("clé vide")
    if not all(c.isalnum() or c in "_-" for c in key):
        raise RuntimeError("nom de secret invalide")
    data = read_json(secrets_file(), {}) or {}
    if not isinstance(data, dict):
        data = {}
    data[key] = str(value)
    write_json_atomic(secrets_file(), data, mode=0o600)
    os.environ[key] = str(value)
    redact.register_secret(value)
    return True


def secret_delete(key):
    data = read_json(secrets_file(), {}) or {}
    if not isinstance(data, dict):
        return False
    if key in data:
        data.pop(key, None)
        write_json_atomic(secrets_file(), data, mode=0o600)
        return True
    return False


def secret_list(reveal=False):
    data = read_json(secrets_file(), {}) or {}
    if not isinstance(data, dict):
        return []
    out = []
    for k in sorted(data):
        out.append({"key": k, "value": "***" if not reveal else data[k]})
    return out


def audit_log(event, **details):
    path = BASE / "audit.log"
    rec = {"ts": time.time(), "event": str(event)}
    rec.update(redact.redact_obj(details))
    try:
        BASE.mkdir(parents=True, exist_ok=True)
        try:
            if path.exists() and path.stat().st_size > 2 * 1024 * 1024:
                os.replace(path, path.with_name(path.name + ".1"))
        except Exception:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass


_SIG_CACHE = {}


def verify_manifest_signature():
    mp = manifest_path()
    sig = mp.with_name(mp.name + ".sig")
    require = os.environ.get("AIRDP_REQUIRE_MANIFEST_SIGNATURE", "").strip().lower() in ("1", "true", "yes", "on")
    if not sig.exists():
        if require:
            raise RuntimeError("signature du manifeste absente (SHA256SUMS.sig)")
        return {"ok": True, "present": False, "required": False}
    try:
        stamp = (str(mp), mp.stat().st_mtime_ns, str(sig), sig.stat().st_mtime_ns)
    except Exception:
        stamp = None
    if stamp and stamp in _SIG_CACHE:
        cached = _SIG_CACHE[stamp]
        if not cached.get("ok"):
            raise RuntimeError(cached.get("error", "signature invalide"))
        return cached
    result = {"ok": False, "present": True, "required": require}
    try:
        minisign = shutil.which("minisign")
        gpg = shutil.which("gpg")
        if minisign:
            r = subprocess.run([minisign, "-V", "-m", str(mp), "-x", str(sig)], capture_output=True, text=True, timeout=15)
            result["tool"] = "minisign"
            result["ok"] = r.returncode == 0
            result["detail"] = (r.stdout or r.stderr or "").strip()[:400]
        elif gpg:
            r = subprocess.run([gpg, "--verify", str(sig), str(mp)], capture_output=True, text=True, timeout=15)
            result["tool"] = "gpg"
            result["ok"] = r.returncode == 0
            result["detail"] = (r.stdout or r.stderr or "").strip()[:400]
        else:
            result["error"] = "aucun outil de signature disponible (minisign/gpg)"
            if require:
                raise RuntimeError(result["error"])
            result["ok"] = True
            result["skipped"] = True
    except RuntimeError:
        raise
    except Exception as e:
        result["error"] = str(e)
        if require:
            raise RuntimeError("vérification signature manifeste impossible: " + str(e))
        result["ok"] = True
        result["skipped"] = True
    if stamp:
        _SIG_CACHE[stamp] = result
    if not result.get("ok"):
        raise RuntimeError("signature du manifeste invalide: " + str(result.get("detail") or result.get("error") or ""))
    return result


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest_path():
    return TOOLS_DIR / MANIFEST_NAME


def generate_manifest(paths=None, extra_files=None):
    entries = {}
    if paths is None:
        rels = list(TOOL_FILES)
        for rel in (extra_files or []):
            if rel not in rels:
                rels.append(rel)
    else:
        rels = []
        for p in paths:
            p = Path(p)
            try:
                rels.append(str(p.resolve().relative_to(PROJECT_DIR)).replace("\\", "/"))
            except Exception:
                continue
    for rel in rels:
        full = PROJECT_DIR / rel
        if full.is_file():
            entries[rel] = sha256_file(full)
    if manifest_path().exists():
        for line in manifest_path().read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                digest, rel = parts
                if rel not in entries:
                    entries[rel] = digest.lower()
    lines = [f"{entries[k]}  {k}" for k in sorted(entries)]
    tmp = manifest_path().with_name(MANIFEST_NAME + f".tmp{os.getpid()}")
    tmp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    os.replace(tmp, manifest_path())
    try:
        os.chmod(manifest_path(), 0o644)
    except Exception:
        pass
    return manifest_path()


def load_manifest():
    p = manifest_path()
    if not p.exists():
        return {}
    out = {}
    for line in p.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            out[parts[1].strip()] = parts[0].strip().lower()
    return out


def verify_tool(path, required=True):
    p = Path(path)
    try:
        rel = str(p.resolve().relative_to(PROJECT_DIR)).replace("\\", "/")
    except Exception:
        rel = None
    if rel is None:
        return {"ok": True, "path": str(p), "reason": "hors projet"}
    verify_manifest_signature()
    manifest = load_manifest()
    if not manifest:
        if required:
            raise RuntimeError(f"manifeste {MANIFEST_NAME} absent (lancez 'airdp tools --rebuild-manifest')")
        return {"ok": False, "path": str(p), "reason": "manifeste absent"}
    if rel not in manifest:
        if required:
            raise RuntimeError(f"{rel} absent du manifeste {MANIFEST_NAME}")
        return {"ok": False, "path": str(p), "reason": "absent du manifeste"}
    if not p.is_file():
        return {"ok": False, "path": str(p), "reason": "fichier absent"}
    actual = sha256_file(p)
    expected = manifest[rel]
    if actual != expected:
        if required:
            raise RuntimeError(f"sha256 mismatch pour {rel}: {actual} != {expected}")
        return {"ok": False, "path": str(p), "actual": actual, "expected": expected, "reason": "mismatch"}
    return {"ok": True, "path": str(p), "sha256": actual}


def verify_all_tools():
    verify_manifest_signature()
    manifest = load_manifest()
    rows = []
    for rel, expected in sorted(manifest.items()):
        full = PROJECT_DIR / rel
        if not full.is_file():
            rows.append({"path": rel, "ok": False, "reason": "missing", "expected": expected})
            continue
        actual = sha256_file(full)
        rows.append({"path": rel, "ok": actual == expected, "expected": expected, "actual": actual})
    return rows
