import base64
import fcntl
import functools
import getpass
import hashlib
import json
import os
import time
from contextlib import contextmanager

from .util import BASE, get_config, read_json, session_dir, write_json_atomic

PROFILES = BASE / "profiles.json"
VAULT = BASE / "vault.json"
_KEY_CACHE = {}


def _touch():
    _KEY_CACHE["last_activity"] = time.time()


def _autolock_secs():
    try:
        raw = os.environ.get("AIRDP_VAULT_AUTOLOCK")
        if raw is None:
            raw = get_config("vault_auto_lock", 1800)
        return float(raw)
    except Exception:
        return 1800.0


def _maybe_autolock():
    if "password" not in _KEY_CACHE:
        return
    limit = _autolock_secs()
    if limit <= 0:
        return
    last = float(_KEY_CACHE.get("last_activity") or 0)
    if last and time.time() - last > limit:
        _KEY_CACHE.pop("password", None)
        _KEY_CACHE.pop("last_activity", None)


def _cached_password():
    _maybe_autolock()
    return _KEY_CACHE.get("password")


def lock_vault():
    _KEY_CACHE.pop("password", None)
    _KEY_CACHE.pop("last_activity", None)


def _keyring_enabled():
    env = os.environ.get("AIRDP_VAULT_KEYRING")
    if env is not None:
        return env.strip().lower() in ("1", "true", "yes", "on")
    try:
        return bool(get_config("vault_keyring", False))
    except Exception:
        return False


def _keyring_get():
    try:
        import keyring

        return keyring.get_password("airdp-vault", "master")
    except Exception:
        return None


def _keyring_set(password):
    try:
        import keyring

        keyring.set_password("airdp-vault", "master", str(password))
        return True
    except Exception:
        return False


def _keyring_clear():
    try:
        import keyring

        keyring.delete_password("airdp-vault", "master")
        return True
    except Exception:
        return False


@contextmanager
def _file_lock(name):
    BASE.mkdir(parents=True, exist_ok=True)
    lp = BASE / name
    fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _locked(name):
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            with _file_lock(name):
                return fn(*args, **kwargs)
        return wrapper
    return deco


def load_profiles():
    data = read_json(PROFILES, {}) or {}
    return data if isinstance(data, dict) else {}


@_locked("profiles.lock")
def save_profile(target, rdp_login="", win_login="", win_domain="", win_user=""):
    data = load_profiles()
    data[target] = {
        "target": target,
        "rdp_login": rdp_login,
        "win_login": win_login,
        "win_domain": win_domain,
        "win_user": win_user,
        "updated": time.time(),
    }
    write_json_atomic(PROFILES, data, mode=0o600)


@_locked("profiles.lock")
def delete_profile(target):
    data = load_profiles()
    if target in data:
        data.pop(target)
        write_json_atomic(PROFILES, data, mode=0o600)
        return True
    return False


def _get_password(prompt="Mot de passe maître du coffre : "):
    env = os.environ.get("AIRDP_VAULT_PASSWORD")
    if env:
        return env
    if _keyring_enabled():
        kr = _keyring_get()
        if kr:
            return kr
    import sys

    if not sys.stdin.isatty():
        raise RuntimeError("AIRDP_VAULT_PASSWORD non défini")
    return getpass.getpass(prompt)


def _derive(password, salt):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200000)
    return kdf.derive(password.encode("utf-8"))


def _load_vault(password=None):
    if not VAULT.exists():
        return {}, password
    raw = read_json(VAULT, {}) or {}
    if "salt" not in raw or "nonce" not in raw or "ct" not in raw:
        raise RuntimeError("format de coffre invalide")
    salt = base64.b64decode(raw["salt"])
    nonce = base64.b64decode(raw["nonce"])
    ct = base64.b64decode(raw["ct"])
    if password is None:
        password = _get_password("Déverrouiller le coffre : ")
    key = _derive(password, salt)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag

    try:
        clear = AESGCM(key).decrypt(nonce, ct, None)
    except (ValueError, InvalidTag):
        raise RuntimeError("mot de passe maître incorrect ou données corrompues")
    _KEY_CACHE["password"] = password
    _touch()
    try:
        return json.loads(clear.decode("utf-8")), password
    except Exception:
        return {}, password


def _save_vault(data, password):
    os.makedirs(BASE, exist_ok=True)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(password, salt)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    ct = AESGCM(key).encrypt(nonce, json.dumps(data).encode("utf-8"), None)
    write_json_atomic(
        VAULT,
        {
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ct": base64.b64encode(ct).decode(),
        },
        mode=0o600,
    )
    _KEY_CACHE["password"] = password
    _touch()
    if _keyring_enabled():
        _keyring_set(password)


@_locked("vault.lock")
def vault_set(target, creds, password=None):
    if password is None:
        password = os.environ.get("AIRDP_VAULT_PASSWORD") or _cached_password()
    if VAULT.exists():
        data, password = _load_vault(password)
    else:
        if password is None:
            password = _get_password("Nouveau mot de passe maître du coffre : ")
        data = {}
    data[target] = creds
    _save_vault(data, password)
    return True


def vault_get(target, password=None):
    if not VAULT.exists():
        return None
    if password is None:
        password = os.environ.get("AIRDP_VAULT_PASSWORD") or _cached_password()
    data, _ = _load_vault(password)
    return data.get(target)


def vault_list(password=None):
    if not VAULT.exists():
        return []
    if password is None:
        password = os.environ.get("AIRDP_VAULT_PASSWORD") or _cached_password()
    data, _ = _load_vault(password)
    return sorted(k for k in data.keys() if not str(k).startswith("__"))


def _load_vault_or_new(password=None, prompt="Nouveau mot de passe maître du coffre : "):
    if VAULT.exists():
        return _load_vault(password)
    if password is None:
        password = os.environ.get("AIRDP_VAULT_PASSWORD") or _cached_password()
    if password is None:
        password = _get_password(prompt)
    return {}, password


def _dedup_key(entry):
    return (
        str(entry.get("domain") or "").lower(),
        str(entry.get("user") or "").lower(),
        str(entry.get("kind") or "password").lower(),
        str(entry.get("password") or ""),
        str(entry.get("hash") or "").lower(),
    )


@_locked("vault.lock")
def merge_discovered(entries, password=None):
    now = time.time()
    data, password = _load_vault_or_new(password)
    current = data.get("__discovered__")
    if not isinstance(current, list):
        current = []
    index = {}
    for item in current:
        if isinstance(item, dict):
            index[_dedup_key(item)] = item
    added = 0
    updated = 0
    for raw in entries or []:
        if not isinstance(raw, dict):
            continue
        entry = dict(raw)
        entry.setdefault("first_seen", now)
        entry["last_seen"] = now
        key = _dedup_key(entry)
        if not any(key[:2]) or not (key[3] or key[4]):
            continue
        old = index.get(key)
        if old is None:
            entry["id"] = hashlib.sha1(
                "|".join([key[0], key[1], key[2], key[3], key[4]]).encode("utf-8")
            ).hexdigest()[:12]
            current.append(entry)
            index[key] = entry
            added += 1
        else:
            changed = False
            if entry.get("pwned") and not old.get("pwned"):
                old["pwned"] = True
                changed = True
            for field in ("host", "protocol", "hostname", "nthash", "lmhash", "rid"):
                val = entry.get(field)
                if val and not old.get(field):
                    old[field] = val
                    changed = True
            sources = set(old.get("sources") or [])
            for src in entry.get("sources") or []:
                if src:
                    sources.add(str(src))
            if entry.get("source"):
                sources.add(str(entry["source"]))
            if sources and sorted(sources) != sorted(old.get("sources") or []):
                old["sources"] = sorted(sources)
                changed = True
            if changed:
                updated += 1
    if added or updated or not VAULT.exists():
        data["__discovered__"] = current
        _save_vault(data, password)
    return added, updated, len(current)


def vault_discovered(password=None):
    if not VAULT.exists():
        return []
    if password is None:
        password = os.environ.get("AIRDP_VAULT_PASSWORD") or _cached_password()
    data, _ = _load_vault(password)
    items = data.get("__discovered__")
    return items if isinstance(items, list) else []


@_locked("vault.lock")
def add_playbooks(target, entries, password=None):
    now = time.time()
    data, password = _load_vault_or_new(password)
    current = data.get("__playbooks__")
    if not isinstance(current, list):
        current = []
    existing = {p.get("id"): p for p in current if isinstance(p, dict)}
    added = 0
    updated = 0
    for raw in entries or []:
        if not isinstance(raw, dict):
            continue
        command = str(raw.get("command") or "").strip()
        if not command:
            continue
        pid = hashlib.sha1((str(target) + "|" + command).encode("utf-8")).hexdigest()[:12]
        entry = dict(raw)
        entry["id"] = pid
        entry["target"] = target
        entry["command"] = command
        entry["last_seen"] = now
        old = existing.get(pid)
        if old is None:
            entry.setdefault("created", now)
            entry.setdefault("done", False)
            entry.setdefault("source", "nxc")
            current.append(entry)
            existing[pid] = entry
            added += 1
        else:
            changed = False
            for field in ("reason", "priority", "kind", "tokens"):
                if raw.get(field) is not None and old.get(field) != raw.get(field):
                    old[field] = raw.get(field)
                    changed = True
            if changed:
                updated += 1
    if added or updated or not VAULT.exists():
        data["__playbooks__"] = current
        _save_vault(data, password)
    return added, updated, len(current)


def list_playbooks(target=None, password=None, include_done=True):
    if not VAULT.exists():
        return []
    if password is None:
        password = os.environ.get("AIRDP_VAULT_PASSWORD") or _cached_password()
    data, _ = _load_vault(password)
    items = data.get("__playbooks__")
    if not isinstance(items, list):
        return []
    out = []
    for p in items:
        if not isinstance(p, dict):
            continue
        if target is not None and p.get("target") != target:
            continue
        if not include_done and p.get("done"):
            continue
        out.append(p)
    out.sort(key=lambda p: (bool(p.get("done")), int(p.get("priority") or 9), str(p.get("command") or "")))
    return out


@_locked("vault.lock")
def mark_playbook_done(pid, done=True, password=None):
    if not VAULT.exists():
        return False
    if password is None:
        password = os.environ.get("AIRDP_VAULT_PASSWORD") or _cached_password()
    data, password = _load_vault(password)
    changed = False
    for p in data.get("__playbooks__") or []:
        if isinstance(p, dict) and p.get("id") == pid:
            p["done"] = bool(done)
            p["updated"] = time.time()
            changed = True
            break
    if changed:
        _save_vault(data, password)
    return changed

def auth_context_file(target):
    return session_dir(target) / "auth_context.json"


def set_active_cred(target, cred_id):
    write_json_atomic(auth_context_file(target), {"cred_id": str(cred_id), "updated": time.time()})
    return True


def clear_active_cred(target):
    try:
        auth_context_file(target).unlink()
    except Exception:
        pass
    return True


def get_active_cred(target, password=None):
    data = read_json(auth_context_file(target), {}) or {}
    cid = data.get("cred_id")
    if not cid:
        return None
    try:
        items = vault_discovered(password)
    except Exception:
        return None
    for item in items:
        if isinstance(item, dict) and item.get("id") == cid:
            return item
    return None

def _resolve_master_password(password=None, prompt="Mot de passe maître du coffre : "):
    if password:
        return password
    env = os.environ.get("AIRDP_VAULT_PASSWORD")
    if env:
        return env
    cached = _cached_password()
    if cached:
        return cached
    if _keyring_enabled():
        kr = _keyring_get()
        if kr:
            return kr
    return _get_password(prompt)


def encrypt_blob(data, password=None, prompt="Nouveau mot de passe maître du coffre : "):
    password = _resolve_master_password(password, prompt)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(password, salt)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    ct = AESGCM(key).encrypt(nonce, bytes(data), None)
    return {
        "version": 1,
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ct": base64.b64encode(ct).decode(),
    }


def decrypt_blob(blob, password=None):
    if not isinstance(blob, dict) or "salt" not in blob or "nonce" not in blob or "ct" not in blob:
        raise RuntimeError("blob chiffré invalide")
    password = _resolve_master_password(password)
    try:
        salt = base64.b64decode(blob["salt"])
        nonce = base64.b64decode(blob["nonce"])
        ct = base64.b64decode(blob["ct"])
    except Exception:
        raise RuntimeError("blob chiffré invalide")
    key = _derive(password, salt)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except Exception:
        raise RuntimeError("mot de passe maître incorrect")

