import base64
import json
import os
import time

from .util import BASE, read_json, write_json_atomic

FILE = BASE / "rdp_creds.json"
KEY_FILE = BASE / "rdp_creds.key"

# La clé AES-256 est stockée en clair (~/.airdp/rdp_creds.key, 0600).
# Si ce fichier est perdu, les credentials sauvegardés sont irrécupérables.
# Pour une protection par mot de passe maître, utiliser le vault (vault.py).


def _key():
    try:
        raw = KEY_FILE.read_bytes()
        if len(raw) == 32:
            return raw
    except Exception:
        pass
    raw = os.urandom(32)
    BASE.mkdir(parents=True, exist_ok=True)
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
    finally:
        try:
            os.chmod(KEY_FILE, 0o600)
        except Exception:
            pass
    return raw


def _load_raw():
    return read_json(FILE, {}) or {}


def save_creds(target, creds):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    target = str(target)
    key = _key()
    nonce = os.urandom(12)
    payload = json.dumps(creds, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, payload, None)
    data = _load_raw()
    if not isinstance(data, dict):
        data = {}
    data[target] = {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "updated": time.time(),
    }
    write_json_atomic(FILE, data, mode=0o600)
    try:
        from . import security

        security.audit_log("rdp_creds_saved", target=target)
    except Exception:
        pass
    return True


def load_creds(target):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        data = _load_raw()
        if not isinstance(data, dict):
            return None
        entry = data.get(str(target))
        if not isinstance(entry, dict):
            return None
        raw_key = KEY_FILE.read_bytes()
        if len(raw_key) != 32:
            return None
        nonce = base64.b64decode(entry["nonce"])
        ct = base64.b64decode(entry["ct"])
        clear = AESGCM(raw_key).decrypt(nonce, ct, None)
        creds = json.loads(clear.decode("utf-8"))
        return creds if isinstance(creds, dict) else None
    except Exception:
        return None


def delete_creds(target):
    data = _load_raw()
    if isinstance(data, dict) and str(target) in data:
        data.pop(str(target), None)
        write_json_atomic(FILE, data, mode=0o600)
        return True
    return False
