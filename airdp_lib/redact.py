import json
import os
import re
import threading

_LOCK = threading.Lock()
_SECRETS = set()
_PATTERNS = [
    re.compile(r"(?i)((?:^|\s)(?:-p|--password|--pass|-hashes|--hashes)\s+)(\S+)"),
    re.compile(r"(?i)\b(password|passwd|pass|pwd|secret|token|hash)\s*([=:])\s*(\S+)"),
    re.compile(r"(?i)((?:AIRDP_WIN_PASS|AIRDP_VAULT_PASSWORD|AIRDP_PASSWORD|WINPASS|AIRDP_API_TOKEN|AIRDP_TOKEN)\s*=\s*)(\S+)"),
    re.compile(r"(?i)((?:authorization\s*[:=]\s*)(?:bearer\s+)?)(\S+)"),
]


def register_secret(value):
    if value is None:
        return
    s = str(value)
    if len(s) < 1:
        return
    with _LOCK:
        _SECRETS.add(s)


def max_secret_length():
    with _LOCK:
        return max((len(x) for x in _SECRETS if x), default=0)


def register_env_secrets():
    for key, value in os.environ.items():
        up = key.upper()
        if not value:
            continue
        if any(tok in up for tok in ("PASS", "PASSWORD", "SECRET", "TOKEN", "HASH", "API_KEY")):
            register_secret(value)


def clear_secrets():
    with _LOCK:
        _SECRETS.clear()


def redact_text(text, extra_secrets=None):
    if text is None:
        return text
    s = str(text)
    secrets = set()
    with _LOCK:
        secrets.update(_SECRETS)
    if extra_secrets:
        for v in extra_secrets:
            if v is not None:
                secrets.add(str(v))
    for secret in sorted((x for x in secrets if x and len(x) >= 2), key=len, reverse=True):
        s = s.replace(secret, "***")
    for rx in _PATTERNS:
        if rx.groups == 2:
            s = rx.sub(lambda m: m.group(1) + "***", s)
        else:
            s = rx.sub(lambda m: m.group(1) + (m.group(2) if m.group(2) else "") + "***", s)
    return s


class StreamRedactor:
    def __init__(self, extra_secrets=None, hold=4096):
        self.extra = extra_secrets
        extra_len = max((len(str(x)) for x in (extra_secrets or ()) if x is not None), default=0)
        self.hold = max(int(hold), max_secret_length() + 8, extra_len + 8)
        self.buf = ""

    def feed(self, text):
        if not text:
            return ""
        self.hold = max(self.hold, max_secret_length() + 8)
        self.buf += str(text)
        if len(self.buf) <= self.hold:
            return ""
        safe = self.buf[:-self.hold]
        self.buf = self.buf[-self.hold:]
        return redact_text(safe, extra_secrets=self.extra)

    def finish(self):
        out = redact_text(self.buf, extra_secrets=self.extra)
        self.buf = ""
        return out


def redact_obj(obj, extra_secrets=None):
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k).lower() in ("password", "passwd", "secret", "token", "hash", "nthash", "lmhash", "rdp_password", "win_password"):
                out[k] = "***" if v else v
            else:
                out[k] = redact_obj(v, extra_secrets=extra_secrets)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_obj(x, extra_secrets=extra_secrets) for x in obj]
    return obj


def redact_json(obj, extra_secrets=None):
    return json.dumps(redact_obj(obj, extra_secrets=extra_secrets), ensure_ascii=False, default=str)


register_env_secrets()
