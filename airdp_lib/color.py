import os
import re
import sys

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
BLUE = "\x1b[34m"
MAGENTA = "\x1b[35m"
CYAN = "\x1b[36m"
WHITE = "\x1b[37m"
BOLD_RED = "\x1b[1;31m"
BOLD_GREEN = "\x1b[1;32m"
BOLD_YELLOW = "\x1b[1;33m"
BOLD_BLUE = "\x1b[1;34m"
BOLD_MAGENTA = "\x1b[1;35m"
BOLD_CYAN = "\x1b[1;36m"
BOLD_WHITE = "\x1b[1;37m"


_color_cache = None
_color_cache_env = None


def is_enabled():
    global _color_cache, _color_cache_env
    env_key = (os.environ.get("AIRDP_COLOR"), os.environ.get("NO_COLOR"), os.environ.get("AIRDP_FORCE_COLOR"))
    if _color_cache is not None and _color_cache_env == env_key:
        return _color_cache
    try:
        val = os.environ.get("AIRDP_COLOR")
        if val is not None:
            result = str(val).strip().lower() not in ("0", "false", "no", "off", "never")
        elif os.environ.get("NO_COLOR"):
            result = False
        elif os.environ.get("AIRDP_FORCE_COLOR", "").strip().lower() in ("1", "true", "yes", "on"):
            result = True
        else:
            result = bool(sys.stdout.isatty())
    except Exception:
        result = False
    _color_cache = result
    _color_cache_env = env_key
    return result


def _apply(text, code):
    return f"{code}{text}{RESET}" if is_enabled() else str(text)


def bold(s):
    return _apply(s, BOLD)


def dim(s):
    return _apply(s, DIM)


def red(s):
    return _apply(s, RED)


def green(s):
    return _apply(s, GREEN)


def yellow(s):
    return _apply(s, YELLOW)


def blue(s):
    return _apply(s, BLUE)


def magenta(s):
    return _apply(s, MAGENTA)


def cyan(s):
    return _apply(s, CYAN)


def bold_red(s):
    return _apply(s, BOLD_RED)


def bold_green(s):
    return _apply(s, BOLD_GREEN)


def bold_yellow(s):
    return _apply(s, BOLD_YELLOW)


def bold_blue(s):
    return _apply(s, BOLD_BLUE)


def bold_magenta(s):
    return _apply(s, BOLD_MAGENTA)


def bold_cyan(s):
    return _apply(s, BOLD_CYAN)


def bold_white(s):
    return _apply(s, BOLD_WHITE)


_HIGH_VALUE = {
    "genericall",
    "genericwrite",
    "writedacl",
    "writeowner",
    "dcsync",
    "allextendedrights",
    "forcechangepassword",
    "addmember",
    "addkeycredentiallink",
    "writeaccountrestrictions",
    "secrets",
    "rbcd",
    "allowedtoact",
    "admincount",
    "pwned",
    "pwn3d",
    "domain admins",
    "enterprise admins",
    "administrators",
    "account operators",
    "backup operators",
    "krbtgt",
    "administrator",
    "domain admin",
    "serviceprincipalname",
    "unconstrained",
    "constrained",
    "trustedfor",
    "localsystem",
    "system",
}
_YELLOW_WORDS = {
    "spn",
    "description",
    "password",
    "passwd",
    "pwd",
    "pass",
    "cred",
    "credential",
    "hash",
    "ntlm",
    "kerberoast",
    "asreproast",
    "preauthnotrequired",
    "dontreqpreauth",
    "writedata",
    "appenddata",
    "addfile",
    "addsubdirectory",
    "fullcontrol",
    "changpermissions",
    "takeownership",
    "modifiable",
    "modifiablefile",
    "modifiablefilepermissions",
    "modifiablepath",
    "permissions",
    "canrestart",
    "abusefunction",
    "identityreference",
    "startname",
}
_GREEN_WORDS = {"true", "enabled", "yes", "ok"}
_DIM_WORDS = {"false", "disabled", "no", "none", "null"}

_TOKEN_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_/@.-]{2,}\b")
_KEY_RE = re.compile(r"^(\s*)([A-Za-z][A-Za-z0-9_.-]*(?:[ A-Za-z0-9_.-]{0,36}?))?((?:\s+:\s*)|(?::\s+))(.*)$")
_LEVEL_RE = re.compile(r"\b(INFORMATION|WARNING|ERROR|CRITICAL|DEBUG|VERBOSE)\b", re.IGNORECASE)
_HIGH_KEYS = {
    "abusefunction",
    "check",
    "canrestart",
    "description",
    "hash",
    "identityreference",
    "memberof",
    "modifiablefile",
    "modifiablefilepermissions",
    "modifiablepath",
    "path",
    "password",
    "permissions",
    "serviceprincipalname",
    "spn",
    "startname",
    "useraccountcontrol",
    "user",
    "username",
}


def _token_style(tok):
    low = tok.lower().strip(".,;:()[]")
    if low in _HIGH_VALUE:
        return BOLD_RED + tok + RESET
    if low in _YELLOW_WORDS:
        return BOLD_YELLOW + tok + RESET
    if low in _GREEN_WORDS:
        return GREEN + tok + RESET
    if low in _DIM_WORDS:
        return DIM + tok + RESET
    return tok


def _style_inline(s, style_tokens=True):
    if style_tokens:
        s = _TOKEN_RE.sub(lambda m: _token_style(m.group(0)), s)
    for phrase in (
        "Domain Admins",
        "Enterprise Admins",
        "Account Operators",
        "Backup Operators",
        "Authenticated Users",
        "NT AUTHORITY\\SYSTEM",
        "BUILTIN\\Users",
    ):
        if phrase.lower() in s.lower():
            s = re.sub(re.escape(phrase), lambda m: BOLD_RED + m.group(0) + RESET, s, flags=re.IGNORECASE)
    return s


def colorize_line(line):
    """Colore les éléments importants d'une ligne de sortie PowerView/AD/tâches."""
    if not is_enabled() or not line or "\x1b[" in line:
        return line
    s = str(line)
    raw = s.rstrip("\r\n")
    eol = s[len(raw):]
    if raw.strip().startswith("$krb5"):
        return BOLD_GREEN + raw + RESET + eol
    if raw.startswith("[+]"):
        return BOLD_GREEN + raw[:3] + RESET + _style_inline(raw[3:]) + eol
    if raw.startswith("[!]"):
        return BOLD_RED + raw[:3] + RESET + _style_inline(raw[3:]) + eol
    if raw.startswith("[*]"):
        return BOLD_CYAN + raw[:3] + RESET + _style_inline(raw[3:]) + eol
    if raw.lstrip().startswith("###"):
        return BOLD_BLUE + raw + RESET + eol
    if raw.lstrip().startswith("[airdp]"):
        return BOLD_BLUE + raw + RESET + eol
    # Niveaux de log (SharpHound, etc.)
    def _level(m):
        lv = m.group(1).upper()
        if lv in ("ERROR", "CRITICAL"):
            code = BOLD_RED
        elif lv == "WARNING":
            code = BOLD_YELLOW
        elif lv == "DEBUG":
            code = DIM
        else:
            code = BOLD_CYAN
        return code + m.group(1) + RESET
    s = _LEVEL_RE.sub(_level, raw)
    # Lignes "Clé : Valeur" (objets PowerUp formatés, propriétés AD, etc.)
    m = _KEY_RE.match(s)
    if m and m.group(2):
        indent, key, sep, val = m.group(1), m.group(2), m.group(3), m.group(4)
        low = key.strip().lower()
        kcode = BOLD_YELLOW if low in _HIGH_KEYS else BOLD_CYAN
        key_styled = kcode + key + RESET
        if low in ("modifiablefilepermissions", "permissions", "modifiablepath", "modifiablefile"):
            val_styled = (BOLD_YELLOW + val + RESET) if val else val
        elif low == "abusefunction":
            val_styled = (BOLD_RED + val + RESET) if val else val
        else:
            val_styled = _style_inline(val)
        return indent + key_styled + sep + val_styled + eol
    return _style_inline(s) + eol


def default_out(text):
    """Écriture stdout colorée (pour les commandes au premier plan/CLI)."""
    if not text:
        return
    try:
        sys.stdout.write(colorize_text(text))
        sys.stdout.flush()
    except Exception:
        pass

def colorize_text(text):
    if not is_enabled():
        return str(text)
    out = []
    for line in str(text).splitlines(True):
        nl = "\n" if line.endswith("\n") else ""
        body = line[:-1] if nl else line
        out.append(colorize_line(body) + nl)
    return "".join(out)


class LineColorizer:
    def __init__(self, out):
        self.out = out
        self.buf = ""

    def feed(self, text):
        if not text:
            return
        self.buf += text
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            self.out(colorize_line(line) + "\n")

    def finish(self):
        if self.buf:
            self.out(colorize_line(self.buf))
            self.buf = ""
