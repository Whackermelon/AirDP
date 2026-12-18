import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def _strip_comments(src):
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "@" and i + 1 < n and src[i + 1] in ('"', "'"):
            q = src[i + 1]
            j = i + 2
            if j < n and src[j] == "\r":
                j += 1
            if j < n and src[j] == "\n":
                end = src.find("\n" + q + "@", j)
                if end != -1:
                    endline = src.find("\n", end + 1)
                    endpos = n if endline == -1 else endline + 1
                    out.append(src[i:endpos])
                    i = endpos
                    continue
        if c == "'":
            j = i + 1
            while j < n:
                if src[j] == "'":
                    if j + 1 < n and src[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            i = j
            continue
        if c == '"':
            j = i + 1
            while j < n:
                if src[j] == "`" and j + 1 < n:
                    j += 2
                    continue
                if src[j] == '"':
                    if j + 1 < n and src[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            i = j
            continue
        if c == "<" and i + 1 < n and src[i + 1] == "#":
            j = src.find("#>", i + 2)
            if j == -1:
                break
            i = j + 2
            continue
        if c == "#":
            j = src.find("\n", i)
            if j == -1:
                break
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _scan_parts(src):
    """Yield (is_code, text) chunks: code or opaque string/here-string."""
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "@" and i + 1 < n and src[i + 1] in ('"', "'"):
            q = src[i + 1]
            j = i + 2
            if j < n and src[j] == "\r":
                j += 1
            if j < n and src[j] == "\n":
                end = src.find("\n" + q + "@", j)
                if end != -1:
                    endline = src.find("\n", end + 1)
                    endpos = n if endline == -1 else endline + 1
                    yield False, src[i:endpos]
                    i = endpos
                    continue
        if c == "'":
            j = i + 1
            while j < n:
                if src[j] == "'":
                    if j + 1 < n and src[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            yield False, src[i:j]
            i = j
            continue
        if c == '"':
            j = i + 1
            while j < n:
                if src[j] == "`" and j + 1 < n:
                    j += 2
                    continue
                if src[j] == '"':
                    if j + 1 < n and src[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            yield False, src[i:j]
            i = j
            continue
        start = i
        i += 1
        while i < n:
            if src[i] in ("'", '"'):
                break
            if src[i] == "@" and i + 1 < n and src[i + 1] in ('"', "'"):
                j = i + 2
                if j < n and src[j] == "\r":
                    j += 1
                if j < n and src[j] == "\n":
                    break
            i += 1
        yield True, src[start:i]


def _transform_outside_strings(src, func):
    return "".join(func(text) if is_code else text for is_code, text in _scan_parts(src))


def _char_expr(value):
    codes = ",".join(str(ord(ch)) for ch in value)
    return "(-join [char[]](" + codes + "))" if codes else "''"


def _ast_strings(code):
    pwsh = shutil.which("pwsh")
    if not pwsh:
        return None
    helper = r'''
$t=$null;$e=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($env:AIRDP_PW_SRC,[ref]$t,[ref]$e)
$err=@()
if($e){$err=@($e | ForEach-Object { $_.Message })}
$rows=@()
$nodes=$ast.FindAll({param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst]},$true)
foreach($n in $nodes){
  $t=$n.StringConstantType.ToString()
  if($t -notin @('SingleQuoted','DoubleQuoted')){ continue }
  $p=$n.Parent; $attr=$false; $pt=''
  if($p){ $pt=$p.GetType().Name }
  while($p){ if($p -is [System.Management.Automation.Language.AttributeAst]){$attr=$true;break}; $p=$p.Parent }
  $rows += [pscustomobject]@{Start=$n.Extent.StartOffset;End=$n.Extent.EndOffset;Type=$t;Len=$n.Value.Length;Attr=$attr;Parent=$pt;Value=$n.Value}
}
[pscustomobject]@{Errors=$err;Nodes=$rows} | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $env:AIRDP_PW_OUT -Encoding utf8
'''
    hpath = None
    spath = None
    opath = None
    try:
        fd, hpath = tempfile.mkstemp(prefix="airdp-obf-", suffix=".ps1")
        os.close(fd)
        with open(hpath, "w", encoding="utf-8") as f:
            f.write(helper)
        fd, spath = tempfile.mkstemp(prefix="airdp-obf-", suffix=".ps1")
        os.close(fd)
        with open(spath, "w", encoding="utf-8") as f:
            f.write(code)
        fd, opath = tempfile.mkstemp(prefix="airdp-obf-", suffix=".json")
        os.close(fd)
        env = dict(os.environ, AIRDP_PW_SRC=spath, AIRDP_PW_OUT=opath)
        subprocess.run([pwsh, "-NoProfile", "-File", hpath], env=env, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=60, check=False)
        with open(opath, "r", encoding="utf-8-sig") as f:
            raw = f.read()
        if not raw.strip():
            return None
        info = json.loads(raw)
        nodes = info.get("Nodes") or []
        if isinstance(nodes, dict):
            nodes = [nodes]
        info["Nodes"] = nodes
        return info
    except Exception:
        return None
    finally:
        for p in (hpath, spath, opath):
            try:
                if p:
                    os.unlink(p)
            except Exception:
                pass


def _encode_code_strings(code, use_ast=True):
    if not use_ast:
        return _encode_single_quoted(code)
    info = _ast_strings(code)
    if info is None:
        return code
    if info.get("Errors"):
        raise RuntimeError("PowerShell parse error after obfuscation: %s" % (info["Errors"][:3],))
    repls = []
    for n in info["Nodes"]:
        val = n.get("Value") or ""
        ln = n.get("Len") or 0
        parent = n.get("Parent") or ""
        if n.get("Attr") or parent in ("MemberExpressionAst", "AttributeAst"):
            continue
        if ln < 1:
            continue
        if ln > 300 and re.fullmatch(r"[A-Za-z0-9+/=]+", val):
            chunks = [val[i:i + 512] for i in range(0, len(val), 512)]
            expr = "(" + "+".join("'" + c.replace("'", "''") + "'" for c in chunks) + ")"
        elif ln <= 160:
            expr = _char_expr(val)
        else:
            continue
        repls.append((n["Start"], n["End"], expr))
    for s, e, expr in sorted(repls, key=lambda x: x[0], reverse=True):
        code = code[:s] + expr + code[e:]
    return code


def _encode_single_quoted(code):
    out = []
    for is_code, text in _scan_parts(code):
        if is_code or not (text.startswith("'") and text.endswith("'") and len(text) >= 2):
            out.append(text)
            continue
        val = text[1:-1].replace("''", "'")
        if 1 <= len(val) <= 160 and "\n" not in val and "\r" not in val:
            out.append(_char_expr(val))
        elif len(val) > 300 and re.fullmatch(r"[A-Za-z0-9+/=]+", val):
            chunks = [val[k:k + 512] for k in range(0, len(val), 512)]
            out.append("(" + "+".join("'" + ch.replace("'", "''") + "'" for ch in chunks) + ")")
        else:
            out.append(text)
    return "".join(out)

def _rename_functions(code):
    all_names = re.findall(
        r"(?m)^[ \t]*function\s+(?:(?:local|script|global):)?([A-Za-z_][\w-]*)",
        code,
        flags=re.IGNORECASE,
    )
    top_names = re.findall(
        r"(?m)^function\s+(?:(?:local|script|global):)?([A-Za-z_][\w-]*)",
        code,
        flags=re.IGNORECASE,
    )
    skip = {"func", "psenum", "field", "struct", "local"}
    _PS_BUILTINS = {
        "get-childitem", "set-location", "get-location", "write-output", "write-host",
        "write-error", "write-warning", "write-verbose", "write-debug", "write-progress",
        "read-host", "get-content", "set-content", "add-content", "out-file", "out-string",
        "out-null", "get-command", "get-module", "import-module", "invoke-command",
        "invoke-expression", "invoke-webrequest", "new-object", "get-process", "stop-process",
        "start-process", "get-service", "set-item", "get-item", "new-item", "remove-item",
        "copy-item", "move-item", "rename-item", "test-path", "split-path", "join-path",
        "resolve-path", "get-member", "select-object", "where-object", "foreach-object",
        "sort-object", "group-object", "measure-object", "compare-object", "format-list",
        "format-table", "format-wide", "get-help", "get-variable", "set-variable",
        "new-variable", "remove-variable", "clear-variable", "get-alias", "set-alias",
        "new-alias", "export-alias", "import-alias", "get-date", "get-random",
        "start-sleep", "get-eventlog", "get-wmiobject", "get-ciminstance",
        "invoke-cimmethod", "new-psdrive", "get-psdrive", "remove-psdrive",
        "convertto-json", "convertfrom-json", "convertto-csv", "convertfrom-csv",
        "convertto-xml", "convertto-html", "convertto-securestring",
        "convertfrom-securestring", "get-credential", "get-acl", "set-acl",
        "get-executionpolicy", "set-executionpolicy", "add-type", "get-clipboard",
        "set-clipboard", "get-culture", "get-host", "clear-host", "get-history",
        "invoke-history", "add-history", "clear-content", "clear-item",
    }
    mapping = {}
    existing_lower = {x.lower() for x in all_names}
    for name in sorted(set(all_names), key=lambda x: x.lower()):
        if name.lower() in skip:
            continue
        h = hashlib.sha256(("airdp-ps-v2:" + name).encode("utf-8")).hexdigest()[:10]
        new = "Pw" + h
        if new.lower() in existing_lower or new.lower() in _PS_BUILTINS:
            h = hashlib.sha256(("airdp-ps-v3:" + name).encode("utf-8")).hexdigest()[:10]
            new = "Pw" + h
        if new.lower() in existing_lower or new.lower() in _PS_BUILTINS:
            raise RuntimeError("obfuscation name collision: " + new)
        mapping[name] = new
    if not mapping:
        return code, mapping, top_names
    pat = re.compile(
        r"(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)) + r")(?![A-Za-z0-9_-])",
        re.IGNORECASE,
    )
    lower_map = {k.lower(): v for k, v in mapping.items()}

    def repl_seg(seg):
        return pat.sub(lambda m: lower_map[m.group(0).lower()], seg)

    return _transform_outside_strings(code, repl_seg), mapping, top_names


def obfuscate_powershell(src, add_aliases=True, use_ast=True):
    code = _strip_comments(src)
    code, mapping, top_names = _rename_functions(code)
    code = _encode_code_strings(code, use_ast=use_ast)
    for old, new in sorted(mapping.items(), key=lambda kv: len(kv[0]), reverse=True):
        code = re.sub(
            r"(?<![A-Za-z0-9_-])" + re.escape(old) + r"(?![A-Za-z0-9_-])",
            new,
            code,
            flags=re.IGNORECASE,
        )
    code = code.replace("PowerView", "PvKit").replace("PowerUp", "PwKit")

    def _alias_repl(m):
        rest = m.group(4).strip()
        if not rest or rest.startswith("-"):
            return m.group(0)
        return m.group(1) + "-Name " + _char_expr(m.group(2)) + " -Value " + rest

    code = re.sub(
        r"(?m)^([ \t]*(?:Set|New)-Alias[ \t]+)([A-Za-z_][\w-]*)([ \t]+)([^\r\n#]+)$",
        _alias_repl,
        code,
        flags=re.IGNORECASE,
    )
    if add_aliases and top_names:
        lines = ["", "# airdp aliases"]
        seen = set()
        for old in top_names:
            new = mapping.get(old)
            if not new or old.lower() in seen:
                continue
            seen.add(old.lower())
            lines.append("try { Set-Alias -Name " + _char_expr(old) + " -Value " + new + " -ErrorAction Stop } catch {}")
        code = code.rstrip() + "\n" + "\n".join(lines) + "\n"
    return code


def obfuscate_wrapper(src):
    """Obfuscation rapide pour les wrappers générés par AirDP."""
    try:
        return obfuscate_powershell(src, add_aliases=False, use_ast=False)
    except Exception as e:
        import sys
        print(f"[!] obfuscation wrapper échouée ({e}), script non-obfusqué utilisé", file=sys.stderr)
        return src


def write_obfuscated_gz(src, dst, add_aliases=True):
    src = Path(src)
    dst = Path(dst)
    code = obfuscate_powershell(src.read_text(encoding="utf-8-sig"), add_aliases=add_aliases, use_ast=True)
    data = gzip.compress(code.encode("utf-8"), compresslevel=9, mtime=0)
    tmp = dst.with_name(dst.name + f".tmp{os.getpid()}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, dst)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except Exception:
            pass
    return dst
