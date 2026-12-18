import hashlib
import os
import re
import shlex
import time
from pathlib import Path

from . import redact
from .util import read_json, session_dir, write_json_atomic

_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


class ScriptError(RuntimeError):
    pass


def _expand(text, variables):
    def repl(m):
        name = m.group(1) or m.group(2)
        if name in variables:
            return str(variables[name])
        return str(os.environ.get(name, ""))

    return _VAR_RE.sub(repl, str(text))


def _truthy(val):
    s = str(val).strip().lower()
    if s in ("", "0", "false", "no", "off", "none", "null"):
        return False
    try:
        return float(s) != 0.0
    except Exception:
        return True


class ScriptContext:
    def __init__(self, target=None, creds=None, out=None, as_json=False, quiet=False):
        self.target = target
        self.creds = creds
        self.out = out
        self.as_json = as_json
        self.quiet = quiet
        self.events = []
        self.client = None
        self._client_obj = None

    def emit(self, event, **data):
        rec = {"ts": time.time(), "event": event}
        rec.update(data)
        self.events.append(rec)
        if not self.quiet and not self.as_json and self.out:
            msg = rec.get("message") or rec.get("cmd") or rec.get("detail") or event
            self.out(f"[{event}] {msg}\n")

    def get_client(self):
        if self._client_obj is None:
            from .agent import AgentClient

            if not self.target:
                raise ScriptError("aucune cible définie pour une commande distante")
            self._client_obj = AgentClient(self.target)
        return self._client_obj

    def has_agent(self):
        try:
            return self.get_client().alive(max_age=10.0)
        except Exception:
            return False


def _parse_args(text, variables):
    try:
        return shlex.split(_expand(text, variables))
    except ValueError:
        return _expand(text, variables).split()



_COND_TOKEN_RE = re.compile(r"\(|\)|==|!=|>=|<=|>|<|\+|-|\*|/|%|[^()=<>+*/%\-\s]+")


def _norm_tokens(tokens):
    out = []
    for tok in tokens:
        if tok in ("==", "!=", ">=", "<=", ">", "<", "+", "-", "*", "/", "%", "(", ")"):
            out.append(tok)
            continue
        if any(c in tok for c in "()=<>+*/%"):
            for piece in _COND_TOKEN_RE.findall(tok):
                if piece:
                    out.append(piece)
        else:
            out.append(tok)
    return out


class _ExprParser:
    def __init__(self, tokens, variables):
        self.tokens = tokens
        self.i = 0
        self.variables = variables

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def parse(self):
        return self.expr()

    def expr(self):
        left = self.term()
        while self.peek() in ("+", "-"):
            op = self.take()
            right = self.term()
            left = self.num(left) + self.num(right) if op == "+" else self.num(left) - self.num(right)
        return left

    def term(self):
        left = self.unary()
        while self.peek() in ("*", "/", "%"):
            op = self.take()
            right = self.unary()
            if op == "*":
                left = self.num(left) * self.num(right)
            elif op == "/":
                r = self.num(right)
                left = self.num(left) / r if r != 0 else 0
            else:
                r = self.num(right)
                left = self.num(left) % r if r != 0 else 0
        return left

    def unary(self):
        tok = self.peek()
        if tok in ("+", "-"):
            self.take()
            v = self.num(self.unary())
            return -v if tok == "-" else v
        if tok == "(":
            self.take()
            v = self.expr()
            if self.peek() == ")":
                self.take()
            return v
        tok = self.take()
        if tok is None:
            return 0
        if tok in self.variables:
            tok = self.variables[tok]
        try:
            return float(tok)
        except Exception:
            return str(tok)

    @staticmethod
    def num(v):
        try:
            return float(v)
        except Exception:
            return 0.0


def _compare_values(a, b, op):
    try:
        an, bn = float(a), float(b)
    except Exception:
        an, bn = str(a), str(b)
    if op == "==":
        return an == bn
    if op == "!=":
        return an != bn
    if op == ">":
        return an > bn
    if op == "<":
        return an < bn
    if op == ">=":
        return an >= bn
    if op == "<=":
        return an <= bn
    return False

def _eval_atom(tokens, ctx, variables):
    if not tokens:
        return False
    if tokens[0] == "not":
        return not _eval_atom(tokens[1:], ctx, variables)
    if tokens[0] == "exists":
        return len(tokens) > 1 and Path(tokens[1]).expanduser().exists()
    if tokens[0] == "agent_up":
        return ctx.has_agent()
    if tokens[0] == "remote_exists":
        if len(tokens) < 2:
            return False
        try:
            from . import tunnel

            st = tunnel.fs_stat(ctx.get_client(), tokens[1], timeout=5.0)
            return bool(st.get("exists"))
        except Exception:
            return False
    nt = _norm_tokens(tokens)
    for i, tok in enumerate(nt):
        if tok in ("==", "!=", ">", "<", ">=", "<=") and i > 0:
            left = _ExprParser(nt[:i], variables).parse()
            right = _ExprParser(nt[i + 1:], variables).parse()
            return _compare_values(left, right, tok)
    if any(tok in ("+", "-", "*", "/", "%", "(", ")") for tok in nt):
        try:
            val = _ExprParser(nt, variables).parse()
            return _truthy(val)
        except Exception:
            return False
    if len(nt) == 1:
        t = nt[0]
        if t in variables:
            return _truthy(variables[t])
        return _truthy(t)
    return False


def _eval_cond(expr, ctx, variables):
    tokens = _parse_args(expr, variables)
    if not tokens:
        return False
    if "||" in tokens:
        parts = []
        cur = []
        for tok in tokens:
            if tok == "||":
                parts.append(cur)
                cur = []
            else:
                cur.append(tok)
        parts.append(cur)
        return any(_eval_cond(" ".join(p), ctx, variables) for p in parts)
    if "&&" in tokens:
        parts = []
        cur = []
        for tok in tokens:
            if tok == "&&":
                parts.append(cur)
                cur = []
            else:
                cur.append(tok)
        parts.append(cur)
        return all(_eval_cond(" ".join(p), ctx, variables) for p in parts)
    return _eval_atom(tokens, ctx, variables)


def parse_script(text_or_path):
    if isinstance(text_or_path, (str, os.PathLike)) and os.path.exists(str(text_or_path)):
        raw = Path(text_or_path).read_text(encoding="utf-8-sig", errors="replace")
    else:
        raw = str(text_or_path)
    instrs = []
    for lineno, rawline in enumerate(raw.splitlines(), 1):
        line = rawline.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if " " in line:
            op, rest = line.split(None, 1)
        else:
            op, rest = line, ""
        op = op.lower()
        instrs.append({"line": lineno, "op": op, "arg": rest.strip(), "raw": line})
    jump = {}
    block_stack = []
    for i, ins in enumerate(instrs):
        op = ins["op"]
        if op == "if":
            block_stack.append(("if", i))
        elif op == "else":
            if not block_stack or block_stack[-1][0] != "if":
                raise ScriptError(f"ligne {ins['line']}: else sans if")
            block_stack.append(("else", i))
        elif op == "endif":
            if not block_stack:
                raise ScriptError(f"ligne {ins['line']}: endif sans if")
            kind, idx = block_stack.pop()
            if kind == "else":
                else_idx = idx
                if not block_stack or block_stack[-1][0] != "if":
                    raise ScriptError(f"ligne {ins['line']}: endif sans if")
                kind2, if_idx = block_stack.pop()
                jump[if_idx] = else_idx
                jump[else_idx] = i
            else:
                if_idx = idx
                jump[if_idx] = i
            jump[i] = None
        elif op in ("for", "repeat"):
            block_stack.append((op, i))
        elif op in ("endfor", "endrepeat"):
            want = "for" if op == "endfor" else "repeat"
            if not block_stack or block_stack[-1][0] != want:
                raise ScriptError(f"ligne {ins['line']}: {op} sans {want}")
            _, start = block_stack.pop()
            jump[start] = i
            jump[i] = start
    if block_stack:
        raise ScriptError("bloc non fermé: " + block_stack[-1][0])
    return instrs, jump


def _run_remote(cmd, ctx, variables, engine="auto", parallel=False, timeout=300.0):
    client = ctx.get_client()
    if not client.alive(max_age=10.0):
        raise ScriptError("agent Windows non joignable")
    t0 = time.time()
    resp = client.exec(cmd, timeout=timeout, engine=engine, parallel=parallel)
    ok = bool(resp.get("ok")) and int(resp.get("rc") or 0) == 0
    variables["RC"] = str(resp.get("rc") if resp.get("rc") is not None else (0 if ok else 1))
    variables["LAST_RC"] = variables["RC"]
    variables["OUT"] = resp.get("out") or ""
    variables["ERR"] = resp.get("err") or ""
    ctx.emit("exec", cmd=cmd, rc=resp.get("rc"), ok=resp.get("ok"), duration_ms=int((time.time() - t0) * 1000))
    return ok, resp


def run_script(target=None, script_path=None, text=None, resume=False, as_json=False, quiet=False, out=None, creds=None, timeout=300.0):
    if out is None:
        out = lambda s: None
    if script_path is not None:
        src = Path(script_path).expanduser()
        if not src.is_file():
            raise ScriptError(f"script introuvable: {src}")
        raw_script = src.read_text(encoding="utf-8-sig", errors="replace")
        instrs, jump = parse_script(raw_script)
        script_key = src.name
    else:
        raw_script = text or ""
        instrs, jump = parse_script(raw_script)
        script_key = "inline"
    script_digest = hashlib.sha256(raw_script.encode("utf-8")).hexdigest()
    ctx = ScriptContext(target=target, creds=creds, out=out, as_json=as_json, quiet=quiet)
    variables = {"TARGET": target or "", "SCRIPT": script_key, "RC": "0", "LAST_RC": "0"}
    skip_tokens = ("PASS", "PASSWORD", "SECRET", "TOKEN", "KEY")
    variables.update({
        k: str(v)
        for k, v in os.environ.items()
        if k.startswith("AIRDP_") and not any(tok in k.upper() for tok in skip_tokens)
    })
    checkpoint = None
    if target:
        key = hashlib.sha1(script_key.encode()).hexdigest()[:12]
        checkpoint = session_dir(target) / f"script_{key}.json"
    if resume and checkpoint and checkpoint.exists():
        ck = read_json(checkpoint, {}) or {}
        if ck.get("script") == script_key and ck.get("digest") == script_digest and isinstance(ck.get("pc"), int):
            variables.update({str(k): str(v) for k, v in (ck.get("vars") or {}).items()})
            pc = int(ck["pc"])
            stack = list(ck.get("stack") or [])
            ctx.emit("resume", message=f"reprise pc={pc}", pc=pc)
        else:
            if ck.get("digest") and ck.get("digest") != script_digest:
                ctx.emit("resume_ignored", message="script modifié depuis le checkpoint, reprise depuis le début")
            pc, stack = 0, []
    else:
        pc, stack = 0, []

    on_error = "stop"
    result = {"ok": True, "rc": 0, "pc": pc, "steps": 0, "events": ctx.events, "error": ""}
    failed = False
    max_steps = 100000
    try:
        while pc < len(instrs):
            if result["steps"] > max_steps:
                raise ScriptError("limite d'étapes dépassée")
            result["steps"] += 1
            ins = instrs[pc]
            op = ins["op"]
            arg = ins["arg"]
            variables["LINE"] = str(ins["line"])
            if op == "set":
                parts = _parse_args(arg, variables)
                if len(parts) < 2:
                    raise ScriptError(f"ligne {ins['line']}: set <nom> <valeur>")
                variables[parts[0]] = " ".join(parts[1:]) if len(parts) > 2 else parts[1]
                ctx.emit("set", var=parts[0], value=variables[parts[0]])
                pc += 1
                continue
            if op == "unset":
                variables.pop(_expand(arg.strip(), variables), None)
                pc += 1
                continue
            if op == "echo":
                msg = _expand(arg, variables)
                ctx.emit("echo", message=msg)
                if not quiet and not as_json:
                    out(msg + "\n")
                pc += 1
                continue
            if op == "sleep":
                try:
                    secs = float(_expand(arg, variables))
                except Exception:
                    secs = 0.0
                time.sleep(max(0.0, secs))
                pc += 1
                continue
            if op == "on_error":
                val = _expand(arg, variables).strip().lower()
                if val not in ("stop", "continue"):
                    raise ScriptError(f"ligne {ins['line']}: on_error stop|continue")
                on_error = val
                pc += 1
                continue
            if op == "if":
                ok = _eval_cond(arg, ctx, variables)
                ctx.emit("if", expr=_expand(arg, variables), ok=ok)
                if ok:
                    pc += 1
                else:
                    target_pc = jump.get(pc)
                    if target_pc is None:
                        pc += 1
                    elif instrs[target_pc]["op"] == "else":
                        pc = target_pc + 1
                    else:
                        pc = target_pc + 1
                continue
            if op == "else":
                pc = (jump.get(pc) or pc) + 1
                continue
            if op == "endif":
                pc += 1
                continue
            if op == "for":
                parts = _expand(arg, variables).split(None, 2)
                if len(parts) < 3 or parts[1].lower() != "in":
                    raise ScriptError(f"ligne {ins['line']}: for <var> in <items>")
                var = parts[0]
                try:
                    items = shlex.split(parts[2])
                except ValueError:
                    items = parts[2].split()
                if not items:
                    pc = jump[pc] + 1
                    continue
                stack.append({"kind": "for", "var": var, "items": items, "idx": 0, "start": pc, "end": jump[pc]})
                variables[var] = items[0]
                pc += 1
                continue
            if op == "endfor":
                if not stack or stack[-1].get("kind") != "for":
                    raise ScriptError(f"ligne {ins['line']}: endfor incohérent")
                fr = stack[-1]
                fr["idx"] += 1
                if fr["idx"] < len(fr["items"]):
                    variables[fr["var"]] = fr["items"][fr["idx"]]
                    pc = fr["start"] + 1
                else:
                    stack.pop()
                    pc += 1
                continue
            if op == "repeat":
                try:
                    n = int(float(_expand(arg, variables).strip()))
                except Exception:
                    raise ScriptError(f"ligne {ins['line']}: repeat <nombre>")
                if n <= 0:
                    pc = jump[pc] + 1
                    continue
                stack.append({"kind": "repeat", "left": n, "start": pc, "total": n, "end": jump[pc]})
                variables["REPEAT_INDEX"] = "1"
                pc += 1
                continue
            if op == "endrepeat":
                if not stack or stack[-1].get("kind") != "repeat":
                    raise ScriptError(f"ligne {ins['line']}: endrepeat incohérent")
                fr = stack[-1]
                fr["left"] -= 1
                if fr["left"] > 0:
                    variables["REPEAT_INDEX"] = str(fr["total"] - fr["left"] + 1)
                    pc = fr["start"] + 1
                else:
                    stack.pop()
                    variables["REPEAT_INDEX"] = str(fr["total"])
                    pc += 1
                continue
            if op in ("exec", "run", "remote", "cmd", "native", "par", "parallel"):
                engine = "auto"
                parallel = False
                cmd_text = arg
                if op in ("cmd", "native"):
                    engine = "native"
                if op in ("par", "parallel"):
                    parallel = True
                low = cmd_text.lower()
                if low.startswith("--native "):
                    engine = "native"
                    cmd_text = cmd_text[9:]
                elif low.startswith("--parallel "):
                    parallel = True
                    cmd_text = cmd_text[11:]
                cmd_text = _expand(cmd_text, variables)
                if not cmd_text.strip():
                    raise ScriptError(f"ligne {ins['line']}: commande vide")
                ok, resp = _run_remote(cmd_text, ctx, variables, engine=engine, parallel=parallel, timeout=timeout)
                if not ok:
                    err = f"commande échouée rc={resp.get('rc')}: {resp.get('err') or resp.get('out') or ''}".strip()
                    if on_error == "stop":
                        raise ScriptError(err)
                pc += 1
                continue
            if op in ("push", "upload", "pull", "download"):
                parts = _parse_args(arg, variables)
                if not parts:
                    raise ScriptError(f"ligne {ins['line']}: chemin manquant")
                from . import cli as climod

                try:
                    if op in ("push", "upload"):
                        climod._push_file(target, parts[0], parts[1] if len(parts) > 1 else None, creds=creds)
                    else:
                        climod._pull_file(target, parts[0], parts[1] if len(parts) > 1 else None, creds=creds)
                    ctx.emit("transfer", action=op, path=parts[0])
                except Exception as e:
                    if on_error == "stop":
                        raise ScriptError(f"transfert échoué: {e}")
                    ctx.emit("transfer_error", message=str(e))
                pc += 1
                continue
            if op == "break":
                if not stack:
                    raise ScriptError(f"ligne {ins['line']}: break hors boucle")
                fr = stack.pop()
                pc = int(fr.get("end") or pc) + 1
                continue
            if op == "continue":
                if not stack:
                    raise ScriptError(f"ligne {ins['line']}: continue hors boucle")
                fr = stack[-1]
                if fr.get("kind") == "for":
                    fr["idx"] += 1
                    if fr["idx"] < len(fr["items"]):
                        variables[fr["var"]] = fr["items"][fr["idx"]]
                        pc = fr["start"] + 1
                    else:
                        stack.pop()
                        pc = int(fr.get("end") or pc) + 1
                elif fr.get("kind") == "repeat":
                    fr["left"] -= 1
                    if fr["left"] > 0:
                        variables["REPEAT_INDEX"] = str(fr["total"] - fr["left"] + 1)
                        pc = fr["start"] + 1
                    else:
                        stack.pop()
                        pc = int(fr.get("end") or pc) + 1
                else:
                    stack.pop()
                    pc += 1
                continue
            if op == "fail":
                raise ScriptError(_expand(arg, variables))
            if op in ("wait_agent",):
                timeout_s = 15.0
                if arg:
                    try:
                        timeout_s = float(_expand(arg, variables))
                    except Exception:
                        pass
                deadline = time.time() + timeout_s
                while time.time() < deadline:
                    if ctx.has_agent():
                        break
                    time.sleep(0.2)
                if not ctx.has_agent():
                    if on_error == "stop":
                        raise ScriptError("agent non joignable")
                pc += 1
                continue
            raise ScriptError(f"ligne {ins['line']}: opération inconnue: {op}")
    except Exception as e:
        failed = True
        result["ok"] = False
        result["rc"] = 1
        result["error"] = str(e)
        result["pc"] = pc
        ctx.emit("error", message=str(e))
        if checkpoint:
            try:
                write_json_atomic(checkpoint, redact.redact_obj({
                    "script": script_key,
                    "digest": script_digest,
                    "pc": pc,
                    "stack": stack,
                    "vars": {k: str(v) for k, v in variables.items()},
                    "updated": time.time(),
                }), mode=0o600)
            except Exception:
                pass
    if not failed:
        try:
            result["rc"] = int(float(variables.get("LAST_RC") or 0))
        except Exception:
            result["rc"] = 0
    if not failed and checkpoint:
        try:
            if checkpoint.exists():
                checkpoint.unlink()
        except Exception:
            pass
    result["vars"] = {k: str(v) for k, v in variables.items() if not k.startswith("AIRDP_") and k not in ("OUT", "ERR")}
    return result
