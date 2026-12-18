import html
import json
import os
import time
import zipfile
from pathlib import Path

from . import redact
from .util import BASE, read_json, session_dir


def _safe_name(text):
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in str(text))[:80]


def _vault_credentials(target=None):
    try:
        from . import vault as vaultmod

        if not vaultmod.VAULT.exists():
            return [], "coffre absent"
        pw = os.environ.get("AIRDP_VAULT_PASSWORD") or vaultmod._cached_password()
        if pw is None and vaultmod._keyring_enabled():
            pw = vaultmod._keyring_get()
        if pw is None:
            return [], "coffre verrouillé"
        items = vaultmod.vault_discovered(password=pw)
        out = []
        for it in items or []:
            if not isinstance(it, dict):
                continue
            out.append(
                {
                    "kind": it.get("kind", "cred"),
                    "user": it.get("user", ""),
                    "domain": it.get("domain", ""),
                    "host": it.get("host", ""),
                    "protocol": it.get("protocol", ""),
                    "pwned": bool(it.get("pwned")),
                    "secret": "***" if (it.get("password") or it.get("hash")) else "",
                }
            )
        return out, ""
    except Exception as e:
        return [], f"coffre inaccessible: {e}"


def _playbooks(target=None):
    try:
        from . import vault as vaultmod

        if not vaultmod.VAULT.exists():
            return [], "coffre absent"
        pw = os.environ.get("AIRDP_VAULT_PASSWORD") or vaultmod._cached_password()
        if pw is None and vaultmod._keyring_enabled():
            pw = vaultmod._keyring_get()
        if pw is None:
            return [], "coffre verrouillé"
        items = vaultmod.list_playbooks(target=target, password=pw)
        return [
            {"command": p.get("command"), "done": bool(p.get("done")), "reason": p.get("reason", ""), "target": p.get("target", "")}
            for p in items or []
        ], ""
    except Exception as e:
        return [], f"playbooks inaccessibles: {e}"


def _classify_loot(path):
    n = path.name.lower()
    if n.startswith("bloodhound_") and n.endswith(".zip"):
        return "bloodhound"
    if n.startswith("bloodhound_") and n.endswith(".log"):
        return "bloodhound-log"
    if n.startswith("enum_ad_") and n.endswith(".json"):
        return "enum"
    if "kerberoast" in n:
        return "kerberoast"
    if "asreproast" in n:
        return "asreproast"
    if "powerup" in n or n.startswith("peas_"):
        return "privesc"
    if n.startswith("memexec_"):
        return "memexec"
    return "other"


def _loot_info(target=None):
    rows = []
    root = None
    if target:
        try:
            from .util import loot_dir

            root = loot_dir(target, create=False)
        except Exception:
            root = None
    try:
        from .extras import loot_files

        files = loot_files()
    except Exception:
        files = []
    if root is not None:
        files = [f for f in files if f == root or root in f.parents]
    for f in files:
        try:
            st = f.stat()
            item = {
                "name": f.name,
                "path": str(f),
                "size": st.st_size,
                "mtime": st.st_mtime,
                "category": _classify_loot(f),
            }
            cat = item["category"]
            if cat == "bloodhound":
                try:
                    with zipfile.ZipFile(f) as z:
                        item["entries"] = len(z.namelist())
                        item["members"] = z.namelist()[:20]
                except Exception:
                    pass
            elif cat == "enum":
                try:
                    data = json.loads(f.read_text(errors="replace"))
                    if isinstance(data, list):
                        item["records"] = len(data)
                    elif isinstance(data, dict):
                        item["records"] = sum(len(v) if isinstance(v, list) else 1 for v in data.values())
                except Exception:
                    pass
            elif cat in ("kerberoast", "asreproast"):
                try:
                    item["hashes"] = sum(1 for ln in f.read_text(errors="replace").splitlines() if ln.strip())
                except Exception:
                    pass
            rows.append(item)
        except Exception:
            continue
    return rows


def _journal_events(target):
    try:
        from .journal import _load_events

        return _load_events(target)
    except Exception:
        return []


def collect_report_data(target, include_events=80):
    from . import rdp

    sdir = session_dir(target)
    session = read_json(sdir / "session.json", {}) or {}
    broker = read_json(sdir / "broker.json", {}) or {}
    pivot = {}
    try:
        from . import pivot as pivotmod

        pivot = pivotmod.pivot_status(target) or {}
    except Exception:
        pass
    events = _journal_events(target)
    commands = []
    for ev in events:
        if ev.get("event") in ("input", "exec"):
            commands.append(redact.redact_obj(ev))
    loot = _loot_info(target)
    creds, creds_note = _vault_credentials(target)
    playbooks, pb_note = _playbooks(target)
    data = {
        "generated": time.time(),
        "target": target,
        "session": {
            "rdp_up": bool(rdp.is_up(target)),
            "display": session.get("display"),
            "pid": session.get("pid"),
            "cwd": session.get("cwd"),
            "share": session.get("share"),
            "broker": {k: broker.get(k) for k in ("api_port", "agent_port", "tls_pin") if k in broker},
        },
        "pivot": {k: pivot.get(k) for k in ("status", "mode", "alive", "interface", "kali_ip") if k in pivot},
        "loot": loot,
        "credentials": creds,
        "credentials_note": creds_note,
        "playbooks": playbooks,
        "playbooks_note": pb_note,
        "journal": {
            "total": len(events),
            "commands": commands[-include_events:],
        },
        "audit_log": str(BASE / "audit.log"),
    }
    data = redact.redact_obj(data)
    return data


def render_json(data):
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


def render_markdown(data):
    t = data.get("target")
    lines = [f"# Rapport de mission AirDP - {t}", ""]
    lines.append(f"- Généré : {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(data.get('generated') or 0)))}")
    s = data.get("session") or {}
    lines.append(f"- RDP : {'up' if s.get('rdp_up') else 'down'} (display={s.get('display')}, cwd={s.get('cwd')})")
    if s.get("broker"):
        lines.append(f"- Broker : {s['broker']}")
    p = data.get("pivot") or {}
    if p:
        lines.append(f"- Pivot : {p}")
    lines += ["", "## Loot", ""]
    loot = data.get("loot") or []
    if not loot:
        lines.append("Aucun fichier récupéré.")
    else:
        lines.append("| Catégorie | Fichier | Taille | Date | Détail |")
        lines.append("|---|---|---:|---|---|")
        for it in loot:
            detail = ""
            if it.get("entries") is not None:
                detail = f"{it.get('entries')} entrées"
            elif it.get("records") is not None:
                detail = f"{it.get('records')} enregistrements"
            elif it.get("hashes") is not None:
                detail = f"{it.get('hashes')} hashes"
            lines.append(
                f"| {it.get('category')} | `{it.get('name')}` | {it.get('size')} | "
                f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(it.get('mtime') or 0)))} | {detail} |"
            )
    lines += ["", "## Identifiants découverts", ""]
    creds = data.get("credentials") or []
    if data.get("credentials_note"):
        lines.append(f"_{data['credentials_note']}_")
    elif not creds:
        lines.append("Aucun identifiant.")
    else:
        lines.append("| Type | Domaine | Utilisateur | Hôte | Proto | Pwn3d | Secret |")
        lines.append("|---|---|---|---|---|---|---|")
        for c in creds:
            lines.append(
                f"| {c.get('kind')} | {c.get('domain')} | {c.get('user')} | {c.get('host')} | "
                f"{c.get('protocol')} | {'oui' if c.get('pwned') else ''} | {c.get('secret')} |"
            )
    lines += ["", "## Playbooks", ""]
    pbs = data.get("playbooks") or []
    if data.get("playbooks_note"):
        lines.append(f"_{data['playbooks_note']}_")
    elif not pbs:
        lines.append("Aucun playbook.")
    else:
        for pb in pbs:
            lines.append(f"- [{'x' if pb.get('done') else ' '}] `{pb.get('command')}` — {pb.get('reason', '')}")
    lines += ["", "## Commandes récentes", ""]
    cmds = (data.get("journal") or {}).get("commands") or []
    if not cmds:
        lines.append("Aucune commande journalisée.")
    for ev in cmds:
        ts = ev.get("ts")
        tstr = time.strftime("%H:%M:%S", time.localtime(float(ts))) if ts else ""
        text = ev.get("cmd") or ev.get("text") or ""
        rc = ev.get("rc")
        suffix = f" (rc={rc})" if rc is not None else ""
        lines.append(f"- `{tstr}` `{text}`{suffix}")
    lines.append("")
    return "\n".join(lines)


def _md_to_html(md_text):
    """Conversion markdown simplifiée en HTML (titres, tableaux, listes, code inline, italique)."""
    out = []
    lines = md_text.split("\n")
    in_table = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(set(c) <= {"-", ":", " "} for c in cells):
                continue
            if not in_table:
                out.append("<table>")
                tag = "th"
                in_table = True
            else:
                tag = "td"
            out.append("<tr>" + "".join(f"<{tag}>{html.escape(c)}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if stripped.startswith("# "):
            out.append(f"<h1>{html.escape(stripped[2:])}</h1>")
        elif stripped.startswith("## "):
            out.append(f"<h2>{html.escape(stripped[3:])}</h2>")
        elif stripped.startswith("### "):
            out.append(f"<h3>{html.escape(stripped[4:])}</h3>")
        elif stripped.startswith("- [x] "):
            content = html.escape(stripped[6:])
            import re as _re
            content = _re.sub(r"`([^`]+)`", r"<code>\1</code>", content)
            out.append(f"<li><input type='checkbox' checked disabled> {content}</li>")
        elif stripped.startswith("- [ ] "):
            content = html.escape(stripped[6:])
            import re as _re
            content = _re.sub(r"`([^`]+)`", r"<code>\1</code>", content)
            out.append(f"<li><input type='checkbox' disabled> {content}</li>")
        elif stripped.startswith("- "):
            content = html.escape(stripped[2:])
            import re as _re
            content = _re.sub(r"`([^`]+)`", r"<code>\1</code>", content)
            out.append(f"<li>{content}</li>")
        elif stripped.startswith("_") and stripped.endswith("_"):
            out.append(f"<p><em>{html.escape(stripped[1:-1])}</em></p>")
        elif stripped:
            escaped = html.escape(stripped)
            import re as _re
            escaped = _re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
            out.append(f"<p>{escaped}</p>")
        else:
            out.append("")
    if in_table:
        out.append("</table>")
    return "\n".join(out)


def render_html(data):
    body = render_markdown(data)
    converted = _md_to_html(body)
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Rapport AirDP</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:24px;max-width:1100px;color:#222}"
        "h1{color:#1a1a2e;border-bottom:2px solid #16213e;padding-bottom:8px}"
        "h2{color:#16213e;margin-top:24px}"
        "table{border-collapse:collapse;width:100%;margin:8px 0}"
        "td,th{border:1px solid #ccc;padding:6px 10px;text-align:left}"
        "th{background:#f0f0f0;font-weight:600}"
        "tr:nth-child(even){background:#fafafa}"
        "code{background:#f0f0f0;padding:1px 4px;border-radius:3px;font-size:0.9em}"
        "li{margin:2px 0;list-style:none}"
        "em{color:#666}</style></head>"
        "<body>" + converted + "</body></html>"
    )


def generate_report(target, fmt="md", output=None):
    data = collect_report_data(target)
    fmt = (fmt or "md").lower()
    if fmt in ("json",):
        content = render_json(data)
    elif fmt in ("html", "htm"):
        content = render_html(data)
    else:
        content = render_markdown(data)
    if output:
        p = Path(output).expanduser()
    else:
        safe = _safe_name(target)
        ext = "json" if fmt == "json" else ("html" if fmt in ("html", "htm") else "md")
        p = BASE / "reports" / f"report_{safe}_{time.strftime('%Y%m%d_%H%M%S')}.{ext}"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass
    try:
        from . import security

        security.audit_log("report", target=target, format=fmt, path=str(p))
    except Exception:
        pass
    return p, data
