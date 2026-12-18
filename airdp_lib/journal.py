import html
import json
import time
from pathlib import Path

from . import redact
from .util import read_json


def _load_events(target, password=None):
    from . import extras
    from . import vault as vaultmod

    plain = extras.journal_plain_file(target)
    text = None
    if plain.exists():
        text = plain.read_text(errors="replace")
    else:
        enc = extras.journal_enc_file(target)
        if enc.exists():
            blob = read_json(enc, {}) or {}
            raw = vaultmod.decrypt_blob(blob, password=password)
            text = raw.decode("utf-8", "replace")
    events = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except Exception:
            events.append({"ts": 0, "event": "raw", "text": line})
    return events


def export_journal(target, fmt="md", output=None, password=None):
    events = _load_events(target, password=password)
    redacted = [redact.redact_obj(e) for e in events]
    fmt = (fmt or "md").lower()
    if fmt in ("json", "jsonl"):
        content = "\n".join(json.dumps(e, ensure_ascii=False, default=str) for e in redacted) + ("\n" if redacted else "")
    elif fmt in ("html", "htm"):
        rows = []
        for e in redacted:
            ts = e.get("ts")
            try:
                tstr = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
            except Exception:
                tstr = str(ts or "")
            ev = html.escape(str(e.get("event") or ""))
            cmd = html.escape(str(e.get("cmd") or e.get("text") or ""))
            rc = html.escape(str(e.get("rc") if e.get("rc") is not None else ""))
            out = html.escape(str(e.get("out") or e.get("err") or ""))
            rows.append(
                f"<tr><td>{html.escape(tstr)}</td><td>{ev}</td><td><pre>{cmd}</pre></td>"
                f"<td>{rc}</td><td><pre>{out}</pre></td></tr>"
            )
        content = (
            "<!doctype html><html><head><meta charset='utf-8'><title>AirDP journal</title>"
            "<style>body{font-family:sans-serif;margin:16px}table{border-collapse:collapse;width:100%}"
            "td,th{border:1px solid #ccc;padding:4px;vertical-align:top}pre{margin:0;white-space:pre-wrap}</style>"
            "</head><body><h1>AirDP journal - " + html.escape(str(target)) + "</h1>"
            "<table><thead><tr><th>Date</th><th>Événement</th><th>Commande</th><th>RC</th><th>Sortie</th></tr></thead>"
            "<tbody>" + "".join(rows) + "</tbody></table></body></html>"
        )
    else:
        lines = [f"# Journal AirDP - {target}", ""]
        for e in redacted:
            ts = e.get("ts")
            try:
                tstr = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
            except Exception:
                tstr = str(ts or "")
            ev = e.get("event") or ""
            text = e.get("cmd") or e.get("text") or ""
            rc = e.get("rc")
            lines.append(f"## {tstr} - {ev}")
            if text:
                lines.append("```text")
                lines.append(str(text))
                lines.append("```")
            if rc is not None:
                lines.append(f"- rc: `{rc}`")
            out = e.get("out") or e.get("err")
            if out:
                lines.append("```text")
                lines.append(str(out)[:8000])
                lines.append("```")
            lines.append("")
        content = "\n".join(lines)
    if output:
        p = Path(output).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        try:
            p.chmod(0o600)
        except Exception:
            pass
        return p, len(events)
    return content, len(events)
