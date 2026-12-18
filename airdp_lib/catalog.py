from pathlib import Path

from . import color
from .util import PROJECT_DIR

TOOLS_DIR = PROJECT_DIR / "tools"
EXTRA_DIR = TOOLS_DIR / "extra"

KNOWN = [
    {
        "name": "sharphound",
        "aliases": ["bloodhound", "sharphound"],
        "description": "Collecte BloodHound/SharpHound en mémoire (rebuild net462)",
        "kind": "dotnet",
        "mem_zip": "sharphound-mem.zip",
        "entry": "SharpHound.exe",
        "assembly_type": "Sharphound.Program",
        "method": "InvokeSharpHound",
        "runner": "bloodhound",
        "args_hint": "-c All",
    },
    {
        "name": "winpeas",
        "aliases": ["peas", "winpeas"],
        "description": "Énumération privesc Windows en mémoire (rebuild PEASS-ng)",
        "kind": "dotnet",
        "mem_zip": "winpeas-mem.zip",
        "entry": "qxzvbnm.exe",
        "assembly_type": "qxzvbnm.Program",
        "method": "Main",
        "runner": "peas",
        "args_hint": "systeminfo | userinfo | all",
    },
    {
        "name": "powerup",
        "aliases": ["powerup", "invoke-allchecks"],
        "description": "PowerUp Invoke-AllChecks en mémoire (PowerView/PowerUp gzip)",
        "kind": "powershell-module",
        "runner": "powerup",
        "args_hint": "",
    },
    {
        "name": "powerview",
        "aliases": ["powerview", "pv"],
        "description": "Module PowerView chargé en mémoire",
        "kind": "powershell-module",
        "runner": "powerview",
        "args_hint": "Get-DomainUser",
    },
    {
        "name": "seatbelt",
        "aliases": ["seatbelt"],
        "description": "Seatbelt (GhostPack) chargé en mémoire (rebuild net48)",
        "kind": "dotnet",
        "candidates": ["extra/Seatbelt.exe"],
        "mem_zip": "seatbelt-mem.zip",
        "entry": "kxzvbnm.exe",
        "assembly_type": "kxzvbnm.Program",
        "method": None,
        "args_hint": "-group=all",
    },
    {
        "name": "rubeus",
        "aliases": ["rubeus"],
        "description": "Rubeus en mémoire (déposer tools/extra/Rubeus.exe)",
        "kind": "dotnet",
        "candidates": ["Rubeus.exe", "extra/Rubeus.exe"],
    },
    {
        "name": "sharpdpapi",
        "aliases": ["sharpdpapi", "dpapi"],
        "description": "SharpDPAPI en mémoire (déposer tools/extra/SharpDPAPI.exe)",
        "kind": "dotnet",
        "candidates": ["SharpDPAPI.exe", "extra/SharpDPAPI.exe"],
    },
    {
        "name": "sharpadws",
        "aliases": ["sharpadws", "adws"],
        "description": "SharpADWS en mémoire (déposer tools/extra/SharpADWS.exe)",
        "kind": "dotnet",
        "candidates": ["SharpADWS.exe", "extra/SharpADWS.exe"],
    },
    {
        "name": "adaclscan",
        "aliases": ["adaclscan"],
        "description": "ADACLScan.ps1 en mémoire (déposer tools/extra/ADACLScan.ps1)",
        "kind": "powershell",
        "candidates": ["ADACLScan.ps1", "extra/ADACLScan.ps1"],
    },
    {
        "name": "safetykatz",
        "aliases": ["safetykatz"],
        "description": "SafetyKatz en mémoire (déposer tools/extra/SafetyKatz.exe)",
        "kind": "dotnet",
        "candidates": ["SafetyKatz.exe", "extra/SafetyKatz.exe"],
    },
    {
        "name": "mimikatz",
        "aliases": ["mimikatz"],
        "description": "mimikatz (binaire natif: via tools/extra/mimikatz.exe, exécution mémoire native non supportée)",
        "kind": "native",
        "candidates": ["mimikatz.exe", "extra/mimikatz.exe"],
    },
]

_BY_ALIAS = {}
for _e in KNOWN:
    for _a in _e.get("aliases") or [_e["name"]]:
        _BY_ALIAS[_a.lower()] = _e


def _candidate_paths(entry):
    out = []
    for rel in entry.get("candidates") or []:
        p = TOOLS_DIR / rel
        if p.is_file() and p.stat().st_size > 0:
            out.append(p)
    if not out and entry.get("mem_zip"):
        p = TOOLS_DIR / entry["mem_zip"]
        if p.is_file() and p.stat().st_size > 0:
            out.append(p)
    return out


def resolve(name):
    """Retourne (entry, source_path). name peut être un alias ou un chemin local."""
    raw = str(name or "").strip()
    if not raw:
        raise RuntimeError("nom d'outil manquant")
    p = Path(raw).expanduser()
    if p.is_file():
        e = {"name": p.stem.lower(), "kind": "powershell" if p.suffix.lower() == ".ps1" else "dotnet", "description": "fichier local"}
        return e, p
    key = raw.lower()
    if key in _BY_ALIAS:
        e = _BY_ALIAS[key]
        paths = _candidate_paths(e)
        if e.get("runner") in ("powerup", "powerview") and not paths:
            return e, None
        if not paths:
            want = e.get("mem_zip") or (e.get("candidates") or ["(inconnu)"])[0]
            raise RuntimeError(
                f"outil '{raw}' indisponible: déposez le binaire dans tools/extra/ (attendu: {want})"
            )
        return e, paths[0]
    # auto-découverte dans tools/extra
    for base in (EXTRA_DIR, TOOLS_DIR):
        for suf in (".exe", ".dll", ".ps1"):
            cand = base / (raw + suf)
            if cand.is_file() and cand.stat().st_size > 0:
                e = {"name": raw.lower(), "kind": "powershell" if suf == ".ps1" else "dotnet", "description": "outil local"}
                return e, cand
    raise RuntimeError(
        f"outil inconnu '{raw}'. Utilisez 'catalog' ou déposez le fichier dans tools/extra/."
    )


def list_tools():
    rows = []
    for e in KNOWN:
        paths = _candidate_paths(e)
        rows.append(
            {
                "name": e["name"],
                "description": e.get("description", ""),
                "kind": e.get("kind", "dotnet"),
                "available": bool(paths) or e.get("runner") in ("powerup", "powerview"),
                "path": str(paths[0]) if paths else "",
                "args_hint": e.get("args_hint", ""),
            }
        )
    if EXTRA_DIR.is_dir():
        known_names = {e["name"] for e in KNOWN}
        for p in sorted(EXTRA_DIR.iterdir()):
            if not p.is_file() or p.suffix.lower() not in (".exe", ".dll", ".ps1"):
                continue
            nm = p.stem.lower()
            if nm in known_names:
                continue
            rows.append(
                {
                    "name": nm,
                    "description": "outil local tools/extra",
                    "kind": "powershell" if p.suffix.lower() == ".ps1" else "dotnet",
                    "available": True,
                    "path": str(p),
                    "args_hint": "",
                }
            )
    return rows


def validate_args(args):
    out = []
    for a in args or []:
        s = str(a)
        if "\x00" in s:
            raise RuntimeError("argument invalide (NUL)")
        out.append(s)
    return out


def run_tool(target, name, args=None, out=None, assembly_type=None, method=None):
    from . import memexec

    out = out or color.default_out
    entry, source = resolve(name)
    argv = validate_args(args)
    runner = entry.get("runner")
    if runner == "bloodhound":
        from .playbook import run_bloodhound

        return run_bloodhound(target, argv or None, out=out)
    if runner == "peas":
        from .playbook import run_peas

        return run_peas(target, argv or None, out=out)
    if runner == "powerup":
        from .playbook import run_powerup

        return run_powerup(target, argv or None, out=out)
    if runner == "powerview":
        from .ad import _ensure_powerview
        from .agent import AgentClient

        client = AgentClient(target)
        if not client.alive(max_age=10.0):
            raise RuntimeError("Windows agent is not responding")
        if _ensure_powerview(client, target):
            out("[+] PowerView chargé en mémoire.\n")
            return 0
        raise RuntimeError("PowerView indisponible")
    if entry.get("kind") == "native":
        raise RuntimeError(
            "exécution mémoire native non supportée par memexec; utilisez un rebuild .NET ou le fallback disque contrôlé"
        )
    rc, _text, _saved, _manifest = memexec.run_source(
        target,
        source,
        args=argv,
        out=out,
        kind=entry.get("kind", "auto"),
        entry=entry.get("entry"),
        assembly_type=assembly_type or entry.get("assembly_type"),
        method=method or entry.get("method"),
    )
    return rc
