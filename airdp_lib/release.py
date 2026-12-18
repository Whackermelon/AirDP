import gzip
import os
import shutil
import time
import zipfile
from pathlib import Path

from . import security
from .util import PROJECT_DIR

VERSION_FILE = PROJECT_DIR / "VERSION"


def get_version():
    try:
        return VERSION_FILE.read_text(encoding="utf-8").strip()
    except Exception:
        return "0.0.0"


def set_version(version):
    version = str(version).strip()
    if not version:
        raise RuntimeError("version vide")
    VERSION_FILE.write_text(version + "\n", encoding="utf-8")
    return version


def ensure_gz_sha(force=False):
    tools = PROJECT_DIR / "tools"
    results = []
    for name in ("airdp-agentd.exe", "airdp-native.exe"):
        src = tools / name
        if not src.is_file():
            results.append({"file": name, "ok": False, "error": "source absente"})
            continue
        gz = tools / (name + ".gz")
        need = force or not gz.exists() or gz.stat().st_mtime < src.stat().st_mtime
        if need:
            tmp = gz.with_name(gz.name + f".tmp{os.getpid()}")
            with open(src, "rb") as fi, open(tmp, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as fo:
                shutil.copyfileobj(fi, fo, 1024 * 1024)
            os.replace(tmp, gz)
        digest = security.sha256_file(src)
        sha_path = tools / (name + ".sha256")
        sha_path.write_text(digest + "\n", encoding="ascii")
        results.append({"file": name, "ok": True, "sha256": digest, "gz": str(gz)})
    for name in ("PowerView.ps1", "PowerUp.ps1"):
        src = tools / "modules" / name
        if not src.is_file():
            continue
        gz = src.with_name(name + ".gz")
        need = force or not gz.exists() or gz.stat().st_mtime < src.stat().st_mtime
        if need:
            tmp = gz.with_name(gz.name + f".tmp{os.getpid()}")
            with open(src, "rb") as fi, open(tmp, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as fo:
                shutil.copyfileobj(fi, fo, 1024 * 1024)
            os.replace(tmp, gz)
    return results


def _iter_files(root):
    skip_dirs = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", "bundles", "dist"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for fn in sorted(filenames):
            if fn.endswith(".pyc"):
                continue
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            yield p


def build_release(output_dir=None, version=None):
    if version:
        set_version(version)
    ver = get_version()
    ensure_gz_sha()
    security.generate_manifest()
    out_dir = Path(output_dir).expanduser() if output_dir else PROJECT_DIR / "dist"
    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"AirDP-{ver}.zip"
    tmp = archive.with_name(archive.name + f".tmp{os.getpid()}")
    fixed_time = (2020, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(_iter_files(PROJECT_DIR)):
            rel = str(p.relative_to(PROJECT_DIR)).replace("\\", "/")
            if rel.startswith("dist/"):
                continue
            info = zipfile.ZipInfo(rel, date_time=fixed_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if os.access(p, os.X_OK) else 0o644) << 16
            with open(p, "rb") as f:
                z.writestr(info, f.read())
    os.replace(tmp, archive)
    digest = security.sha256_file(archive)
    sums = out_dir / "SHA256SUMS"
    lines = [f"{digest}  {archive.name}"]
    try:
        lines.append(f"{security.sha256_file(security.manifest_path())}  tools/{security.MANIFEST_NAME}")
    except Exception:
        pass
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"version": ver, "archive": str(archive), "sha256": digest, "sums": str(sums), "generated": time.time()}
