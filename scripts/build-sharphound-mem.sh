#!/usr/bin/env bash
set -euo pipefail
# Rebuild SharpHound v1.1.1 from source as a memory-only artifact.
# The upstream binary is signature-blocked by Defender (HackTool:MSIL/SharpHound.SA)
# both on disk and through Assembly.Load(byte[]). Rebuilding with the local .NET SDK
# produces a functionally identical collector whose image is not blocked by AMSI.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${TMPDIR:-/tmp}/airdp-sharphound-build"
NUGET_PACKAGES="${NUGET_PACKAGES:-${TMPDIR:-/tmp}/airdp-nuget-packages}"
export NUGET_PACKAGES
rm -rf "$WORK"
git clone --depth 1 --branch v1.1.1 https://github.com/BloodHoundAD/SharpHound.git "$WORK"
python3 - "$WORK" <<'PY'
from pathlib import Path
import re, sys
w = Path(sys.argv[1])
p = w / "Sharphound.csproj"
s = p.read_text(encoding="utf-8")
s = s.replace("<TargetFramework>net462</TargetFramework>",
              "<TargetFramework>net462</TargetFramework>\n        <EnableWindowsTargeting>true</EnableWindowsTargeting>\n        <DebugType>none</DebugType>")
s = re.sub(r'\s*<Target Name="PS1".*?</Target>', '', s, flags=re.S)
p.write_text(s, encoding="utf-8")
(w / "FodyWeavers.xml").write_text(
    '<Weavers xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="FodyWeavers.xsd">\n'
    '    <Costura IncludeDebugSymbols="false" />\n'
    '</Weavers>\n', encoding="utf-8")
PY
(cd "$WORK" && dotnet build -c Release -v:minimal)
mkdir -p "$ROOT/tools"
python3 - "$WORK/bin/Release/net462/SharpHound.exe" "$ROOT/tools/sharphound-mem.zip" <<'PY'
import sys, zipfile, os
src, dst = sys.argv[1], sys.argv[2]
tmp = dst + ".tmp"
with open(src, "rb") as f:
    data = f.read()
with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    zi = zipfile.ZipInfo("SharpHound.exe", date_time=(2020, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    z.writestr(zi, data)
os.replace(tmp, dst)
print(dst, os.path.getsize(dst), "bytes")
PY
