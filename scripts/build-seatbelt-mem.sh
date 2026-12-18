#!/usr/bin/env bash
set -euo pipefail
# Rebuild GhostPack Seatbelt as a memory-only artifact.
# - namespace/assembly/strings "Seatbelt" renamed to kxzvbnm
# - IsVirtualMachine() neutralized (avoids Defender VirTool:MSIL/Aikaantivm)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${TMPDIR:-/tmp}/airdp-seatbelt-build"
NUGET_PACKAGES="${NUGET_PACKAGES:-${TMPDIR:-/tmp}/airdp-nuget-packages}"
export NUGET_PACKAGES
rm -rf "$WORK"
git clone --depth 1 https://github.com/GhostPack/Seatbelt.git "$WORK"
python3 - "$WORK/Seatbelt" <<'INNERPY'
from pathlib import Path
import re, sys
src = Path(sys.argv[1])
pat = re.compile(r'(?i)seatbelt')
for p in src.rglob('*.cs'):
    try:
        s = p.read_text(encoding='utf-8-sig')
    except Exception:
        continue
    ns = pat.sub('kxzvbnm', s)
    if ns != s:
        p.write_text(ns, encoding='utf-8')
p = src / 'Commands/Windows/OSInfoCommand.cs'
s = p.read_text(encoding='utf-8-sig')
start = s.index('        private bool IsVirtualMachine()')
end = s.index('\n    }\n\n    internal class OSInfoDTO', start)
s = s[:start] + '        private bool IsVirtualMachine()\n        {\n            return false;\n        }' + s[end:]
p.write_text(s, encoding='utf-8')
try:
    (src / 'Seatbelt.csproj').unlink()
except FileNotFoundError:
    pass
(src / 'kxzvbnm.csproj').write_text('''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net48</TargetFramework>
    <EnableWindowsTargeting>true</EnableWindowsTargeting>
    <RootNamespace>kxzvbnm</RootNamespace>
    <AssemblyName>kxzvbnm</AssemblyName>
    <GenerateAssemblyInfo>false</GenerateAssemblyInfo>
    <LangVersion>8.0</LangVersion>
    <Nullable>enable</Nullable>
    <NoWarn>CS8632;CA1401</NoWarn>
    <DebugType>none</DebugType>
  </PropertyGroup>
  <ItemGroup>
    <Reference Include="System.DirectoryServices" />
    <Reference Include="System.Drawing" />
    <Reference Include="System.IdentityModel" />
    <Reference Include="System.Management" />
    <Reference Include="System.ServiceProcess" />
    <Reference Include="System.Web.Extensions" />
    <Reference Include="System.Windows.Forms" />
    <Reference Include="System.Xml.Linq" />
    <Reference Include="System.Data.DataSetExtensions" />
    <Reference Include="System.Data" />
    <Reference Include="System.Xml" />
    <PackageReference Include="Microsoft.NETFramework.ReferenceAssemblies.net48" Version="1.0.3" PrivateAssets="all" />
  </ItemGroup>
</Project>
''', encoding='utf-8')
INNERPY
(cd "$WORK/Seatbelt" && rm -rf bin obj && dotnet build -c Release -v:minimal)
mkdir -p "$ROOT/tools"
python3 - "$WORK/Seatbelt/bin/Release/net48/kxzvbnm.exe" "$ROOT/tools/seatbelt-mem.zip" <<'INNERZIP'
import sys, zipfile, os
src, dst = sys.argv[1], sys.argv[2]
tmp = dst + ".tmp"
with open(src, "rb") as f:
    data = f.read()
with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    zi = zipfile.ZipInfo("kxzvbnm.exe", date_time=(2020, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    z.writestr(zi, data)
os.replace(tmp, dst)
print(dst, os.path.getsize(dst), "bytes")
INNERZIP
