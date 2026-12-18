#!/usr/bin/env python3
"""Obfusque un script PowerShell avant stockage/chargement mémoire.

Usage: scripts/obfuscate_powerup.py <source.ps1> <dest.ps1.gz>
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from airdp_lib.obfuscate import write_obfuscated_gz


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: obfuscate_powerup.py <source.ps1> <dest.ps1.gz>")
    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    write_obfuscated_gz(src, dst)
    print(f"{src} -> {dst} (gz {dst.stat().st_size})")


if __name__ == "__main__":
    main()
