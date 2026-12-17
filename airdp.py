#!/usr/bin/env python3
import importlib.util
import os
import sys

BASE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, BASE)

_BANNER_MOD = None


def _load_banner_module():
    global _BANNER_MOD
    if _BANNER_MOD is None:
        path = os.path.join(BASE, "banniere_airdp_v2.py")
        spec = importlib.util.spec_from_file_location("banniere_airdp_v2", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _BANNER_MOD = mod
    return _BANNER_MOD


def print_banner(anime=True, duree=2.5, **kwargs):
    mod = _load_banner_module()
    return mod.afficher_banniere(anime=anime, duree=duree, **kwargs)


def _main():
    from airdp_lib.cli import main

    return main()


if __name__ == "__main__":
    raise SystemExit(_main() or 0)
