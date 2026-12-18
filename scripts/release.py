#!/usr/bin/env python3
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airdp_lib.release import build_release  # noqa: E402


def main(argv=None):
    import argparse

    p = argparse.ArgumentParser(description="Build a reproducible AirDP release")
    p.add_argument("--output", default=None)
    p.add_argument("--version", default=None)
    p.add_argument("--json", action="store_true")
    ns = p.parse_args(argv)
    res = build_release(output_dir=ns.output, version=ns.version)
    if ns.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"release {res['version']}: {res['archive']} ({res['sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
