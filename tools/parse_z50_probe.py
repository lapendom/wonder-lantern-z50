# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Parse and validate Nikon Z50 C 2.60 PROBE.BIN read-only diagnostic snapshots.

Usage:
  python tools/parse_z50_probe.py Z50/PROBE.BIN [--json out.json]
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions.features.z50 import diag_probe


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('probe', type=Path, help='Path to Z50/PROBE.BIN')
    p.add_argument('--json', type=Path, help='Optional path to save decoded JSON')
    a = p.parse_args()

    result = diag_probe.parse_probe(a.probe.read_bytes())
    print(f'PROBE.BIN OK: tier={result["tier"]} ({result["tier_name"]}), '
          f'resident_id={result["resident_id"]}, payload={result["payload_bytes"]} B, crc32={result["crc32"]}')
    for k, v in result['fields'].items():
        print(f'  {k:22s} = {v}')
    if result['tier'] >= 2:
        print(f'  smp_preflight_ok       = {result["smp_preflight_ok"]}')
        print(f'  active_pool_count      = {result["active_pool_count"]} / {diag_probe.POOL_COUNT}')
        for idx, addr in result['pools'].items():
            print(f'    pool {idx}: {addr}')
    if result['tier'] >= 3:
        print(f'  alias_matches_stock    = {result["alias_matches_stock"]}')
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
