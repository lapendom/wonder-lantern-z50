# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Build Nikon Z50 C 2.60 WL.PATCH files against an existing resident EG.

Usage:
  python tools/build_z50_patch.py --source Z_50_0260.bin \
      --resident output/z50-flash-test \
      --output output/z50-phase3/Z50/WL.PATCH \
      [--feature phase3-all | all | photo-lut | starlight-low | ...]
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))


def main():
    from z30_extensions import card, container, restore_check
    from z30_extensions.features import z50 as z50_features
    from z30_extensions.platform import profile as camera_profile

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True, help='Original Z_50_0260.bin')
    p.add_argument('--resident', type=Path, required=True, help='Folder holding EG163020.BIN and EG163020.json')
    p.add_argument('--output', type=Path, required=True, help='Output WL.PATCH path (must not exist)')
    p.add_argument('--feature', nargs='+', default=['phase3-all'], choices=z50_features.PRESETS)
    p.add_argument('--overwrite', action='store_true')
    a = p.parse_args()

    if a.output.suffix.lower() == '.json':
        p.error('Patch output must differ from its JSON report')
    paths = card.patch_paths(a.output)
    for path in [*paths, a.output.with_suffix('.json')]:
        if path.exists() and not a.overwrite:
            sys.exit(f'Refusing to overwrite {path} (pass --overwrite)')
    spec, stock = container.extract_any_eg(a.source.read_bytes())
    if spec.key != 'z50-c2.60':
        sys.exit(f'Expected Nikon Z50 C 2.60 container, got {spec.key}')
    z50 = camera_profile.get('z50-c2.60')
    resident = card.load_resident(a.resident / 'EG163020.BIN', a.resident / 'EG163020.json')
    patch, info = z50_features.build_patch(stock, resident, a.feature)
    blob = card.pack(patch)
    checks = restore_check.check_card(resident.image, [('WL.PATCH', card.parse(blob))],
                                      resident.identity, profile=z50)
    problems = [prob for r in checks for prob in r.problems]
    if problems:
        sys.exit('Reverse-restore check failed: ' + '; '.join(problems))

    a.output.parent.mkdir(parents=True, exist_ok=True)
    card.write_patch_files(paths, blob, a.overwrite)
    report = dict(
        profile=z50.key,
        resident_id=hex(resident.identity),
        patch_bytes=len(blob),
        patch_sha256=hashlib.sha256(blob).hexdigest(),
        tail_bytes=len(patch.tail),
        tail_relocs=len(patch.relocs),
        edits=len(patch.edits),
        enabled_features=info['enabled_features'],
        features=info['features'],
        restore=[r.describe() for r in checks],
        camera_verified=False,
    )
    with a.output.with_suffix('.json').open('w' if a.overwrite else 'x', encoding='utf-8') as f:
        f.write(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print(f'Built {a.output}: {len(blob)} bytes, tail={len(patch.tail)} B, '
          f'{len(patch.relocs)} relocs, {len(patch.edits)} edits')
    print(f'Features: {", ".join(info["enabled_features"])}')
    for line in report['restore']:
        print(f'Reverse-restore {line}')


if __name__ == '__main__':
    main()
