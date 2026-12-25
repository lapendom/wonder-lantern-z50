"""Build an offline Z50 C2.60 display-only candidate, never a card loader."""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import container, restore_check
from z30_extensions.plan import Plan
from z30_extensions.platform import profile

SITE = 0x10475476


def build_minimal(stock):
    camera = profile.get('z50-c2.60')
    plan = Plan(stock, profile=camera)
    # After the stock leading-zero comparison, replace the display-space
    # immediate with ASCII '*'. No additional branch, pointer or string.
    if plan.image.read(SITE - 2, 6) != bytes.fromhex('08b920203870'):
        raise ValueError('Unexpected version formatter')
    plan.edit(SITE, b'\x2a\x20', 'Z50 display marker', expected=b'\x20\x20')
    image, report = plan.finish()
    offset = SITE - camera.base
    if (len(stock) != len(image) or stock[:offset] != image[:offset]
            or stock[offset+1:-2] != image[offset+1:-2] or image[offset] != 42
            or binascii.crc_hqx(image, 0)):
        raise ValueError('Unexpected changes outside display immediate and CRC')
    check = restore_check.check_resident(stock, image, report)
    if not check.ok:
        raise ValueError(check.describe())
    report.update(profile=camera.key, variant='display-only', card_resident=False,
                  container_sha256=camera.container_sha256, restore=check.describe(),
                  marker='*2.60 for 02.60; shared formatter may mark other components',
                  flash_approved=False)
    return image, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='New local directory')
    args = parser.parse_args()
    spec, stock = container.extract_any_eg(args.source.read_bytes())
    if spec.key != 'z50-c2.60':
        parser.error('Requires Nikon Z50 C2.60')
    image, report = build_minimal(stock)
    args.output.mkdir(parents=True, exist_ok=False)
    # Keep a non-updater suffix to prevent accidental selection.
    name = 'Z50-display-only.eg.offline'
    (args.output / name).write_bytes(image)
    (args.output / 'report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    digest = hashlib.sha256((args.output / name).read_bytes()).hexdigest()
    if digest != report['sha256']:
        raise OSError('Readback mismatch')
    print(name, len(image), digest, report['restore'])


if __name__ == '__main__':
    main()
