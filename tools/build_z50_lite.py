# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Build offline Nikon Z50 C 2.60 no-CJK staged bring-up artifacts.

Variants (all written with a non-updater `.eg.offline` suffix, flash_approved=False):
  - tail-probe   (Step 1): ~130 B tail + 8 B firmware_banner hook at 0x10475450 only.
                           No IMU hook, no FS access, no CJK font, no debug PTP.
  - loader-lite  (Step 2): +5,472 B resident loader (31,409,562 B < 32 MiB),
                           3 edits / 26 B, include_cjk=False, no font[0..3] changes,
                           no debug PTP, default NO Z50/WL.RUN authorization emitted.
                           Also writes a freshly linked 68 B zero-edit probe WL.PATCH.
"""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import card, container, restore_check
from z30_extensions.assembly import assemble
from z30_extensions.features.card import firmware_banner
from z30_extensions.plan import Plan
from z30_extensions.platform import profile

LIMIT_32MIB = 32 * 1024 * 1024
EXPECTED_LITE_EDITS = frozenset({0x101B00B0, 0x101B0190, 0x10475450})
TAIL_PROBE_SUFFIX = '+TP1'
LOADER_LITE_SUFFIX = '+LL5'


def _check_fonts_untouched(stock, image, camera):
    from z30_extensions.platform import fonts as zfonts
    spec = zfonts.spec(camera)
    table_off = spec.FONT_TABLE - camera.base
    table_len = spec.FONT_COUNT * 4
    if stock[table_off:table_off + table_len] != image[table_off:table_off + table_len]:
        raise ValueError('FONT_TABLE unexpectedly modified')


def build_tail_probe(stock):
    """Step 1: verify length growth + tail execution at 0x11E13038 via firmware_banner only."""
    camera = profile.get('z50-c2.60')
    plan = Plan(stock, profile=camera)
    firmware_banner.add(plan, suffix=TAIL_PROBE_SUFFIX)
    image, report = plan.finish()
    if len(image) >= LIMIT_32MIB:
        raise ValueError(f'tail-probe exceeded 32 MiB: {len(image)}')
    if len(report['edits']) != 1:
        raise ValueError(f'Expected 1 edit, got {len(report["edits"])}')
    edit = report['edits'][0]
    edit_addr = camera.base + int(edit['offset'], 16)
    if edit_addr != 0x10475450 or edit['size'] != 8:
        raise ValueError(f'Unexpected tail-probe edit: {edit_addr:#x} ({edit["size"]} B)')
    if binascii.crc_hqx(image, 0):
        raise ValueError('tail-probe CRC-16 residue is non-zero')
    _check_fonts_untouched(stock, image, camera)
    check = restore_check.check_resident(stock, image, report)
    if not check.ok:
        raise ValueError(check.describe())
    report.update(
        profile=camera.key,
        variant='tail-probe',
        card_resident=False,
        include_cjk=False,
        delta_bytes=len(image) - len(stock),
        container_sha256=camera.container_sha256,
        restore=check.describe(),
        flash_approved=False,
    )
    return image, report


def build_loader_lite(stock):
    """Step 2: no-CJK Z50 resident loader (< 32 MiB, 3 edits / 26 B, no debug PTP)."""
    camera = profile.get('z50-c2.60')
    resident = card.build_resident(stock, profile=camera, include_cjk=False,
                                   banner_suffix=LOADER_LITE_SUFFIX)
    image, report = resident.image, dict(resident.report)
    if len(image) >= LIMIT_32MIB:
        raise ValueError(f'loader-lite exceeded 32 MiB: {len(image)}')
    addrs = {camera.base + int(e['offset'], 16) for e in report['edits']}
    total_edit_bytes = sum(e['size'] for e in report['edits'])
    if addrs != EXPECTED_LITE_EDITS or total_edit_bytes != 26:
        raise ValueError(f'Unexpected loader-lite edits: {sorted(hex(a) for a in addrs)} ({total_edit_bytes} B)')
    if 'cjk_fonts' in report.get('features', {}) or 'debug_ptp' in report.get('features', {}):
        raise ValueError('loader-lite must exclude both cjk_fonts and debug_ptp')
    if 'cjk_font_table' in resident.symbols or resident.capabilities.get('unified_cjk'):
        raise ValueError('loader-lite must not advertise CJK font support')
    if binascii.crc_hqx(image, 0):
        raise ValueError('loader-lite CRC-16 residue is non-zero')
    _check_fonts_untouched(stock, image, camera)
    check = restore_check.check_resident(stock, image, report)
    if not check.ok:
        raise ValueError(check.describe())
    # Freshly linked 68 B zero-edit probe (does NOT create Z50/WL.RUN).
    tail = assemble('movs r0, #1; bx lr;', card.LINK_BASE, 4)
    probe = card.CardPatch(resident.identity, tail, [], edits=[], init=[0])
    probe_blob = card.pack(probe)
    probe_checks = restore_check.check_card(image, [('WL.PATCH', card.parse(probe_blob))],
                                            resident.identity, profile=camera)
    if any(r.problems for r in probe_checks):
        raise ValueError('zero-edit probe restore check failed')
    report.update(
        variant='loader-lite',
        delta_bytes=len(image) - len(stock),
        container_sha256=camera.container_sha256,
        restore=check.describe(),
        probe_bytes=len(probe_blob),
        probe_sha256=hashlib.sha256(probe_blob).hexdigest(),
        probe_restore=[r.describe() for r in probe_checks],
        flash_approved=False,
    )
    return resident, report, probe_blob


def _write_checked(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    expected = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise OSError(f'Readback mismatch for {path}')
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='Original Z_50_0260.bin')
    parser.add_argument('--output', type=Path, required=True, help='New empty local directory')
    args = parser.parse_args()

    spec, stock = container.extract_any_eg(args.source.read_bytes())
    if spec.key != 'z50-c2.60':
        parser.error('Requires Nikon Z50 C 2.60 container')
    if args.output.exists():
        parser.error(f'Refusing to overwrite existing output directory: {args.output}')

    tail_img, tail_rep = build_tail_probe(stock)
    lite_res, lite_rep, probe_blob = build_loader_lite(stock)
    # Build all staged read-only diagnostic probes before writing any output files.
    from z30_extensions.features.z50 import diag_probe
    diag_items = []
    for tier in (1, 2, 3):
        dp, dinfo = diag_probe.build_probe_patch(lite_res, tier=tier, profile=profile.get('z50-c2.60'))
        diag_items.append((tier, dinfo, card.pack(dp)))

    sums = []
    # Step 1 artifacts
    s1_dir = args.output / 'step1-tail-probe'
    s1_bin = s1_dir / 'Z50-tail-probe.eg.offline'
    s1_json = s1_dir / 'report.json'
    s1_sha = _write_checked(s1_bin, tail_img)
    s1_jsha = _write_checked(s1_json, (json.dumps(tail_rep, indent=2) + '\n').encode('utf-8'))
    sums.append(f'{s1_sha}  step1-tail-probe/Z50-tail-probe.eg.offline')
    sums.append(f'{s1_jsha}  step1-tail-probe/report.json')

    # Step 2 artifacts (no Z50/WL.RUN emitted!)
    s2_dir = args.output / 'step2-loader-lite'
    s2_bin = s2_dir / 'Z50-loader-lite.eg.offline'
    s2_json = s2_dir / 'report.json'
    s2_probe = s2_dir / 'Z50' / 'WL.PATCH'
    s2_skip = s2_dir / 'Z50' / 'WL.SKIP'
    s2_sha = _write_checked(s2_bin, lite_res.image)
    s2_jsha = _write_checked(s2_json, (json.dumps(lite_rep, indent=2) + '\n').encode('utf-8'))
    s2_psha = _write_checked(s2_probe, probe_blob)
    s2_ssha = _write_checked(s2_skip, b'SAFE MODE\n')
    sums.extend([
        f'{s2_sha}  step2-loader-lite/Z50-loader-lite.eg.offline',
        f'{s2_jsha}  step2-loader-lite/report.json',
        f'{s2_psha}  step2-loader-lite/Z50/WL.PATCH',
        f'{s2_ssha}  step2-loader-lite/Z50/WL.SKIP',
    ])
    for tier, dinfo, dblob in diag_items:
        rel_dir = f'step2-loader-lite/diag-probes/tier{tier}-{dinfo["name"]}'
        dpath = args.output / rel_dir / 'WL.PATCH'
        djpath = args.output / rel_dir / 'probe.json'
        dsha = _write_checked(dpath, dblob)
        djsha = _write_checked(djpath, (json.dumps(dinfo, indent=2) + '\n').encode('utf-8'))
        sums.append(f'{dsha}  {rel_dir}/WL.PATCH')
        sums.append(f'{djsha}  {rel_dir}/probe.json')
    _write_checked(args.output / 'SHA256SUMS.txt', ('\n'.join(sums) + '\n').encode('utf-8'))

    print(f'step1-tail-probe: {len(tail_img):,} B (+{tail_rep["delta_bytes"]:,} B), '
          f'display={tail_rep["features"]["firmware_banner"]["display"]}, sha256={s1_sha}')
    print(f'step2-loader-lite: {len(lite_res.image):,} B (+{lite_rep["delta_bytes"]:,} B), '
          f'display={lite_rep["features"]["firmware_banner"]["display"]}, '
          f'resident_id={lite_rep["resident_id"]}, probe={len(probe_blob)} B, sha256={s2_sha}')
    print('NOTE: Neither variant is flash-approved; no Z50/WL.RUN file was created.')


if __name__ == '__main__':
    main()
