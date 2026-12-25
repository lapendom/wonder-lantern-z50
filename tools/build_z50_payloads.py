# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Compile and PIC-verify Nikon Z50 C 2.60 pre-capture & Live Photo payloads.

By default, refuses to produce a flashable payload while research/z50/z50_addrs.h
still contains unmapped (0x00000000u) addresses. Pass --audit-compile to verify
strict -Wall -Wextra -Werror position-independent compilation at two link bases
with arm-none-eabi-gcc (or clang + lld).
"""
import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
Z50_DIR = ROOT / 'research/z50'
HEADERS = Z50_DIR / 'z50_addrs.h'
BASES = (0x24000000, 0xC3456000)
COMMON_FLAGS = [
    '-Os', '-mthumb', '-mcpu=cortex-a9', '-mfloat-abi=soft',
    '-Wall', '-Wextra', '-Werror',
    '-fpie', '-fvisibility=hidden', '-ffreestanding', '-fno-builtin',
    '-fno-jump-tables', '-nostdlib',
]
TARGETS = {
    'precapture': (Z50_DIR / 'jpeg_queue_z50.c', 'pc_begin', ['-DPC_TRACE=0'], 16384),
    'live-photo': (Z50_DIR / 'live_photo_z50.c', 'lp_tick', [], 16384),
}


def find_toolchain():
    env_path = os.environ.get('PATH', '')
    for extra in ('/opt/homebrew/bin', '/usr/local/bin'):
        if extra not in env_path and Path(extra).is_dir():
            env_path = f'{extra}:{env_path}'
    gcc = shutil.which('arm-none-eabi-gcc', path=env_path)
    objcopy = shutil.which('arm-none-eabi-objcopy', path=env_path)
    nm = shutil.which('arm-none-eabi-nm', path=env_path)
    if gcc and objcopy and nm:
        return [gcc, '-nostartfiles', '-fno-tree-switch-conversion'], objcopy, nm
    clang = shutil.which('clang', path=env_path)
    lobj = shutil.which('llvm-objcopy', path=env_path)
    lnm = shutil.which('llvm-nm', path=env_path)
    lld = shutil.which('ld.lld', path=env_path)
    if clang and lobj and lnm and lld:
        return [clang, '--target=arm-none-eabi', '-fuse-ld=lld'], lobj, lnm
    raise FileNotFoundError('Requires arm-none-eabi-gcc or clang + ld.lld + llvm-objcopy + llvm-nm')


def unmapped_count():
    """Refuse malformed entries or stale hand-maintained counts before compiling."""
    text = HEADERS.read_text(encoding='utf-8')
    entries = {}
    for name, value in re.findall(r'^\s*#\s*define\s+(Z50_\w+)[ \t]+([^\n]+)', text, re.M):
        token = value.split('/*')[0].split('//')[0].strip()
        if name in entries or not re.fullmatch(r'(?:0[xX][\da-fA-F]+|[0-9]+)[uU]?', token):
            raise ValueError(f'Invalid or duplicate Z50 macro: {name}')
        entries[name] = int(token.rstrip('uU'), 0)
    verified = entries.pop('Z50_VERIFIED_COUNT', None)
    declared = entries.pop('Z50_UNMAPPED_COUNT', None)
    missing = sum(value == 0 for value in entries.values())
    if declared != missing or verified != len(entries) - missing or not entries:
        raise ValueError(f'Stale Z50 counts: found {missing} unmapped in {len(entries)} addresses')
    return missing


def compile_one(name, audit):
    src, entry, extra_flags, limit = TARGETS[name]
    cc, objcopy, nm = find_toolchain()
    flags = [*COMMON_FLAGS, *extra_flags, f'-I{Z50_DIR}']
    if audit:
        flags.extend(['-DZ50_ALLOW_INCOMPLETE_STUB=1', '-Wno-array-bounds'])
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        blobs = []
        for idx, base in enumerate(BASES):
            elf = tmp / f'{name}_{idx}.elf'
            bin_path = tmp / f'{name}_{idx}.bin'
            subprocess.run([*cc, *flags, f'-Wl,-Ttext={base:#x},-e,{entry}', str(src), '-o', str(elf)],
                           check=True)
            subprocess.run([objcopy, '-O', 'binary', '-j', '.text', str(elf), str(bin_path)], check=True)
            blobs.append(bin_path.read_bytes())
        if blobs[0] != blobs[1]:
            raise ValueError(f'{name}: .text is NOT position-independent across {BASES}')
        data_syms = []
        exports = []
        for line in subprocess.check_output([nm, '-n', str(tmp / f'{name}_0.elf')], text=True).splitlines():
            parts = line.split()
            if len(parts) != 3:
                continue
            _, kind, sym = parts
            if kind.upper() in 'RDBG' and not sym.startswith('_'):
                data_syms.append(f'{kind}:{sym}')
            if kind == 'T' and (sym.startswith('pc_') or sym.startswith('lp_')):
                exports.append(sym)
        if data_syms:
            raise ValueError(f'{name}: unexpected non-.text symbols: {data_syms}')
        if len(blobs[0]) > limit:
            raise ValueError(f'{name}: .text size {len(blobs[0])} B exceeds limit {limit} B')
        return dict(name=name, size=len(blobs[0]), exports=exports, pic_identical=True,
                    audit_stub=audit)


def main():
    ap = argparse.ArgumentParser(description='Build/audit Nikon Z50 C 2.60 PIC payloads.')
    ap.add_argument('--target', choices=('all', *TARGETS), default='all')
    ap.add_argument('--audit-compile', action='store_true',
                    help='Allow incomplete stub addresses (0u) to verify GCC PIC compilation only.')
    args = ap.parse_args()

    missing = unmapped_count()
    if missing > 0 and not args.audit_compile:
        raise SystemExit(
            f'REFUSED: {HEADERS} still has {missing} unmapped Z50 addresses (0x00000000u).\n'
            f'Run with --audit-compile to verify GCC PIC compilation without producing a flashable payload.'
        )

    names = list(TARGETS) if args.target == 'all' else [args.target]
    for name in names:
        info = compile_one(name, audit=args.audit_compile)
        tag = 'AUDIT-ONLY STUB (NOT FLASHABLE)' if info['audit_stub'] else 'READY'
        print(f'OK [{info["name"]:10s}] {info["size"]:5d} B, PIC-exact, '
              f'{len(info["exports"])} exports, 0 data/bss syms [{tag}]')


if __name__ == '__main__':
    main()
