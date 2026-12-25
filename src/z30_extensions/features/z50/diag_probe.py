# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Staged read-only diagnostic probes for Nikon Z50 C 2.60 (0 EDITS, INIT-only).

Each tier writes A:\\Z50\\PROBE.BIN during INIT and returns 1 on success
(or 0 if the file write failed). No firmware code or camera RAM is modified.

  Tier 1 (state):     20 u32 words (80 B payload, 104 B file) — verified state globals + INFO sanity.
  Tier 2 (pools-smp): adds SMP_REGISTRY[0..5], CPU_COUNT, IPI_SLOT, POOL_BASE[0..0x50] (460 B file).
  Tier 3 (alias-ro):  adds pure READ-ONLY comparison of WORD(0x10020000) vs WORD(0xCC420000) (468 B file).
"""
import binascii
import struct

from ...assembly import assemble, constant as c, invoke
from ..card import loader as card_loader

PROBE_MAGIC = 0x5030355A        # 'Z50P'
PROBE_VERSION = 1
PROBE_PATH = b'A:\\Z50\\PROBE.BIN\0'
HEADER = struct.Struct('<4sIIIII')   # magic, version, tier, resident_id, payload_len, payload_crc32

TIER1_FIELDS = (
    'info_abi',
    'info_cjk_font_table',
    'init_sp',
    'tail_base',
    'ui_service_phase',
    'view_kind',
    'ms_clock',
    'overlay_busy0',
    'overlay_busy1',
    'profile',
    'z50_phase',
    'keep_p3_cand_0f',
    'keep_p3_cand_2a',
    'live_request_0',
    'p3_handle_0',
    'p3_handle_4',
    'p3_handle_8',
    'p3_handle_c',
    'file_slot_0',
    'file_slot_4',
)

TIER2_EXTRA_FIELDS = (
    'smp_reg_0', 'smp_reg_1', 'smp_reg_2', 'smp_reg_3', 'smp_reg_4', 'smp_reg_5',
    'cpu_count', 'ipi_slot',
)
POOL_COUNT = 0x51   # 81 entries (0..0x50); 0xC261EDBC + 0x51*4 == 0xC261EF00 (PROFILE)!

TIER3_EXTRA_FIELDS = (
    'stock_10020000',
    'alias_cc420000',
)

TIER_NAMES = {
    1: 'state',
    2: 'pools-smp',
    3: 'alias-ro',
}

# Verified Z50 C 2.60 addresses (matches platform/profile.py & research/z50/z50_addrs.h)
ADDR = dict(
    UI_SERVICE_PHASE=0xC181E58C,
    VIEW_KIND=0xC182C574,
    MS_CLOCK=0xC18FFFF0,
    OVERLAY_BUSY0=0xC2020F60,
    OVERLAY_BUSY1=0xC2020F54,
    PROFILE=0xC261EF00,
    Z50_PHASE=0xC18C05F9,
    KEEP_P3_0F=0xC18C0607,
    KEEP_P3_2A=0xC18C0622,
    LIVE_REQUEST=0xC18FAE0C,
    P3_HANDLES=0xC18DB65C,
    FILE_SLOT=0xC18909D0,
    SMP_REGISTRY=0xC29913E0,
    CPU_COUNT=0xC18FFF94,
    IPI_SLOT=0xC2974EAC,
    POOL_BASE=0xC261EDBC,
    STOCK_CODE=0x10020000,
    ALIAS_CODE=0xCC420000,
)


def payload_len(tier):
    if tier == 1:
        return len(TIER1_FIELDS) * 4                      # 80 B
    if tier == 2:
        return (len(TIER1_FIELDS) + len(TIER2_EXTRA_FIELDS) + POOL_COUNT) * 4   # 512 B
    if tier == 3:
        return payload_len(2) + len(TIER3_EXTRA_FIELDS) * 4                     # 520 B
    raise ValueError(f'Unknown probe tier {tier!r} (expected 1, 2, or 3)')


def _emit_read_u32(addr, slot_off):
    return f"{c('r0', addr)} ldr r0,[r0]; str r0,[r7,#{slot_off}];"


def _emit_read_u8(addr, slot_off):
    return f"{c('r0', addr)} ldrb r0,[r0]; str r0,[r7,#{slot_off}];"


def build_probe_patch(resident, tier=1, *, profile=None):
    """Build a 0-edit, INIT-only read-only CardPatch for Z50 diagnostic TIER."""
    from ... import card
    from ...platform import profile as camera_profile
    if tier not in TIER_NAMES:
        raise ValueError(f'Unknown probe tier {tier!r} (expected 1, 2, or 3)')
    camera = profile or camera_profile.get('z50-c2.60')
    if camera.key != 'z50-c2.60':
        raise ValueError('Z50 diagnostic probes require the z50-c2.60 profile')
    a = card_loader.addresses(camera)
    plen = payload_len(tier)
    total = HEADER.size + plen
    # Stack frame: file_obj(48) + written(8) + out_buf(total aligned to 8)
    buf_off = 56
    frame = (buf_off + total + 7) & ~7
    assert frame % 8 == 0

    lines = [
        'push {r4-r10,lr};',
        'mov r8,sp;',                # caller SP before push (saved in payload[2])
        f'sub sp,#{frame};',
        'mov r4,r0;',                # r4 = INFO ptr
        'mov r5,r1;',                # r5 = tail_base
        f'add r7,sp,#{buf_off};',    # r7 = header start
        f'add r6,r7,#{HEADER.size};',
        # Zero whole output buffer
        f'mov r0,r7; movw r1,#{total}; {invoke(a.MEMSET)}',
        # Fill header (crc32 written after payload)
        f"{c('r0', PROBE_MAGIC)} str r0,[r7,#0];",
        f'movs r0,#{PROBE_VERSION}; str r0,[r7,#4];',
        f'movs r0,#{tier}; str r0,[r7,#8];',
        'ldr r0,[r4,#28]; str r0,[r7,#12];',      # INFO[7] = resident_id
        f'movw r0,#{plen}; str r0,[r7,#16];',
        # Switch r7 to payload base for clean offsets
        'mov r7,r6;',
        # Tier 1: known verified state globals + INFO sanity (80 B)
        'ldr r0,[r4,#0]; str r0,[r7,#0];',        # info_abi
        'ldr r0,[r4,#32]; str r0,[r7,#4];',       # info_cjk_font_table
        'str r8,[r7,#8];',                        # init_sp
        'str r5,[r7,#12];',                       # tail_base
        _emit_read_u8(ADDR['UI_SERVICE_PHASE'], 16),
        _emit_read_u8(ADDR['VIEW_KIND'], 20),
        _emit_read_u32(ADDR['MS_CLOCK'], 24),
        _emit_read_u32(ADDR['OVERLAY_BUSY0'], 28),
        _emit_read_u32(ADDR['OVERLAY_BUSY1'], 32),
        _emit_read_u8(ADDR['PROFILE'], 36),
        _emit_read_u8(ADDR['Z50_PHASE'], 40),
        _emit_read_u8(ADDR['KEEP_P3_0F'], 44),
        _emit_read_u8(ADDR['KEEP_P3_2A'], 48),
        _emit_read_u32(ADDR['LIVE_REQUEST'], 52),
        _emit_read_u32(ADDR['P3_HANDLES'] + 0, 56),
        _emit_read_u32(ADDR['P3_HANDLES'] + 4, 60),
        _emit_read_u32(ADDR['P3_HANDLES'] + 8, 64),
        _emit_read_u32(ADDR['P3_HANDLES'] + 12, 68),
        _emit_read_u32(ADDR['FILE_SLOT'] + 0, 72),
        _emit_read_u32(ADDR['FILE_SLOT'] + 4, 76),
    ]
    if tier >= 2:
        # SMP_REGISTRY[0..5], CPU_COUNT, IPI_SLOT (32 B)
        for i in range(6):
            lines.append(_emit_read_u32(ADDR['SMP_REGISTRY'] + i * 4, 80 + i * 4))
        lines.append(_emit_read_u32(ADDR['CPU_COUNT'], 104))
        lines.append(_emit_read_u32(ADDR['IPI_SLOT'], 108))
        # POOL_BASE[0..99] (400 B)
        lines.append(
            f"{c('r1', ADDR['POOL_BASE'])} add r2,r7,#112; movs r3,#{POOL_COUNT}; "
            'pool_lp: ldr r0,[r1],#4; str r0,[r2],#4; subs r3,#1; bne pool_lp;'
        )
    if tier >= 3:
        # Pure READ-ONLY comparison of stock code word vs alias word (zero writes!)
        alias_off = 112 + POOL_COUNT * 4
        lines.append(_emit_read_u32(ADDR['STOCK_CODE'], alias_off))
        lines.append(_emit_read_u32(ADDR['ALIAS_CODE'], alias_off + 4))

    # Compute payload CRC32 via resident INFO[9] crc32(ptr, len)
    lines.extend([
        f'mov r0,r7; movw r1,#{plen}; ldr r3,[r4,#36]; blx r3;',
        f'sub r7,r7,#{HEADER.size};',
        'str r0,[r7,#20];',
        # Write A:\Z50\PROBE.BIN using Z50 high-level 48 B file_obj API (8 B aligned)
        f'mov r0,sp; movs r1,#48; {invoke(a.MEMSET)} mvn r0,#0; str r0,[sp,#8];',
        f'mov r0,sp; adr r1,probe_path; {invoke(a.SET_PATH)}',
        f"mov r0,sp; {c('r1', a.CREATE)} movs r2,#0; {invoke(a.OPEN)} "
        f"{c('r1', a.SUCCESS)} cmp r0,r1; bne open_fail;",
        f'movs r0,#0; str r0,[sp,#48]; ldr r0,[sp,#8]; mov r1,r7; movw r2,#{total}; '
        f'add r3,sp,#48; {invoke(a.FD_WRITE)} mov r9,r0;',
        f'mov r0,sp; {invoke(a.CLOSE)}',
        'cmp r9,#0; bne fail;',
        f'ldr r0,[sp,#48]; movw r1,#{total}; cmp r0,r1; bne fail;',
        f'movs r0,#1; add sp,#{frame}; pop {{r4-r10,pc}};',
        f'open_fail: ldr r0,[sp,#8]; cmp r0,#0; blt fail; {invoke(a.FD_CLOSE)}',
        f'fail: movs r0,#0; add sp,#{frame}; pop {{r4-r10,pc}};',
        '.balign 4;',
        'probe_path:',
        '.byte ' + ','.join(str(b) for b in PROBE_PATH) + ';',
    ])
    src = '\n'.join(lines)
    # Assemble into exact 4-byte aligned size (zero relocations: only adr + movw/movt)
    tmp = assemble(src, card.LINK_BASE, 1024)
    path_idx = tmp.rfind(PROBE_PATH)
    if path_idx < 0:
        raise ValueError('Failed to locate PROBE_PATH in assembled diagnostic probe')
    end = (path_idx + len(PROBE_PATH) + 3) & ~3
    tail = tmp[:end].ljust(end, b'\0')
    # Double-check zero relocation dependency across CHECK_BASES
    alt = assemble(src, card.CHECK_BASES[0], 1024)[:end].ljust(end, b'\0')
    if tail != alt:
        raise ValueError('Diagnostic probe unexpectedly contains address relocations')
    patch = card.CardPatch(resident.identity, tail, [], edits=[], init=[0])
    info = dict(
        tier=tier,
        name=TIER_NAMES[tier],
        path=PROBE_PATH[:-1].decode('ascii'),
        output_bytes=total,
        payload_bytes=plen,
        tail_bytes=len(tail),
        edits=0,
        read_only=True,
        resident_id=hex(resident.identity),
    )
    return patch, info


def parse_probe(data):
    """Parse and validate a Z50 PROBE.BIN binary dump."""
    if len(data) < HEADER.size:
        raise ValueError(f'Truncated PROBE.BIN: {len(data)} B < {HEADER.size} B')
    magic, version, tier, resident_id, plen, crc = HEADER.unpack_from(data, 0)
    if magic != b'Z50P':
        raise ValueError(f'Bad PROBE.BIN magic: {magic!r}')
    if version != PROBE_VERSION:
        raise ValueError(f'Unsupported PROBE.BIN version: {version}')
    expected_len = payload_len(tier)
    if plen != expected_len:
        raise ValueError(f'Tier {tier} payload size mismatch: {plen} != {expected_len}')
    if len(data) != HEADER.size + plen:
        raise ValueError(f'File size mismatch: {len(data)} != {HEADER.size + plen}')
    payload = data[HEADER.size:]
    actual_crc = binascii.crc32(payload) & 0xFFFFFFFF
    if actual_crc != crc:
        raise ValueError(f'Payload CRC32 mismatch: {actual_crc:#010x} != {crc:#010x}')
    words = struct.unpack(f'<{plen // 4}I', payload)
    out = dict(
        tier=tier,
        tier_name=TIER_NAMES[tier],
        version=version,
        resident_id=hex(resident_id),
        payload_bytes=plen,
        crc32=hex(crc),
    )
    fields = {}
    for idx, name in enumerate(TIER1_FIELDS):
        fields[name] = words[idx]
    if tier >= 2:
        base = len(TIER1_FIELDS)
        for idx, name in enumerate(TIER2_EXTRA_FIELDS):
            fields[name] = words[base + idx]
        pool_start = base + len(TIER2_EXTRA_FIELDS)
        pools = list(words[pool_start:pool_start + POOL_COUNT])
        out['pools'] = {f'0x{i:02x}': hex(v) for i, v in enumerate(pools) if v}
        out['active_pool_count'] = sum(1 for v in pools if v)
        out['smp_preflight_ok'] = (
            fields['smp_reg_0'] == 1 and fields['smp_reg_1'] == 1 and fields['smp_reg_5'] == 3
        )
    if tier >= 3:
        off = len(TIER1_FIELDS) + len(TIER2_EXTRA_FIELDS) + POOL_COUNT
        fields['stock_10020000'] = words[off]
        fields['alias_cc420000'] = words[off + 1]
        out['alias_matches_stock'] = (words[off] == words[off + 1])
    out['fields'] = {k: hex(v) for k, v in fields.items()}
    return out
