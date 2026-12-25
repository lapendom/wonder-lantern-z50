"""Unicorn end-to-end verification of Z50 read-only diagnostic probes (Tiers 1, 2, 3)."""
import hashlib
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0 as R0, UC_ARM_REG_SP as SP,
                               UC_ARM_REG_PC as PC, UC_ARM_REG_LR as LR)

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tools')]
from build_z50_lite import build_loader_lite
from z30_extensions import card, container, restore_check
from z30_extensions.features.z50 import diag_probe
from z30_extensions.platform import profile

p = profile.get('z50-c2.60')
stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())[1]
lite_res, lite_rep, _ = build_loader_lite(stock)

u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
u.mem_map(0x10000000, 0x2400000)
u.mem_map(0xc1800000, 0x1600000)
u.mem_map(0xcc400000, 0x100000)
u.mem_map(0x20000000, 0x20000)

sp = 0xc19f0000
cell = sp + 24
u.mem_write(p.base, lite_res.image)
u.mem_write(0xcc420000, bytes(u.mem_read(0x10020000, 4)))

# Seed distinctive known values
def put32(addr, val):
    u.mem_write(addr, struct.pack('<I', val))


def put8(addr, val):
    u.mem_write(addr, bytes([val]))


put8(0xC181E58C, 2)
put8(0xC182C574, 7)
put32(0xC18FFFF0, 0x12345678)
put32(0xC2020F60, 0x11)
put32(0xC2020F54, 0x22)
put8(0xC261EF00, 2)
put8(0xC18C05F9, 9)
put8(0xC18C0607, 3)
put8(0xC18C0622, 1)
put32(0xC18FAE0C, 0x5)
for i in range(4):
    put32(0xC18DB65C + i * 4, 0xA000 + i)
put32(0xC18909D0, 0xB001)
put32(0xC18909D4, 0xB002)
for i, v in enumerate((1, 1, 0, 0, 0, 3)):
    put32(0xC29913E0 + i * 4, v)
put32(0xC18FFF94, 4)
put32(0xC2974EAC, 0x55667788)
put32(0xC261EDBC + 0x2e * 4, 0x90001000)
put32(0xC261EDBC + 0x2f * 4, 0x90002000)
put32(0xC261EDBC + 0x34 * 4, 0x90003000)
put32(0xC261EDBC + 0x50 * 4, 0x90004000)

names = {p.natives[k]: k for k in (
    'open', 'close', 'read', 'fd_write', 'fd_close', 'accel_read',
    'pool_alloc', 'pool_free', 'cache_clean_invalidate',
)}
success = p.data['fs_success']
state = dict(paths=[], files={}, read_off=0, pool_pos=0x20000000, patch=b'')


def read32(a):
    return int.from_bytes(u.mem_read(a, 4), 'little')


def hook(cpu, addr, size, data):
    if addr in (0x101b0198, 0x101b0128):
        cpu.emu_stop()
        return
    if addr not in names:
        return
    name = names[addr]
    assert cpu.reg_read(SP) % 8 == 0, name
    obj = cpu.reg_read(R0)
    res = success
    if name == 'open':
        path = bytes(cpu.mem_read(read32(obj), 32)).split(b'\0')[0].decode()
        state['paths'].append(path)
        if path.endswith('SKIP'):
            res = 0x04390001
        else:
            cpu.mem_write(obj + 8, struct.pack('<I', 7))
            state['read_off'] = 0
    elif name == 'read':
        cur = state['paths'][-1]
        src = b'RUN1' if cur.endswith('RUN') else state['patch']
        off = state['read_off']
        n = cpu.reg_read(R0 + 2)
        chunk = src[off:off + n]
        if chunk:
            cpu.mem_write(cpu.reg_read(R0 + 1), chunk)
        cpu.mem_write(cpu.reg_read(R0 + 3), struct.pack('<I', len(chunk)))
        state['read_off'] = off + len(chunk)
    elif name == 'fd_write':
        cur = state['paths'][-1]
        blob = bytes(cpu.mem_read(cpu.reg_read(R0 + 1), cpu.reg_read(R0 + 2)))
        state['files'][cur] = blob
        cpu.mem_write(cpu.reg_read(R0 + 3), struct.pack('<I', len(blob)))
        res = 0
    elif name == 'pool_alloc':
        n = cpu.reg_read(R0)
        res = state['pool_pos']
        state['pool_pos'] += (n + 0xfff) & ~0xfff
    elif name in ('pool_free', 'cache_clean_invalidate'):
        res = 0
    elif name == 'accel_read':
        res = 1
    cpu.reg_write(R0, res)
    cpu.reg_write(PC, cpu.reg_read(LR))


u.hook_add(UC_HOOK_CODE, hook)

for tier in (1, 2, 3):
    patch, info = diag_probe.build_probe_patch(lite_res, tier=tier, profile=p)
    assert info['edits'] == 0 and info['read_only'] is True and patch.edits == [] and patch.relocs == []
    blob = card.pack(patch)
    checks = restore_check.check_card(lite_res.image, [('WL.PATCH', card.parse(blob))],
                                      lite_res.identity, profile=p)
    assert not any(r.problems for r in checks), [r.problems for r in checks]

    state.update(paths=[], files={}, read_off=0, pool_pos=0x20000000, patch=blob)
    put32(cell, 59)
    u.reg_write(SP, sp)
    u.emu_start(0x101b0191, 0, count=300000)
    assert u.reg_read(PC) == 0x101b0198 and u.reg_read(SP) == sp
    assert (read32(cell) & 0xff00) == 0x8100, (tier, hex(read32(cell)), state['files'].get(r'A:\Z50\WL.LOG'))
    raw = state['files'][r'A:\Z50\PROBE.BIN']
    parsed = diag_probe.parse_probe(raw)
    assert parsed['tier'] == tier and parsed['resident_id'] == hex(lite_res.identity)
    assert parsed['fields']['info_cjk_font_table'] == '0x0'
    assert parsed['fields']['ui_service_phase'] == '0x2'
    assert parsed['fields']['view_kind'] == '0x7'
    assert parsed['fields']['ms_clock'] == '0x12345678'
    assert parsed['fields']['profile'] == '0x2'
    assert parsed['fields']['z50_phase'] == '0x9'
    assert parsed['fields']['keep_p3_cand_0f'] == '0x3'
    assert parsed['fields']['keep_p3_cand_2a'] == '0x1'
    assert parsed['fields']['p3_handle_0'] == '0xa000'
    assert parsed['fields']['file_slot_4'] == '0xb002'
    if tier >= 2:
        assert parsed['smp_preflight_ok'] is True
        assert parsed['fields']['cpu_count'] == '0x4'
        assert parsed['fields']['ipi_slot'] == '0x55667788'
        assert parsed['active_pool_count'] == 4
        assert parsed['pools']['0x2f'] == '0x90002000'
        assert parsed['pools']['0x50'] == '0x90004000'
        assert '0x51' not in parsed['pools']
    if tier >= 3:
        assert parsed['alias_matches_stock'] is True

    # Negative check: corrupted byte must fail CRC32
    try:
        diag_probe.parse_probe(raw[:-1] + bytes([raw[-1] ^ 1]))
        raise AssertionError('Corrupted PROBE.BIN was not rejected')
    except ValueError:
        pass

print('Z50 read-only diagnostic probes (Tiers 1, 2, 3) & parser passed')
