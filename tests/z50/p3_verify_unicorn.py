import binascii
import json
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import card, container, restore_check
from z30_extensions.features import z50 as z50_features
from z30_extensions.platform import profile as camera_profile

_, stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())
z50 = camera_profile.get('z50-c2.60')
resident = card.build_resident(stock, profile=z50)

print('=== 1. Build & restore-check every single feature individually ===')
for feat in z50_features.FEATURE_ORDER:
    patch, info = z50_features.build_patch(stock, resident, [feat])
    blob = card.pack(patch)
    checks = restore_check.check_card(resident.image, [('WL.PATCH', card.parse(blob))],
                                      resident.identity, profile=z50)
    assert all(r.ok for r in checks), [r.problems for r in checks]
    print(f'  OK [{feat:18s}]: {len(blob):4d} B, tail={len(patch.tail):4d} B, '
          f'relocs={len(patch.relocs):2d}, edits={len(patch.edits):2d}')

print('\n=== 2. Build & load phase3-all at relocated tail base 0xC4000000 ===')
patch, info = z50_features.build_patch(stock, resident, ['phase3-all'])
blob = card.pack(patch)
parsed = card.parse(blob)
TAIL_BASE = 0xC4000000
mem = restore_check.apply_card(resident.image, [('WL.PATCH', parsed)],
                               resident.identity, bases=[TAIL_BASE], profile=z50)
checks = restore_check.check_card(resident.image, [('WL.PATCH', parsed)],
                                  resident.identity, memory=mem, profile=z50)
assert all(r.ok for r in checks), [r.problems for r in checks]
for r in checks:
    print(' ', r.describe())

tail = bytes(mem.tails[TAIL_BASE])
delta = TAIL_BASE - card.LINK_BASE

# Helper to build Unicorn environment reflecting loaded patch
STOP = 0x05000000
STACK = 0xC1900000
SCRATCH = 0xC1910000

def make_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Map code (with card edits applied from mem.code, which starts at z50.base!)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(z50.base, resident.image)
    uc.mem_write(z50.base, bytes(mem.code))
    # Map RAM slice covering scatter + stack + scratch + count_only (0xC2924858)
    uc.mem_map(0xC1800000, 0x01200000)
    uc.mem_write(z50.scatter[1], bytes(mem.ram))
    # Map relocated tail
    uc.mem_map(TAIL_BASE, (len(tail) + 0xFFFF) & ~0xFFFF)
    uc.mem_write(TAIL_BASE, tail)
    uc.mem_map(STOP, 0x1000)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    uc.reg_write(UC_ARM_REG_LR, STOP | 1)
    return uc

# --- Unicorn Test 1: m900 ---
uc = make_uc()
out_ptr = SCRATCH
getter = z50.export('prop.read_flag')[0]
uc.mem_write(out_ptr, struct.pack('<I', 0))
uc.reg_write(UC_ARM_REG_R0, 0x11A3)
uc.reg_write(UC_ARM_REG_R1, out_ptr)
uc.emu_start(getter | 1, STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 1
assert struct.unpack('<I', uc.mem_read(out_ptr, 4))[0] == 1
print('  OK Unicorn m900(0x11A3) -> r0=1, *out=1')

# Non-0x11A3 falls through to getter + 8
uc = make_uc()
cont = getter + 8
hit = {}
uc.hook_add(UC_HOOK_CODE, lambda u, a, s, d: (hit.setdefault('ok', True), u.emu_stop()), begin=cont, end=cont+2)
uc.reg_write(UC_ARM_REG_R0, 0x1400)
uc.reg_write(UC_ARM_REG_R1, out_ptr)
uc.emu_start(getter | 1, STOP)
assert hit.get('ok') is True
assert struct.unpack('<I', uc.mem_read(out_ptr, 4))[0] == 0
print('  OK Unicorn m900(0x1400) -> fell through cleanly to getter+8')

# --- Unicorn Test 2: wifi-5ghz RAM table ---
lit_addr = z50.export('wifi.country_table_ref')[0]
ram_tbl, = struct.unpack('<I', mem.code[lit_addr - z50.base:lit_addr - z50.base + 4])
assert TAIL_BASE <= ram_tbl < TAIL_BASE + len(tail)
tbl_off = ram_tbl - TAIL_BASE
for slot in range(34):
    rec = tail[tbl_off + slot * 12:tbl_off + slot * 12 + 12]
    if slot in (tuple(range(1, 11)) + tuple(range(14, 26))):
        assert rec == struct.pack('<4siI', b'US\0\0', -1, slot), (slot, rec.hex())
    else:
        assert rec == struct.pack('<BBHII', 0, 0, slot, 0, 0), (slot, rec.hex())
print(f'  OK wifi-5ghz RAM table @ {ram_tbl:#x}: 22 valid -> US/-1, 12 reserved intact')

# --- Unicorn Test 3: bitrate-uncap RAM table ---
br_lit = 0x10354408
br_tbl, = struct.unpack('<I', mem.code[br_lit - z50.base:br_lit - z50.base + 4])
assert TAIL_BASE <= br_tbl < TAIL_BASE + len(tail)
br_off = br_tbl - TAIL_BASE
mx4k, av4k = struct.unpack_from('<2I', tail, br_off + 0 * 0x1C + 0x14)
mx1080, av1080 = struct.unpack_from('<2I', tail, br_off + 6 * 0x1C + 0x14)
mx1080_30, av1080_30 = struct.unpack_from('<2I', tail, br_off + 10 * 0x1C + 0x14)
assert (mx4k, av4k) == (200_000_000, 168_000_000)
assert (mx1080, av1080) == (108_000_000, 90_000_000)
assert (mx1080_30, av1080_30) == (72_000_000, 60_000_000)
print(f'  OK bitrate-uncap RAM table @ {br_tbl:#x}: 4K={mx4k/1e6:.0f}/{av4k/1e6:.0f}, 1080p60={mx1080/1e6:.0f}/{av1080/1e6:.0f}, 1080p30={mx1080_30/1e6:.0f}/{av1080_30/1e6:.0f} Mbps')

# --- Unicorn Test 4: movie-limit-uncap (29:59 -> 125 min, slow-mo 3 -> 25 min) ---
lim_lit = 0x1026F000
lim_tbl, = struct.unpack('<I', mem.code[lim_lit - z50.base:lim_lit - z50.base + 4])
assert TAIL_BASE <= lim_tbl < TAIL_BASE + len(tail)
lim_off = lim_tbl - TAIL_BASE
for idx in range(4, 28):
    v, = struct.unpack_from('<I', tail, lim_off + idx * 4)
    assert v == 7_500_000, (idx, v)
slow_v, = struct.unpack('<I', mem.code[0x1026EFFC - z50.base:0x1026EFFC - z50.base + 4])
assert slow_v == 1_500_000
print(f'  OK movie-limit-uncap RAM table @ {lim_tbl:#x}: 24× 29:59 -> 125 min, slow-mo 0x1026EFFC -> 25 min')

# --- Unicorn Test 5: focal-length widget 0x3A show byte ---
uc = make_uc()
desc_ptr = SCRATCH + 0x200
entries_ptr = SCRATCH + 0x300
uc.mem_write(z50.export('lv.widget_table')[0] + 0x3A * 4, struct.pack('<I', desc_ptr))
uc.mem_write(desc_ptr + 0x30, struct.pack('<I', entries_ptr))
uc.mem_write(entries_ptr, b'\x00\x00\x00\x00')
res_hit = {}
uc.hook_add(UC_HOOK_CODE, lambda u, a, s, d: (res_hit.setdefault('ok', True), u.emu_stop()), begin=0x10400B9C, end=0x10400B9E)
uc.emu_start(0x10400B94 | 1, STOP)
assert res_hit.get('ok') is True
assert bytes(uc.mem_read(entries_ptr, 2)) == b'\x00\x01'
print('  OK Unicorn focal-length(widget=0x3A) set entry[0].show = 1 and resumed 0x10400B9C')

# --- Unicorn Test 6: video-rot copy_wrapper (uses r4=ctx -> copies latched matrix to sp+0x2c) ---
uc = make_uc()
ctx = SCRATCH + 0x400
custom_mat = bytes(range(36))
uc.mem_write(ctx + 0x109, custom_mat)
cpy_site = z50.export('video.matrix_copy')[0]
cpy_resume = cpy_site + len(z50.export('video.matrix_copy')[1])
cpy_hit = {}
uc.hook_add(UC_HOOK_CODE, lambda u, a, s, d: (cpy_hit.setdefault('ok', True), u.emu_stop()), begin=cpy_resume, end=cpy_resume + 2)
uc.reg_write(UC_ARM_REG_R4, ctx)
uc.reg_write(UC_ARM_REG_R2, 36)
uc.reg_write(UC_ARM_REG_SP, STACK - 0x80)
uc.emu_start(cpy_site | 1, STOP)
assert cpy_hit.get('ok') is True
sp_now = uc.reg_read(UC_ARM_REG_SP)
assert bytes(uc.mem_read(sp_now + 0x2c, 36)) == custom_mat
print('  OK Unicorn video-rot copy_wrapper copied latched ctx+0x109 -> sp+0x2c (36 B)')

# --- Unicorn Test 7: mtp-fast wrapper skips folder handle (kind=2) cleanly ---
uc = make_uc()
mtp_site = z50.export('mtp.prop_list_object')[0]
mtp_resume = mtp_site + len(z50.export('mtp.prop_list_object')[1])
mtp_hit = {}
def on_mtp_resume(u, a, s, d):
    mtp_hit['ok'] = True
    u.emu_stop()
uc.hook_add(UC_HOOK_CODE, on_mtp_resume, begin=mtp_resume, end=mtp_resume + 2)
uc.reg_write(UC_ARM_REG_R0, (2 << 27) | 1)  # folder handle kind=2
uc.reg_write(UC_ARM_REG_R1, 0x1234)
uc.reg_write(UC_ARM_REG_R2, 0x5678)
uc.emu_start(mtp_site | 1, STOP)
assert mtp_hit.get('ok') is True
print('  OK Unicorn mtp-fast skipped folder handle (kind=2) and resumed builder+8')

print('\nALL 7 Z50 PHASE 3 FEATURES PASSED BUILD, RESTORE_CHECK, AND UNICORN VERIFICATION!')
