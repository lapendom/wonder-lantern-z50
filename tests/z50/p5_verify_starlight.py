"""Unicorn verification for Z50 C 2.60 Starlight View (starlight.py)."""
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import card, container, restore_check
from z30_extensions.features import z50 as z50_features
from z30_extensions.features.z50 import starlight as sl
from z30_extensions.platform import profile as camera_profile

_, stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())
z50 = camera_profile.get('z50-c2.60')
resident = card.build_resident(stock, profile=z50)

print('=== 1. Build starlight & all (9 features) + restore_check ===')
patch_sl, info_sl = z50_features.build_patch(stock, resident, ['starlight'])
blob_sl = card.pack(patch_sl)
checks_sl = restore_check.check_card(resident.image, [('WL.PATCH', card.parse(blob_sl))],
                                     resident.identity, profile=z50)
assert all(r.ok for r in checks_sl), [r.problems for r in checks_sl]
print(f'  OK [starlight]: {len(blob_sl)} B, tail={len(patch_sl.tail)} B, '
      f'relocs={len(patch_sl.relocs)}, edits={len(patch_sl.edits)}')

patch_all, info_all = z50_features.build_patch(stock, resident, ['all'])
blob_all = card.pack(patch_all)
checks_all = restore_check.check_card(resident.image, [('WL.PATCH', card.parse(blob_all))],
                                      resident.identity, profile=z50)
assert all(r.ok for r in checks_all), [r.problems for r in checks_all]
print(f'  OK [all (9)  ]: {len(blob_all)} B, tail={len(patch_all.tail)} B, '
      f'relocs={len(patch_all.relocs)}, edits={len(patch_all.edits)}')

# Relocate starlight patch to 0xC4000000
TAIL_BASE = 0xC4000000
mem = restore_check.apply_card(resident.image, [('WL.PATCH', card.parse(blob_sl))],
                               resident.identity, bases=[TAIL_BASE], profile=z50)
tail = bytes(mem.tails[TAIL_BASE])
delta = TAIL_BASE - card.LINK_BASE
meta = info_sl['features']['starlight']
fns = {k: (int(v, 16) + delta) for k, v in meta['functions'].items()}
st_addr = int(meta['state'], 16) + delta

STOP = 0x05000000
STACK = 0xC5000000


def make_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(0x10020000, bytes(mem.code))
    uc.mem_map(TAIL_BASE, (len(tail) + 0xFFFF) & ~0xFFFF)
    uc.mem_write(TAIL_BASE, tail)
    uc.mem_map(0xC1800000, 0x00150000)   # covers VIEW_KIND, UI_SERVICE_PHASE, REQUEST
    uc.mem_map(0xC2370000, 0x00020000)   # covers MESSAGE (0xC237F424)
    uc.mem_map(STACK - 0x10000, 0x10000)
    uc.mem_map(STOP, 0x1000)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    return uc


def set_lv_state(uc, mode=6, view_kind=0, ui_phase=2, sel=2):
    uc.mem_write(sl.REQUEST, bytes([mode]))
    uc.mem_write(z50.data['view_kind'], bytes([view_kind]))
    uc.mem_write(z50.data['ui_service_phase'], bytes([ui_phase]))
    uc.mem_write(st_addr, struct.pack('<I', sel))


def make_msg(units=192, tv=1134, setting=4, policy=0):
    m = bytearray(sl.MSG_BYTES)
    struct.pack_into('<II', m, sl.MSG_UNITS, units, tv)
    m[sl.MSG_SETTING] = setting
    m[sl.MSG_POLICY] = policy
    return bytes(m)


def run_timing(uc, msg_bytes, *, msg_addr=sl.MESSAGE, caller=sl.CALLER):
    """Run real hooked 0x1010D9C0 stopping right after 0x1010D9D6 (once stack/msg fields are applied)."""
    seen = {}
    def on_code(u, addr, size, _):
        if addr == 0x1010D9E8:  # right before first call to 0x1011F66C
            seen['r5_msg'] = u.reg_read(UC_ARM_REG_R5)
            seen['passed_units'], seen['passed_tv'] = struct.unpack('<II', u.mem_read(seen['r5_msg'] + 8, 8))
            seen['req_units'], seen['req_tv'] = struct.unpack('<II', u.mem_read(sl.REQUEST + 0x10, 8))
            seen['sp_units'], seen['sp_tv'] = struct.unpack('<II', u.mem_read(u.reg_read(UC_ARM_REG_SP), 8))
            # Return cleanly via simulated epilogue value 0x42
            u.reg_write(UC_ARM_REG_R0, 0x42)
            u.reg_write(UC_ARM_REG_PC, 0x1010DA80 | 1)
    uc.hook_add(UC_HOOK_CODE, on_code, begin=0x1010D9E8, end=0x1010D9EC)
    uc.mem_write(msg_addr, msg_bytes)
    uc.reg_write(UC_ARM_REG_R0, msg_addr)
    uc.reg_write(UC_ARM_REG_LR, STOP | 1)
    # Emulate calling 0x1010D9C0 from `caller` by entering with lr=caller, redirecting pop pc to STOP?
    # Simpler: hook STOP and check lr return directly!
    if caller == sl.CALLER:
        uc.mem_map(0x100BE790 & ~0xFFF, 0x1000) if False else None
    uc.reg_write(UC_ARM_REG_LR, caller)
    uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: u.emu_stop() if a == (caller & ~1) else None,
                begin=(caller & ~1), end=(caller & ~1) + 4)
    uc.emu_start(sl.SITE | 1, STOP)
    seen['ret_r0'] = uc.reg_read(UC_ARM_REG_R0)
    seen['orig_msg_after'] = bytes(uc.mem_read(msg_addr, sl.MSG_BYTES))
    return seen


print('\n=== 2. Execute hooked Z50 0x1010D9C0 for modes 0, 1, 2, 3 ===')
for sel, exp_tv, exp_fps in [(0, 1134, 29970), (1, 750, 14985), (2, 576, 7493), (3, 384, 3746)]:
    uc = make_uc()
    set_lv_state(uc, mode=6, view_kind=0, ui_phase=2, sel=sel)
    orig = make_msg(192, 1134, 4, 0)
    res = run_timing(uc, orig)
    assert res['passed_units'] == 192 and res['passed_tv'] == exp_tv, (sel, res)
    assert res['req_units'] == 192 and res['req_tv'] == exp_tv, (sel, res)
    assert res['ret_r0'] == 0x42, hex(res['ret_r0'])
    assert res['orig_msg_after'] == orig, 'Original stock MESSAGE buffer was mutated!'
    # Verify real Z50 0x1011F66C agrees on the resulting frame rate!
    uc2 = make_uc()
    uc2.mem_write(sl.MESSAGE, struct.pack('<II', res['passed_units'], res['passed_tv']))
    uc2.reg_write(UC_ARM_REG_R0, 6); uc2.reg_write(UC_ARM_REG_R1, 4)
    uc2.reg_write(UC_ARM_REG_R2, 0); uc2.reg_write(UC_ARM_REG_R3, sl.MESSAGE)
    uc2.reg_write(UC_ARM_REG_LR, STOP | 1)
    uc2.emu_start(0x1011F66C | 1, STOP)
    assert uc2.reg_read(UC_ARM_REG_R0) == exp_fps
    print(f'  OK mode={sel} ({sl.LABELS[sel]:13s}): Tv 1134 -> {exp_tv:3d}, '
          f'real 0x1011F66C = {exp_fps/1000:.3f} fps, msg copy intact, r0=0x42!')

print('\n=== 3. Verify all rejection guards ===')
cases = [
    ('wrong caller', dict(mode=6, view_kind=0, ui_phase=2, sel=2), make_msg(192, 1134), dict(caller=0x10200001)),
    ('wrong msg ptr', dict(mode=6, view_kind=0, ui_phase=2, sel=2), make_msg(192, 1134), dict(msg_addr=sl.MESSAGE + 0x100)),
    ('mode=9 (fixed)', dict(mode=9, view_kind=0, ui_phase=2, sel=2), make_msg(192, 1134), {}),
    ('mode=3 (fixed)', dict(mode=3, view_kind=0, ui_phase=2, sel=2), make_msg(192, 1134), {}),
    ('view_kind=1 (not photo LV)', dict(mode=6, view_kind=1, ui_phase=2, sel=2), make_msg(192, 1134), {}),
    ('ui_phase=0 (booting)', dict(mode=6, view_kind=0, ui_phase=0, sel=2), make_msg(192, 1134), {}),
    ('policy=1 (not follow Tv)', dict(mode=6, view_kind=0, ui_phase=2, sel=2), make_msg(192, 1134, policy=1), {}),
    ('units!=192', dict(mode=6, view_kind=0, ui_phase=2, sel=2), make_msg(96, 1134), {}),
    ('stock already slower (Tv=400)', dict(mode=6, view_kind=0, ui_phase=2, sel=2), make_msg(192, 400), {}),
    ('stock too slow (Tv=3000)', dict(mode=6, view_kind=0, ui_phase=2, sel=2), make_msg(192, 3000), {}),
]
for label, st_kw, msg, rt_kw in cases:
    uc = make_uc()
    set_lv_state(uc, **st_kw)
    orig_tv = struct.unpack_from('<I', msg, 12)[0]
    res = run_timing(uc, msg, **rt_kw)
    assert res['passed_tv'] == orig_tv and res['req_tv'] == orig_tv, (label, res)
    assert res['ret_r0'] == 0x42
    print(f'  OK rejected: {label} (kept Tv={orig_tv})')

print('\n=== 4. Verify magnified view (VIEW_KIND=7) + star_set/star_toggle ===')
uc = make_uc()
set_lv_state(uc, mode=5, view_kind=7, ui_phase=1, sel=3)
res = run_timing(uc, make_msg(192, 1134))
assert res['passed_tv'] == 384
assert struct.unpack('<III', uc.mem_read(st_addr + 12, 12)) == (1, 1134, 5)
print('  OK magnified view (VIEW_KIND=7, mode=5, phase=1) -> Tv=384, ST_HITS=1, ST_LAST_TV=1134, ST_LAST_MODE=5!')

uc.reg_write(UC_ARM_REG_SP, STACK)
uc.reg_write(UC_ARM_REG_R0, 3)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['star_set'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 3
uc.reg_write(UC_ARM_REG_SP, STACK)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['star_toggle'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 0
uc.reg_write(UC_ARM_REG_SP, STACK)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['star_toggle'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 3
print('  OK star_set(3) + star_toggle(): 3 -> 0 -> 3!')

print('\nALL Z50 STARLIGHT VIEW VERIFICATION TESTS PASSED!')
