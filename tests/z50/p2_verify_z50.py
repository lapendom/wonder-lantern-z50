import binascii
import json
import struct
import sys
import zlib
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import card, container, restore_check
from z30_extensions.assembly import assemble
from z30_extensions.features.card import loader as cl
from z30_extensions.platform import profile as camera_profile
from z30_extensions.platform import fonts as zfonts

print('=== 1. Container extract & profile verify ===')
fw_path = ROOT / 'Z_50_0260.bin'
spec, stock = container.extract_any_eg(fw_path.read_bytes())
assert spec.key == 'z50-c2.60', spec.key
z50 = camera_profile.get('z50-c2.60')
z30 = camera_profile.get('z30-c1.20')
assert z30.missing() == [], z30.missing()
assert z50.verify(stock) == [], z50.verify(stock)
print(f'  OK: detected={spec.key}, Z30 missing=0, Z50 verify=0 problems')

print('\n=== 2. Build Z50 resident EG (EG163020.BIN) ===')
resident = card.build_resident(stock, profile=z50)
assert binascii.crc_hqx(resident.image, 0) == 0, 'EG163020.BIN CRC-16 failed!'
assert len(resident.image) <= z50.capacity, f'Too large: {len(resident.image)} > {z50.capacity}'
print(f'  OK: size={len(resident.image):,} B / {z50.capacity:,} B ({z50.capacity - len(resident.image):,} B free)')
print(f'  OK: resident_id={hex(resident.identity)}, CRC-16=0x0000')
print(f'  OK: model={resident.report["model"]} {resident.report["firmware"]}')
print(f'  OK: banner={resident.report["banner"].splitlines()[0]}')
print(f'  OK: fw_banner={resident.report["features"]["firmware_banner"]["display"]}')
print(f'  OK: loader path={resident.report["features"]["card_loader"]["path"]}')
assert 'debug_ptp' not in resident.report['features']
ptp = 0x102e2c84 - z50.base
assert stock[ptp:ptp+10] == resident.image[ptp:ptp+10]
print(f'  OK: cjk_fonts={resident.report["features"]["cjk_fonts"]["glyph_count"]} glyphs, {resident.report["features"]["cjk_fonts"]["unified_size"]:,} B')
print(f'  OK: edits={len(resident.report["edits"])}, delta={len(resident.image) - len(stock):,} B')

print('\n=== 3. Reverse-restore check (stock -> EG163020.BIN) ===')
res = restore_check.check_resident(stock, resident.image, resident.report)
print(' ', res.describe())
assert res.ok, res.problems

from unittest.mock import patch
with patch.object(Path, 'read_bytes', return_value=resident.image), patch.object(
        Path, 'read_text', return_value=json.dumps(resident.report)):
    reloaded = card.load_resident(Path('EG163020.BIN'), Path('EG163020.json'))
assert reloaded.identity == resident.identity

print('\n=== 4. Reference card load + restore check (empty & edit WL.PATCH) ===')
tail_init = assemble('movs r0, #1; bx lr;', card.LINK_BASE, 4)
empty_patch = card.CardPatch(resident.identity, tail_init, [], edits=[], init=[0])
empty_blob = card.pack(empty_patch)
parsed = card.parse(empty_blob)
results = restore_check.check_card(resident.image, [('WL.PATCH', parsed)], resident.identity, profile=z50)
for r in results:
    print(' ', r.describe())
    assert r.ok, r.problems

# Test with a safe 4-byte code edit inside 0x10020000..0x106FFFFF
test_addr = 0x10020100
test_orig = stock[test_addr - z50.base:test_addr - z50.base + 4]
test_new = bytes.fromhex('00bf00bf')
edit_patch = card.CardPatch(
    resident.identity, tail_init, [],
    edits=[card.CardEdit(test_addr, test_orig, test_new, [], 'unicorn-test')],
    init=[0],
)
edit_blob = card.pack(edit_patch)
results2 = restore_check.check_card(resident.image, [('WL.PATCH', card.parse(edit_blob))], resident.identity, profile=z50)
for r in results2:
    print(' ', r.describe())
    assert r.ok, r.problems

print('\n=== 5. Unicorn Thumb execution tests on Z50 EG163020.BIN ===')
fb = resident.report['features']['firmware_banner']
cl_info = resident.report['features']['card_loader']
cl_fns = {k: int(v, 16) for k, v in cl_info['functions'].items()}
hook_fb = int(fb['functions']['hook'], 16)
orig_fb = int(fb['functions']['orig'], 16)
resume_fb = z50.anchor('fw_ver_value').address + len(z50.anchor('fw_ver_value').stock)
STOP = 0x05000000
STACK = 0xC1900000
SCRATCH = 0xC1910000

def make_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Map EG (16 MiB chunks covering 0x10000000..0x12A00000)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(z50.base, resident.image)
    # Map writable alias (0xCC400000..0xCCB00000)
    uc.mem_map(0xCC400000, 0x00700000)
    # Map main RAM slice (0xC1800000..0xC1A00000)
    uc.mem_map(0xC1800000, 0x00200000)
    # Map stop page
    uc.mem_map(STOP, 0x1000)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    uc.reg_write(UC_ARM_REG_LR, STOP | 1)
    return uc

# Test A: firmware_banner with slot_counter=1, widget!=0
uc = make_uc()
ver_str_addr = SCRATCH
widget_addr = SCRATCH + 0x100
slot_addr = SCRATCH + 0x120
uc.mem_write(ver_str_addr, b'02.60\0')
uc.mem_write(slot_addr, struct.pack('<H', 1))
captured = {}
def on_resume(uc, addr, size, _):
    if addr == resume_fb:
        r0 = uc.reg_read(UC_ARM_REG_R0)  # original r0 saved in r7!
        r7 = uc.reg_read(UC_ARM_REG_R7) if False else None
        # read C string from r0 (orig prologue did mov r7, r0)
        s = bytes(uc.mem_read(r0, 24)).split(b'\0', 1)[0]
        captured['str'] = s
        captured['z_flag'] = bool(uc.reg_read(UC_ARM_REG_CPSR) & (1 << 30))
        uc.emu_stop()
uc.hook_add(UC_HOOK_CODE, on_resume, begin=resume_fb, end=resume_fb + 2)
uc.reg_write(UC_ARM_REG_R0, ver_str_addr)
uc.reg_write(UC_ARM_REG_R1, widget_addr)
uc.reg_write(UC_ARM_REG_R2, slot_addr)
uc.emu_start(hook_fb | 1, STOP)
assert captured['str'] == b'02.60+WL2.5', f'Got {captured}'
assert captured['z_flag'] is False, 'Z flag should be 0 when widget != 0'
print(f'  OK: firmware_banner(slot=1) -> {captured["str"].decode()!r}, Z={captured["z_flag"]}')

# Test B: firmware_banner with widget=0 -> pass-through preserving Z=1
uc = make_uc()
uc.mem_write(ver_str_addr, b'02.60\0')
uc.mem_write(slot_addr, struct.pack('<H', 1))
captured.clear()
uc.hook_add(UC_HOOK_CODE, on_resume, begin=resume_fb, end=resume_fb + 2)
uc.reg_write(UC_ARM_REG_R0, ver_str_addr)
uc.reg_write(UC_ARM_REG_R1, 0)
uc.reg_write(UC_ARM_REG_R2, slot_addr)
uc.emu_start(hook_fb | 1, STOP)
assert captured['str'] == b'02.60', f'Got {captured}'
assert captured['z_flag'] is True, 'Z flag must be 1 when widget == 0'
print(f'  OK: firmware_banner(widget=0) -> {captured["str"].decode()!r}, Z={captured["z_flag"]}')

# Test C: loader crc32
uc = make_uc()
sample = b'Wonder Lantern Z50 C 2.60 resident loader check!'
uc.mem_write(SCRATCH, sample)
uc.reg_write(UC_ARM_REG_R0, SCRATCH)
uc.reg_write(UC_ARM_REG_R1, len(sample))
uc.emu_start(cl_fns['crc32'] | 1, STOP)
got_crc = uc.reg_read(UC_ARM_REG_R0)
exp_crc = binascii.crc32(sample) & 0xFFFFFFFF
assert got_crc == exp_crc, f'{got_crc:#x} != {exp_crc:#x}'
print(f'  OK: loader.crc32 == {got_crc:#010x}')

# Test D: loader target() mapping for Z50 memory map
uc = make_uc()
target_cases = [
    (0x10020000, 8, 0xCC420000),
    (0x106FFFF8, 8, 0xCCAFFFF8),
    (0x106FFFFC, 8, 0),            # crosses CODE_HI
    (0x10700000, 4, 0),            # read-only EG
    (0xC1800000, 4, 0xC1800000),   # Z50 RAM_LO
    (0xC91FFFFC, 4, 0xC91FFFFC),   # Z50 RAM_HI - 4 (unique to Z50!)
    (0xC9200000, 4, 0),            # Z50 RAM_HI
    (0xC8000000, 4, 0xC8000000),   # inside Z50's extra +24 MiB RAM!
]
for addr, sz, exp in target_cases:
    uc.reg_write(UC_ARM_REG_R0, addr)
    uc.reg_write(UC_ARM_REG_R1, sz)
    uc.reg_write(UC_ARM_REG_LR, STOP | 1)
    uc.emu_start(cl_fns['target'] | 1, STOP)
    got = uc.reg_read(UC_ARM_REG_R0)
    assert got == exp, f'target({addr:#x}, {sz}) = {got:#x}, expected {exp:#x}'
print(f'  OK: loader.target() verified all {len(target_cases)} Z50 memory-map cases')

# Test E: loader sections() + check_relocs() + check_init() + apply_relocs()
uc = make_uc()
body = empty_blob[card.HEADER.size:]
body_addr = SCRATCH + 0x2000
out_addr = SCRATCH + 0x1000
uc.mem_write(body_addr, body)
uc.reg_write(UC_ARM_REG_R0, body_addr)
uc.reg_write(UC_ARM_REG_R1, body_addr + len(body))
uc.reg_write(UC_ARM_REG_R2, out_addr)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(cl_fns['sections'] | 1, STOP)
sec_rc = uc.reg_read(UC_ARM_REG_R0)
sec_words = struct.unpack('<8I', bytes(uc.mem_read(out_addr, 32)))
assert sec_rc == 0, f'sections() returned {sec_rc}'
assert sec_words[0] == len(tail_init) and sec_words[7] == 1, sec_words
print(f'  OK: loader.sections() parsed WLCP empty patch cleanly (tail={sec_words[0]} B, init={sec_words[7]})')

# Test F: loader apply_relocs() with ABS32 + MOVT
uc = make_uc()
code_with_reloc = assemble(f'''
    movw r0, #{0x20001234 & 0xFFFF}
    movt r0, #{0x20001234 >> 16}
    .balign 4
    .word 0x20005678
''', 0x20000000, 16)
code_moved = assemble(f'''
    movw r0, #{0x31231234 & 0xFFFF}
    movt r0, #{0x31231234 >> 16}
    .balign 4
    .word 0x31235678
''', 0x31230000, 16)
relocs = card.find_relocs(code_with_reloc, code_moved, 0x11230000)
assert len(relocs) == 2, relocs
reloc_words = struct.pack(f'<{len(relocs)}I', *[(k << 28) | off for off, k in relocs])
data_addr = SCRATCH + 0x3000
reloc_addr = SCRATCH + 0x3100
uc.mem_write(data_addr, code_with_reloc)
uc.mem_write(reloc_addr, reloc_words)
uc.reg_write(UC_ARM_REG_R0, data_addr)
uc.reg_write(UC_ARM_REG_R1, reloc_addr)
uc.reg_write(UC_ARM_REG_R2, len(relocs))
uc.reg_write(UC_ARM_REG_R3, 0x11230000)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(cl_fns['apply_relocs'] | 1, STOP)
patched = bytes(uc.mem_read(data_addr, len(code_with_reloc)))
assert patched == code_moved, f'{patched.hex()} != {code_moved.hex()}'
print(f'  OK: loader.apply_relocs() verified ABS32 + MOVT relocation identically')

# Test G: verify Z50 resident font_table points to valid unified hif font
fs = zfonts.spec(z50)
ft_addr = int(resident.report['features']['cjk_fonts']['font_table'], 16)
ft_words = struct.unpack(f'<{fs.FONT_COUNT}I', resident.image[ft_addr - z50.base:ft_addr - z50.base + fs.FONT_COUNT * 4])
assert ft_words[0] == ft_words[1] == ft_words[2] == ft_words[3]
uni_off = ft_words[0] - z50.base
assert resident.image[uni_off:uni_off + 4] == b'hif\x01'
print(f'  OK: Z50 {fs.FONT_COUNT}-entry font table verified (fonts 0..3 -> unified hif @ {ft_words[0]:#x})')

print('\nALL PHASE 2 OFFLINE VERIFICATION CHECKS PASSED!')
