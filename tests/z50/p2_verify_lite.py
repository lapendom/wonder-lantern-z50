"""Unicorn verification of Step 1 tail-probe and Step 2 no-CJK loader-lite."""
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0 as R0, UC_ARM_REG_SP as SP,
                               UC_ARM_REG_PC as PC, UC_ARM_REG_LR as LR)

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tools')]
from build_z50_lite import build_loader_lite, build_tail_probe, LIMIT_32MIB
from z30_extensions import card, container
from z30_extensions.platform import profile

p = profile.get('z50-c2.60')
stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())[1]

# --- Step 1: tail-probe banner hook execution (no IMU/FS/font changes) ---
tail_img, tail_rep = build_tail_probe(stock)
assert len(tail_img) < LIMIT_32MIB and not tail_rep['flash_approved']
assert tail_rep['delta_bytes'] < 512

u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
u.mem_map(0x10000000, 0x2400000)
u.mem_map(0xc1800000, 0x200000)
u.mem_map(0x20000000, 0x20000)

sp = 0xc19f0000
ver_buf = 0xc19e0000
slot_ptr = 0xc19e0100
captured = []


def word(v):
    return struct.pack('<I', v)


def read32(a):
    return int.from_bytes(u.mem_read(a, 4), 'little')


def banner_stop(cpu, addr, size, data):
    if addr == 0x10475458:
        s = bytes(cpu.mem_read(cpu.reg_read(R0), 32)).split(b'\0')[0]
        captured.append(s)
        cpu.emu_stop()


u.mem_write(p.base, tail_img)
h_stop = u.hook_add(UC_HOOK_CODE, banner_stop)
for slot_val, expected in [(1, b'02.60+TP1'), (0, b'02.60')]:
    captured.clear()
    u.mem_write(ver_buf, b'02.60\0')
    u.mem_write(slot_ptr, struct.pack('<H', slot_val))
    u.reg_write(R0, ver_buf)
    u.reg_write(R0 + 1, 0x12345678)
    u.reg_write(R0 + 2, slot_ptr)
    u.reg_write(SP, sp)
    u.reg_write(LR, 0x10475459)
    u.emu_start(0x10475451, 0, count=200)
    assert captured == [expected], (slot_val, captured)
u.hook_del(h_stop)

# --- Step 2: no-CJK loader-lite (3 edits / 26 B, cjk_font_table=0, S=0F & S=01) ---
lite_res, lite_rep, probe_blob = build_loader_lite(stock)
image = lite_res.image
assert len(image) < LIMIT_32MIB and lite_rep['delta_bytes'] == 5472
assert not lite_rep['flash_approved']
assert lite_rep['features']['firmware_banner']['display'] == '2.60+LL5'
assert 'cjk_font_table' not in lite_res.symbols
assert lite_res.capabilities['unified_cjk'] is False
assert lite_res.capabilities['glyphs'] == {}
assert stock[:0x14080] == image[:0x14080]
for source, _, length, _ in p.scatters:
    i = source - p.base
    assert stock[i:i + length] == image[i:i + length]

# Load Step 2 image BEFORE reading any info/header words from Unicorn memory!
u.mem_write(p.base, image)
lite_info_addr = int(lite_rep['features']['card_loader']['info'], 16)
assert read32(lite_info_addr + 8 * 4) == 0  # cjk_font_table field == 0 in loaded image

# Verify Step 2 distinct banner display ('02.60+LL5') on the actual loaded image
h_stop = u.hook_add(UC_HOOK_CODE, banner_stop)
captured.clear()
u.mem_write(ver_buf, b'02.60\0')
u.mem_write(slot_ptr, struct.pack('<H', 1))
u.reg_write(R0, ver_buf)
u.reg_write(R0 + 1, 0x12345678)
u.reg_write(R0 + 2, slot_ptr)
u.reg_write(SP, sp)
u.reg_write(LR, 0x10475459)
u.emu_start(0x10475451, 0, count=200)
assert captured == [b'02.60+LL5'], captured
u.hook_del(h_stop)

# Counter-test: a full CJK resident MUST yield a non-zero cjk_font_table in Unicorn memory,
# proving the assertion above cannot silently pass against zeroed/stale memory.
full_res = card.build_resident(stock, profile=p, include_cjk=True)
full_info_addr = int(full_res.report['features']['card_loader']['info'], 16)
full_font_off = (full_info_addr + 8 * 4) - p.base
full_font_ptr = struct.unpack_from('<I', full_res.image, full_font_off)[0]
assert full_font_ptr == full_res.symbols['cjk_font_table'] and full_font_ptr != 0
assert full_res.report['features']['firmware_banner']['display'] == '2.60+WL2.5'
# Temporarily map the 4-byte word from full image into Unicorn to confirm read32 detects non-zero
u.mem_write(lite_info_addr + 8 * 4, word(full_font_ptr))
assert read32(lite_info_addr + 8 * 4) == full_font_ptr != 0
# Restore actual Step 2 image cleanly
u.mem_write(p.base, image)
assert read32(lite_info_addr + 8 * 4) == 0
cell = sp + 24
u.reg_write(SP, sp + 32)
u.mem_write(cell, word(0xdeadbeef))
u.emu_start(0x101b00b1, 0x101b00ba, count=30)
assert u.reg_read(PC) == 0x101b00ba and u.reg_read(SP) == sp and read32(cell) == 0

names = {p.natives[k]: k for k in (
    'open', 'close', 'read', 'fd_write', 'fd_close', 'accel_read',
    'pool_alloc', 'pool_free', 'cache_clean_invalidate',
)}
success = p.data['fs_success']
failure = 0x04390001
state = dict(paths=[], mode=None, skip=False, log_line=b'', pool_pos=0x20000000, read_off=0, patch=b'')


def loader_hook(cpu, addr, size, data):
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
        if ((path.endswith('RUN') and state['mode'] is not None)
                or (path.endswith('SKIP') and state['skip'])
                or (path.endswith('LOG'))
                or (path.endswith('WL.PATCH') and state['patch'])):
            cpu.mem_write(obj + 8, word(7))
            state['read_off'] = 0
        else:
            res = failure
    elif name == 'read':
        cur = state['paths'][-1]
        if cur.endswith('RUN'):
            data_src = state['mode']
        else:
            data_src = state['patch']
        off = state['read_off']
        n = cpu.reg_read(R0 + 2)
        chunk = data_src[off:off + n]
        if chunk:
            cpu.mem_write(cpu.reg_read(R0 + 1), chunk)
        cpu.mem_write(cpu.reg_read(R0 + 3), word(len(chunk)))
        state['read_off'] = off + len(chunk)
    elif name == 'fd_write':
        state['log_line'] = bytes(cpu.mem_read(cpu.reg_read(R0 + 1), cpu.reg_read(R0 + 2)))
        res = 0
    elif name == 'pool_alloc':
        n = cpu.reg_read(R0)
        res = state['pool_pos']
        state['pool_pos'] += (n + 0xfff) & ~0xfff
    elif name == 'pool_free':
        res = 0
    elif name == 'cache_clean_invalidate':
        res = 0
    elif name == 'accel_read':
        res = 1
    cpu.reg_write(R0, res)
    cpu.reg_write(PC, cpu.reg_read(LR))


u.hook_add(UC_HOOK_CODE, loader_hook)


def run_tick(mode, skip, patch=b'', tick=59, ui=1):
    state.update(paths=[], mode=mode, skip=skip, log_line=b'', pool_pos=0x20000000, read_off=0, patch=patch)
    u.mem_write(cell, word(tick))
    u.mem_write(p.data['ui_service_phase'], bytes([ui]))
    u.reg_write(SP, sp)
    u.emu_start(0x101b0191, 0, count=200000)
    assert u.reg_read(PC) == 0x101b0198 and u.reg_read(SP) == sp
    return read32(cell), state['log_line'], list(state['paths'])


# 2a: no WL.RUN -> retries until LIMIT (600 -> 0x8200), never logs or touches WL.PATCH
st, log, paths = run_tick(mode=None, skip=False, patch=probe_blob)
assert st == 60 and log == b'' and paths == [r'A:\Z50\WL.RUN']
st, log, paths = run_tick(mode=None, skip=False, patch=probe_blob, tick=599)
assert st == 0x8200 and log == b'' and paths == []

# 2b: WL.RUN + WL.SKIP -> S=0F (works even when ui_service_phase == 0 at tick >= 60)
st, log, paths = run_tick(mode=b'RUN1', skip=True, patch=probe_blob, ui=0)
assert st == 0x8f00 and b'S=0F' in log and b'K=003C' in log, (hex(st), log)

# 2c: WL.RUN + zero-edit probe -> S=01 (loads tail to 64 KiB aligned RAM, runs INIT, 0 edits)
st, log, paths = run_tick(mode=b'RUN1', skip=False, patch=probe_blob)
assert (st & 0xff00) == 0x8100 and b'S=01' in log and b'E=00000000' in log, (hex(st), log)
assert f'R={lite_res.identity:08X}'.encode() in log, log

# Verify Phase 3 / full Z50 patch still links cleanly against loader-lite
lite_patch, lite_info = card.build_card(stock, 'm900', lite_res)
assert lite_info['enabled_features'] == ['m900'] and lite_patch.resident_id == lite_res.identity
print('Z50 tail-probe & loader-lite Unicorn verification passed')
