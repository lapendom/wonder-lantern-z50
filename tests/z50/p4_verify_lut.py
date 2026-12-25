import struct
import sys
import numpy as np
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R5, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import card, container, restore_check
from z30_extensions.features import z50 as z50_features
from z30_extensions.host import photo_lut as host_lut
from z30_extensions.platform import profile as camera_profile

_, stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())
z50 = camera_profile.get('z50-c2.60')
resident = card.build_resident(stock, profile=z50)

print('=== 1. Build photo-lut & all (9 features) + restore_check ===')
patch_lut, info_lut = z50_features.build_patch(stock, resident, ['photo-lut'])
blob_lut = card.pack(patch_lut)
checks_lut = restore_check.check_card(resident.image, [('WL.PATCH', card.parse(blob_lut))],
                                      resident.identity, profile=z50)
assert all(r.ok for r in checks_lut), [r.problems for r in checks_lut]
print(f'  OK [photo-lut]: {len(blob_lut)} B, tail={len(patch_lut.tail)} B, '
      f'relocs={len(patch_lut.relocs)}, edits={len(patch_lut.edits)}')

patch_all, info_all = z50_features.build_patch(stock, resident, ['all'])
blob_all = card.pack(patch_all)
checks_all = restore_check.check_card(resident.image, [('WL.PATCH', card.parse(blob_all))],
                                      resident.identity, profile=z50)
assert all(r.ok for r in checks_all), [r.problems for r in checks_all]
print(f'  OK [all (9)  ]: {len(blob_all)} B, tail={len(patch_all.tail)} B, '
      f'relocs={len(patch_all.relocs)}, edits={len(patch_all.edits)}')


# Load photo-lut at relocated tail base 0xC4000000
TAIL_BASE = 0xC4000000
mem = restore_check.apply_card(resident.image, [('WL.PATCH', card.parse(blob_lut))],
                               resident.identity, bases=[TAIL_BASE], profile=z50)
tail = bytes(mem.tails[TAIL_BASE])
delta = TAIL_BASE - card.LINK_BASE
lut_info = info_lut['features']['photo_lut']
fns = {k: (int(v, 16) + delta) for k, v in lut_info['functions'].items()}
st_addr = int(lut_info['state'], 16) + delta

print('\n=== 2. Synthesize real DLTP v5 payload (with op=0 & op=1 rows) ===')
# Non-trivial LUT: outY = clip(Y*0.9 + 12), outCb = clip(Cb + (Cr - 128)//4 - 8), outCr = clip(Cr + (128 - Cb)//4 + 10)
# Use quantised steps on odd rows to force op=1 row-above copies too!
Y = np.arange(256, dtype=np.int32)[None, None, :]
Cb = np.arange(256, dtype=np.int32)[None, :, None]
Cr = np.arange(256, dtype=np.int32)[:, None, None]
Cb_q = (Cb // 2) * 2  # consecutive Cb rows identical -> triggers op=1 row-above copy!
outY = np.clip((Y * 9) // 10 + 12, 0, 255).astype(np.uint32)
outCb = np.clip(Cb_q + (Cr - 128) // 4 - 8, 0, 255).astype(np.uint32)
outCr = np.clip(Cr + (128 - Cb_q) // 4 + 10, 0, 255).astype(np.uint32)
raw_lut = (outY | (outCb << 8) | (outCr << 16)).astype('<u4').tobytes()

dltp_blob, stats = host_lut.compress_yf4_payload_to_dltp(raw_lut, with_stats=True, z50=True)
expected_q16 = host_lut.q16_layout(host_lut.dltp_permute(raw_lut))
print(f'  OK compressed 64 MiB -> {len(dltp_blob):,} B (stats={stats})')

# Extract batch 0 and batch 32 streams from dltp_blob
dictionary = np.frombuffer(dltp_blob, '<u4', count=256)
sums = np.frombuffer(dltp_blob, '<u4', count=256, offset=1024)
words = np.frombuffer(dltp_blob, '<u4', count=64, offset=2048)
sizes = words & np.uint32(0xFFFFFE00)
pads = words & np.uint32(511)
starts = host_lut.DLTC_BLOCK_BYTES + np.concatenate(([0], np.cumsum(sizes)[:-1])) + pads

# Unicorn setup: map code, RAM, tail, small pool buffer (1 MiB + 512 B for 1 batch), stop page
STOP = 0x05000000
STACK = 0xC1900000
SCRATCH = 0xC1910000
POOL_BUF = 0x8B000000
BATCH_BYTES = 4 * host_lut.DLTC_PLANE_STRIDE  # 0x100200

def make_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(z50.base, resident.image)
    uc.mem_write(z50.base, bytes(mem.code))
    uc.mem_map(0xC1800000, 0x00200000)
    uc.mem_map(TAIL_BASE, (len(tail) + 0xFFFF) & ~0xFFFF)
    uc.mem_write(TAIL_BASE, tail)
    uc.mem_map(POOL_BUF, 0x00200000)
    uc.mem_map(STOP, 0x1000)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    uc.reg_write(UC_ARM_REG_LR, STOP | 1)
    return uc

from z30_extensions.features.z50 import photo_lut as z50_lut
hdr_buf_addr = int(lut_info['hdr_buf'], 16) + delta
blk_buf_addr = int(lut_info['blk_buf'], 16) + delta
prev_row_addr = int(lut_info['prev_row'], 16) + delta
for label, addr in (('state', st_addr), ('hdr_buf', hdr_buf_addr), ('blk_buf', blk_buf_addr), ('prev_row', prev_row_addr)):
    assert addr % 64 == 0, f'{label} ({addr:#x}) is not 64-byte DMA cache-line aligned!'
print('  OK 64-byte DMA alignment verified for state, hdr_buf, blk_buf, prev_row')

print('\n=== 3. Execute z50_lut_decode_batch() in Unicorn (batches 0 & 32) ===')
for b in (0, 32):
    uc = make_uc()
    uc.mem_write(blk_buf_addr, dltp_blob[:host_lut.DLTC_BLOCK_BYTES])
    sz = int(sizes[b])
    pd = int(pads[b])
    st_off = int(starts[b])
    stream = dltp_blob[st_off:st_off + sz - pd]
    src_addr = POOL_BUF + BATCH_BYTES - sz + pd
    uc.mem_write(src_addr, stream)
    uc.reg_write(UC_ARM_REG_R0, src_addr)
    uc.reg_write(UC_ARM_REG_R1, len(stream) // 4)
    uc.reg_write(UC_ARM_REG_R2, POOL_BUF)
    uc.reg_write(UC_ARM_REG_R3, blk_buf_addr + 1024 + b * 16)
    uc.emu_start(fns['decode_batch'], STOP)
    rc = uc.reg_read(UC_ARM_REG_R0)
    assert rc == 1, f'decode_batch({b}) failed with rc={rc}'
    got = bytes(uc.mem_read(POOL_BUF, BATCH_BYTES))
    cr_first = (4 * b) ^ 128
    exp = expected_q16[cr_first * host_lut.DLTC_PLANE_STRIDE:(cr_first + 4) * host_lut.DLTC_PLANE_STRIDE]
    assert len(got) == len(exp)
    # Compare every real word (skipping the 4-byte D2 padding word after every 8 rows)
    for q in range(4):
        p_off = q * host_lut.DLTC_PLANE_STRIDE
        for g in range(32):
            s = p_off + g * 8196
            assert got[s:s + 8192] == exp[s:s + 8192], f'mismatch batch={b} q={q} group={g}'
    print(f'  OK batch {b:2d} (cr_mapped={cr_first:3d}..{cr_first+3:3d}): 100% BIT-EXACT match ({len(stream):,} B stream -> 1 MiB Q16 D2)')

# Negative test: corrupt plane checksum -> must return 0!
uc = make_uc()
bad_blk = bytearray(dltp_blob[:host_lut.DLTC_BLOCK_BYTES])
bad_blk[1024] ^= 1
uc.mem_write(blk_buf_addr, bytes(bad_blk))
sz, pd, st_off = int(sizes[0]), int(pads[0]), int(starts[0])
stream = dltp_blob[st_off:st_off + sz - pd]
src_addr = POOL_BUF + BATCH_BYTES - sz + pd
uc.mem_write(src_addr, stream)
uc.reg_write(UC_ARM_REG_R0, src_addr)
uc.reg_write(UC_ARM_REG_R1, len(stream) // 4)
uc.reg_write(UC_ARM_REG_R2, POOL_BUF)
uc.reg_write(UC_ARM_REG_R3, blk_buf_addr + 1024)
uc.emu_start(fns['decode_batch'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 0, 'corrupt checksum must fail!'
print('  OK decode_batch() rejected corrupted plane checksum (rc=0)')

print('\n=== 4. Execute apply_nv16 & apply_nv12 in Unicorn (bit-exact vs Python) ===')
# Map full 64 MiB + 32 KiB Q16 table at POOL_FULL
POOL_FULL = 0x90000000
def make_uc_full():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(z50.base, resident.image)
    uc.mem_write(z50.base, bytes(mem.code))
    uc.mem_map(0xC1800000, 0x00200000)
    uc.mem_map(TAIL_BASE, (len(tail) + 0xFFFF) & ~0xFFFF)
    uc.mem_write(TAIL_BASE, tail)
    uc.mem_map(POOL_FULL, 0x04100000)
    uc.mem_write(POOL_FULL, expected_q16)
    uc.mem_map(STOP, 0x1000)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    uc.reg_write(UC_ARM_REG_LR, STOP | 1)
    return uc

def lut_px(y, cb, cr):
    w = np.frombuffer(raw_lut, '<u4', count=1, offset=((cr << 16) | (cb << 8) | y) * 4)[0]
    return int(w & 0xFF), int((w >> 8) & 0xFF), int((w >> 16) & 0xFF)

rng = np.random.default_rng(42)
W, H = 32, 16
y_in = rng.integers(0, 256, (H, W), dtype=np.uint8)
uv16_in = rng.integers(0, 256, (H, W), dtype=np.uint8)

# NV16
uc = make_uc_full()
y_addr, uv_addr, desc_addr = SCRATCH, SCRATCH + 0x1000, SCRATCH + 0x2000
uc.mem_write(y_addr, y_in.tobytes())
uc.mem_write(uv_addr, uv16_in.tobytes())
uc.mem_write(desc_addr, struct.pack('<BxxxHHxxHHxxxxxxII', 1, W, W, W, H, y_addr, uv_addr)[:0x1C])
# Pack exact offsets: +0 fmt, +2 ys, +4 cs, +10 w, +12 h, +20 y_ptr, +24 uv_ptr
desc = bytearray(32)
desc[0] = 1
struct.pack_into('<HH', desc, 2, W, W)
struct.pack_into('<HH', desc, 10, W, H)
struct.pack_into('<II', desc, 20, y_addr, uv_addr)
uc.mem_write(desc_addr, bytes(desc))
uc.reg_write(UC_ARM_REG_R0, desc_addr)
uc.reg_write(UC_ARM_REG_R1, POOL_FULL)
uc.emu_start(fns['apply_nv16'], STOP)
y_out = np.frombuffer(bytes(uc.mem_read(y_addr, H * W)), np.uint8).reshape(H, W)
uv_out = np.frombuffer(bytes(uc.mem_read(uv_addr, H * W)), np.uint8).reshape(H, W)
for r in range(H):
    for col in range(0, W, 2):
        cb, cr = int(uv16_in[r, col]), int(uv16_in[r, col + 1])
        y0, b0, r0 = lut_px(int(y_in[r, col]), cb, cr)
        y1, b1, r1 = lut_px(int(y_in[r, col + 1]), cb, cr)
        assert y_out[r, col] == y0 and y_out[r, col + 1] == y1
        assert uv_out[r, col] == ((b0 + b1 + 1) >> 1)
        assert uv_out[r, col + 1] == ((r0 + r1 + 1) >> 1)
print('  OK apply_nv16() 32×16: 100% BIT-EXACT (Y, Cb, Cr)')

# NV12
uv12_in = rng.integers(0, 256, (H // 2, W), dtype=np.uint8)
uc.mem_write(y_addr, y_in.tobytes())
uc.mem_write(uv_addr, uv12_in.tobytes())
desc[0] = 2
uc.mem_write(desc_addr, bytes(desc))
uc.reg_write(UC_ARM_REG_R0, desc_addr)
uc.reg_write(UC_ARM_REG_R1, POOL_FULL)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['apply_nv12'], STOP)
y_out12 = np.frombuffer(bytes(uc.mem_read(y_addr, H * W)), np.uint8).reshape(H, W)
uv_out12 = np.frombuffer(bytes(uc.mem_read(uv_addr, (H // 2) * W)), np.uint8).reshape(H // 2, W)
for r in range(0, H, 2):
    for col in range(0, W, 2):
        cb, cr = int(uv12_in[r // 2, col]), int(uv12_in[r // 2, col + 1])
        p00 = lut_px(int(y_in[r, col]), cb, cr)
        p01 = lut_px(int(y_in[r, col + 1]), cb, cr)
        p10 = lut_px(int(y_in[r + 1, col]), cb, cr)
        p11 = lut_px(int(y_in[r + 1, col + 1]), cb, cr)
        assert y_out12[r, col] == p00[0] and y_out12[r, col + 1] == p01[0]
        assert y_out12[r + 1, col] == p10[0] and y_out12[r + 1, col + 1] == p11[0]
        quad = (p00, p01, p10, p11)
        exp_cb, exp_cr = ((sum(px[i] for px in quad) + 2) // 4 for i in (1, 2))
        assert uv_out12[r // 2, col] == exp_cb
        assert uv_out12[r // 2, col + 1] == exp_cr
print('  OK apply_nv12() 32×16: 100% BIT-EXACT (Y, Cb, Cr)')

print('\n=== 5. Execute pool_empty_gate & pool_teardown_gate in Unicorn ===')
# Stub POOL_FREE (0x100E4E16) and POOL_INACTIVE (0x100E4DB2) to record calls
calls = []
def make_gate_uc():
    u = make_uc()
    def on_hook(uc, addr, size, _):
        if addr == z50_lut.POOL_FREE:
            calls.append(('free', uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            uc.reg_write(UC_ARM_REG_R0, 1)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == z50_lut.POOL_AVAIL:
            calls.append(('avail', uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            uc.reg_write(UC_ARM_REG_R0, 0x08000000)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == 0x100E4F08 or addr == 0x100E4F2A:
            calls.append(('resume', addr))
            uc.emu_stop()
    u.hook_add(UC_HOOK_CODE, on_hook, begin=0x100E4E16, end=0x100E4F30)
    return u

# Test teardown releases matching pool 0x10 and resumes 0x100E4F2A
calls.clear()
u = make_gate_uc()
u.mem_write(st_addr, struct.pack('<IIII', 1, 0x90000000, 0xDEADBEEF, 0x10))
u.reg_write(UC_ARM_REG_R0, 0x10)
u.emu_start(z50.anchor('pool_teardown').address | 1, STOP)
assert calls == [('free', 0xDEADBEEF, 0x10), ('resume', 0x100E4F2A)], calls
assert struct.unpack('<III', u.mem_read(st_addr, 12)) == (0, 0, 0)
print('  OK pool_teardown_gate released pool 0x10 & resumed 0x100E4F2A')

# Test call-free pool_is_empty hook (0x100E4F00) ignores unrelated pool 0x05 and preserves r0
calls.clear()
u = make_gate_uc()
u.reg_write(UC_ARM_REG_SP, STACK - 16)
u.mem_write(STACK - 16, struct.pack('<4I', 0, 0, 0, 0x101218CB))
u.mem_write(st_addr, struct.pack('<IIII', 1, 0x90000000, 0xDEADBEEF, 0x10))
u.reg_write(UC_ARM_REG_R0, 0x1234)
u.reg_write(UC_ARM_REG_R1, 0xC1F1DBE4)
u.reg_write(UC_ARM_REG_R2, 0x05 * 5)
u.reg_write(UC_ARM_REG_R5, 0x05)
u.emu_start(0x100E4F00 | 1, STOP)
assert calls == [('resume', 0x100E4F08)], calls
assert u.reg_read(UC_ARM_REG_R0) == 0x1234
assert struct.unpack('<I', u.mem_read(st_addr, 4))[0] == 1  # untouched!
print('  OK pool_empty_gate ignored unrelated pool 0x05, preserved r0 & resumed 0x100E4F08')

# Test call-free pool_is_empty hook (0x100E4F00) releases matching pool 0x10 from unlocked caller and refreshes r0
calls.clear()
u = make_gate_uc()
u.reg_write(UC_ARM_REG_SP, STACK - 16)
u.mem_write(STACK - 16, struct.pack('<4I', 0, 0, 0, 0x101218CB))
u.mem_write(st_addr, struct.pack('<IIII', 1, 0x90000000, 0xDEADBEEF, 0x10))
u.reg_write(UC_ARM_REG_R0, 0x1000)
u.reg_write(UC_ARM_REG_R1, 0xC1F1DBE4)
u.reg_write(UC_ARM_REG_R2, 0x10 * 5)
u.reg_write(UC_ARM_REG_R5, 0x10)
u.emu_start(0x100E4F00 | 1, STOP)
assert calls == [('free', 0xDEADBEEF, 0x10), ('avail', 0x10, 0), ('resume', 0x100E4F08)], calls
assert u.reg_read(UC_ARM_REG_R0) == 0x08000000
assert struct.unpack('<I', u.mem_read(st_addr, 4))[0] == 0
print('  OK pool_empty_gate released matching pool 0x10, refreshed r0 & resumed 0x100E4F08')

# Test pool_empty_gate called from pool_teardown (0x100E4F45, holding pool mutex 0x10172F44)
# MUST NOT call POOL_FREE even when ST_BUSY == 0 (prevents self-deadlock!).
calls.clear()
u = make_gate_uc()
u.reg_write(UC_ARM_REG_SP, STACK - 16)
u.mem_write(STACK - 16, struct.pack('<4I', 0, 0, 0, z50_lut.POOL_TEARDOWN_EMPTY_RET))
u.mem_write(st_addr, struct.pack('<IIII', 1, 0x90000000, 0xDEADBEEF, 0x10))
u.reg_write(UC_ARM_REG_R0, 0x1000)
u.reg_write(UC_ARM_REG_R1, 0xC1F1DBE4)
u.reg_write(UC_ARM_REG_R2, 0x10 * 5)
u.reg_write(UC_ARM_REG_R5, 0x10)
u.emu_start(0x100E4F00 | 1, STOP)
assert calls == [('resume', 0x100E4F08)], calls
assert u.reg_read(UC_ARM_REG_R0) == 0x1000
assert struct.unpack('<I', u.mem_read(st_addr, 4))[0] == 1  # untouched!
print('  OK pool_empty_gate skipped POOL_FREE when called from pool_teardown (0x100E4F45)')



# Independent counterexample to chained half-add rounding, plus carry extremes.
for chroma in [(0, 0, 0, 1), (255, 255, 255, 255), (0, 1, 1, 0), (255, 254, 255, 253)]:
    u = make_uc()
    u.mem_write(SCRATCH, struct.pack('<B x HH 4x HH 6x II', 2, 2, 2, 2, 2, SCRATCH+64, SCRATCH+80))
    u.mem_write(SCRATCH+64, bytes(range(4)))
    u.mem_write(SCRATCH+80, bytes([0, 128]))
    u.mem_write(POOL_BUF, b''.join(bytes([0, 0, 255-c, c]) for c in chroma))
    u.reg_write(UC_ARM_REG_R0, SCRATCH)
    u.reg_write(UC_ARM_REG_R1, POOL_BUF)
    u.emu_start(fns['apply_nv12'], STOP)
    assert list(u.mem_read(SCRATCH+80, 2)) == [(sum(chroma)+2)//4, (1022-sum(chroma))//4]

# Busy pool_teardown_gate on leased pool sets ST_BUSY=2 (deferred release),
# whereas busy pool_empty_gate leaves ST_BUSY=1 untouched (never revokes mid-shot lease!).
for gate, expected_busy, expected_resume in (
    ('pool_teardown_gate', 2, 0x100E4F2A),
    ('pool_empty_gate', 1, 0x100E4F08),
):
    calls.clear()
    u = make_gate_uc()
    if gate == 'pool_empty_gate':
        u.reg_write(UC_ARM_REG_SP, STACK - 16)
        u.mem_write(STACK - 16, struct.pack('<4I', 0, 0, 0, 0x101218CB))
    u.mem_write(st_addr, struct.pack('<7I', 1, POOL_BUF, 0xdeadbeef, 16, 0, 0, 1))
    u.reg_write(UC_ARM_REG_R0, 16)
    u.reg_write(UC_ARM_REG_R5, 16)
    u.emu_start(fns[gate], STOP)
    assert struct.unpack('<7I', u.mem_read(st_addr, 28)) == (1, POOL_BUF, 0xdeadbeef, 16, 0, 0, expected_busy)
    assert not any(c[0] == 'free' for c in calls)
    assert calls == [('resume', expected_resume)], calls
print('  OK busy pool_empty_gate preserved ST_BUSY=1; busy pool_teardown_gate set ST_BUSY=2')

# Verify apply_nv16 never calls RTOS_SLEEP inside pixel loop (matches Z30)
sleep_calls = []
u = make_uc_full()
W_Y, H_Y = 16, 512
y_big = SCRATCH
uv_big = SCRATCH + 0x10000
desc_big = SCRATCH + 0x20000
u.mem_write(y_big, bytes(W_Y * H_Y))
u.mem_write(uv_big, bytes(W_Y * H_Y))
desc_b = bytearray(32)
desc_b[0] = 1
struct.pack_into('<HH', desc_b, 2, W_Y, W_Y)
struct.pack_into('<HH', desc_b, 10, W_Y, H_Y)
struct.pack_into('<II', desc_b, 20, y_big, uv_big)
u.mem_write(desc_big, bytes(desc_b))
def on_sleep(uc, addr, size, _):
    if addr == z50_lut.RTOS_SLEEP:
        sleep_calls.append(uc.reg_read(UC_ARM_REG_R0))
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
u.hook_add(UC_HOOK_CODE, on_sleep, begin=z50_lut.RTOS_SLEEP, end=z50_lut.RTOS_SLEEP + 2)
u.reg_write(UC_ARM_REG_R0, desc_big)
u.reg_write(UC_ARM_REG_R1, POOL_FULL)
u.emu_start(fns['apply_nv16'], STOP)
assert sleep_calls == [], f'apply_nv16 must not call RTOS_SLEEP inside pixel loop, got {sleep_calls}'
assert u.reg_read(UC_ARM_REG_SP) == STACK
print('  OK apply_nv16(16x512) ran without RTOS_SLEEP inside pixel loop, exact SP preserved')

# Run the stock teardown body, including its nested pool_is_empty. Only native
# mutex, allocator and destroy operations are simulated here.
u = make_uc()
u.mem_map(0xC1F00000, 0x40000)
pool = 16
pool_record = 0xC1F1DBE4 + 104 * pool
u.mem_write(pool_record + 0x14, struct.pack('<I', 4096))
u.mem_write(st_addr, struct.pack('<IIII', 1, POOL_BUF, 0xdeadbeef, pool))
events = []
native = {
    z50_lut.POOL_FREE: ('free', 1),
    0x10172F44: ('lock', 1),
    z50_lut.POOL_INACTIVE: ('inactive', 0),
    z50_lut.POOL_AVAIL: ('available', 4096),
    0x10190800: ('destroy', 1),
    0x10172F3E: ('unlock', 1),
}


def stock_call(u, addr, size, _):
    if addr in native:
        name, result = native[addr]
        assert struct.unpack('<I', u.mem_read(st_addr + 24, 4))[0] == 3
        events.append(name)
        u.reg_write(UC_ARM_REG_R0, result)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))


u.hook_add(UC_HOOK_CODE, stock_call)
u.reg_write(UC_ARM_REG_R0, pool)
u.emu_start(fns['pool_teardown_gate'], STOP, count=1000)
assert events == ['free', 'lock', 'inactive', 'inactive', 'available', 'destroy', 'unlock'], events
assert u.reg_read(UC_ARM_REG_R0) == 1 and u.reg_read(UC_ARM_REG_SP) == STACK
assert u.mem_read(st_addr + 24, 4) == bytes(4)

# Busy unrelated teardown must fast-path directly to stock teardown (0x100E4F2A)
# without touching ST_BUSY or revoking the current lease (prevents burst freeze!).
calls.clear()
u = make_gate_uc()
before = struct.pack('<7I', 1, POOL_BUF, 0xdeadbeef, 16, 0, 0, 1)
u.mem_write(st_addr, before)
u.reg_write(UC_ARM_REG_R0, 5)
u.emu_start(fns['pool_teardown_gate'], STOP)
assert calls == [('resume', 0x100E4F2A)], calls
assert u.reg_read(UC_ARM_REG_R0) == 5
assert u.mem_read(st_addr, len(before)) == before
print('  OK busy unrelated pool_teardown_gate resumed stock 0x100E4F2A untouched')
