"""End-to-end Unicorn verification of Z50 photo-lut load_lut() and jpeg_gate()."""
import io
import struct
import sys
import numpy as np
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import card, container, restore_check
from z30_extensions.features import z50 as z50_features
from z30_extensions.features.z50 import photo_lut as z50_lut
from z30_extensions.host import photo_lut as host_lut
from z30_extensions.platform import profile as camera_profile

_, stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())
z50 = camera_profile.get('z50-c2.60')
resident = card.build_resident(stock, profile=z50)

patch, info = z50_features.build_patch(stock, resident, ['photo-lut'])
blob = card.pack(patch)
TAIL_BASE = 0xC4000000
mem = restore_check.apply_card(resident.image, [('WL.PATCH', card.parse(blob))],
                               resident.identity, bases=[TAIL_BASE], profile=z50)
tail = bytes(mem.tails[TAIL_BASE])
delta = TAIL_BASE - card.LINK_BASE
meta = info['features']['photo_lut']
fns = {k: (int(v, 16) + delta) for k, v in meta['functions'].items()}
st_addr = int(meta['state'], 16) + delta

# Synthesize valid DLTP v5 .YF4 files (both 512 B and 1024 B headers)
Y = np.arange(256, dtype=np.int32)[None, None, :]
Cb = np.arange(256, dtype=np.int32)[None, :, None]
Cr = np.arange(256, dtype=np.int32)[:, None, None]
Cb_q = (Cb // 2) * 2
outY = np.clip((Y * 9) // 10 + 12, 0, 255).astype(np.uint32)
outCb = np.clip(Cb_q + (Cr - 128) // 4 - 8, 0, 255).astype(np.uint32)
outCr = np.clip(Cr + (128 - Cb_q) // 4 + 10, 0, 255).astype(np.uint32)
raw_lut = (outY | (outCb << 8) | (outCr << 16)).astype('<u4').tobytes()

payload, stats = host_lut.compress_yf4_payload_to_dltp(raw_lut, with_stats=True, z50=True)
expected_q16 = host_lut.q16_layout(host_lut.dltp_permute(raw_lut))
print(f'Synthesized DLTP v5 payload: {len(payload):,} B (stats={stats})')

hdr512 = bytearray(512)
struct.pack_into('<IIII', hdr512, 0, host_lut.YF4_MAGIC, host_lut.DLTP_VERSION, 512, host_lut.DLTP_PAYLOAD_BYTES)
yf4_512 = bytes(hdr512) + payload

hdr1024 = bytearray(1024)
struct.pack_into('<IIII', hdr1024, 0, host_lut.YF4_MAGIC, host_lut.DLTP_VERSION, 1024, host_lut.DLTP_PAYLOAD_BYTES)
yf4_1024 = bytes(hdr1024) + payload

STACK_TOP = 0xC5000000
STOP = 0x00F00000
POOL_BUF = 0x90000000          # 64-byte aligned, inside [0x8AF00000, 0xBF300000]
POOL_META = 0xC4100000         # wrapper at +0, block_desc {base, bytes} at +16
IMG_BASE = 0xC4200000          # desc**, desc*, Y, UV buffers


def make_e2e_uc(vfs_files, pool_base=POOL_BUF, pool_bytes=z50_lut.D2_PAYLOAD_BYTES,
                pool_avail_idx=0x00, wrapper_null_desc=False, open_leaves_fd=False):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(0x10020000, bytes(mem.code))
    uc.mem_map(TAIL_BASE, (len(tail) + 0xFFFF) & ~0xFFFF)
    uc.mem_write(TAIL_BASE, tail)
    uc.mem_map(STACK_TOP - 0x10000, 0x10000)
    uc.mem_map(STOP, 0x1000)
    uc.mem_map(POOL_META, 0x1000)
    uc.mem_map(IMG_BASE, 0x10000)
    uc.mem_map(POOL_BUF, 0x04010000)
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)

    log = dict(opened=0, closed=0, sleeps=0, allocs=0, frees=0,
               cache_clean=[], cache_ci=[], checked_pages=[], page_type=2,
               path=None, pool_idx=None)
    fds = {}

    def ret(u, r0=None):
        if r0 is not None:
            u.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    stubs = {}
    def stub(addr, fn):
        stubs[addr] = fn

    def do_open(u):
        p_ptr = u.reg_read(UC_ARM_REG_R0)
        assert u.reg_read(UC_ARM_REG_R1) == 0, f'FS_OPEN r1={u.reg_read(UC_ARM_REG_R1):#x}'
        assert u.reg_read(UC_ARM_REG_R2) == z50_lut.FS_OPEN_FLAGS, f'FS_OPEN r2={u.reg_read(UC_ARM_REG_R2):#x}'
        raw_p = bytes(u.mem_read(p_ptr, 64)).split(b'\0', 1)[0]
        log['path'] = raw_p.decode('ascii')
        if raw_p in vfs_files:
            log['opened'] += 1
            fd = 7
            fds[fd] = io.BytesIO(vfs_files[raw_p])
            ret(u, fd)
        else:
            ret(u, -1)

    def do_read(u):
        fd = u.reg_read(UC_ARM_REG_R0)
        buf = u.reg_read(UC_ARM_REG_R1)
        req = u.reg_read(UC_ARM_REG_R2)
        cnt_ptr = u.reg_read(UC_ARM_REG_R3)
        data = fds[fd].read(req)
        u.mem_write(buf, data)
        u.mem_write(cnt_ptr, struct.pack('<I', len(data)))
        ret(u, 0)

    def do_close(u):
        log['closed'] += 1
        ret(u, 0)

    def do_sleep(u):
        assert u.reg_read(UC_ARM_REG_R0) == 1
        log['sleeps'] += 1
        ret(u, 0)

    def do_pool_inactive(u):
        idx = u.reg_read(UC_ARM_REG_R0)
        ret(u, 0 if idx == pool_avail_idx else 1)

    def do_pool_avail(u):
        idx = u.reg_read(UC_ARM_REG_R0)
        req = u.reg_read(UC_ARM_REG_R1)
        assert req == z50_lut.D2_PAYLOAD_BYTES, hex(req)
        ret(u, 1 if idx == pool_avail_idx else 0)

    def do_pool_alloc(u):
        owner = u.reg_read(UC_ARM_REG_R0)
        idx = u.reg_read(UC_ARM_REG_R1)
        size = u.reg_read(UC_ARM_REG_R2)
        assert owner == 0 and size == z50_lut.D2_PAYLOAD_BYTES
        log['allocs'] += 1
        log['pool_idx'] = idx
        desc_ptr = 0 if wrapper_null_desc else (POOL_META + 16)
        u.mem_write(POOL_META, struct.pack('<II', owner, desc_ptr))
        if not wrapper_null_desc:
            u.mem_write(POOL_META + 16, struct.pack('<II', pool_base, pool_bytes))
        ret(u, POOL_META)

    def do_pool_free(u):
        w = u.reg_read(UC_ARM_REG_R0)
        idx = u.reg_read(UC_ARM_REG_R1)
        assert w == POOL_META and idx == pool_avail_idx
        log['frees'] += 1
        ret(u, 1)

    def do_cache_clean(u):
        if log.get('request_release') == u.reg_read(UC_ARM_REG_R0):
            assert struct.unpack('<I', u.mem_read(st_addr + 24, 4))[0] == 1
            u.mem_write(st_addr + 24, struct.pack('<I', 2))
        log['cache_clean'].append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        ret(u, 0)

    def do_cache_ci(u):
        log['cache_ci'].append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        ret(u, 0)

    stub(z50_lut.FS_OPEN, do_open)
    stub(z50_lut.FS_READ, do_read)
    stub(z50_lut.FS_CLOSE, do_close)
    stub(z50_lut.RTOS_SLEEP, do_sleep)
    stub(z50_lut.POOL_INACTIVE, do_pool_inactive)
    stub(z50_lut.POOL_AVAIL, do_pool_avail)
    stub(z50_lut.POOL_ALLOC, do_pool_alloc)
    stub(z50_lut.POOL_FREE, do_pool_free)
    stub(z50.natives['cache_clean'], do_cache_clean)
    stub(z50.natives['cache_clean_invalidate'], do_cache_ci)

    def on_code(u, addr, size, _):
        fn = stubs.get(addr)
        if fn is not None:
            fn(u)
        elif addr == 0x100A9EC4:
            u.emu_stop()

    # Unicorn does not emulate ARM CP15 ATS1CPW; stub check_pages like Z30 tests.
    cp_addr = fns['check_pages'] & ~1
    def on_check_pages(u, addr, size, _):
        if addr == cp_addr:
            log['checked_pages'].append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
            ret(u, log.get('page_type', 2))

    uc.hook_add(UC_HOOK_CODE, on_code, begin=0x10020000, end=0x10700000)
    uc.hook_add(UC_HOOK_CODE, on_check_pages, begin=cp_addr, end=cp_addr + 2)
    return uc, log


print('\n=== 1. load_lut() with valid 512 B header .YF4 (all 64 batches!) ===')
uc, log = make_e2e_uc({b'A:\\Z50\\LUT\\LUT01.YF4': yf4_512})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['load_lut'], STOP)
rc = uc.reg_read(UC_ARM_REG_R0)
assert rc == 1, (rc, struct.unpack('<10I', uc.mem_read(st_addr, 40)))
st = struct.unpack('<10I', uc.mem_read(st_addr, 40))
assert st[0] == 1 and st[1] == POOL_BUF and st[2] == POOL_META and st[3] == 0x00 and st[4] == z50_lut.R_OK
assert log['path'] == 'A:\\Z50\\LUT\\LUT01.YF4' and log['opened'] == 1 and log['closed'] == 1 and log['frees'] == 0 and log['sleeps'] == 16
assert not log['cache_clean'], f"load_lut should not clean 64 MiB CPU-only LUT: {log['cache_clean']}"
assert all(sz <= z50_lut.READ_CHUNK for _, sz in log['cache_ci']), 'Unchunked cache_ci > READ_CHUNK!'
# Compare entire 64 MiB + 32 KiB pool RAM BIT-EXACT against host_lut.q16_layout!
got_pool = bytes(uc.mem_read(POOL_BUF, z50_lut.D2_PAYLOAD_BYTES))
# Compare ALL 16,777,216 LUT entries (every non-gap byte in 64 MiB + 32 KiB) BIT-EXACT!
got_arr = np.frombuffer(got_pool, np.uint8).reshape(256, host_lut.DLTC_PLANE_STRIDE)
exp_arr = np.frombuffer(expected_q16, np.uint8).reshape(256, host_lut.DLTC_PLANE_STRIDE)
gap_mask = np.ones(host_lut.DLTC_PLANE_STRIDE, dtype=bool)
for grp in range(32):
    gap_mask[grp * 8196 + 8192:grp * 8196 + 8196] = False
assert np.array_equal(got_arr[:, gap_mask], exp_arr[:, gap_mask]), 'LUT entry mismatch!'
print('  OK 512 B header, ALL 64 BATCHES (16,777,216 entries, 64 MiB) 100% BIT-EXACT vs Python!')

print('\n=== 2. load_lut() with valid 1024 B header .YF4 (RGB65 dual-block) ===')
uc, log = make_e2e_uc({b'A:\\Z50\\LUT\\LUT01.YF4': yf4_1024})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['load_lut'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 1
assert log['opened'] == 1 and log['closed'] == 1 and log['frees'] == 0
print('  OK 1024 B header loaded sequentially without FS_SEEK!')

print('\n=== 3. load_lut() error handling ===')
uc, log = make_e2e_uc({})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['load_lut'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 0
assert struct.unpack('<I', uc.mem_read(st_addr + 16, 4))[0] == z50_lut.R_FS_OPEN
assert log['closed'] == 0 and log['allocs'] == 0
print('  OK missing file -> R_FS_OPEN, no pool alloc')

bad = bytearray(yf4_512); bad[0] ^= 0xFF
uc, log = make_e2e_uc({b'A:\\Z50\\LUT\\LUT01.YF4': bytes(bad)})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['load_lut'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 0
assert struct.unpack('<I', uc.mem_read(st_addr + 16, 4))[0] == z50_lut.R_BAD_FILE
assert log['closed'] == 1 and log['allocs'] == 0
print('  OK bad magic -> R_BAD_FILE, file closed')

uc, log = make_e2e_uc({b'A:\\Z50\\LUT\\LUT01.YF4': yf4_512}, wrapper_null_desc=True)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['load_lut'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 0
assert struct.unpack('<I', uc.mem_read(st_addr + 16, 4))[0] == z50_lut.R_POOL_RANGE
assert log['frees'] == 1 and log['closed'] == 1
print('  OK wrapper[1]==NULL -> R_POOL_RANGE, pool freed & file closed')

uc, log = make_e2e_uc({b'A:\\Z50\\LUT\\LUT01.YF4': yf4_512}, pool_base=POOL_BUF + 16)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['load_lut'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 0
assert struct.unpack('<I', uc.mem_read(st_addr + 16, 4))[0] == z50_lut.R_POOL_RANGE
assert log['frees'] == 1 and log['closed'] == 1
print('  OK non-64B-aligned pool base -> R_POOL_RANGE, pool freed & file closed')

print('\n=== 4. jpeg_gate() full hook dispatch (ignored caller + matching NV16 & NV12) ===')
uc, log = make_e2e_uc({b'A:\\Z50\\LUT\\LUT01.YF4': yf4_512})
W, H = 32, 16
desc_ptr_ptr = IMG_BASE
desc_addr = IMG_BASE + 0x100
y_addr = IMG_BASE + 0x200
uv_addr = IMG_BASE + 0x1000
rng = np.random.default_rng(7)
y_in = rng.integers(0, 256, (H, W), dtype=np.uint8)
uv_in = rng.integers(0, 256, (H, W), dtype=np.uint8)
uc.mem_write(desc_ptr_ptr, struct.pack('<I', desc_addr))
d = bytearray(32)
d[0] = 1
struct.pack_into('<HH', d, 2, W, W)
struct.pack_into('<HH', d, 10, W, H)
struct.pack_into('<II', d, 20, y_addr, uv_addr)
uc.mem_write(desc_addr, bytes(d))
uc.mem_write(y_addr, y_in.tobytes())
uc.mem_write(uv_addr, uv_in.tobytes())

# 4a. Unrecognized caller -> bypasses LUT completely, preserves r0..r7, r12, lr
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R12, 0xCAFEBABE)
uc.reg_write(UC_ARM_REG_LR, 0x10300001)
uc.emu_start(0x100A9EBA | 1, STOP)
assert log['opened'] == 0
assert uc.reg_read(UC_ARM_REG_R5) == desc_ptr_ptr
assert uc.reg_read(UC_ARM_REG_R6) == 1
assert uc.reg_read(UC_ARM_REG_R1) == 0
assert uc.reg_read(UC_ARM_REG_R12) == 0xCAFEBABE
print('  OK unrecognized caller bypassed LUT & preserved registers')

# 4b. Matching caller (0x100B95C8 + 5) -> lazy-loads LUT01.YF4 & transforms NV16 in place!
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R12, 0x13572468)
uc.reg_write(UC_ARM_REG_LR, 0x100B95C8 + 5)
uc.emu_start(0x100A9EBA | 1, STOP)
assert log['opened'] == 1
assert uc.reg_read(UC_ARM_REG_R5) == desc_ptr_ptr
assert uc.reg_read(UC_ARM_REG_R12) == 0x13572468
st = struct.unpack('<10I', uc.mem_read(st_addr, 40))
assert st[0] == 1 and st[4] == z50_lut.R_OK and st[5] == 1 and st[6] == 0
assert st[7] == (W | (H << 16)) and st[8] == (0x100B95C8 + 5) and st[9] == 1
y_out = np.frombuffer(bytes(uc.mem_read(y_addr, H * W)), np.uint8).reshape(H, W)
exp_y = np.clip((y_in.astype(np.int32) * 9) // 10 + 12, 0, 255).astype(np.uint8)
assert np.array_equal(y_out, exp_y)
assert (y_addr, H * W) in log['cache_ci'] and (y_addr, H * W) in log['cache_clean']
assert (uv_addr, H * W) in log['cache_ci'] and (uv_addr, H * W) in log['cache_clean']
print('  OK matching caller (0x100B95C8) lazy-loaded LUT, transformed NV16, cleaned cache, ST_COUNT=1!')

# 4c. Second call (NV12) reuses loaded LUT without re-opening file!
d[0] = 2
uc.mem_write(desc_addr, bytes(d))
uc.mem_write(y_addr, y_in.tobytes())
uc.mem_write(uv_addr, uv_in[:H // 2].tobytes())
log['cache_ci'].clear(); log['cache_clean'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_LR, 0x100B9C66 + 5)
uc.emu_start(0x100A9EBA | 1, STOP)
assert log['opened'] == 1
st = struct.unpack('<10I', uc.mem_read(st_addr, 40))
assert st[5] == 2 and st[8] == (0x100B9C66 + 5) and st[9] == 2
assert (uv_addr, (H // 2) * W) in log['cache_ci'] and (uv_addr, (H // 2) * W) in log['cache_clean']
y_out12 = np.frombuffer(bytes(uc.mem_read(y_addr, H * W)), np.uint8).reshape(H, W)
assert np.array_equal(y_out12, exp_y)
print('  OK second matching caller (0x100B9C66) reused LUT for NV12, ST_COUNT=2, UV half-height cache OK!')

# 4d. Non-cacheable plane (page_type=1) skips cache_ci/cache_clean while still transforming pixels
uc.mem_write(y_addr, y_in.tobytes())
uc.mem_write(uv_addr, uv_in[:H // 2].tobytes())
log['cache_ci'].clear(); log['cache_clean'].clear()
log['page_type'] = 1
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R4, 0)
uc.reg_write(UC_ARM_REG_LR, 0x100B9C66 + 5)
uc.emu_start(0x100A9EBA | 1, STOP)
assert not log['cache_ci'] and not log['cache_clean'], 'non-cacheable plane should skip cache ops'
assert np.array_equal(np.frombuffer(bytes(uc.mem_read(y_addr, H * W)), np.uint8).reshape(H, W), exp_y)
log['page_type'] = 2
print('  OK non-cacheable plane (page_type=1) skipped cache ops and transformed pixels')

# 4e. Exact plane span (h-1)*stride + w with stride > w, plus Y/UV overlap rejection
Ys_pad = W + 16
d_pad = bytearray(32)
d_pad[0] = 1
struct.pack_into('<HH', d_pad, 2, Ys_pad, Ys_pad)
struct.pack_into('<HH', d_pad, 10, W, H)
struct.pack_into('<II', d_pad, 20, y_addr, uv_addr)
uc.mem_write(desc_addr, bytes(d_pad))
log['cache_ci'].clear(); log['cache_clean'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R4, 0)
uc.reg_write(UC_ARM_REG_LR, z50_lut.SITE_MAIN)
uc.emu_start(0x100A9EBA | 1, STOP)
exp_span = (H - 1) * Ys_pad + W
assert (y_addr, exp_span) in log['cache_ci'] and (y_addr, exp_span) in log['cache_clean'], log['cache_ci']
# Overlapping Y/UV must fail with R_DESCRIPTOR without touching cache
struct.pack_into('<II', d_pad, 20, y_addr, y_addr + 64)
uc.mem_write(desc_addr, bytes(d_pad))
log['cache_ci'].clear(); log['cache_clean'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R4, 0)
uc.reg_write(UC_ARM_REG_LR, z50_lut.SITE_MAIN)
uc.emu_start(0x100A9EBA | 1, STOP)
assert struct.unpack('<I', uc.mem_read(st_addr + 16, 4))[0] == z50_lut.R_DESCRIPTOR
assert not log['cache_ci'] and not log['cache_clean']
print('  OK exact plane span (h-1)*stride+w and Y/UV overlap rejection verified')

# 4f. RAW+JPEG duplicate-encode guards (SITE_SECOND / SITE_PREV_B / SITE_PREV_C)
uc.mem_write(desc_addr, bytes(d))
ctx_addr = IMG_BASE + 0x8000
out_addr = IMG_BASE + 0x9000
uc.mem_write(ctx_addr + z50_lut.MAIN_PLANE_FIELD, struct.pack('<I', 0x91000000))
uc.mem_write(ctx_addr + z50_lut.SECOND_PLANE_FIELD, struct.pack('<I', 0x91000000))
uc.mem_write(ctx_addr + z50_lut.OUT_BLOCK_FIELD, struct.pack('<I', out_addr))
uc.mem_write(out_addr + z50_lut.PREV_B_DONE_OFFSET, struct.pack('<II', 1, 1))
cnt_before = struct.unpack('<I', uc.mem_read(st_addr + 20, 4))[0]
for dup_site in (z50_lut.SITE_SECOND, z50_lut.SITE_PREV_B, z50_lut.SITE_PREV_C):
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
    uc.reg_write(UC_ARM_REG_R4, ctx_addr)
    uc.reg_write(UC_ARM_REG_LR, dup_site)
    uc.emu_start(0x100A9EBA | 1, STOP)
assert struct.unpack('<I', uc.mem_read(st_addr + 20, 4))[0] == cnt_before
print('  OK RAW+JPEG duplicate-encode guards skipped SITE_SECOND / PREV_B / PREV_C')

# Trigger contention in the existing cache stub before it returns to the caller.
log['request_release'] = y_addr
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R4, 0)
uc.reg_write(UC_ARM_REG_LR, 0x100B9C66 + 5)
uc.emu_start(0x100A9EBA | 1, STOP)
assert log['frees'] == 1
assert uc.mem_read(st_addr, 12) == bytes(12) and uc.mem_read(st_addr + 24, 4) == bytes(4)

for offset, reason in [(0, z50_lut.R_CHECKSUM), (2048, z50_lut.R_CHECKSUM),
                       (host_lut.Z50_CHECK_OFFSET, z50_lut.R_BAD_FILE)]:
    damaged = bytearray(yf4_512)
    damaged[512 + offset] ^= 1
    uc, log = make_e2e_uc({z50_lut.LUT_PATH[:-1]: bytes(damaged)})
    uc.reg_write(UC_ARM_REG_LR, STOP | 1)
    uc.emu_start(fns['load_lut'], STOP)
    assert uc.reg_read(UC_ARM_REG_R0) == 0
    assert struct.unpack('<I', uc.mem_read(st_addr + 16, 4))[0] == reason
    assert log['allocs'] == 0 and log['closed'] == 1
