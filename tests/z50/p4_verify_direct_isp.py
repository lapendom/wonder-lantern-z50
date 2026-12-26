"""Unicorn verification of Z50 Stage 3 Direct-ISP (boot_load_mipu, mipu_gate, mipu_overlay, jpeg_gate bypass)."""
import io
import struct
import sys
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
mipu_buf_addr = int(meta['mipu_buf'], 16) + delta

STACK_TOP = 0xC5000000
STOP = 0x00F00000
DATA_BASE = 0xC4200000


def ssat(val, bits):
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    return max(lo, min(hi, val))


def build_yf4_file(*, ver=1, plen=0, mp_flags=None, with_rg65=True, with_hsl=True, bw=False):
    if mp_flags is None:
        mp_flags = host_lut.MIPU_FLAG_VALID
        if ver == 1:
            mp_flags |= host_lut.MIPU_FLAG_DIRECT_ISP
        if with_rg65:
            mp_flags |= host_lut.MIPU_FLAG_RGB65
        if bw:
            mp_flags |= host_lut.MIPU_FLAG_BW

    hlen = 1024 if with_rg65 else 512
    buf = bytearray(hlen)
    struct.pack_into('<IIII', buf, 0, host_lut.YF4_MAGIC, ver, hlen, plen)

    # MP01 block at +0x60 (144 B)
    mp_off = host_lut.MIPU_BLOCK_OFFSET
    struct.pack_into('<II', buf, mp_off, host_lut.MIPU_MAGIC, mp_flags)
    our_cmat = [1100, -50, 20, -30, 1060, -10, 15, -40, 1080]
    for i, v in enumerate(our_cmat):
        struct.pack_into('<h', buf, mp_off + 8 + i * 2, v)
    # 3 channels x 17-pt tone curves at +28 (0..4095)
    tone_curves = []
    for ch in range(3):
        curve = [min(4095, int(round((i / 16.0) ** (0.9 + 0.05 * ch) * 4095))) for i in range(17)]
        tone_curves.append(curve)
        for i, v in enumerate(curve):
            struct.pack_into('<H', buf, mp_off + 28 + ch * 34 + i * 2, v)
    # 5-anchor Y2C gains (Q10) at +0x82
    y2c_anchors = [920, 1000, 1120, 1040, 960]
    for i, v in enumerate(y2c_anchors):
        struct.pack_into('<H', buf, mp_off + 0x82 + i * 2, v)

    # HS01 block at +0x60 + 144 (264 B)
    hsl_off = mp_off + host_lut.MIPU_BLOCK_BYTES
    hsl_sectors = []
    if with_hsl:
        struct.pack_into('<II', buf, hsl_off, host_lut.HSL_MAGIC, host_lut.HSL_FLAG_VALID)
        for k in range(32):
            c_cos = 256 + ((k % 5) - 2) * 8
            s_sin = ((k % 7) - 3) * 6
            l_cb = ((k % 3) - 1) * 4
            l_cr = (1 - (k % 3)) * 5
            hsl_sectors.append((c_cos, s_sin, l_cb, l_cr))
            struct.pack_into('<hhhh', buf, hsl_off + 8 + k * 8, c_cos, s_sin, l_cb, l_cr)

    # RG01 block at +512 (400 B) + YS01 (40 B)
    rgb65_curves = []
    if with_rg65:
        rg_off = 512
        struct.pack_into('<II', buf, rg_off, host_lut.RGB65_MAGIC, host_lut.RGB65_FLAG_VALID)
        for ch in range(3):
            curve = [min(4095, int(round((i / 64.0) ** (0.85 + 0.08 * ch) * 4095))) for i in range(65)]
            rgb65_curves.append(curve)
            for i, v in enumerate(curve):
                struct.pack_into('<H', buf, rg_off + 8 + ch * 130 + i * 2, v)

    return bytes(buf), dict(cmat=our_cmat, tone=tone_curves, y2c=y2c_anchors,
                            hsl=hsl_sectors, rgb65=rgb65_curves)


def make_uc(vfs_files):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(0x10020000, bytes(mem.code))
    uc.mem_map(TAIL_BASE, (len(tail) + 0xFFFF) & ~0xFFFF)
    uc.mem_write(TAIL_BASE, tail)
    uc.mem_map(STACK_TOP - 0x10000, 0x10000)
    uc.mem_map(STOP, 0x1000)
    uc.mem_map(DATA_BASE, 0x20000)
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)

    log = dict(
        opened=0, closed=0, allocs=0,
        stock_mipu_calls=[],
        cmat=[], tone=[], rgb65=[], hsl=[], y2c=[],
    )
    fds = {}

    def ret(u, r0=None):
        if r0 is not None:
            u.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    stubs = {}

    def do_open(u):
        p_ptr = u.reg_read(UC_ARM_REG_R0)
        raw_p = bytes(u.mem_read(p_ptr, 64)).split(b'\0', 1)[0]
        if raw_p in vfs_files:
            log['opened'] += 1
            fd = 9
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

    def do_pool_alloc(u):
        log['allocs'] += 1
        ret(u, 0)

    def do_cache_ci(u):
        ret(u, 0)

    # Stock MIPU_APPLY resume stub: emulates stock MIPU_APPLY body returning 0
    # After mg_stock executes `push.w {r4-r8,lr}; mov r5,r1; mov r4,r0; mov.w r7,#0`,
    # it jumps to MIPU_APPLY_RESUME (0x100E19FE). We pop {r4-r8,pc} with r0=0!
    def do_mipu_apply_resume(u):
        log['stock_mipu_calls'].append((u.reg_read(UC_ARM_REG_R4), u.reg_read(UC_ARM_REG_R5)))
        sp = u.reg_read(UC_ARM_REG_SP)
        saved = struct.unpack('<6I', u.mem_read(sp, 24))
        u.reg_write(UC_ARM_REG_SP, sp + 24)
        u.reg_write(UC_ARM_REG_R4, saved[0])
        u.reg_write(UC_ARM_REG_R5, saved[1])
        u.reg_write(UC_ARM_REG_R6, saved[2])
        u.reg_write(UC_ARM_REG_R7, saved[3])
        # saved[4] is r8, saved[5] is lr
        u.reg_write(UC_ARM_REG_R0, 0)
        u.reg_write(UC_ARM_REG_PC, saved[5])

    def do_write_cmat(u):
        h = u.reg_read(UC_ARM_REG_R0)
        ptr = u.reg_read(UC_ARM_REG_R1)
        vals = list(struct.unpack('<9hH', u.mem_read(ptr, 20)))
        log['cmat'].append((h, vals))
        ret(u, 0)

    def do_write_tone(u):
        h = u.reg_read(UC_ARM_REG_R0)
        bank = u.reg_read(UC_ARM_REG_R1)
        ch = u.reg_read(UC_ARM_REG_R2)
        ptr = u.reg_read(UC_ARM_REG_R3)
        vals = list(struct.unpack('<206H', u.mem_read(ptr, 412)))
        log['tone'].append((h, bank, ch, vals))
        ret(u, 0)

    def do_write_rgb65(u):
        h = u.reg_read(UC_ARM_REG_R0)
        bank = u.reg_read(UC_ARM_REG_R1)
        ch = u.reg_read(UC_ARM_REG_R2)
        ptr = u.reg_read(UC_ARM_REG_R3)
        vals = list(struct.unpack('<66H', u.mem_read(ptr, 132)))
        log['rgb65'].append((h, bank, ch, vals))
        ret(u, 0)

    def do_write_hsl(u):
        h = u.reg_read(UC_ARM_REG_R0)
        slot = u.reg_read(UC_ARM_REG_R1)
        ptr = u.reg_read(UC_ARM_REG_R2)
        vals = list(struct.unpack('<32h', u.mem_read(ptr, 64)))
        log['hsl'].append((h, slot, vals))
        ret(u, 0)

    def do_write_y2c(u):
        h = u.reg_read(UC_ARM_REG_R0)
        bank = u.reg_read(UC_ARM_REG_R1)
        kind = u.reg_read(UC_ARM_REG_R2)
        ptr = u.reg_read(UC_ARM_REG_R3)
        vals = list(struct.unpack('<258H', u.mem_read(ptr, 516)))
        log['y2c'].append((h, bank, kind, vals))
        ret(u, 0)

    stubs[z50_lut.FS_OPEN] = do_open
    stubs[z50_lut.FS_READ] = do_read
    stubs[z50_lut.FS_CLOSE] = do_close
    stubs[z50_lut.POOL_ALLOC] = do_pool_alloc
    stubs[z50.natives['cache_clean_invalidate']] = do_cache_ci
    stubs[z50_lut.MIPU_APPLY_RESUME] = do_mipu_apply_resume
    stubs[z50_lut.MIPU_WRITE_CMAT] = do_write_cmat
    stubs[z50_lut.MIPU_WRITE_TONE] = do_write_tone
    stubs[z50_lut.MIPU_WRITE_RGB65] = do_write_rgb65
    stubs[z50_lut.MIPU_WRITE_HSL] = do_write_hsl
    stubs[z50_lut.MIPU_WRITE_Y2C] = do_write_y2c

    def on_code(u, addr, size, _):
        fn = stubs.get(addr)
        if fn is not None:
            fn(u)
        elif addr == 0x100A9EC4:
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, on_code, begin=0x10020000, end=0x10700000)
    return uc, log


def setup_mipu_params(uc, *, inst=0, dual_pipe=0, split_129=True):
    """Build realistic Z50 mipu_handle + param_struct in DATA_BASE."""
    handle = DATA_BASE
    param = DATA_BASE + 0x100
    cur = DATA_BASE + 0x400

    # mipu_handle: +4 = inst (0 or 1)
    uc.mem_write(handle, bytes(64))
    uc.mem_write(handle + 4, struct.pack('<B', inst))

    # param_struct
    uc.mem_write(param, bytes(0x100))
    uc.mem_write(param + 0xCC, struct.pack('<I', dual_pipe))

    # 1. CMAT (10 int16s: 3x3 + trailing u16)
    stock_cmat = [1024, 32, -16, -24, 1010, 12, 8, -20, 1030]
    cmat_tail = 0x1234
    cmat_ptr = cur; cur += 64
    uc.mem_write(cmat_ptr, struct.pack('<9hH', *stock_cmat, cmat_tail))
    uc.mem_write(param + 0x54, struct.pack('<I', cmat_ptr))

    # 2. TONE_LUT (u32[6] ptrs to u16[206], max at [204]=4095)
    tone_arr = cur; cur += 64
    stock_tones = []
    for s in range(6):
        tptr = cur; cur += 512
        tbl = [min(4095, (i * 4095) // 204) for i in range(205)] + [0]
        stock_tones.append(tbl)
        uc.mem_write(tptr, struct.pack('<206H', *tbl))
        uc.mem_write(tone_arr + s * 4, struct.pack('<I', tptr))
    uc.mem_write(param + 0x5C, struct.pack('<I', tone_arr))

    # 3. RGB65 (u32[6] ptrs to u16[66]; split_129: bank0 has 66 pts, bank1 has 63 pts + 3 zeros)
    rgb65_arr = cur; cur += 64
    stock_rgb65 = []
    for s in range(6):
        rptr = cur; cur += 256
        if split_129:
            if (s & 1) == 0:
                tbl = [min(4095, (i * 2048) // 65) for i in range(66)]
            else:
                tbl = [min(4095, 2048 + (i * 2047) // 62) for i in range(63)] + [0, 0, 0]
        else:
            tbl = [min(4095, (i * 4095) // 64) for i in range(65)] + [0]
        stock_rgb65.append(tbl)
        uc.mem_write(rptr, struct.pack('<66H', *tbl))
        uc.mem_write(rgb65_arr + s * 4, struct.pack('<I', rptr))
    uc.mem_write(param + 0x64, struct.pack('<I', rgb65_arr))

    # 4. Y2C_GAIN (u32[4], banks [2] and [3] -> u16[258])
    y2c_arr = cur; cur += 64
    stock_y2c = []
    for b in range(2):
        yptr = cur; cur += 576
        tbl = [1024 + (i % 64) * 4 for i in range(257)] + [0]
        stock_y2c.append(tbl)
        uc.mem_write(yptr, struct.pack('<258H', *tbl))
        uc.mem_write(y2c_arr + (b + 2) * 4, struct.pack('<I', yptr))
    uc.mem_write(param + 0x78, struct.pack('<I', y2c_arr))

    # 5. HSL (u32[22], slots 0..11 -> int16[32])
    hsl_arr = cur; cur += 128
    stock_hsl = {}
    for slot in range(12):
        hptr = cur; cur += 64
        row = [(slot * 17 + k * 13 - 200) for k in range(32)]
        stock_hsl[slot] = row
        uc.mem_write(hptr, struct.pack('<32h', *row))
        uc.mem_write(hsl_arr + slot * 4, struct.pack('<I', hptr))
    uc.mem_write(param + 0x68, struct.pack('<I', hsl_arr))

    return handle, param, dict(
        cmat=stock_cmat, cmat_tail=cmat_tail, tone=stock_tones,
        rgb65=stock_rgb65, y2c=stock_y2c, hsl=stock_hsl,
    )


def ref_cmat(our_cmat, stock_cmat, tail_u16):
    out = []
    for r in range(3):
        for c in range(3):
            acc = (our_cmat[r * 3 + 0] * stock_cmat[0 * 3 + c]
                   + our_cmat[r * 3 + 1] * stock_cmat[1 * 3 + c]
                   + our_cmat[r * 3 + 2] * stock_cmat[2 * 3 + c])
            out.append(ssat((acc + 512) >> 10, 13))
    out.append(tail_u16)
    return out


def ref_rgb65(curve65, stock_tbl, count):
    out = []
    prev = 0
    for i in range(count):
        x = stock_tbl[i]
        if x >= 4095:
            v = curve65[64]
        else:
            idx = x >> 6
            frac = x & 63
            a, b = curve65[idx], curve65[idx + 1]
            v = a + (((b - a) * frac + 32) >> 6)
        v = max(prev, min(4095, v))
        prev = v
        out.append(v)
    while len(out) < 66:
        out.append(0)
    return out


def ref_y2c(anchors, stock_tbl, *, trim=False, bw=False):
    if bw:
        return [0] * 258
    out = []
    for i in range(257):
        if i <= 32:
            g = anchors[0]
        elif i <= 64:
            g = anchors[0] + (((anchors[1] - anchors[0]) * (i - 32)) >> 5)
        elif i <= 128:
            g = anchors[1] + (((anchors[2] - anchors[1]) * (i - 64)) >> 6)
        elif i <= 192:
            g = anchors[2] + (((anchors[3] - anchors[2]) * (i - 128)) >> 6)
        elif i <= 224:
            g = anchors[3] + (((anchors[4] - anchors[3]) * (i - 192)) >> 5)
        else:
            g = anchors[4]
        if trim:
            g = (g * z50_lut.PREVIEW_CHROMA_TRIM_Q10 + 512) >> 10
        v = min(z50_lut.MIPU_Y2C_MAX, (g * stock_tbl[i] + 512) >> 10)
        out.append(v)
    out.append(0)
    return out


def ref_hsl(sectors, stock_hsl, bank):
    out = {}
    in_rows = [stock_hsl[bank + 2 * i] for i in range(6)]
    res = [[0] * 32 for _ in range(6)]
    for k in range(32):
        c_cos, s_sin, l_cb, l_cr = sectors[k]
        # Pair 0: rows 0, 2, 4
        cb0, cr0, l0 = in_rows[0][k], in_rows[2][k], in_rows[4][k]
        res[0][k] = ssat((c_cos * cb0 + s_sin * cr0 + 128) >> 8, 12)
        res[2][k] = ssat((c_cos * cr0 - s_sin * cb0 + 128) >> 8, 12)
        res[4][k] = ssat(((l_cb * cb0 + l_cr * cr0 + 128) >> 8) + l0, 12)
        # Pair 1: rows 1, 3, 5
        cb1, cr1, l1 = in_rows[1][k], in_rows[3][k], in_rows[5][k]
        res[1][k] = ssat((c_cos * cb1 + s_sin * cr1 + 128) >> 8, 12)
        res[3][k] = ssat((c_cos * cr1 - s_sin * cb1 + 128) >> 8, 12)
        res[5][k] = ssat(((l_cb * cb1 + l_cr * cr1 + 128) >> 8) + l1, 12)
    for i in range(6):
        out[bank + 2 * i] = res[i]
    return out


print('\n=== 1. boot_load_mipu() ===')
# 1a. 1 KiB Direct-ISP RGB65 file -> ST_MIPU_MODE=2, MIPU_FLAG_DIRECT_ISP set, RG01 loaded
yf4_disp, disp_data = build_yf4_file(ver=1, plen=0, with_rg65=True, with_hsl=True)
assert len(yf4_disp) == 1024
uc, log = make_uc({z50_lut.LUT_PATH[:-1]: yf4_disp})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 1
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 2
mp_magic, mp_flags = struct.unpack('<II', uc.mem_read(mipu_buf_addr, 8))
rg_magic, rg_flags = struct.unpack('<II', uc.mem_read(mipu_buf_addr + host_lut.MIPU_TOTAL_BYTES, 8))
assert mp_magic == host_lut.MIPU_MAGIC
assert (mp_flags & host_lut.MIPU_FLAG_DIRECT_ISP) != 0
assert rg_magic == host_lut.RGB65_MAGIC and (rg_flags & host_lut.RGB65_FLAG_VALID) != 0
assert log['opened'] == 2 and log['closed'] == 2
print('  OK 1 KiB Direct-ISP RGB65 -> ST_MIPU_MODE=2, MP01+HS01+RG01 loaded')

# 1b. DLTP v5 file with MP01+RG01 -> ST_MIPU_MODE=1, MIPU_FLAG_DIRECT_ISP cleared
yf4_v5, v5_data = build_yf4_file(
    ver=host_lut.DLTP_VERSION, plen=host_lut.DLTP_PAYLOAD_BYTES,
    mp_flags=host_lut.MIPU_FLAG_VALID | host_lut.MIPU_FLAG_DIRECT_ISP | host_lut.MIPU_FLAG_RGB65,
    with_rg65=True, with_hsl=True,
)
uc, log = make_uc({z50_lut.LUT_PATH[:-1]: yf4_v5})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 1
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 1
mp_magic, mp_flags = struct.unpack('<II', uc.mem_read(mipu_buf_addr, 8))
assert mp_magic == host_lut.MIPU_MAGIC
assert (mp_flags & host_lut.MIPU_FLAG_DIRECT_ISP) == 0, 'DLTP v5 must clear DIRECT_ISP!'
print('  OK DLTP v5 -> ST_MIPU_MODE=1, MIPU_FLAG_DIRECT_ISP cleared')

# 1c. Missing file -> returns 1, ST_MIPU_MODE=0, mipu_buf[0]=0
uc, log = make_uc({})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 1
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 0
assert struct.unpack('<I', uc.mem_read(mipu_buf_addr, 4))[0] == 0
print('  OK missing file -> safe fallback ST_MIPU_MODE=0')


print('\n=== 2. mipu_gate + mipu_overlay: All 4 Still Capture sites (Direct-ISP) ===')
uc, log = make_uc({z50_lut.LUT_PATH[:-1]: yf4_disp})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
handle, param, stock_tbls = setup_mipu_params(uc, inst=0, dual_pipe=0, split_129=True)

for idx, site in enumerate(z50_lut.MIPU_STILL_RETURN_SITES):
    log['cmat'].clear(); log['tone'].clear(); log['rgb65'].clear()
    log['hsl'].clear(); log['y2c'].clear(); log['stock_mipu_calls'].clear()
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.reg_write(UC_ARM_REG_R0, handle)
    uc.reg_write(UC_ARM_REG_R1, param)
    uc.reg_write(UC_ARM_REG_LR, site)
    uc.emu_start(z50_lut.MIPU_APPLY | 1, site & ~1)
    assert uc.reg_read(UC_ARM_REG_R0) == 0
    assert len(log['stock_mipu_calls']) == 1
    assert len(log['cmat']) == 1
    assert len(log['tone']) == 0, '17-pt TONE must be skipped when RGB65 is active'
    assert len(log['rgb65']) == 6
    assert len(log['y2c']) == 2
    assert len(log['hsl']) == 12
    assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_STILL_HITS, 4))[0] == idx + 1

    # Bit-exact verification against Python reference on site 0
    if idx == 0:
        assert log['cmat'][0][1] == ref_cmat(disp_data['cmat'], stock_tbls['cmat'], stock_tbls['cmat_tail'])
        for s_i, (h, bank, ch, vals) in enumerate(log['rgb65']):
            assert h == handle and bank == (s_i & 1) and ch == (s_i >> 1)
            cnt = 66 if bank == 0 else 63
            assert vals == ref_rgb65(disp_data['rgb65'][ch], stock_tbls['rgb65'][s_i], cnt)
        for b_i, (h, bank, kind, vals) in enumerate(log['y2c']):
            assert h == handle and bank == b_i and kind == 1
            assert vals == ref_y2c(disp_data['y2c'], stock_tbls['y2c'][b_i], trim=False)
        hsl_got = {slot: vals for _, slot, vals in log['hsl']}
        for b_i in (0, 1):
            exp_h = ref_hsl(disp_data['hsl'], stock_tbls['hsl'], b_i)
            for slot, exp_row in exp_h.items():
                assert hsl_got[slot] == exp_row, f'HSL mismatch slot {slot}'
print('  OK all 4 Still Capture sites bit-exact (CMAT, RGB65 66+63 split, Y2C 1.00x, 12x HSL, TONE skipped)')


print('\n=== 3. Dual-pipe MIPU1 skip & unrecognized caller pass-through ===')
# 3a. inst=1, dual_pipe=1 -> skipped on both Still and LV
h_dp, p_dp, _ = setup_mipu_params(uc, inst=1, dual_pipe=1)
hits_before = struct.unpack('<II', uc.mem_read(st_addr + z50_lut.ST_MIPU_STILL_HITS, 8))
for site in (z50_lut.MIPU_STILL_RETURN_SITES[0], z50_lut.MIPU_LV_RETURN_SITES[0]):
    log['cmat'].clear(); log['rgb65'].clear()
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.reg_write(UC_ARM_REG_R0, h_dp)
    uc.reg_write(UC_ARM_REG_R1, p_dp)
    uc.reg_write(UC_ARM_REG_LR, site)
    uc.emu_start(z50_lut.MIPU_APPLY | 1, site & ~1)
    assert len(log['cmat']) == 0 and len(log['rgb65']) == 0
assert struct.unpack('<II', uc.mem_read(st_addr + z50_lut.ST_MIPU_STILL_HITS, 8)) == hits_before
print('  OK dual-pipe MIPU1 (inst=1, param+0xcc=1) skipped on Still & LV')

# 3b. Unrecognized caller LR -> straight to stock
log['cmat'].clear(); log['stock_mipu_calls'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, handle)
uc.reg_write(UC_ARM_REG_R1, param)
uc.reg_write(UC_ARM_REG_LR, 0x10300001)
uc.emu_start(z50_lut.MIPU_APPLY | 1, 0x10300000)
assert len(log['stock_mipu_calls']) == 1 and len(log['cmat']) == 0
print('  OK unrecognized caller bypassed overlay')


print('\n=== 4. DLTP v5 Still Capture pass-through + All 5 Live View sites ===')
uc, log = make_uc({z50_lut.LUT_PATH[:-1]: yf4_v5})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
handle, param, stock_tbls = setup_mipu_params(uc, inst=0, dual_pipe=0, split_129=False)

# Still Capture must NOT apply MIPU overlay in DLTP v5 mode
for site in z50_lut.MIPU_STILL_RETURN_SITES:
    log['cmat'].clear(); log['rgb65'].clear()
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.reg_write(UC_ARM_REG_R0, handle)
    uc.reg_write(UC_ARM_REG_R1, param)
    uc.reg_write(UC_ARM_REG_LR, site)
    uc.emu_start(z50_lut.MIPU_APPLY | 1, site & ~1)
    assert len(log['cmat']) == 0 and len(log['rgb65']) == 0
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_STILL_HITS, 4))[0] == 0
print('  OK DLTP v5 Still Capture passed straight through (0 MIPU writes)')

# All 5 Live View sites apply CMAT + RGB65 (65-pt) + Y2C + HSL
for idx, site in enumerate(z50_lut.MIPU_LV_RETURN_SITES):
    log['cmat'].clear(); log['tone'].clear(); log['rgb65'].clear()
    log['hsl'].clear(); log['y2c'].clear()
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.reg_write(UC_ARM_REG_R0, handle)
    uc.reg_write(UC_ARM_REG_R1, param)
    uc.reg_write(UC_ARM_REG_LR, site)
    uc.emu_start(z50_lut.MIPU_APPLY | 1, site & ~1)
    assert len(log['cmat']) == 1 and len(log['tone']) == 0
    assert len(log['rgb65']) == 6 and len(log['y2c']) == 2 and len(log['hsl']) == 12
    assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_LV_HITS, 4))[0] == idx + 1
    if idx == 0:
        for s_i, (_, bank, ch, vals) in enumerate(log['rgb65']):
            assert vals == ref_rgb65(v5_data['rgb65'][ch], stock_tbls['rgb65'][s_i], 65)
print('  OK all 5 Live View sites applied CMAT + 65-pt RGB65 + Y2C + HSL')


print('\n=== 5. Legacy 512 B MP01-only LV (17-pt TONE + 0.85x Y2C trim) & B&W zeroing ===')
yf4_legacy, leg_data = build_yf4_file(
    ver=host_lut.DLTP_VERSION, plen=host_lut.DLTP_PAYLOAD_BYTES,
    mp_flags=host_lut.MIPU_FLAG_VALID, with_rg65=False, with_hsl=False,
)
uc, log = make_uc({z50_lut.LUT_PATH[:-1]: yf4_legacy})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
handle, param, stock_tbls = setup_mipu_params(uc, inst=0, dual_pipe=0)
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, handle)
uc.reg_write(UC_ARM_REG_R1, param)
uc.reg_write(UC_ARM_REG_LR, z50_lut.MIPU_LV_RETURN_SITES[0])
uc.emu_start(z50_lut.MIPU_APPLY | 1, z50_lut.MIPU_LV_RETURN_SITES[0] & ~1)
assert len(log['cmat']) == 1 and len(log['tone']) == 6 and len(log['rgb65']) == 0
assert len(log['y2c']) == 2 and len(log['hsl']) == 0
for b_i, (_, bank, kind, vals) in enumerate(log['y2c']):
    assert vals == ref_y2c(leg_data['y2c'], stock_tbls['y2c'][b_i], trim=True)
print('  OK legacy 512 B MP01-only -> 17-pt TONE + 0.85x Y2C trim')

yf4_bw, _ = build_yf4_file(ver=1, plen=0, with_rg65=True, with_hsl=False, bw=True)
uc, log = make_uc({z50_lut.LUT_PATH[:-1]: yf4_bw})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
handle, param, _ = setup_mipu_params(uc, inst=0, dual_pipe=0)
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, handle)
uc.reg_write(UC_ARM_REG_R1, param)
uc.reg_write(UC_ARM_REG_LR, z50_lut.MIPU_STILL_RETURN_SITES[0])
uc.emu_start(z50_lut.MIPU_APPLY | 1, z50_lut.MIPU_STILL_RETURN_SITES[0] & ~1)
assert len(log['y2c']) == 2
for _, _, _, vals in log['y2c']:
    assert vals == [0] * 258
print('  OK MIPU_FLAG_BW zeroed all 257 Y2C entries')


print('\n=== 6. jpeg_gate Direct-ISP zero-overhead bypass ===')
uc, log = make_uc({z50_lut.LUT_PATH[:-1]: yf4_disp})
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
log['opened'] = 0; log['allocs'] = 0

desc_ptr_ptr = DATA_BASE + 0x10000
uc.mem_write(desc_ptr_ptr, struct.pack('<I', DATA_BASE + 0x10100))
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R12, 0xDEADBEEF)
uc.reg_write(UC_ARM_REG_LR, z50_lut.SITE_MAIN)
uc.emu_start(0x100A9EBA | 1, STOP)
assert log['opened'] == 0 and log['allocs'] == 0
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_COUNT, 4))[0] == 0
assert uc.reg_read(UC_ARM_REG_R5) == desc_ptr_ptr
assert uc.reg_read(UC_ARM_REG_R6) == 1
assert uc.reg_read(UC_ARM_REG_R1) == 0
assert uc.reg_read(UC_ARM_REG_R12) == 0xDEADBEEF
print('  OK jpeg_gate bypassed CPU path in Direct-ISP mode (0 FS_OPEN, 0 POOL_ALLOC, ST_COUNT=0)')
print('\nALL STAGE 3 DIRECT-ISP UNICORN TESTS PASSED!')
