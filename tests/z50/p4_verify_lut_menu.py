"""Unicorn verification of Z50 Setup Menu LUT switcher, multi-slot scan, and SLOT.CFG persistence."""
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
sys.path.insert(0, str(ROOT / 'tools'))

from build_z50_lite import build_loader_lite
from z30_extensions import card, container, restore_check
from z30_extensions.features.card import loader as card_loader
from z30_extensions.features import z50 as z50_features
from z30_extensions.features.z50 import lut_menu, photo_lut as z50_lut
from z30_extensions.host import photo_lut as host_lut
from z30_extensions.platform import profile as camera_profile

_, stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())
z50 = camera_profile.get('z50-c2.60')
resident, _, _ = build_loader_lite(stock)

FEATURES = ['grid-3x3', 'focal-length', 'movie-limit-uncap', 'video-rot', 'photo-lut']
patch, info = z50_features.build_patch(stock, resident, FEATURES)
blob = card.pack(patch)

print('\n=== 0. 3-base relocation & restore_check against C 2.60+LL5 ===')
for base in (0xC4000000, 0xC4120000, 0xC4560000):
    m = restore_check.apply_card(resident.image, [('WL.PATCH', card.parse(blob))],
                                 resident.identity, bases=[base], profile=z50)
    assert base in m.tails
print(f'  OK 3-base relocation & restore_check passed (patch={len(blob)} B, LL5={resident.identity:#010x})')

TAIL_BASE = 0xC4000000
mem = restore_check.apply_card(resident.image, [('WL.PATCH', card.parse(blob))],
                               resident.identity, bases=[TAIL_BASE], profile=z50)
tail = bytes(mem.tails[TAIL_BASE])
delta = TAIL_BASE - card.LINK_BASE

lut_meta = info['features']['photo_lut']
menu_meta = info['features']['z50_lut_menu']
fns = {k: (int(v, 16) + delta) for k, v in lut_meta['functions'].items()}
mfns = {k: (int(v, 16) + delta) for k, v in menu_meta['functions'].items()}
st_addr = int(lut_meta['state'], 16) + delta
mipu_buf_addr = int(lut_meta['mipu_buf'], 16) + delta
slot_names_addr = int(lut_meta['slot_names'], 16) + delta
page_obj_addr = int(menu_meta['page_object'], 16) + delta
loader_addrs = card_loader.addresses(z50)

STACK_TOP = 0xC5000000
STOP = 0x00F00000
DATA_BASE = 0xC4200000


def build_named_yf4(label, *, bw=False, cmat0=1024):
    buf = bytearray(1024)
    struct.pack_into('<IIII', buf, 0, host_lut.YF4_MAGIC, 1, 1024, 0)
    raw = label.encode('ascii')[:31]
    buf[z50_lut.LUT_NAME_OFFSET:z50_lut.LUT_NAME_OFFSET + len(raw)] = raw
    mp_flags = host_lut.MIPU_FLAG_VALID | host_lut.MIPU_FLAG_DIRECT_ISP | host_lut.MIPU_FLAG_RGB65
    if bw:
        mp_flags |= host_lut.MIPU_FLAG_BW
    mp_off = host_lut.MIPU_BLOCK_OFFSET
    struct.pack_into('<II', buf, mp_off, host_lut.MIPU_MAGIC, mp_flags)
    struct.pack_into('<h', buf, mp_off + 8, cmat0)
    struct.pack_into('<II', buf, 512, host_lut.RGB65_MAGIC, host_lut.RGB65_FLAG_VALID)
    return bytes(buf)


def read_cstr(uc, addr, maxlen=64):
    return bytes(uc.mem_read(addr, maxlen)).split(b'\0', 1)[0].decode('ascii')


def make_uc(vfs_files):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x10000000, 0x02A00000)
    uc.mem_write(0x10020000, bytes(mem.code))
    uc.mem_map(0xC1800000, 0x00100000)
    # Seed minimal scatter RAM structures used by lut_render (TAB_CONTAINER+12 = sidebar widget)
    uc.mem_write(lut_menu.TAB_CONTAINER + 12, struct.pack('<I', DATA_BASE + 0x100))
    uc.mem_map(TAIL_BASE, (len(tail) + 0xFFFF) & ~0xFFFF)
    uc.mem_write(TAIL_BASE, tail)
    uc.mem_map(STACK_TOP - 0x10000, 0x10000)
    uc.mem_map(STOP, 0x1000)
    uc.mem_map(DATA_BASE, 0x20000)
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)

    log = dict(
        opened=0, closed=0, allocs=0,
        written_files={},
        text_slots={},
        page_opens=[],
        page_focuses=[],
        page_prevs=[],
        widget_binds=[],
        widget_flags=[],
        widget_invals=[],
        resumed=[],
    )
    fds = {}
    write_fds = {}
    file_objs = {}
    next_fd = [10]

    def ret(u, r0=None):
        if r0 is not None:
            u.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    stubs = {}

    def do_fs_open(u):
        p = read_cstr(u, u.reg_read(UC_ARM_REG_R0))
        key = p.encode('ascii')
        if key in vfs_files:
            log['opened'] += 1
            fd = next_fd[0]; next_fd[0] += 1
            fds[fd] = io.BytesIO(vfs_files[key])
            ret(u, fd)
        else:
            ret(u, -1)

    def do_fs_read(u):
        fd = u.reg_read(UC_ARM_REG_R0)
        buf = u.reg_read(UC_ARM_REG_R1)
        req = u.reg_read(UC_ARM_REG_R2)
        cnt_ptr = u.reg_read(UC_ARM_REG_R3)
        data = fds[fd].read(req)
        u.mem_write(buf, data)
        u.mem_write(cnt_ptr, struct.pack('<I', len(data)))
        ret(u, 0)

    def do_fs_close(u):
        log['closed'] += 1
        fds.pop(u.reg_read(UC_ARM_REG_R0), None)
        ret(u, 0)

    def do_memset(u):
        ptr = u.reg_read(UC_ARM_REG_R0)
        ln = u.reg_read(UC_ARM_REG_R1)
        u.mem_write(ptr, bytes(ln))
        ret(u, ptr)

    def do_set_path(u):
        obj = u.reg_read(UC_ARM_REG_R0)
        p = read_cstr(u, u.reg_read(UC_ARM_REG_R1))
        file_objs[obj] = p.encode('ascii')
        ret(u, 0)

    def do_open(u):
        obj = u.reg_read(UC_ARM_REG_R0)
        fd = next_fd[0]; next_fd[0] += 1
        u.mem_write(obj + 8, struct.pack('<i', fd))
        write_fds[fd] = [file_objs[obj], bytearray()]
        ret(u, loader_addrs.SUCCESS)

    def do_fd_write(u):
        fd = u.reg_read(UC_ARM_REG_R0)
        buf = u.reg_read(UC_ARM_REG_R1)
        ln = u.reg_read(UC_ARM_REG_R2)
        cnt_ptr = u.reg_read(UC_ARM_REG_R3)
        data = bytes(u.mem_read(buf, ln))
        write_fds[fd][1].extend(data)
        u.mem_write(cnt_ptr, struct.pack('<I', len(data)))
        ret(u, 0)

    def do_close(u):
        obj = u.reg_read(UC_ARM_REG_R0)
        fd = struct.unpack('<i', u.mem_read(obj + 8, 4))[0]
        path, data = write_fds.pop(fd)
        log['written_files'][path] = bytes(data)
        vfs_files[path] = bytes(data)
        ret(u, 0)

    def do_text_ascii(u):
        s = read_cstr(u, u.reg_read(UC_ARM_REG_R0))
        slot = u.reg_read(UC_ARM_REG_R1)
        log['text_slots'][slot] = s
        ret(u, 0)

    def do_page_open(u):
        log['page_opens'].append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        ret(u, 0)

    def do_page_prev(u):
        log['page_prevs'].append(u.reg_read(UC_ARM_REG_R0))
        ret(u, 400)  # Setup Menu page index

    def do_page_focus(u):
        log['page_focuses'].append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        ret(u, 0)

    def do_row_label_widget(u):
        row = u.reg_read(UC_ARM_REG_R2)
        w = DATA_BASE + 0x1000 + row * 32
        u.mem_write(w + 12, struct.pack('<I', 1))  # non-2 kind to test clearing
        ret(u, w)

    def do_row_value_widget(u):
        row = u.reg_read(UC_ARM_REG_R1)
        w = DATA_BASE + 0x2000 + row * 32
        u.mem_write(w + 12, struct.pack('<I', 2))
        ret(u, w)

    def do_widget_find(u):
        wid = u.reg_read(UC_ARM_REG_R0)
        w = DATA_BASE + 0x3000 + (wid & 0xFF) * 32
        u.mem_write(w + 12, struct.pack('<I', 2))
        ret(u, w)

    def do_widget_bind(u):
        log['widget_binds'].append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2)))
        ret(u, 0)

    def do_widget_flag(u):
        log['widget_flags'].append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        ret(u, 0)

    def do_widget_inval(u):
        log['widget_invals'].append(u.reg_read(UC_ARM_REG_R0))
        ret(u, 0)

    def do_noop(u):
        ret(u, 0)

    def do_pool_alloc(u):
        log['allocs'] += 1
        ret(u, 0)

    stubs[z50_lut.FS_OPEN] = do_fs_open
    stubs[z50_lut.FS_READ] = do_fs_read
    stubs[z50_lut.FS_CLOSE] = do_fs_close
    stubs[z50_lut.POOL_ALLOC] = do_pool_alloc
    stubs[z50.natives['cache_clean']] = do_noop
    stubs[z50.natives['cache_clean_invalidate']] = do_noop
    stubs[loader_addrs.MEMSET] = do_memset
    stubs[loader_addrs.SET_PATH] = do_set_path
    stubs[loader_addrs.OPEN] = do_open
    stubs[loader_addrs.FD_WRITE] = do_fd_write
    stubs[loader_addrs.CLOSE] = do_close
    stubs[loader_addrs.FD_CLOSE] = do_noop
    stubs[lut_menu.TEXT_ASCII] = do_text_ascii
    stubs[lut_menu.PAGE_OPEN] = do_page_open
    stubs[lut_menu.PAGE_PREV] = do_page_prev
    stubs[lut_menu.PAGE_FOCUS] = do_page_focus
    stubs[lut_menu.ROW_LABEL_WIDGET] = do_row_label_widget
    stubs[lut_menu.ROW_VALUE_WIDGET] = do_row_value_widget
    stubs[lut_menu.WIDGET_FIND] = do_widget_find
    stubs[lut_menu.WIDGET_BIND] = do_widget_bind
    stubs[lut_menu.WIDGET_FLAG] = do_widget_flag
    stubs[lut_menu.WIDGET_INVAL] = do_widget_inval

    stop_addrs = {
        0x100A9EC4,
        lut_menu.HOOK_GETTER_RESUME,
        lut_menu.HOOK_ROW_RESUME,
        lut_menu.HOOK_ROUTE_RESUME,
        lut_menu.HOOK_ROWS_BUILD_RESUME,
    }

    def on_code(u, addr, size, _):
        fn = stubs.get(addr)
        if fn is not None:
            fn(u)
        elif addr in stop_addrs:
            log['resumed'].append(addr)
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, on_code, begin=0x10020000, end=0x10700000)
    return uc, log


vfs_base = {
    b'A:\\Z50\\LUT\\LUT01.YF4': build_named_yf4('Fuji Classic Neg', cmat0=1101),
    b'A:\\Z50\\LUT\\LUT05.YF4': build_named_yf4('Kodak Portra 400', cmat0=1105),
    b'A:\\Z50\\LUT\\LUT14.YF4': build_named_yf4('Ricoh GR3 Hi-BW', bw=True, cmat0=1114),
}

print('\n=== 1. boot_load_mipu: multi-slot header scan & SLOT.CFG restore ===')
# 1a. No SLOT.CFG -> defaults to slot 1
uc, log = make_uc(dict(vfs_base))
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 1
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_SLOT, 4))[0] == 1
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 2
assert struct.unpack('<h', uc.mem_read(mipu_buf_addr + 8, 2))[0] == 1101
names = [read_cstr(uc, slot_names_addr + i * 32, 32) for i in range(17)]
assert names[0] == 'OFF'
assert names[1] == '01 Fuji Classic Neg'
assert names[2] == '02 (Empty)'
assert names[5] == '05 Kodak Portra 400'
assert names[14] == '14 Ricoh GR3 Hi-BW'
assert names[16] == '16 (Empty)'
print('  OK default slot=1 loaded, all 17 slot_names scanned cleanly')

# 1b. SLOT.CFG = 5 -> restores slot 5
vfs_s5 = dict(vfs_base)
vfs_s5[b'A:\\Z50\\LUT\\SLOT.CFG'] = struct.pack('<4I', z50_lut.CFG_MAGIC, 1, 5, 0) + bytes(48)
uc, log = make_uc(vfs_s5)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_SLOT, 4))[0] == 5
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 2
assert struct.unpack('<h', uc.mem_read(mipu_buf_addr + 8, 2))[0] == 1105
print('  OK SLOT.CFG=5 restored LUT05.YF4')

# 1c. SLOT.CFG = 0 (OFF) -> ST_SLOT=0, ST_MIPU_MODE=0, mipu_buf[0]=0
vfs_off = dict(vfs_base)
vfs_off[b'A:\\Z50\\LUT\\SLOT.CFG'] = struct.pack('<4I', z50_lut.CFG_MAGIC, 1, 0, 0) + bytes(48)
uc, log = make_uc(vfs_off)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_SLOT, 4))[0] == 0
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 0
assert struct.unpack('<I', uc.mem_read(mipu_buf_addr, 4))[0] == 0
print('  OK SLOT.CFG=0 restored OFF state')


print('\n=== 2. getter hook (0x1041468A) ===')
uc, log = make_uc(dict(vfs_base))
uc.reg_write(UC_ARM_REG_R0, 2)
uc.reg_write(UC_ARM_REG_R1, lut_menu.PAGE_INDEX)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(lut_menu.HOOK_GETTER | 1, STOP)
assert uc.reg_read(UC_ARM_REG_R0) == page_obj_addr

log['resumed'].clear()
uc.reg_write(UC_ARM_REG_R0, 2)
uc.reg_write(UC_ARM_REG_R1, 400)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(lut_menu.HOOK_GETTER | 1, STOP)
assert log['resumed'] == [lut_menu.HOOK_GETTER_RESUME]
assert uc.reg_read(UC_ARM_REG_R0) == lut_menu.HOOK_GETTER_TABLE
assert uc.reg_read(UC_ARM_REG_R2) == 2

uc.reg_write(UC_ARM_REG_R0, 8)
uc.reg_write(UC_ARM_REG_R1, 0)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(lut_menu.HOOK_GETTER | 1, STOP)
assert uc.reg_read(UC_ARM_REG_R0) == 0
print('  OK getter hook returns page_obj for (2, 955) and preserves stock paths')


print('\n=== 3. lut_open(), lut_render(), rows_build scroll hook ===')
vfs_s14 = dict(vfs_base)
vfs_s14[b'A:\\Z50\\LUT\\SLOT.CFG'] = struct.pack('<4I', z50_lut.CFG_MAGIC, 1, 14, 0) + bytes(48)
uc, log = make_uc(vfs_s14)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)

uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(mfns['lut_open'], STOP)
cur_row, first_vis = struct.unpack('<HH', uc.mem_read(page_obj_addr + 22, 4))
assert cur_row == 6 and first_vis == 8, (cur_row, first_vis)
assert log['text_slots'][lut_menu.ENTRY_SLOT] == 'Photo LUT: 14 Ricoh GR3 Hi-BW'
assert log['text_slots'][lut_menu.TITLE_SLOT] == 'Photo LUT'
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 0] == 'OFF'
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 1] == '01 Fuji Classic Neg'
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 14] == '14 Ricoh GR3 Hi-BW'
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 16] == '16 (Empty)'
assert log['text_slots'][lut_menu.ROW_MARK_BASE + 14] == '*'
assert log['text_slots'][lut_menu.ROW_MARK_BASE + 0] == ''
assert log['page_opens'] == [(2, lut_menu.PAGE_INDEX)]
assert log['page_focuses'] == [(page_obj_addr, lut_menu.FIRST_ROW_ID + 14)]
print('  OK lut_open positioned cursor=6, first_vis=8, populated all 17 dedicated slots, called PAGE_OPEN + PAGE_FOCUS')

# lut_render with first_visible = 16 (last partial page: only row 16 valid -> dedicated slot 220)
uc.mem_write(page_obj_addr + 12, struct.pack('<I', DATA_BASE + 0x500))  # root widget
uc.mem_write(page_obj_addr + 36, struct.pack('<I', DATA_BASE + 0x600))  # list widget
uc.mem_write(page_obj_addr + 24, struct.pack('<H', 16))
log['widget_binds'].clear(); log['widget_flags'].clear(); log['widget_invals'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, page_obj_addr)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(mfns['lut_render'], STOP)
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 16] == '16 (Empty)'
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 0] == 'OFF'
# All 17 rows bound 1-to-1 by absolute row index: 17*(2 label + 1 value) + 1 header = 52 binds
assert len(log['widget_binds']) == 52, len(log['widget_binds'])
# Verify row 0 widget ALWAYS gets slot 204 (OFF) and row 16 widget gets slot 220 even when first_visible=16
label_binds = {w: slot for (w, slot, kind) in log['widget_binds'] if kind == 2 and DATA_BASE + 0x1000 <= w < DATA_BASE + 0x2000}
assert label_binds[DATA_BASE + 0x1000 + 0 * 32] == lut_menu.ROW_LABEL_BASE + 0
assert label_binds[DATA_BASE + 0x1000 + 8 * 32] == lut_menu.ROW_LABEL_BASE + 8
assert label_binds[DATA_BASE + 0x1000 + 16 * 32] == lut_menu.ROW_LABEL_BASE + 16
assert len(log['widget_flags']) == 2 and len(log['widget_invals']) == 2
print('  OK lut_render bound all 17 rows 1-to-1 by absolute index even when first_visible=16')

# rows_build scroll hook at first_visible = 0
uc.mem_write(page_obj_addr + 24, struct.pack('<H', 0))
log['resumed'].clear(); log['text_slots'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, page_obj_addr)
uc.reg_write(UC_ARM_REG_R1, 0)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(lut_menu.HOOK_ROWS_BUILD | 1, STOP)
assert log['resumed'] == [lut_menu.HOOK_ROWS_BUILD_RESUME]
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 0] == 'OFF'
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 1] == '01 Fuji Classic Neg'
assert log['text_slots'][lut_menu.ROW_LABEL_BASE + 5] == '05 Kodak Portra 400'
print('  OK rows_build scroll hook refreshed screen-ring slots & resumed cleanly')


print('\n=== 4. route hook (0x10384326) -> select_slot + SLOT.CFG write ===')
# 4a. Activate row 0 (OFF) via OK (0x24F)
uc.mem_write(page_obj_addr + 22, struct.pack('<HH', 0, 0))
log['page_opens'].clear(); log['page_prevs'].clear(); log['written_files'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, page_obj_addr)
uc.reg_write(UC_ARM_REG_R1, 0x24F)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(lut_menu.HOOK_ROUTE | 1, STOP)
assert uc.reg_read(UC_ARM_REG_R0) == lut_menu.EV_STAY
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_SLOT, 4))[0] == 0
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 0
assert struct.unpack('<I', uc.mem_read(mipu_buf_addr, 4))[0] == 0
cfg_raw = log['written_files'][b'A:\\Z50\\LUT\\SLOT.CFG']
assert len(cfg_raw) == 64 and struct.unpack('<3I', cfg_raw[:12]) == (z50_lut.CFG_MAGIC, 1, 0)
assert log['text_slots'][lut_menu.ENTRY_SLOT] == 'Photo LUT: OFF'
assert log['page_prevs'] == [lut_menu.EV_BACK]
assert log['page_opens'] == [(2, 400)]
print('  OK OK(0x24F) on row 0 -> OFF active, SLOT.CFG saved, returned to Setup Menu')

# 4b. Activate row 14 (LUT14 B&W) via TOUCH_UP (0x270)
uc.mem_write(page_obj_addr + 22, struct.pack('<HH', 6, 8))
log['page_opens'].clear(); log['written_files'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, page_obj_addr)
uc.reg_write(UC_ARM_REG_R1, 0x270)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(lut_menu.HOOK_ROUTE | 1, STOP)
assert uc.reg_read(UC_ARM_REG_R0) == lut_menu.EV_STAY
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_SLOT, 4))[0] == 14
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_MIPU_MODE, 4))[0] == 2
mp_magic, mp_flags = struct.unpack('<II', uc.mem_read(mipu_buf_addr, 8))
assert mp_magic == host_lut.MIPU_MAGIC and (mp_flags & host_lut.MIPU_FLAG_BW) != 0
cfg_raw = log['written_files'][b'A:\\Z50\\LUT\\SLOT.CFG']
assert struct.unpack('<3I', cfg_raw[:12]) == (z50_lut.CFG_MAGIC, 1, 14)
assert log['text_slots'][lut_menu.ENTRY_SLOT] == 'Photo LUT: 14 Ricoh GR3 Hi-BW'
print('  OK TOUCH_UP(0x270) on row 14 -> LUT14 B&W active, SLOT.CFG=14 saved')

# 4c. Non-activate event (0x24B UP) falls through to stock route
log['resumed'].clear()
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, page_obj_addr)
uc.reg_write(UC_ARM_REG_R1, 0x24B)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(lut_menu.HOOK_ROUTE | 1, STOP)
assert log['resumed'] == [lut_menu.HOOK_ROUTE_RESUME]
print('  OK non-activate event fell through to stock route')


print('\n=== 5. jpeg_gate when ST_SLOT == 0 (OFF): 0 ms passthrough ===')
uc, log = make_uc(vfs_off)
uc.reg_write(UC_ARM_REG_LR, STOP | 1)
uc.emu_start(fns['boot_load_mipu'], STOP)
log['opened'] = 0; log['allocs'] = 0
desc_ptr_ptr = DATA_BASE + 0x10000
uc.mem_write(desc_ptr_ptr, struct.pack('<I', DATA_BASE + 0x10100))
uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
uc.reg_write(UC_ARM_REG_R0, desc_ptr_ptr)
uc.reg_write(UC_ARM_REG_R12, 0xCAFEBABE)
uc.reg_write(UC_ARM_REG_LR, z50_lut.SITE_MAIN)
uc.emu_start(0x100A9EBA | 1, STOP)
assert log['opened'] == 0 and log['allocs'] == 0
assert struct.unpack('<I', uc.mem_read(st_addr + z50_lut.ST_COUNT, 4))[0] == 0
assert uc.reg_read(UC_ARM_REG_R5) == desc_ptr_ptr
assert uc.reg_read(UC_ARM_REG_R12) == 0xCAFEBABE
print('  OK jpeg_gate bypassed cleanly when ST_SLOT == 0 (OFF)')
print('\nALL Z50 LUT MENU & MULTI-SLOT UNICORN TESTS PASSED!')
