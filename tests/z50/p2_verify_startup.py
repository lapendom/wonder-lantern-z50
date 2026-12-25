"""Execute the actual Z50 image, substituting only camera I/O."""
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0 as R0, UC_ARM_REG_SP as SP,
                               UC_ARM_REG_PC as PC, UC_ARM_REG_LR as LR)

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tools')]
from build_z50_minimal import build_minimal, SITE
from z30_extensions import card, container
from z30_extensions.platform import profile

p = profile.get('z50')
stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())[1]
minimal, report = build_minimal(stock)
assert not report['flash_approved']
u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
u.mem_map(0x10000000, 0x2400000)
u.mem_map(0xc1800000, 0x200000)
sp = 0xc19f0000
cell = sp + 24
reg, wr = u.reg_read, u.reg_write


def word(value):
    return struct.pack('<I', value)


def read(address):
    return int.from_bytes(u.mem_read(address, 4), 'little')


u.mem_write(p.base, minimal)
for value, expected in [(0, b'*'), (1, b'!')]:
    u.mem_write(sp, b'!')
    wr(R0 + 7, sp)
    wr(R0, value)
    u.emu_start((SITE - 2) | 1, SITE + 4, count=5)
    assert reg(PC) == SITE + 4 and u.mem_read(sp, 1) == expected

resident = card.build_resident(stock, profile=p)
image = resident.image
assert stock[:0x14080] == image[:0x14080]
for source, _, length, _ in p.scatters:
    i = source - p.base
    assert stock[i:i+length] == image[i:i+length]
u.mem_write(p.base, image)
wr(SP, sp + 32)
u.mem_write(cell, word(0xdeadbeef))
u.emu_start(0x101b00b1, 0x101b00ba, count=30)
assert reg(PC) == 0x101b00ba and reg(SP) == sp and read(cell) == 0
assert reg(R0) == read(0x101b02cc) and reg(R0+6) == 0 and reg(R0+8) == 1000
names = {p.natives[k]: k for k in ('open', 'close', 'fd_write', 'accel_read', 'fd_close', 'read')}
success = p.data['fs_success']
failure = 0x04390001


def hook(cpu, address, size, data):
    if address in (0x101b0198, 0x101b0128):
        cpu.emu_stop()
        return
    if address not in names:
        return
    name = names[address]
    assert reg(SP) % 8 == 0, name
    obj = reg(R0)
    result = success
    if name == 'open':
        path = bytes(cpu.mem_read(read(obj), 32)).split(b'\0')[0].decode()
        paths.append(path)
        if ((path.endswith('RUN') and mode is not None)
                or (path.endswith('SKIP') and skip) or (path.endswith('LOG') and log)):
            cpu.mem_write(obj+8, word(7))
        else:
            result = failure
    elif name == 'read':
        assert paths[-1].endswith('RUN')
        if reg(R0+2) == 5:
            chunk = mode[:4 if error == 'short' else 5]
        else:
            assert reg(R0+2) == 1
            chunk = mode[4:5]
        if chunk:
            cpu.mem_write(reg(R0+1), chunk)
        cpu.mem_write(reg(R0+3), word(len(chunk)))
        if error == 'read':
            result = failure
    elif name == 'close' and error == 'close':
        result = failure
    elif name == 'fd_write':
        line = bytes(cpu.mem_read(reg(R0+1), reg(R0+2)))
        assert b'S=0F' in line and b'K=003C' in line, line
        result = 0
    elif name == 'accel_read':
        result = accel
    wr(R0, result)
    wr(PC, reg(LR))


u.hook_add(UC_HOOK_CODE, hook)


def check(expected, tick=59, ui=1, marker=b'RUN1', veto=True, logging=True, sensor=1, fault=None):
    global paths, mode, skip, log, accel, error
    paths, mode, skip, log, accel, error = [], marker, veto, logging, sensor, fault
    u.mem_write(cell, word(tick))
    u.mem_write(p.data['ui_service_phase'], bytes([ui]))
    wr(SP, sp)
    for i in range(4, 12):
        wr(R0+i, i+100)
    u.emu_start(0x101b0191, 0, count=50000)
    assert reg(PC) == (0x101b0198 if accel else 0x101b0128)
    assert reg(SP) == sp and len(paths) == expected, paths
    assert all(reg(R0+i) == i+100 for i in range(4, 12))
    if paths:
        assert paths[0] == r'A:\Z50\WL.RUN', paths
    if expected == 3:
        assert read(cell) == 0x8f00
    if expected == 5:
        assert paths[1].endswith('SKIP') and paths[2].endswith('PATCH')
    if tick == 599:
        assert read(cell) == 0x8200
    elif expected == 1:
        assert read(cell) == tick + 1


check(0, sensor=0)
check(0, tick=58, ui=0)
check(0, tick=599, ui=0)
check(0, tick=0x8f00)
for marker in (None, b'RUN', b'RUN1!', b'STOP'):
    check(1, marker=marker)
check(1, marker=b'RUN1!', fault='short')
check(1, fault='read')
check(1, fault='close')
check(3)
check(3, ui=0)
check(3, logging=False)
check(5, ui=2, veto=False)
print('Z50 marker, frame, gating, ABI and branch checks passed')
