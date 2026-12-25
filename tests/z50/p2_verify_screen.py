"""Run real DevSvP01 instructions, replacing the RTOS, sensor/DSP and media."""
from pathlib import Path
import sys
import struct
import hashlib
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_SP as SP, UC_ARM_REG_R0 as R,
                               UC_ARM_REG_LR as LR, UC_ARM_REG_PC as PC)

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tools')]
from build_z50_screen import (build, CAM, TABLE, TAG, decode, WRAPPER, DESCRIPTOR,
                              STACK, ENTRY, build_live, decode_live,
                              HEAP_START, HEAP_END, HEAP_DESC, KERNEL_LOCK)
from build_z50_lite import build_loader_lite
from z30_extensions import container

stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())[1]
screen, report = build(stock)
ll3_res, ll3_rep, _ = build_loader_lite(stock)
ll3 = ll3_res.image
assert ll3_rep['features']['firmware_banner']['display'] == '2.60+LL5' and len(ll3) == 31409562
assert not report['flash_approved'] and not report['ownership_verified']
assert b'WL.LOG' not in screen[len(stock)-2:] and b'WL.PATCH' not in screen[len(stock)-2:]
for a, _, n, _ in CAM.scatters:
    off = a-CAM.base
    assert screen[off:off+n] == stock[off:off+n]
assert stock[:0x14080] == screen[:0x14080]
base, buf, cfg, top = 0xc1808efc, 0xc1d49b58, 0xc1d50000, 0xc2a80000
phase = CAM.data['ui_service_phase']
ok = CAM.data['fs_success']
error = 0x04390001
external = {CAM.natives[k]:k for k in ('accel_read','open','read','close','fd_close','fd_write')}
external.update({0x101731ca:'wait', 0x101afeec:'init', 0x101b0a42:'init',
                 0x101afb8c:'setup', 0x101afc0c:'setup', 0x10172d3e:'sleep',
                 0x101af936:'filter', 0x101af85a:'filter', 0x101af634:'filter',
                 0x101af5fc:'filter', 0x101af4ce:'filter', 0x101af508:'filter',
                 0x101af488:'filter', 0x101afa6e:'filter', 0x100de416:'power',
                 0x100de446:'power', 0x101af562:'power'})


def word(x):
    return struct.pack('<I',x)


# Synthetic kernel allocation in the real Z50 heap [0xC29F0000, 0xC9200000], slot 7.
# The task and UI have distinct stacks.
tcb = 0xc2a10000
SNAP = top-4
USABLE_HEAP = 0xc29f2000


def bind(u, end=top):
    u.mem_write(HEAP_DESC+12,word(USABLE_HEAP))
    u.mem_write(WRAPPER,word(7))
    u.mem_write(TABLE,word(tcb-6*216)+word(32))
    for offset,value in [(8,7),(12,WRAPPER),(16,0x20041),(20,0x10172c61),
                         (32,STACK),(184,end)]:
        u.mem_write(tcb+offset,word(value))
    u.mem_write(tcb+43,b'\x02')


class Task:
    def __init__(self, image, fault='', ui=1, active=1, alternate=0, native_fs=False):
        self.image, self.fault = image, fault
        u = self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(0x10000000, 0x2000000)
        u.mem_map(0xc1800000, 0x600000)
        u.mem_map(0xc2974000, 0x6000)
        u.mem_map(HEAP_START, 0x100000)
        u.mem_write(CAM.base, image)
        for a,d,n,_ in CAM.scatters:
            if 0xc1800000 <= d and d+n <= 0xc1e00000:
                u.mem_write(d, image[a-CAM.base:a-CAM.base+n])
        assert self.get(base+4)==buf and self.get(base)==0
        # Non-zero stock-owned halfword, populated by STRH at 0x101b04f0.
        u.mem_write(base+2,b'\x5a\xa5')
        u.mem_write(WRAPPER+4,word(ENTRY))
        u.mem_write(WRAPPER+12,word(STACK))
        u.mem_write(WRAPPER+24,b'POSTSERV')
        bind(u)
        u.mem_write(top-STACK-8,b'GUARD123')
        u.mem_write(base,bytes([alternate]))
        u.mem_write(base+0x10,word(active))
        u.mem_write(buf+0x1a8,word(cfg))
        u.mem_write(cfg+0x20,word(50))
        u.mem_write(phase,bytes([ui]))
        u.mem_write(top,word(0xdeadbeef))
        u.reg_write(SP,top)
        self.paths, self.writes, self.events = [], [], []
        self.samples = self.loops = self.sleeps = self.reads = 0
        for addr in (*external,0x101b0382,0x10475458):
            if native_fs and external.get(addr) in ('open','close','fd_close','read','fd_write'):
                continue
            u.hook_add(UC_HOOK_CODE,self.hook,begin=addr,end=addr)

    def get(self,addr):
        return int.from_bytes(self.u.mem_read(addr,4),'little')

    def hook(self,u,addr,size,user):
        reg = u.reg_read
        if addr==0x10475458:
            u.emu_stop()
            return
        if addr==0x101b0382:
            self.loops+=1
            if self.fault=='wake' and self.loops==21:
                u.mem_write(base+0x10,word(1))
            if self.fault=='late_ui' and self.loops==62:
                u.mem_write(phase,b'\x02')
            if self.fault=='stop' and self.loops==6:
                u.mem_write(base+8,word(1))
            if self.fault=='mounted_late' and self.loops==62:
                self.fault=''
            if self.loops>self.stop:
                u.emu_stop()
            return
        op=external[addr]
        x,y,n,ptr=[reg(R+i) for i in range(4)]
        f=self.fault
        self.events.append(op)
        res=0
        if op in ('open','read','close','fd_close','fd_write','accel_read'):
            assert reg(SP)%8==0
        if op in ('init','setup'):
            res=int(f!=op)
        elif op=='sleep':
            if reg(LR)==0x101b0399:
                self.sleeps+=1
                if self.sleeps>=2:
                    u.emu_stop()
                    return
        elif op=='accel_read':
            self.samples+=1
            assert x==buf+0x20
            res=int((f!='sensor' or self.samples!=4) and (f!='retry_failure' or self.samples!=130) and (f!='late_sensor' or self.samples!=517))
        elif op=='open':
            path=bytes(u.mem_read(self.get(x),32)).split(b'\0')[0].decode()
            assert path.startswith('A:\\Z50\\WL'),path
            file=path.split('.')[-1]
            self.paths.append(file)
            assert y==(CAM.data['fs_create'] if file=='LOG' else 0)
            if self.image is screen:
                assert file in ('RUN','SKIP') and not y
            res=error if f=='mounted_late' or f==file+'_open' or (f=='partial_fd' and file=='RUN') or file in ('PATCH','PAT') else ok
            if res==ok or f=='partial_fd':
                u.mem_write(x+8,word(7))
            self.reads=0
        elif op=='read':
            assert self.paths[-1]=='RUN'
            self.reads+=1
            assert n==(5 if self.reads==1 else 1)
            payload={'short':b'RUN','wrong':b'NOPE','long':b'RUN1!'}.get(f,b'RUN1')
            if n==1:
                payload=b'!' if f=='extra' else b''
            if payload:
                u.mem_write(y,payload)
            u.mem_write(ptr,word(len(payload)))
            res=error if f==('read' if n==5 else 'eof') else ok
        elif op=='close':
            res=error if f==self.paths[-1]+'_close' else ok
        elif op=='fd_write':
            assert self.image is ll3 and x==7
            count=0 if f=='write' else n-1 if f=='short_write' else n
            self.writes.append((bytes(u.mem_read(y,n)),count))
            u.mem_write(ptr,word(count))
            res=0xffffffff if f=='write' else 0
        u.reg_write(R,res)
        u.reg_write(PC,reg(LR))

    def run(self,count=63):
        self.stop=count
        self.u.emu_start(0x101b00b1,0,count=1500000)
        assert self.u.reg_read(PC) in (0x101b0382,0x10172d3e),hex(self.u.reg_read(PC))
        assert self.get(top)==0xdeadbeef and self.u.reg_read(SP)==top-32
        assert self.u.mem_read(base+1,1)==b'\0' and self.get(base+4)==buf
        assert self.u.mem_read(base+2,2)==b'\x5a\xa5'
        assert self.u.mem_read(top-STACK-8,8)==b'GUARD123'
        return self

    def banner(self,slot=1,widget=1,expect_lock=(0,0)):
        from unicorn.arm_const import UC_ARM_REG_CPSR as CPSR
        u=self.u
        u.reg_write(CPSR,0x33)  # SVC Thumb with IRQs enabled
        u.mem_write(top+64,b'02.60\0')
        u.mem_write(top+128,word(slot))
        for i,v in enumerate((top+64,widget,top+128)):
            u.reg_write(R+i,v)
        u.reg_write(SP,top+512)
        u.emu_start(0x10475451,0x10475458,count=600)
        assert u.reg_read(PC)==0x10475458
        assert (u.reg_read(CPSR) & 0x80) == 0  # IRQs restored
        assert (self.get(KERNEL_LOCK), self.get(KERNEL_LOCK+4)) == expect_lock
        return bytes(u.mem_read(u.reg_read(R),24)).split(b'\0')[0].decode()

    def snapshot(self,expect_lock=(0,0)):
        msg=self.banner(expect_lock=expect_lock)
        assert msg.startswith('02.60+D')
        raw=self.get(SNAP)
        assert msg[-4:]==f'{raw & 65535:04X}' and raw>>16 in (0,TAG>>16)
        return decode(msg)


for image in (ll3,screen):
    for fault in ('init','setup','sensor'):
        t=Task(image,fault).run()
        assert t.sleeps==2 and not t.paths
        if image is screen:
            assert t.snapshot()['stage']==('sensor_error' if fault=='sensor' else 'entry')
    t=Task(image,active=0).run(90)
    assert not t.samples and not t.paths
    if image is screen:
        assert t.snapshot()['stage']=='idle'
    if image is screen:
        t=Task(image,ui=0).run(601)
        assert not t.paths and t.samples==601
        assert t.snapshot()==dict(stage='timeout',ui=0,ticks=600)
    else:
        t=Task(image,ui=0).run(63)
        assert t.get(top-8)==0x8f00 and t.paths==['RUN','SKIP','LOG']
    for fault,stage in [('RUN_open','run_open'),('partial_fd','run_open'),('read','run_read'),
                        ('short','run_length'),('wrong','run_token'),('long','run_length'),
                        ('eof','eof_read'),('extra','eof_extra'),('RUN_close','run_close')]:
        t=Task(image,fault).run(81)
        assert not t.writes
        assert ('fd_close' in t.events)==(fault=='partial_fd')
        if image is screen:
            assert t.paths==['RUN']
            assert t.snapshot()==dict(stage=stage,ui=1,ticks=60)
        else:
            assert t.paths==['RUN','RUN','RUN'] and t.get(top-8)==81
    t=Task(image,alternate=1,ui=2).run()
    assert t.samples==63
    if image is screen:
        assert t.snapshot()==dict(stage='read_only',ui=2,ticks=60)
    print('task matrix passed',len(image))

for fault in ('','LOG_open','write','short_write','LOG_close','SKIP_close'):
    t=Task(ll3,fault).run()
    assert t.get(top-8)==0x8f00 and t.paths==['RUN','SKIP','LOG']
    if fault=='LOG_open':
        assert not t.writes
    else:
        line,count=t.writes[0]
        assert b'S=0F' in line and b'K=003C' in line
        assert (count<len(line))==(fault in ('write','short_write'))
t=Task(ll3,'SKIP_open').run(61)
assert t.paths==['RUN','SKIP','PATCH','PAT','PAT'] and not t.writes
for fault,expected in [('SKIP_open','skip_open'),('SKIP_close','skip_close'),('','read_only')]:
    t=Task(screen,fault).run()
    assert t.paths==['RUN','SKIP'] and not t.writes
    t.u.mem_write(phase,b'\0')
    assert t.snapshot()==dict(stage=expected,ui=1,ticks=60)
    assert t.banner(slot=0)==t.banner(widget=0)=='02.60'
assert Task(screen).run(59).snapshot()['ticks']==59
assert Task(screen,ui=4).run(520).snapshot()==dict(stage='wait_ui',ui='other',ticks=520)
print('screen snapshots and LL3 silent failures passed')

for image in (screen,ll3):
    t=Task(image,'stop').run(30)
    assert t.samples==5 and t.sleeps==2
    t=Task(image,'wake',active=0).run(80)
    assert t.samples==60 and t.paths[:2]==['RUN','SKIP']
    t=Task(image,'mounted_late').run(100)
    if image is screen:
        assert t.paths==['RUN'] and not t.writes
    else:
        assert t.paths==['RUN','RUN','SKIP','LOG'] and b'K=0046' in t.writes[0][0]
    t=Task(image,'late_ui',ui=0).run(90)
    assert t.paths[:2]==['RUN','SKIP']
    if image is screen:
        assert t.snapshot()==dict(stage='read_only',ui=2,ticks=70)
    else:
        assert b'K=003C' in t.writes[0][0]
t=Task(screen,'late_sensor',ui=0).run(540)
assert t.snapshot()==dict(stage='sensor_error',ui=0,ticks=516)
assert Task(screen).snapshot()==dict(stage='unseen',ui=None,ticks=0)
for bad in ('','+D00','DFFFF','DX000','D0001'):
    try:
        decode(bad)
    except ValueError:
        continue
    raise AssertionError(bad)
print('late UI, delayed mount, wake, stop and exact count passed')

# Independently restore all stock bytes before the tail. Check each indirect
# jump resolves to the declared Thumb symbol, including the new idle window.
restored = bytearray(screen[:len(stock)-2])
for e in report['edits']:
    pos = int(e['offset'],16)
    assert restored[pos:pos+4] == bytes.fromhex('dff800f0')
    target = int(report['functions'][e['name']],16)
    assert CAM.base+len(stock)-2 <= target < CAM.base+len(screen)-2
    assert restored[pos+4:pos+8] == word(target | 1)
    restored[pos:pos+e['size']] = bytes.fromhex(e['expected_hex'])
assert restored == stock[:-2]

# Exercise the original prologue, leading-zero replacement, tail return and
# stack unwinding, with UI services replaced at their actual boundaries.
def render(slot, widget, image=screen, text=b'02.60', state=(1,1,0)):
    from unicorn import UC_HOOK_MEM_WRITE
    from unicorn.arm_const import UC_ARM_REG_CPSR as CPSR
    u=Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(0x10000000,0x2000000)
    u.mem_map(0xc1800000,0x600000)
    u.mem_map(0xc2974000,0x6000)
    u.mem_map(HEAP_START,0x100000)
    u.reg_write(CPSR,0x33)  # SVC Thumb with IRQs enabled
    u.mem_write(CAM.base,image)
    u.mem_write(WRAPPER+4,word(ENTRY))
    u.mem_write(WRAPPER+12,word(STACK))
    u.mem_write(WRAPPER+24,b'POSTSERV')
    bind(u,top-4096)
    u.mem_write(SNAP-4096,word(TAG|0x98D5))
    u.mem_write(phase,bytes([state[0]]))
    u.mem_write(base+16,word(state[1]))
    u.mem_write(base+8,word(state[2]))
    u.mem_write(top+32,text+b'\0')
    u.mem_write(top+64,word(slot))
    rendered=[]

    def watch(cpu,access,addr,size,value,unused):
        # During rendering even the original formatter must only modify the
        # local buffer, the supplied version, the supplied slot counter, and
        # (for History v4 only) the re-entrant kernel lock word/depth.
        lock_ok = image is screen and addr in (KERNEL_LOCK, KERNEL_LOCK+4, KERNEL_LOCK+8)
        assert (lock_ok or top-96 <= addr < top or addr in (top+32,top+64)),hex(addr)
        if image is not screen:
            assert addr >= top-56

    u.hook_add(UC_HOOK_MEM_WRITE,watch)

    def ui_stub(cpu,addr,size,data):
        if addr==0x10413658:
            rendered.append(bytes(cpu.mem_read(cpu.reg_read(R),24)).split(b'\0')[0])
        cpu.reg_write(R,0)
        cpu.reg_write(PC,cpu.reg_read(LR))

    for addr in (0x1041e146,0x10249274,0x10413658,0x10412e42,0x10412e5e,0x10412e2c):
        u.hook_add(UC_HOOK_CODE,ui_stub,begin=addr,end=addr)
    for i,v in enumerate((top+32,widget,top+64)):
        u.reg_write(R+i,v)
    u.reg_write(LR,0x10021001)
    u.reg_write(SP,top)
    for i in range(4,12):
        u.reg_write(R+i,i+42)
    u.emu_start(0x10475451,0x10021000,count=800)
    assert u.reg_read(PC)==0x10021000 and u.reg_read(SP)==top
    assert all(u.reg_read(R+i)==i+42 for i in range(4,12))
    assert (u.reg_read(CPSR) & 0x80) == 0
    assert int.from_bytes(u.mem_read(KERNEL_LOCK,4),'little')==0
    assert int.from_bytes(u.mem_read(KERNEL_LOCK+4,4),'little')==0
    assert int.from_bytes(u.mem_read(top+64,2),'little')==slot+int(bool(widget))
    return rendered


assert render(0,1)==[b' 2.60']
assert render(1,0)==[]
assert render(1,1)==[f' 2.60+D{65*601+60:04X}'.encode()]
print('independent restore, four trampolines and UI return passed')

# Trace the actual table getter and task constructor through the two kernel
# calls. DevSvP01 is passed to the subsequent event object constructor.
def construct():
    task = Task(screen)
    u = task.u
    u.mem_write(WRAPPER, bytes(32))
    u.mem_write(0xc1800028, word(task.get(0x10053b2c)))
    u.reg_write(R, 0x50)
    u.reg_write(LR, 0x10021001)
    u.emu_start(0x101eea87, 0x10021000, count=12)
    assert u.reg_read(R) == DESCRIPTOR
    saved = bytes(u.mem_read(DESCRIPTOR, 28))
    u.emu_start(0x101b03f5, 0x10035fdc, count=300)
    assert u.reg_read(PC) == 0x10035fdc
    request = u.reg_read(R)
    assert task.get(request) == WRAPPER
    assert task.get(request+16) == STACK
    assert task.get(request+4)==0x20041 and task.get(request+8)==0x10172c61
    assert u.mem_read(request+48, 8) == b'POSTSERV'
    u.reg_write(R, 7)
    u.emu_start(u.reg_read(LR), 0x10035e6c, count=200)
    assert u.reg_read(PC) == 0x10035e6c
    assert u.reg_read(R) == 7 and task.get(WRAPPER+4)==ENTRY
    assert task.get(WRAPPER+12)==STACK and u.mem_read(WRAPPER+24,8)==b'POSTSERV'
    assert u.mem_read(DESCRIPTOR,26)==saved[:26]
    u.reg_write(SP,top)
    task.run()
    assert u.mem_read(WRAPPER+24,8)==b'POSTSERV' and task.get(SNAP)==TAG|0x98D5
    assert u.mem_read(DESCRIPTOR,26)==saved[:26]


construct()
for offset,raw in [(4,word(0)),(12,word(1024)),(24,b'FAIL'),(28,b'ELSE')]:
    task=Task(screen)
    task.u.mem_write(WRAPPER+offset, raw)
    before=task.u.mem_read(WRAPPER,32)
    task.run()
    assert task.u.mem_read(WRAPPER,32)==before and not task.paths
    assert task.banner().endswith('D0000')
task=Task(screen)
def conflict(u,addr,size,data):
    if task.loops==12:
        u.mem_write(WRAPPER+28,b'BUSY')
task.u.hook_add(UC_HOOK_CODE,conflict,begin=0x101b0382,end=0x101b0382)
task.run()
assert task.u.mem_read(WRAPPER+28,4)==b'BUSY' and not task.paths
print('task descriptor, OS creation, wrapper guards and lost ownership passed')


def measure_fs(image, fail=0):
    """Use original file wrappers, descriptor functions, dispatch and locks.
    Stub only the underlying RTOS/service boundary for the filesystem.
    """
    from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_INTR
    task = Task(image, native_fs=True)
    depth = {}
    reads = []
    active = [0]

    def service(cpu, number, unused):
        assert number == 2
        pc = cpu.reg_read(PC)
        assert task.get(pc-4)==0xef000006
        # ARM stubs save R4 and LR after any Thumb interworking veneer.
        addr = pc-20
        assert addr in (0x1003652c,0x10036504,0x10036384,0x10036338,0x10035e98)
        kernel(cpu, addr, 4, unused)

    def kernel(cpu, addr, size, unused):
        if addr == 0x10292360:
            active[0] = task.get(cpu.reg_read(R)+0x9c) & 255
            return
        req = task.get(cpu.reg_read(SP)+16)  # r4 saved by 0x1017318e
        op = active[0]
        depth[op] = max(depth.get(op,0),top-cpu.reg_read(SP))
        if addr==0x10036504:
            assert task.get(req+0x9c)&255 == op
            result = 7 if op==5 else 0
            if op==8:
                dst = task.get(req+0x28)
                count = task.get(req+0x30)
                data = b'RUN1' if not reads else b''
                if data:
                    cpu.mem_write(dst,data)
                cpu.mem_write(count,word(len(data)))
                reads.append(data)
            cpu.mem_write(req+0xa0,word(0xffffffff if op==fail else result))
        cpu.reg_write(R,0)

    def bounds(cpu, access, address, size, value, user):
        raise AssertionError(('stack guard',hex(address)))

    u=task.u
    u.mem_map(0xc2937000,0x1000)
    u.hook_add(UC_HOOK_INTR,service)
    # Simulate the initialized drive table consulted after LOG close.
    u.mem_write(task.get(0x102548d0),word(cfg+0x1000))
    u.mem_write(cfg+0x1004,word(cfg+0x2000))
    u.mem_write(cfg+0x2000,b"A:\0")
    for a in (0x10292360,):
        u.hook_add(UC_HOOK_CODE,kernel,begin=a,end=a)
    u.hook_add(UC_HOOK_MEM_WRITE,bounds,begin=top-STACK-256,end=top-STACK-1)
    task.run()
    print('stack at OS boundary',fail,depth)
    return task,depth


t,depth=measure_fs(screen)
assert t.snapshot()['stage']=='read_only'
assert depth[5]==408 and depth[8]==376 and depth[6]==376 and depth[16]==408
for operation, expected in [(5,'run_open'), (8,'run_read'), (6,'run_close')]:
    t,depth=measure_fs(screen,operation)
    assert t.snapshot()['stage']==expected and max(depth.values())<=408

live, live_report = build_live(stock)
assert live_report['imu_stack_delta']==0 and not live_report['shared_writes']
assert len(live_report['edits'])==1 and live_report['edits'][0]['size']==8
assert live[:0x455450]==stock[:0x455450] and live[0x455458:len(stock)-2]==stock[0x455458:-2]
for ui,en,stop in ((0,0,0),(1,1,0),(2,1,1),(255,0x100,0x10000)):
    msg=render(1,1,live,state=(ui,en,stop))[0].decode()
    assert msg.startswith(' 2.60+L')
    assert decode_live(msg)==dict(ui=ui,enable=min(en,2),stop=min(stop,2))
assert render(1,1,live,b'01')==[b' 1']
assert render(1,1,live,b'02.600')==[b' 2.600']
assert render(1,0,live)==[] and render(0,1,live)==[b' 2.60']
print('live-only UI, bounds and RAM write monitoring passed')

# Losing the wrapper during a read must still close the file exactly once.
task=Task(screen)
def lose_on_read(u,addr,size,user):
    u.mem_write(WRAPPER+28,b'LOST')
task.u.hook_add(UC_HOOK_CODE,lose_on_read,begin=CAM.natives['read'],end=CAM.natives['read'])
task.run()
assert task.paths==['RUN'] and task.events.count('close')==1
assert task.u.mem_read(WRAPPER+28,4)==b'LOST'

# Execute the actual stock store. A direct-literal-only scan missed this
# base-relative access in the original screen-history design.
t = Task(screen)
t.u.reg_write(R+4, t.get(0x101b0760))
t.u.reg_write(R, 0xb17e)
t.u.emu_start(0x101b04f1,0x101b04f2,count=1)
assert t.u.mem_read(base+2,2)==b'\x7e\xb1'
t.u.mem_write(base+2,b'\x5a\xa5')
t.run()
assert t.snapshot()['stage']=='read_only'
print('stock halfword writer reproduced and isolated')

t,depth=measure_fs(ll3)
assert t.get(top-8)==0x8f00 and depth[9]==568 and max(depth.values())==608
for failure in (9,):
    t,depth=measure_fs(ll3,failure)
    assert t.get(top-8)==0x8f00 and 9 in depth
for fault,stage in [('mounted_late','recovered'),('RUN_open','retry_open')]:
    t=Task(screen,fault).run(159)
    assert t.paths==['RUN'] and t.get(top-8)==(160<<16)|159
    assert t.snapshot()==dict(stage='run_open',ui=1,ticks=60)
    t=Task(screen,fault).run(610)
    assert t.paths==['RUN','RUN'] and not t.writes and not t.reads
    assert t.snapshot()==dict(stage=stage,ui=1,ticks=160)
    assert t.events.count('close')==int(stage=='recovered')
assert Task(ll3,'mounted_late').run(610).paths==['RUN','RUN','SKIP','LOG']
assert Task(screen,'partial_fd').run(610).paths==['RUN']
print('LL3 one-shot and History delayed open/close passed')


t=Task(screen)
before=t.u.mem_read(WRAPPER,32)
t.run()
assert t.u.mem_read(WRAPPER,32)==before and not report['wrapper_writes']
for address,value in [(TABLE,0),(TABLE,0xfffffff8),(TABLE,0xc1d80000),
                      (TABLE,USABLE_HEAP-216),(TABLE,HEAP_END-216),
                      (TABLE+4,0),(TABLE+4,6),(TABLE+4,0x4001),
                      (HEAP_DESC+12,0xc1902000),(HEAP_DESC+12,HEAP_END),
                      (WRAPPER,0),
                      (tcb+8,8),(tcb+12,0),(tcb+16,0),(tcb+20,0),
                      (tcb+32,1024),(tcb+32,top-USABLE_HEAP+8),
                      (tcb+43,0),(tcb+43,8),
                      (tcb+184,0xc1df0000),(tcb+184,USABLE_HEAP),
                      (tcb+184,HEAP_END+8),(tcb+184,top+1),
                      (tcb+184,0),(tcb+184,0xffffff00),(SNAP,0x98d5),(SNAP,TAG|65535)]:
    saved=bytes(t.u.mem_read(address,4))
    t.u.mem_write(address,word(value))
    assert t.banner().endswith('D0000'),hex(address)
    t.u.mem_write(address,saved)
# Re-entrant lock case: if CPU 0 already holds KERNEL_LOCK with depth=1,
# lookup must succeed and leave depth=1 + lock held (not unlock outer owner).
t.u.mem_write(KERNEL_LOCK,word(1))
t.u.mem_write(KERNEL_LOCK+4,word(1))
assert t.snapshot(expect_lock=(1,1))['stage']=='read_only'
assert t.get(KERNEL_LOCK)==1 and t.get(KERNEL_LOCK+4)==1
t.u.mem_write(KERNEL_LOCK,word(0))
t.u.mem_write(KERNEL_LOCK+4,word(0))
# Defense-in-depth post-read mutation test: simulate concurrent state/identity
# change right before the post-read check after ldr r2, [r1, #-4].
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
lookup_va = int(report['functions']['lookup'], 16)
lookup_off = lookup_va - CAM.base
dmb_addrs = [i.address for i in md.disasm(screen[lookup_off:lookup_off+544], lookup_va)
             if i.mnemonic == 'dmb']
assert len(dmb_addrs) == 2, dmb_addrs
pub_va = int(report['functions']['publish'], 16)
pub_off = pub_va - CAM.base
pub_dmbs = [i.address for i in md.disasm(screen[pub_off:pub_off+128], pub_va)
            if i.mnemonic == 'dmb']
assert len(pub_dmbs) == 4, pub_dmbs
for addr, val in [(tcb+43, 0), (tcb+43, 8), (tcb+12, 0), (tcb+16, 0),
                  (tcb+20, 0), (tcb+32, 1024), (tcb+8, 9), (tcb+184, top-8)]:
    saved = bytes(t.u.mem_read(addr, 4))
    hk = t.u.hook_add(UC_HOOK_CODE, lambda cpu, a, s, u, ad=addr, v=val: cpu.mem_write(ad, word(v)),
                      begin=dmb_addrs[1], end=dmb_addrs[1])
    assert t.banner().endswith('D0000'), (hex(addr), hex(val))
    t.u.hook_del(hk)
    t.u.mem_write(addr, saved)
assert t.snapshot()['stage']=='read_only'
print('Private frame, real heap bounds, kernel lock, re-entrancy and post-read races passed')


def kernel_frames():
    """Run stock TCB indexing, initial context, scheduler return and SVC entry."""
    from unicorn.arm_const import UC_ARM_REG_CPSR as CPSR, UC_ARM_REG_SPSR as SPSR
    t=Task(screen)
    u=t.u
    u.reg_write(CPSR,0x93)
    def arm(start, end):
        u.emu_start(start,end,count=100)
        assert u.reg_read(PC)==end,hex(u.reg_read(PC))

    assert t.get(0x1003c6bc)==TABLE+4
    u.reg_write(R+4,7)
    arm(0x1003c2d8,0x1003c2f0)
    assert u.reg_read(R+4)==tcb
    u.reg_write(R+11,1)
    arm(0x1003c558,0x1003c5b4)
    assert t.get(tcb+188)==top-76
    assert t.get(top-12)==0x33 and t.get(top-4)==0x10172c60
    u.reg_write(R+8,tcb)
    arm(0x10038b8c,0x10038bb0)
    # Skip optional scheduler callback, resume the exception return.
    arm(0x10038bb8,0x10172c60)
    assert u.reg_read(SP)==top and u.reg_read(R+1)==WRAPPER
    u.emu_start(0x10172c61,ENTRY-1,count=2)
    assert u.reg_read(PC)==ENTRY-1 and u.reg_read(SP)==top
    # Replay the vector in SVC mode with saved LR pointing after SVC 6.
    u.reg_write(CPSR,0x93)
    u.reg_write(SPSR,0x13)
    u.reg_write(LR,0x10036518)
    u.reg_write(R+12,t.get(0x10036524))
    arm(0x10034148,0x10039140)
    assert u.reg_read(SP)==top-28
    print('Stock task return SP and 28-byte SVC entry verified')


kernel_frames()

# At the recheck deadline, changed UI/sensor state must suppress further I/O.
for fault,stage in [('RUN_close','retry_close'),('sensor','retry_sensor'),('ui','retry_ui')]:
    t=Task(screen,'mounted_late')
    def change(cpu,addr,size,unused):
        if t.loops==120:
            if fault=='ui':
                cpu.mem_write(phase,b'\\0')
            elif fault=='sensor':
                t.fault='retry_failure'
            else:
                t.fault=fault
    t.u.hook_add(UC_HOOK_CODE,change,begin=0x101b0382,end=0x101b0382)
    t.run(200)
    assert t.snapshot()['stage']==stage
    assert len(t.paths)==(2 if fault=='RUN_close' else 1) and not t.writes
