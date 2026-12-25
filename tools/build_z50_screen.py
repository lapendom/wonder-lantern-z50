"""Offline-only Z50 C2.60 boot history instrument. No patch execution."""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from z30_extensions import container, restore_check
from z30_extensions.assembly import assemble, constant as c, invoke, jump
from z30_extensions.plan import Plan
from z30_extensions.platform import profile

# Only the task writes its own extended frame. UI reads the TCB array and
# snapshot under the kernel's re-entrant lock (with IRQs disabled) and verifies
# heap bounds, identity, and state before returning a snapshot.
WRAPPER = 0xC1D49A40
TABLE = 0xC18FFF98
HEAP_START = 0xC29F0000
HEAP_END = 0xC9200000
HEAP_DESC = 0xC297939C  # +8 aligned_start, +12 usable_start
KERNEL_LOCK = 0xC2975368
IRQ_SAVE = 0x1003B120
IRQ_RESTORE = 0x1003B130
LOCK_ACQUIRE = 0x10036780
LOCK_RELEASE = 0x10036808
MAX_TASKS_CAP = 0x4000
TAG = 0xD3500000
DESCRIPTOR = 0xC18FE7EC
STACK = 0x800
ENTRY = 0x101B00B1
PREFIX = int.from_bytes(b'POST', 'little')
SUFFIX = int.from_bytes(b'SERV', 'little')
CAM = profile.get('z50-c2.60')
STAGES = ('unseen entry idle samples sensor_error wait_ui timeout run_open run_read '
          'run_length run_token eof_read eof_extra run_close skip_open skip_close '
          'read_only retry_open retry_close recovered retry_ui retry_sensor').split()
STRIDE = 601  # exact sample count 0..600, four phase buckets per stage
ENTRY_LABEL = TAG | (STAGES.index('entry')*4*STRIDE)
WINDOWS = {
    0x101B00B0: '86b08648002640f2e838',
    0x101B015C: '006ac2f7eefd0ee1',
    0x101B0190: 'fff781fc0128c7d1',
    0x10475450: 'f8b50d0014460746',
}


def decode_live(code):
    raw = code.upper().split('+')[-1]
    if (len(raw) != 5 or raw[0] != 'L'
            or any(x not in '0123456789ABCDEF' for x in raw[1:3])
            or any(x not in '012' for x in raw[3:])):
        raise ValueError('Expected LhhES with E,S = 0, 1 or 2 (other)')
    return dict(ui=int(raw[1:3],16), enable=int(raw[3]), stop=int(raw[4]))


def decode(code):
    raw = code.upper().split('+')[-1]
    if len(raw) != 5 or raw[0] != 'D' or any(x not in '0123456789ABCDEF' for x in raw[1:]):
        raise ValueError('Expected Dxxxx')
    n = int(raw[1:], 16)
    bucket, count = divmod(n, STRIDE)
    stage, ui = divmod(bucket, 4)
    if stage >= len(STAGES) or (not stage and n):
        raise ValueError('Invalid snapshot')
    return dict(stage=STAGES[stage], ui=None if stage < 3 else (ui if ui < 3 else 'other'),
                ticks=count)


def stage_code(name, publish):
    # r4 = successful samples (0..600), r5 = saturated phase.
    # No cross-task pointer publication.
    return f'''
        movw r0,#{STRIDE}; mla r0,r5,r0,r4;
        movw r1,#{STAGES.index(name)*4*STRIDE}; add r0,r1;
        mov r1,r6; {invoke(publish)}
    '''


def build(stock):
    if hashlib.sha256(stock).hexdigest() != CAM.stock_sha256:
        raise ValueError('Requires exact Z50 stock EG')
    plan = Plan(stock, profile=CAM)
    if (plan.image.words(0x10053b2c,1) != (DESCRIPTOR-80*28,)
            or plan.image.words(DESCRIPTOR,4) != (2,34,STACK,0)
            or plan.image.read(DESCRIPTOR+16,8) != b'POSTSERV'
            or plan.image.words(0x101b074c,2) != (WRAPPER+0x84,ENTRY)
            or plan.image.read(0x101b04f0,2) != bytes.fromhex('6080')
            or plan.image.words(0x1002038c,2) != (HEAP_START,HEAP_END)
            or plan.image.words(0x1003c69c,1) != (KERNEL_LOCK,)
            or plan.image.words(0x1003a038,1) != (HEAP_DESC,)):
        raise ValueError('Unexpected task or kernel layout')
    natives, data = CAM.natives, CAM.data
    success = data['fs_success']
    paths = {key: plan.alloc(b'A:\\Z50\\WL.' + key.encode() + b'\0')
             for key in ('RUN', 'SKIP')}
    functions = {}

    def emit(name, code, size, site=None):
        addr = plan.alloc(bytes(size))
        plan.put(addr, assemble(code, addr, size))
        functions[name] = hex(addr)
        if site:
            old = bytes.fromhex(WINDOWS[site])
            plan.edit(site, jump(site, addr, len(old)), name, expected=old)
        return addr

    def call(k):
        return invoke(natives[k])

    def status(bad):
        return f"{c('r1', success)} cmp r0,r1; bne {bad};"

    def opening(key, failure='open_failed'):
        return f"""
            mov r0,sp; movs r1,#48; {call('memset')}
            mvn r0,#0; str r0,[sp,#8];
            mov r0,sp; {c('r1', paths[key])} {call('set_path')}
            mov r0,sp; movs r1,#0; movs r2,#0; {call('open')} {status(failure)}
        """

    def read(n):
        return f"""
            mvn r0,#0; str r0,[sp,#56];
            mov r0,sp; add r1,sp,#48; movs r2,#{n}; add r3,sp,#56;
            {call('read')} {status('close_failed')}
        """

    publish = emit('publish', f"""
        {c('r2', WRAPPER)}
        ldr r3,[r2,#4]; {c('r12',ENTRY)} cmp r3,r12; bne blocked;
        ldr r3,[r2,#12]; cmp r3,#{STACK}; bne blocked;
        ldr r3,[r2,#24]; {c('r12',PREFIX)} cmp r3,r12; bne blocked;
        ldr r3,[r2,#28]; {c('r12',SUFFIX)} cmp r3,r12; bne blocked;
        movt r0,#{TAG>>16}; dmb ish; str r0,[r1,#4]; dmb ish; bx lr;
        blocked: movs r0,#0; str r0,[r1,#4]; dmb ish; movw r0,#0x8000; str r0,[r1]; dmb ish; bx lr;
    """, 128)

    # No arbitrary RAM search. Hold IRQ-off + kernel lock 0xC2975368 so TCB
    # creation, deletion, and stack_free cannot race with this lookup. Restrict
    # both derived reads to the real kernel heap [0xC29F0000, 0xC9200000] and
    # the initialized usable heap start *(0xC297939C+12).
    lookup = emit('lookup', f"""
        push {{r4-r6,lr}};
        {invoke(IRQ_SAVE, thumb=False)} mov r4,r0;
        {c('r0',KERNEL_LOCK)} {invoke(LOCK_ACQUIRE, thumb=False)}
        movs r5,#0;
        {c('r0',WRAPPER)}
        ldr r1,[r0,#4]; {c('r2',ENTRY)} cmp r1,r2; bne absent;
        ldr r1,[r0,#12]; cmp r1,#{STACK}; bne absent;
        ldr r1,[r0,#24]; {c('r2',PREFIX)} cmp r1,r2; bne absent;
        ldr r1,[r0,#28]; {c('r2',SUFFIX)} cmp r1,r2; bne absent;
        ldr r3,[r0]; uxth r1,r3; cmp r1,#0; beq absent;
        {c('r0',TABLE)} ldr r2,[r0,#4]; cmp r2,#0; beq absent;
        movw r12,#{MAX_TASKS_CAP}; cmp r2,r12; bhi absent;
        cmp r1,r2; bhi absent;
        ldr r0,[r0]; tst r0,#3; bne absent;
        {c('r6',HEAP_DESC)} ldr r6,[r6,#12];
        {c('r12',HEAP_START)} cmp r6,r12; blo absent;
        {c('r12',HEAP_END-216)} cmp r6,r12; bhi absent;
        cmp r0,r6; blo absent;
        cmp r0,r12; bhi absent;
        mov.w r12,#216; mul r2,r2,r12;
        {c('r12',HEAP_END)} subs r12,r12,r0; cmp r2,r12; bhi absent;
        subs r1,#1; movs r2,#216; mla r0,r1,r2,r0;
        ldr r1,[r0,#8]; cmp r1,r3; bne absent;
        ldr r1,[r0,#12]; {c('r2',WRAPPER)} cmp r1,r2; bne absent;
        ldr r1,[r0,#20]; {c('r2',0x10172c61)} cmp r1,r2; bne absent;
        ldr r1,[r0,#16]; {c('r2',0x20041)} cmp r1,r2; bne absent;
        ldrb r1,[r0,#43]; cmp r1,#1; blo absent; cmp r1,#7; bhi absent;
        ldr r12,[r0,#32]; cmp r12,#{STACK}; blo absent;
        ldr r1,[r0,#184]; tst r1,#7; bne absent;
        cmp r1,r6; bls absent;
        {c('r2',HEAP_END)} cmp r1,r2; bhi absent;
        subs r2,r1,r6; cmp r12,r2; bhi absent;
        dmb ish; ldr r2,[r1,#-4]; dmb ish;
        ldr r12,[r0,#184]; cmp r12,r1; bne absent;
        ldr r1,[r0,#8]; cmp r1,r3; bne absent;
        ldrb r1,[r0,#43]; cmp r1,#1; blo absent; cmp r1,#7; bhi absent;
        ldr r1,[r0,#12]; {c('r12',WRAPPER)} cmp r1,r12; bne absent;
        ldr r1,[r0,#20]; {c('r12',0x10172c61)} cmp r1,r12; bne absent;
        ldr r1,[r0,#16]; {c('r12',0x20041)} cmp r1,r12; bne absent;
        ldr r1,[r0,#32]; cmp r1,#{STACK}; blo absent;
        lsrs r1,r2,#16; movw r0,#{TAG>>16}; cmp r1,r0; bne absent;
        uxth r0,r2; movw r1,#{len(STAGES)*4*STRIDE}; cmp r0,r1; bhs absent;
        mov r5,r0;
        absent:
        {c('r0',KERNEL_LOCK)} {invoke(LOCK_RELEASE, thumb=False)}
        mov r0,r4; {invoke(IRQ_RESTORE, thumb=False)}
        mov r0,r5; pop {{r4-r6,pc}};
    """, 544)

    def mark(stage):
        code = stage_code(stage, publish)
        # If publication fails during RUN/SKIP, close any open file before
        # stopping. Don't start another I/O transaction on stale ownership.
        if stage in ('run_open', 'skip_open', 'retry_open'):
            return code + 'ldr r0,[r6]; tst r0,#0x8000; bne out;'
        if stage in ('run_read', 'run_length', 'run_token', 'eof_read',
                     'eof_extra', 'run_close', 'skip_close', 'retry_close'):
            return code + 'ldr r0,[r6]; tst r0,#0x8000; bne close_failed;'
        return code

    # Borrow no global state for the machine. Private task SP+24 holds count
    # and terminal bit. r1 is the sensor result. Idle bypasses this function.
    phase = f"{c('r0', data['ui_service_phase'])} ldrb r5,[r0]; cmp r5,#3; it hi; movhi r5,#3;"
    inspect = emit('inspect', f"""
        push {{r4-r6,lr}}; sub sp,#64; mov r6,r0; ldrh r4,[r6];
        tst r4,#0x8000; bne out; {phase}
        ldrh r2,[r6,#2]; cmp r2,#0; bne retry;
        cmp r1,#1; beq sample; {mark('sensor_error')} b freeze;
        sample: adds r4,#1; str r4,[r6]; cmp r4,#60; bhs ready;
        {mark('samples')} b out;
        ready: cmp r4,#600; blo eligible; {mark('timeout')} b freeze;
        eligible: movs r0,#10; udiv r2,r4,r0; mls r2,r2,r0,r4; cmp r2,#0; bne out;
        cmp r5,#1; beq attempt; cmp r5,#2; beq attempt;
        {mark('wait_ui')} b out;
        attempt: {mark('run_open')} {opening('RUN','first_miss')}
        {mark('run_read')} {read(5)}
        {mark('run_length')} ldr r0,[sp,#56]; cmp r0,#4; bne close_failed;
        {mark('run_token')} ldr r0,[sp,#48]; {c('r1', int.from_bytes(b'RUN1','little'))}
        cmp r0,r1; bne close_failed;
        {mark('eof_read')} {read(1)}
        {mark('eof_extra')} ldr r0,[sp,#56]; cmp r0,#0; bne close_failed;
        {mark('run_close')} mov r0,sp; {call('close')} {status('freeze')}
        {mark('skip_open')} {opening('SKIP')}
        {mark('skip_close')} mov r0,sp; {call('close')} {status('freeze')}
        {mark('read_only')} b freeze;
        first_miss: ldr r0,[sp,#8]; cmp r0,#0; bge release;
        cmp r4,#500; bhs freeze;
        adds r0,r4,#100; strh r0,[r6,#2]; b out;
        retry: cmp r1,#1; beq advance; {mark('retry_sensor')} b freeze;
        advance: adds r4,#1; strh r4,[r6]; cmp r4,r2; blo out;
        cmp r5,#1; beq second; cmp r5,#2; beq second;
        {mark('retry_ui')} b freeze;
        second: {mark('retry_open')} {opening('RUN')}
        {mark('retry_close')} mov r0,sp; {call('close')} {status('freeze')}
        {mark('recovered')} b freeze;
        open_failed: ldr r0,[sp,#8]; cmp r0,#0; blt freeze; release: {call('fd_close')} b freeze;
        close_failed: mov r0,sp; {call('close')}
        freeze: orr r4,r4,#0x8000; str r4,[r6];
        out: add sp,#64; pop {{r4-r6,pc}};
    """, 1600)
    emit('entry', f"""
        sub sp,#32; movs r6,#0; str r6,[sp,#24];
        str r6,[sp,#28]; add r1,sp,#24;
        movw r0,#{STAGES.index('entry')*4*STRIDE}; {invoke(publish)}
        {c('r0',plan.image.words(0x101b02cc,1)[0])} movs r6,#0; movw r8,#1000;
        ldr.w pc,=0x101b00bb;
    """, 64, 0x101B00B0)
    emit('idle', f"""
        ldr r1,[sp,#24]; cmp r1,#0; bne sleep;
        ldr r1,[sp,#28]; {c('r2', ENTRY_LABEL)} cmp r1,r2; bne sleep;
        push {{r0,r1}}; add r1,sp,#32; movw r0,#{STAGES.index('idle')*4*STRIDE};
        {invoke(publish)} pop {{r0,r1}};
        sleep: ldr r0,[r0,#32]; {invoke(0x10172d3e)}
        ldr.w pc,=0x101b0383;
    """, 80, 0x101B015C)
    emit('tick', f"""
        push {{r4,r5}}; {call('accel_read')} mov r4,r0;
        mov r1,r0; add r0,sp,#32; {invoke(inspect)}
        mov r0,r4; pop {{r4,r5}}; cmp r0,#1; bne fail;
        ldr.w pc,=0x101b0199; fail: ldr.w pc,=0x101b0129;
    """, 80, 0x101B0190)
    orig = emit('orig', """
        push {r3-r7,lr}; mov r4,r2; mov r7,r0; movs r5,r1;
        .balign 4; ldr.w pc,[pc,#0]; .word 0x10475459;
    """, 24)
    emit('screen', f"""
        cmp r1,#0; beq pass; ldrh r3,[r2]; cmp r3,#1; bne pass;
        push {{r4-r7,lr}}; sub sp,#36; mov r4,r0; mov r5,r1; mov r6,r2;
        mov r7,sp; movs r3,#16;
        copy: ldrb r0,[r4],#1; cbz r0,tag; strb r0,[r7],#1; subs r3,#1; bne copy;
        tag: movs r0,#43; strb r0,[r7],#1; movs r0,#68; strb r0,[r7],#1;
        {invoke(lookup)} movs r2,#4;
        digit: ubfx r1,r0,#12,#4; cmp r1,#10; blo numeric; adds r1,#7;
        numeric: adds r1,#48; strb r1,[r7],#1; lsls r0,r0,#4;
        subs r2,#1; bne digit;
        movs r0,#0; strb r0,[r7]; mov r0,sp; mov r1,r5; mov r2,r6;
        {invoke(orig)} add sp,#36; pop {{r4-r7,pc}};
        pass: {c('r12',orig|1)} bx r12;
    """, 240, 0x10475450)
    image, report = plan.finish()
    changed = {CAM.base + int(e['offset'],16): e['size'] for e in report['edits']}
    if changed != {k: len(bytes.fromhex(v)) for k,v in WINDOWS.items()}:
        raise ValueError('Unexpected edit window')
    check = restore_check.check_resident(stock, image, report)
    if not check.ok or len(image) >= 32*1024**2 or binascii.crc_hqx(image,0):
        raise ValueError(check.describe())
    report.update(variant='screen-history-v4', retry_samples=100, private_deadline_offset=26, profile=CAM.key, flash_approved=False,
                  snapshot='entry_sp-4', tcb_table=hex(TABLE), wrapper_writes=False, ownership_verified=False,
                  tcb_heap_range=[hex(HEAP_START), hex(HEAP_END)], heap_desc=hex(HEAP_DESC),
                  kernel_lock=hex(KERNEL_LOCK), lock_verified_static=True,
                  stack_request=STACK, stack_margin_verified=False,
                  limitations=['Kernel lock call from UI task and task high-water mark unverified on hardware'],
                  fs_access='read-only RUN and SKIP', stride=STRIDE, stages=STAGES, functions=functions, restore=check.describe())
    return image, report



def build_live(stock):
    """One version hook. Sample volatile inputs without retaining them."""
    if hashlib.sha256(stock).hexdigest() != CAM.stock_sha256:
        raise ValueError('Requires exact Z50 stock EG')
    plan = Plan(stock, profile=CAM)
    imu, = plan.image.words(0x101B02C8, 1)
    ui, = plan.image.words(0x10418E00, 1)
    if imu != 0xC1808EFC or ui != CAM.data['ui_service_phase']:
        raise ValueError('Unexpected status base')
    site = 0x10475450
    orig = plan.alloc(bytes(24))
    plan.put(orig, assemble("""
        push {r3-r7,lr}; mov r4,r2; mov r7,r0; movs r5,r1;
        .balign 4; ldr.w pc,[pc,#0]; .word 0x10475459;
    """, orig, 24))
    hook = plan.alloc(bytes(208))
    # Bound the copy to exactly five bytes; use stock path for other lengths.
    # 20 saved + 12 local = 32 B. LhhES: phase byte, enable, stop.
    plan.put(hook, assemble(f"""
        cmp r1,#0; beq pass; ldrh r3,[r2]; cmp r3,#1; bne pass;
        push {{r4-r7,lr}}; sub sp,#12; mov r4,r0; mov r5,r1; mov r6,r2;
        movs r3,#0; mov r7,sp;
        copy: ldrb r0,[r4,r3]; cbz r0,other; strb r0,[r7],#1;
        adds r3,#1; cmp r3,#5; blo copy;
        ldrb r0,[r4,#5]; cbnz r0,other;
        movs r0,#43; strb r0,[r7],#1; movs r0,#76; strb r0,[r7],#1;
        {c('r0',ui)} ldrb r1,[r0]; movs r2,#4;
        digit: lsr.w r0,r1,r2; and r0,r0,#15; cmp r0,#10; blo numeric; adds r0,#7;
        numeric: adds r0,#48; strb r0,[r7],#1; subs r2,#4; bpl digit;
        {c('r0',imu)} ldr r1,[r0,#16]; ldr r2,[r0,#8];
        cmp r1,#2; it hi; movhi r1,#2; adds r1,#48; strb r1,[r7],#1;
        cmp r2,#2; it hi; movhi r2,#2; adds r2,#48; strb r2,[r7],#1;
        movs r0,#0; strb r0,[r7]; mov r0,sp; mov r1,r5; mov r2,r6;
        {invoke(orig)} add sp,#12; pop {{r4-r7,pc}};
        other: mov r0,r4; add sp,#12; pop.w {{r4-r7,lr}};
        pass: {c('r12',orig|1)} bx r12;
    """, hook, 208))
    plan.edit(site, jump(site,hook), 'screen', expected=bytes.fromhex(WINDOWS[site]))
    image, report = plan.finish()
    check = restore_check.check_resident(stock,image,report)
    off = site-CAM.base
    if (not check.ok or binascii.crc_hqx(image,0) or len(image)>=32*1024**2
            or image[:off]!=stock[:off] or image[off+8:len(stock)-2]!=stock[off+8:-2]):
        raise ValueError('Unexpected live screen image')
    report.update(variant='screen-live', profile=CAM.key, flash_approved=False,
                  imu_stack_delta=0, ui_extra_stack=32, shared_writes=False,
                  history=False, fs_access='none', restore=check.describe(),
                  functions=dict(screen=hex(hook),orig=hex(orig)))
    return image, report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--decode')
    variant = parser.add_mutually_exclusive_group()
    variant.add_argument('--live', action='store_true', help='Default: live UI, no task hooks')
    variant.add_argument('--history', action='store_true', help='Experimental private stack snapshot, offline only')
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.decode:
        print((decode_live if args.decode.upper().split('+')[-1].startswith('L') else decode)(args.decode))
    else:
        if not args.source or not args.output:
            parser.error('Need --source and --output')
        _, stock = container.extract_any_eg(args.source.read_bytes())
        image, report = (build if args.history else build_live)(stock)
        args.output.mkdir(parents=True, exist_ok=False)
        dest = args.output / ('Z50-history-recheck.eg.offline' if args.history else 'Z50-live.eg.offline')
        dest.write_bytes(image)
        if dest.read_bytes() != image:
            raise IOError('Readback mismatch')
        (args.output / 'report.json').write_text(json.dumps(report, indent=2)+'\n')
        print(len(image), report['sha256'], report['restore'])
