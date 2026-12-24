# SPDX-License-Identifier: LicenseRef-Wonder-Lantern-Community
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Starlight View (photo live-view timing assist) for Nikon Z50 C 2.60.

Standalone card-patch implementation requiring no menu framework or C toolchain:
  - Hooks Z50's live-view timing apply function 0x1010D9C0 (8-byte call-free,
    4-byte aligned prologue: `7cb5 0546 e849 e84c`), handling ONLY calls from
    0x100BE793 with the stock message buffer 0xC237F424.
  - Copies the 72-byte (0x48) timing message onto the stack and replaces Tv
    (+0x0C, units 1/192 s) with:
      1 = Low     1/15 s (Tv = 750 -> Z50 0x1011F66C returns 14.985 fps)
      2 = Normal  1/8 s  (Tv = 576 -> Z50 0x1011F66C returns  7.493 fps)
      3 = High    1/4 s  (Tv = 384 -> Z50 0x1011F66C returns  3.746 fps)
  - Never modifies sensor registers, exposure settings, JPEG/NEF encoding, or
    movie encoding. Preserves stock timing whenever stock already chose a
    longer exposure (Tv <= target), policy (+0x30) != 0, units (+0x08) != 192,
    sensor mode (REQUEST+0) is outside {5, 6, 7, 8}, VIEW_KIND is outside
    {0, 7}, or UI_SERVICE_PHASE is outside {1, 2}.
  - Note: Z50 C 2.60 SW0 (half/full shutter word) and REC (movie rec byte) are
    not yet mapped; camera_verified remains False.
"""
import struct

from ...assembly import assemble, constant as c, invoke as n, jump

# Verified Z50 C 2.60 addresses
SITE = 0x1010D9C0
STOCK = bytes.fromhex('7cb50546e849e84c')  # push {r2-r6,lr}; mov r5,r0; ldr r1,=REQ; ldr r4,=REQ
RESUME = SITE + len(STOCK)
CALLER = 0x100BE793                        # sole BL caller @ 0x100BE78E
REQUEST = 0xC18FAE0C                       # verified literal @ 0x1010DD68
MESSAGE = 0xC237F424                       # 0xC237F33C + 0xE4 + 4 @ 0x100BE78A
MSG_BYTES = 0x48                           # 72-byte message copied at 0x100BE7B8

# Verified Z50 message offsets (from 0x1010D9C0 & 0x1011F66C)
MSG_UNITS = 0x08                           # u32: must equal 192 (0xC0)
MSG_TV = 0x0C                              # u32: Tv in 1/192 s units
MSG_SETTING = 0x1C                         # u8: timing table setting
MSG_POLICY = 0x30                          # u8: 0 = follow Tv (0x1011F724)

# Modes (index 0..3 -> Tv in 1/192 s)
LABELS = ('OFF', 'Low  1/15 s', 'Normal  1/8 s', 'High  1/4 s')
TV = (0, 750, 576, 384)
TV_MIN_UNITS = 192
TV_MAX_STOCK = 2496

# State block layout (32 bytes, writable inside card tail RAM)
ST_SELECTED = 0    # u32: 0=OFF, 1=Low, 2=Normal, 3=High
ST_RESERVED = 4    # u32: reserved
ST_LAST_NZ = 8     # u32: last nonzero mode for toggle
ST_HITS = 12       # u32: count of Tv overrides applied
ST_LAST_TV = 16    # u32: last original Tv overridden
ST_LAST_MODE = 20  # u32: last REQUEST+0 mode seen on override
ST_BYTES = 32

SIZES = dict(
    star_get=32,
    star_set=48,
    star_toggle=80,
    star_active=160,
    star_timing=288,
)


def _sources(f, st, tv_tbl, p):
    view_kind = p.data['view_kind']
    ui_phase = p.data['ui_service_phase']
    call = lambda name: n(f[name])

    code = {}

    # star_get() -> r0 = state*
    code['star_get'] = f"{c('r0', st)}bx lr;"

    # star_set(r0 = mode 0..3) -> r0 = accepted mode
    code['star_set'] = f'''
        cmp r0,#3; it hi; movhi r0,#0;
        {c('r1', st)}str r0,[r1,#{ST_SELECTED}];
        cbz r0,ss_done;
        str r0,[r1,#{ST_LAST_NZ}];
    ss_done:
        dmb ish; bx lr;
    '''

    # star_toggle() -> toggles OFF <-> last nonzero mode (default 2 = Normal)
    code['star_toggle'] = f'''
        push {{r4,lr}};
        {c('r4', st)}
        ldr r1,[r4,#{ST_SELECTED}]; cbnz r1,st_off;
        ldr r1,[r4,#{ST_LAST_NZ}]; subs r1,#1; cmp r1,#2;
        it hi; movhi r1,#1; adds r1,#1; b st_put;
    st_off:
        movs r1,#0;
    st_put:
        str r1,[r4,#{ST_SELECTED}]; dmb ish;
        mov r0,r1; pop {{r4,pc}};
    '''

    # star_active() -> r0 = 1..3 when Starlight should apply, 0 otherwise.
    # Checks mode in 1..3, REQUEST+0 in {5, 6, 7, 8} (Z50 variable-rate LV modes),
    # UI_SERVICE_PHASE in {1, 2}, VIEW_KIND in {0, 7}.
    code['star_active'] = f'''
        push {{r4,lr}};
        {c('r0', st)}ldr r4,[r0,#{ST_SELECTED}];
        subs r4,#1; cmp r4,#2; bhi sa_no;
        {c('r1', REQUEST)}ldrb r0,[r1];
        subs r0,#5; cmp r0,#3; bhi sa_no;
        {c('r1', ui_phase)}ldrb r0,[r1];
        subs r0,#1; cmp r0,#1; bhi sa_no;
        {c('r1', view_kind)}ldrb r0,[r1];
        cmp r0,#0; beq sa_ok; cmp r0,#7; bne sa_no;
    sa_ok:
        adds r0,r4,#1; pop {{r4,pc}};
    sa_no:
        movs r0,#0; pop {{r4,pc}};
    '''

    # Hook at 0x1010D9C0: intercept ONLY caller 0x100BE793 with MESSAGE 0xC237F424.
    # Stack alignment: push {r0-r6, lr} (32 B) + sub sp, #72 = 104 B (8-byte aligned).
    code['star_timing'] = f'''
        push {{r0-r6,lr}};
        mov r4,r0;
        {c('r1', CALLER)}cmp lr,r1; bne st_stock;
        {call('star_active')}cmp r0,#0; beq st_stock;
        {c('r1', MESSAGE)}cmp r1,r4; bne st_stock;
        {c('r1', tv_tbl)}ldrh r5,[r1,r0,lsl #1];
        sub sp,#{MSG_BYTES};
        movs r1,#0;
    st_copy:
        ldr r2,[r4,r1]; str r2,[sp,r1];
        adds r1,#4; cmp r1,#{MSG_BYTES}; blo st_copy;
        ldrb r0,[sp,#{MSG_POLICY}]; cmp r0,#0; bne st_reject;
        ldr r0,[sp,#{MSG_UNITS}]; cmp r0,#{TV_MIN_UNITS}; bne st_reject;
        ldr r0,[sp,#{MSG_TV}]; cmp r0,r5; ble st_reject;
        movw r1,#{TV_MAX_STOCK}; cmp r0,r1; bhi st_reject;
        {c('r2', st)}
        str r0,[r2,#{ST_LAST_TV}];
        {c('r1', REQUEST)}ldrb r1,[r1]; str r1,[r2,#{ST_LAST_MODE}];
        ldr r1,[r2,#{ST_HITS}]; adds r1,#1; str r1,[r2,#{ST_HITS}];
        str r5,[sp,#{MSG_TV}];
        mov r0,sp; bl st_replay;
        add sp,#{MSG_BYTES + 8};
        pop {{r2-r6,pc}};
    st_reject:
        add sp,#{MSG_BYTES};
    st_stock:
        pop {{r0-r6,lr}};
    st_replay:
        push {{r2-r6,lr}};
        mov r5,r0;
        {c('r1', REQUEST)}mov r4,r1;
        .balign 4; ldr.w pc,[pc,#0]; .word {RESUME | 1};
    '''
    return code


def add_starlight(plan, *, default_mode=2):
    """Install Z50 Starlight View with default_mode in {0, 1, 2, 3}."""
    if default_mode not in (0, 1, 2, 3):
        raise ValueError(f'Invalid Starlight mode {default_mode!r}; expected 0..3')
    if plan.image.read(SITE, len(STOCK)) != STOCK:
        raise ValueError(f'Unexpected Z50 stock bytes at live_timing ({SITE:#x})')
    lit_req = plan.image.words(0x1010DD68, 1)[0]
    if lit_req != REQUEST:
        raise ValueError(f'Unexpected Z50 REQUEST literal @ 0x1010DD68: {lit_req:#x}')

    init_nz = default_mode if default_mode else 2
    st = plan.alloc(struct.pack('<8I', default_mode, 0, init_nz, 0, 0, 0, 0, 0))
    tv_tbl = plan.alloc(struct.pack('<4H', *TV))
    f = {name: plan.alloc(bytes(size)) for name, size in SIZES.items()}

    for name, src in _sources(f, st, tv_tbl, plan.profile).items():
        plan.put(f[name], assemble(src, f[name], SIZES[name]))

    plan.edit(SITE, jump(SITE, f['star_timing'], len(STOCK)),
              'Z50 starlight: photo LV timing assist', STOCK)

    plan.features['starlight'] = dict(
        mode='direct-timing-hook',
        default_mode=default_mode,
        default_label=LABELS[default_mode],
        modes=list(LABELS),
        tv192=list(TV),
        site=hex(SITE),
        caller=hex(CALLER),
        request=hex(REQUEST),
        message=hex(MESSAGE),
        msg_bytes=MSG_BYTES,
        state=hex(st),
        functions={k: hex(v | 1) for k, v in f.items()},
        sw0_guard=False,
        rec_guard=False,
        histogram_guard=False,
        camera_verified=False,
    )
