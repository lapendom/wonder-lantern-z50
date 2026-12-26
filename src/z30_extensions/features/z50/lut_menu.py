# SPDX-License-Identifier: LicenseRef-Wonder-Lantern-Community
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Standalone Setup Menu entry & scrollable Photo LUT picker for Nikon Z50 C 2.60.

Appends one ASCII entry row ("Photo LUT: <active>") to Z50's stock Setup Menu
(0xC183BBA0, row 41, right after Firmware Version) opening a 17-row scrollable
choice page (OFF + LUT01..LUT16) backed by Z50's native list widget engine:
  - Uses pure ASCII dynamic text (widget kind 2, flags 0x1201/0x1209) so it
    renders cleanly in Simplified Chinese, English, Japanese, and all other Z50
    languages on the no-CJK loader-lite (C 2.60+LL5) resident without flashing.
  - Allocates the 44-byte owned page object directly in card-tail RAM (never
    touches page-0 RAM where Z50's loader_cell lives).
  - Parents the picker page directly to Z50's tab container (0xC183770C, depth 2),
    matching stock leaf pages so back button, sidebar, dial, keys, and touch all
    work natively with only 4 call-free hooks (getter, row, route, rows_build).
"""
import struct

from ...assembly import assemble, constant as c, invoke as n, jump

# Verified Z50 C 2.60 scatter-RAM menu objects & metadata
PAGE_TABLE = 0xC18376E0
TAB_CONTAINER = 0xC183770C        # Page 1: top-level tab container
SETUP_OBJECT = 0xC183BBA0         # Page 400 (0x190): Setup Menu
SETUP_META = 0xC187D0D8           # Setup Menu metadata header in scatter RAM
STOCK_SETUP_ROWS = 41
LEAF_OBJECT = 0xC1837DEC          # Page 41 (0x029): stock leaf page (flags=0x1008, back icon)
LEAF_EV_TABLE = 0x11239AF0        # 14-row stock leaf event table ending with 0x307
SEED_RECORD_BYTES = 32            # Z50 Setup Menu vtable is 8 words (words 5..7 non-zero!)

# Owned page & control identifiers (verified unused across all 931 Z50 stock pages)
PAGE_INDEX = 955
ENTRY_ID = 0x2333
FIRST_ROW_ID = 0x2400
LUT_ROWS = 17                     # Row 0 = OFF, Rows 1..16 = LUT01..LUT16
MAX_ROWS = 8
ROW_TOP, ROW_PITCH = 62, 52

# Free Z50 dynamic text slots (0..299 table; stock uses 0..199, 200..299 unused)
ENTRY_SLOT = 200
TITLE_SLOT = 202
EMPTY_SLOT = 203
ROW_LABEL_BASE = 204              # 204..220 (17 dedicated label slots, 1 per row)
ROW_MARK_BASE = 221               # 221..237 (17 dedicated '*' mark slots, 1 per row)

# Verified Z50 C 2.60 UI event codes & navigation handlers
EV_ACTIVATE = (0x24A, 0x24F, 0x263, 0x270)   # RIGHT, OK, DIAL_RIGHT, TOUCH_UP
EV_STAY = 0x3A4
EV_BACK = 0x3A5
EV_TERM = 0x307
NAV_HANDLERS = frozenset({
    0x1041CE07, 0x1041CE13, 0x1041CE1F, 0x1041CE21,
    0x1041CE23, 0x1041CE25, 0x1041CE4B, 0x1041CE87,
})

# Verified Z50 C 2.60 native UI helpers
TEXT_ASCII = 0x10413658           # (cstr, slot, style=0)
WIDGET_FIND = 0x1041298C          # (id, root) -> widget* (b.w 0x102acb82)
WIDGET_INVAL = 0x104129A2         # (widget) -> marks children [+0x44]=1 lock-free (b.w 0x102acbf4)
WIDGET_FLAG = 0x10412E2C          # (widget, flag) (b.w 0x10461bea)
WIDGET_BIND = 0x10412E3E          # (widget, slot, kind) (b.w 0x10461c2a)
ROW_LABEL_WIDGET = 0x104148D6     # (list_ctrl, 1, row) -> widget*
ROW_VALUE_WIDGET = 0x10414924     # (list_ctrl, row, 0) -> widget*
PAGE_OPEN = 0x1041CADA            # (2, page_idx)
PAGE_PREV = 0x1041CAF4            # (0x3A5) -> prev_page_idx
PAGE_FOCUS = 0x1041AA18           # (page_obj, ctrl_id) -> calls 0x1041A9EC + 0x1041A956
VTABLE_DEFAULT = 0x1041D0FD

# Verified Z50 C 2.60 call-free menu hooks
HOOK_GETTER = 0x1041468A
HOOK_GETTER_LEN = 12
HOOK_GETTER_TABLE = 0xC2011538
HOOK_GETTER_RESUME = 0x10414696
HOOK_GETTER_EXPECTED = bytes.fromhex('0728 0246 4ff00000 08d2 4e48')

HOOK_ROW = 0x1041B72C
HOOK_ROW_LEN = 8
HOOK_ROW_RESUME = 0x1041B734
HOOK_ROW_EXPECTED = bytes.fromhex('2de9ff4f 8046 806a')

HOOK_ROUTE = 0x10384326
HOOK_ROUTE_LEN = 12
HOOK_ROUTE_RESUME = 0x10384332
HOOK_ROUTE_EXPECTED = bytes.fromhex('2de9f047 0500 0e46 40f2a439')

HOOK_ROWS_BUILD = 0x10419E8C
HOOK_ROWS_BUILD_LEN = 10
HOOK_ROWS_BUILD_RESUME = 0x10419E96
HOOK_ROWS_BUILD_EXPECTED = bytes.fromhex('2de9f34f 0500 4ff00006')

SIZES = dict(
    text_bind=64,
    lut_labels=256,
    lut_rows=256,
    lut_render=384,
    lut_open=160,
    lut_action=160,
    setup_init=96,
    getter=96,
    row=160,
    route=160,
    rows_build=128,
)


def _build_events(plan, source_events, callback):
    words = []
    seen = set()
    for event, fn, predicate, destination in source_events:
        if event == EV_TERM:
            # Ensure all EV_ACTIVATE codes (especially 0x24F OK, absent from LEAF_EV_TABLE) are bound
            for act in EV_ACTIVATE:
                if act not in seen:
                    words.extend((act, callback | 1, 0, EV_STAY))
                    seen.add(act)
        seen.add(event)
        if event in EV_ACTIVATE:
            fn, predicate, destination = callback | 1, 0, EV_STAY
        elif fn not in NAV_HANDLERS:
            fn, predicate = 0, 0
            destination = EV_BACK if destination == EV_BACK else EV_STAY
        words.extend((event, fn, predicate, destination))
    return plan.alloc(struct.pack('<' + 'I' * len(words), *words))


def add_lut_menu(plan, *, st, slot_names, select_slot_fn, st_slot_offset):
    """Install Z50 Setup Menu 'Photo LUT' entry and 17-row scrollable LUT picker."""
    im = plan.image
    # Verify all 4 hook windows and stock Setup/Leaf metadata before touching anything
    for name, addr, exp in (
        ('getter', HOOK_GETTER, HOOK_GETTER_EXPECTED),
        ('row', HOOK_ROW, HOOK_ROW_EXPECTED),
        ('route', HOOK_ROUTE, HOOK_ROUTE_EXPECTED),
        ('rows_build', HOOK_ROWS_BUILD, HOOK_ROWS_BUILD_EXPECTED),
    ):
        if im.read(addr, len(exp)) != exp:
            raise ValueError(f'Unexpected Z50 stock bytes at menu {name} hook ({addr:#x})')

    setup_header = list(im.words(SETUP_META, 7))
    if (setup_header[5] & 0xFFFF) != STOCK_SETUP_ROWS:
        raise ValueError(f'Unexpected Z50 Setup Menu row count: {setup_header[5] & 0xFFFF}')
    if im.words(SETUP_OBJECT + 4, 1)[0] != TAB_CONTAINER:
        raise ValueError('Unexpected Z50 Setup Menu parent')

    leaf_obj = im.words(LEAF_OBJECT, 11)
    if leaf_obj[1] != TAB_CONTAINER:
        raise ValueError('Unexpected Z50 leaf page parent')
    leaf_header = list(im.words(leaf_obj[10], 7))
    if leaf_header[0] != 0x1008:
        raise ValueError(f'Unexpected Z50 leaf flags: {leaf_header[0]:#x}')
    base_layout = bytearray(im.read(leaf_header[2], 96))
    if im.words(leaf_header[2] + 32, 8)[1] != 4 or im.words(leaf_header[2] + 64, 8)[1] != 0:
        raise ValueError('Unexpected Z50 leaf layout structure')
    struct.pack_into('<I', base_layout, 0, TITLE_SLOT)
    struct.pack_into('<I', base_layout, 28, 0xA18 << 16)
    layout_addr = plan.alloc(bytes(base_layout))

    # Read 14-row stock leaf event table up to EV_TERM (0x307)
    source_events = []
    for i in range(64):
        ev = im.words(LEAF_EV_TABLE + i * 16, 4)
        source_events.append(ev)
        if ev[0] == EV_TERM:
            break
    else:
        raise ValueError('Missing Z50 event-map terminator 0x307')

    # Allocate code slots & static strings/buffers in card-tail RAM
    f = {name: plan.alloc(bytes(size)) for name, size in SIZES.items()}
    zero_fn = plan.alloc(bytes.fromhex('00207047 01207047'))   # movs r0,#0; bx lr / movs r0,#1; bx lr
    s_title = plan.alloc(b'Photo LUT\0')
    s_prefix = plan.alloc(b'Photo LUT: \0')
    s_empty = plan.alloc(b'\0')
    s_star = plan.alloc(b'*\0')
    entry_buf = plan.alloc(bytes(48))                          # formatted "Photo LUT: <slot>"

    # Build owned page vtable, controls, geometry, metadata, and 44-byte page object
    page_vtable = plan.alloc(struct.pack(
        '<8I',
        f['lut_render'] | 1, zero_fn | 1, VTABLE_DEFAULT,
        (zero_fn + 4) | 1, zero_fn | 1, zero_fn | 1, zero_fn | 1, VTABLE_DEFAULT,
    ))

    stock_setup_controls = im.read(setup_header[3], STOCK_SETUP_ROWS * 28)
    tmpl_ctrl = bytearray(stock_setup_controls[-28:])

    # Setup Menu row 41: "Photo LUT: <active>" (ASCII kind 2, stock empty val=80)
    entry_ctrl = bytearray(tmpl_ctrl)
    struct.pack_into('<I', entry_ctrl, 0, ENTRY_SLOT)
    struct.pack_into('<I', entry_ctrl, 16, 0x1201)
    struct.pack_into('<I', entry_ctrl, 24, ENTRY_ID)
    new_setup_controls = plan.alloc(stock_setup_controls + bytes(entry_ctrl))

    entry_events = _build_events(plan, source_events, f['lut_open'])
    owned_events = _build_events(plan, source_events, f['lut_action'])
    new_setup_dispatch = plan.alloc(
        im.read(setup_header[4], STOCK_SETUP_ROWS * 4) + struct.pack('<I', entry_events)
    )

    # Picker page controls: 17 rows each with dedicated label (204..220) and mark (221..237) slots
    picker_controls = bytearray()
    for i in range(LUT_ROWS):
        ctrl = bytearray(tmpl_ctrl)
        struct.pack_into('<I', ctrl, 0, ROW_LABEL_BASE + i)
        struct.pack_into('<I', ctrl, 16, 0x1209)
        struct.pack_into('<I', ctrl, 20, ROW_MARK_BASE + i)
        struct.pack_into('<I', ctrl, 24, FIRST_ROW_ID + i)
        picker_controls.extend(ctrl)
    picker_controls_addr = plan.alloc(bytes(picker_controls))
    picker_dispatch_addr = plan.alloc(struct.pack(f'<{LUT_ROWS}I', *([owned_events] * LUT_ROWS)))

    # Picker page geometry (8 visible rows/screen; compact '*' column on the right)
    boxes, labels, values = [], [], []
    for row in range(MAX_ROWS):
        y = ROW_TOP + row * ROW_PITCH
        boxes.extend((72, y, 702, y + 48))
        labels.extend((78, y + 4, 550, y + 44))
        values.extend((570, y, 696, y + 48))
    rects = [plan.alloc(struct.pack(f'<{len(r)}h', *r)) for r in (boxes, labels, values)]
    picker_geom = plan.alloc(struct.pack('<4I', MAX_ROWS, *rects))

    picker_meta_words = leaf_header.copy()
    picker_meta_words[0] &= ~8
    picker_meta_words[1:5] = [picker_geom, layout_addr, picker_controls_addr, picker_dispatch_addr]
    picker_meta_words[5] = (MAX_ROWS << 16) | LUT_ROWS
    picker_meta = plan.alloc(struct.pack('<7I', *picker_meta_words))

    page_obj = plan.alloc(struct.pack(
        '<11I', (PAGE_INDEX << 16) | 2, TAB_CONTAINER, 0, 0, page_vtable, 0, 0, 0, 0, 0, picker_meta
    ))

    # Original Setup Menu init callback (seed record word 0)
    setup_seed_addr = im.words(SETUP_OBJECT + 16, 1)[0]
    original_setup_init = im.words(setup_seed_addr, 1)[0]

    call = lambda name: n(f[name])
    codes = {}

    # text_bind(r0=widget, r1=slot): bind widget to dynamic ASCII (kind 2), clearing kind first if needed.
    codes['text_bind'] = f'''
        push {{r4,r5,lr}}; mov r4,r0; mov r5,r1;
        ldr r0,[r4,#12]; cmp r0,#2; beq tb_put;
        mov r0,r4; movs r1,#0; movs r2,#0; {n(WIDGET_BIND)}
    tb_put:
        mov r0,r4; mov r1,r5; movs r2,#2; {n(WIDGET_BIND)}
        pop {{r4,r5,pc}};
    '''

    # lut_labels(): format "Photo LUT: <slot_names[cur]>" -> ENTRY_SLOT, title -> TITLE_SLOT, "" -> EMPTY_SLOT.
    codes['lut_labels'] = f'''
        push {{r4-r6,lr}};
        {c('r4', entry_buf)} {c('r5', s_prefix)}
    ll_p:
        ldrb r0,[r5],#1; cmp r0,#0; beq ll_val;
        strb r0,[r4],#1; b ll_p;
    ll_val:
        {c('r0', st)} ldr r1,[r0,#{st_slot_offset}];
        cmp r1,#{LUT_ROWS}; it hs; movhs r1,#0;
        {c('r5', slot_names)} add r5,r5,r1,lsl #5;
        movs r6,#20;
    ll_v:
        ldrb r0,[r5],#1; strb r0,[r4],#1; cmp r0,#0; beq ll_set;
        subs r6,#1; bne ll_v;
        movs r0,#0; strb r0,[r4];
    ll_set:
        {c('r0', entry_buf)} movs r1,#{ENTRY_SLOT}; movs r2,#0; {n(TEXT_ASCII)}
        {c('r0', s_title)} movs r1,#{TITLE_SLOT}; movs r2,#0; {n(TEXT_ASCII)}
        {c('r0', s_empty)} movs r1,#{EMPTY_SLOT}; movs r2,#0; {n(TEXT_ASCII)}
        movs r0,#0; pop {{r4-r6,pc}};
    '''

    # lut_rows(r0=page_obj): populate all 17 dedicated label (204..220) and mark (221..237) slots.
    codes['lut_rows'] = f'''
        push {{r4-r6,lr}};
        {c('r5', st)} ldr r5,[r5,#{st_slot_offset}];
        movs r6,#0;
    lr_lp:
        cmp r6,#{LUT_ROWS}; bhs lr_done;
        {c('r0', slot_names)} add r0,r0,r6,lsl #5;
        add r1,r6,#{ROW_LABEL_BASE}; movs r2,#0; {n(TEXT_ASCII)}
        {c('r0', s_empty)} cmp r6,r5; bne lr_m;
        {c('r0', s_star)}
    lr_m:
        add r1,r6,#{ROW_MARK_BASE}; movs r2,#0; {n(TEXT_ASCII)}
        adds r6,#1; b lr_lp;
    lr_done:
        movs r0,#0; pop {{r4-r6,pc}};
    '''

    # lut_render(r0=page_obj): bind all 17 row label/value widgets by absolute row index, 0xA18 header, sidebar & back icon.
    codes['lut_render'] = f'''
        push {{r4-r10,lr}}; mov r4,r0;
        {call('lut_labels')}
        mov r0,r4; {call('lut_rows')}
        ldr r5,[r4,#36]; cmp r5,#0; beq lrn_done;
        ldr r6,[r4,#40]; movs r9,#0;
    lrn_row:
        ldrh r0,[r6,#20]; cmp r9,r0; bhs lrn_hdr;
        mov r0,r5; movs r1,#1; mov r2,r9; {n(ROW_LABEL_WIDGET)} movs r8,r0; beq lrn_val;
        ldr r0,[r6,#12]; movs r1,#28; mla r0,r9,r1,r0; ldr r1,[r0]; mov r0,r8; {call('text_bind')}
    lrn_val:
        mov r0,r5; mov r1,r9; movs r2,#0; {n(ROW_VALUE_WIDGET)} movs r8,r0; beq lrn_nxt;
        ldr r0,[r6,#12]; movs r1,#28; mla r0,r9,r1,r0; ldr r1,[r0,#20]; mov r0,r8; {call('text_bind')}
    lrn_nxt:
        adds r9,#1; b lrn_row;
    lrn_hdr:
        ldr r1,[r4,#12]; {c('r0', 0xA18)} {n(WIDGET_FIND)} cmp r0,#0; beq lrn_done;
        ldr r1,[r6,#8]; ldr r1,[r1]; {call('text_bind')}
        {c('r0', TAB_CONTAINER)} ldr r0,[r0,#12]; cmp r0,#0; beq lrn_back;
        mov r8,r0; movs r1,#1; {n(WIDGET_FLAG)} mov r0,r8; {n(WIDGET_INVAL)}
    lrn_back:
        ldr r1,[r4,#12]; cmp r1,#0; beq lrn_done;
        movs r0,#4; {n(WIDGET_FIND)} cmp r0,#0; beq lrn_done;
        mov r8,r0; movs r1,#1; {n(WIDGET_FLAG)} mov r0,r8; {n(WIDGET_INVAL)}
    lrn_done:
        movs r0,#0; pop {{r4-r10,pc}};
    '''

    # lut_open(): position picker cursor on active slot, refresh labels/rows, open & focus PAGE_INDEX (955).
    codes['lut_open'] = f'''
        push {{r4-r6,lr}};
        {c('r4', page_obj)}
        {c('r0', st)} ldr r5,[r0,#{st_slot_offset}];
        cmp r5,#{LUT_ROWS}; it hs; movhs r5,#0;
        and r2,r5,#7; bic r3,r5,#7;
        strh r2,[r4,#22]; strh r3,[r4,#24];
        {call('lut_labels')}
        mov r0,r4; {call('lut_rows')}
        movs r0,#2; {c('r1', PAGE_INDEX)} {n(PAGE_OPEN)}
        mov r0,r4; {c('r1', FIRST_ROW_ID)} add r1,r1,r5; {n(PAGE_FOCUS)}
        movs r0,#0; pop {{r4-r6,pc}};
    '''

    # lut_action(r0=page_obj): select highlighted slot (0..16), refresh labels, return to Setup Menu.
    codes['lut_action'] = f'''
        push {{r4,r5,lr}}; mov r4,r0;
        ldrh r5,[r4,#22]; ldrh r0,[r4,#24]; add r5,r5,r0;
        cmp r5,#{LUT_ROWS}; bhs la_done;
        mov r0,r5; {n(select_slot_fn)}
        {call('lut_labels')}
        mov r0,r4; {call('lut_rows')}
        {c('r0', EV_BACK)} {n(PAGE_PREV)} mov r1,r0;
        movs r0,#2; {n(PAGE_OPEN)}
    la_done:
        movs r0,#0; pop {{r4,r5,pc}};
    '''

    # setup_init(r0=setup_obj): refresh Setup Menu 'Photo LUT' label before stock init runs.
    codes['setup_init'] = f'''
        push {{r4,lr}}; mov r4,r0;
        {call('lut_labels')}
        mov r0,r4; {n(original_setup_init)}
        pop {{r4,pc}};
    '''

    # getter hook at 0x1041468A (12 B): return page_obj for (r0==2, r1==955).
    codes['getter'] = f'''
        cmp r0,#2; bne gt_orig;
        {c('r12', PAGE_INDEX)} cmp r1,r12; bne gt_orig;
        {c('r0', page_obj)} bx lr;
    gt_orig:
        cmp r0,#7; mov r2,r0; mov.w r0,#0; bhs gt_out;
        {c('r0', HOOK_GETTER_TABLE)}
        .balign 4; ldr.w pc,[pc,#0]; .word {HOOK_GETTER_RESUME | 1};
    gt_out:
        bx lr;
    '''

    # row hook at 0x1041B72C (8 B): refresh labels when Setup Menu builds row 0x2333 or picker builds rows.
    codes['row'] = f'''
        push {{r0-r4,lr}};
        {c('r4', SETUP_OBJECT)} cmp r0,r4; bne rw_chk_own;
        ldrh r3,[r1,#24]; {c('r4', ENTRY_ID)} cmp r3,r4; bne rw_orig;
        {call('lut_labels')} b rw_orig;
    rw_chk_own:
        {c('r4', page_obj)} cmp r0,r4; bne rw_orig;
        {call('lut_labels')}
        ldr r0,[sp]; {call('lut_rows')}
    rw_orig:
        pop {{r0-r4,lr}};
        push.w {{r0-r11,lr}}; mov r8,r0; ldr r0,[r0,#40];
        .balign 4; ldr.w pc,[pc,#0]; .word {HOOK_ROW_RESUME | 1};
    '''

    # route hook at 0x10384326 (12 B): intercept activate events on page_obj and return EV_STAY (0x3A4).
    ev_checks = ''.join(f'{c("r2", ev)} cmp r3,r2; beq rt_act;' for ev in EV_ACTIVATE)
    codes['route'] = f'''
        push {{r0-r4,lr}}; mov r4,r0;
        {c('r2', page_obj)} cmp r4,r2; bne rt_orig;
        ldr r3,[sp,#4];
        {ev_checks}
        b rt_orig;
    rt_act:
        mov r0,r4; {call('lut_action')}
        add sp,#4; pop {{r1-r4,lr}}; {c('r0', EV_STAY)} bx lr;
    rt_orig:
        pop {{r0-r4,lr}};
        push.w {{r4-r10,lr}}; movs r5,r0; mov r6,r1; {c('r9', EV_STAY)}
        .balign 4; ldr.w pc,[pc,#0]; .word {HOOK_ROUTE_RESUME | 1};
    '''

    # rows_build hook at 0x10419E8C (10 B): refresh screen-ring slots when picker scrolls.
    codes['rows_build'] = f'''
        cmp r1,#0; bne rb_orig;
        cmp r0,#0; beq rb_orig;
        push {{r0-r4,lr}};
        ldrh r2,[r0,#2]; {c('r3', PAGE_INDEX)} cmp r2,r3; bne rb_skip;
        {call('lut_rows')}
    rb_skip:
        pop {{r0-r4,lr}};
    rb_orig:
        push.w {{r0,r1,r4-r11,lr}}; movs r5,r0; mov.w r6,#0;
        .balign 4; ldr.w pc,[pc,#0]; .word {HOOK_ROWS_BUILD_RESUME | 1};
    '''

    for name, src in codes.items():
        clean = '\n'.join(line.split('@', 1)[0].strip() for line in src.splitlines() if line.split('@', 1)[0].strip())
        plan.put(f[name], assemble(clean, f[name], SIZES[name]))

    # Patch Setup Menu metadata in scatter RAM (card.py maps scatter RAM edits automatically)
    plan.edit(
        SETUP_META + 12,
        struct.pack('<2I', new_setup_controls, new_setup_dispatch),
        'Z50 lut-menu: Setup Menu controls & dispatch tables',
        struct.pack('<2I', setup_header[3], setup_header[4]),
    )
    plan.edit(
        SETUP_META + 20,
        struct.pack('<I', (setup_header[5] & 0xFFFF0000) | (STOCK_SETUP_ROWS + 1)),
        'Z50 lut-menu: Setup Menu row count (41 -> 42)',
        struct.pack('<I', setup_header[5]),
    )
    seed_copy = plan.copy_table(
        setup_seed_addr, SEED_RECORD_BYTES, [(0, struct.pack('<I', f['setup_init'] | 1), None)]
    )
    plan.edit(
        SETUP_OBJECT + 16,
        struct.pack('<I', seed_copy),
        'Z50 lut-menu: Setup Menu RAM seed record',
        struct.pack('<I', setup_seed_addr),
    )

    # Install the 4 call-free code hooks
    plan.edit(HOOK_GETTER, jump(HOOK_GETTER, f['getter'], HOOK_GETTER_LEN),
              'Z50 lut-menu: getter hook', HOOK_GETTER_EXPECTED)
    plan.edit(HOOK_ROW, jump(HOOK_ROW, f['row'], HOOK_ROW_LEN),
              'Z50 lut-menu: row hook', HOOK_ROW_EXPECTED)
    plan.edit(HOOK_ROUTE, jump(HOOK_ROUTE, f['route'], HOOK_ROUTE_LEN),
              'Z50 lut-menu: route hook', HOOK_ROUTE_EXPECTED)
    plan.edit(HOOK_ROWS_BUILD, jump(HOOK_ROWS_BUILD, f['rows_build'], HOOK_ROWS_BUILD_LEN),
              'Z50 lut-menu: rows_build scroll hook', HOOK_ROWS_BUILD_EXPECTED)

    plan.features['z50_lut_menu'] = dict(
        setup_object=hex(SETUP_OBJECT),
        setup_meta=hex(SETUP_META),
        setup_rows=STOCK_SETUP_ROWS + 1,
        entry_id=hex(ENTRY_ID),
        page_index=PAGE_INDEX,
        page_object=hex(page_obj),
        rows=LUT_ROWS,
        visible_rows=MAX_ROWS,
        slots=dict(entry=ENTRY_SLOT, title=TITLE_SLOT, empty=EMPTY_SLOT,
                   row_labels=[ROW_LABEL_BASE, ROW_LABEL_BASE + LUT_ROWS - 1],
                   row_marks=[ROW_MARK_BASE, ROW_MARK_BASE + LUT_ROWS - 1]),
        hooks=dict(getter=hex(HOOK_GETTER), row=hex(HOOK_ROW),
                   route=hex(HOOK_ROUTE), rows_build=hex(HOOK_ROWS_BUILD)),
        functions={k: hex(v | 1) for k, v in f.items()},
    )
