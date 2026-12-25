# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Phase 3 low-risk Nikon Z50 C 2.60 feature modules (card-patch compatible).

All addresses are verified statically against stock Z_50_0260.bin
(eg1630_026000.bi, SHA-256 57e834fac8f921c1...). Every feature stays marked
camera_verified=False until tested on a real Z50 body.
"""
import struct

from ...assembly import assemble, constant, invoke, jump
from ...thumb import Thumb


# --- 1. m900: native extended M-mode shutter flag override (key 0x11A3) --------

M900_KEY = 0x11A3


def add_m900(plan):
    getter, expected = plan.profile.export('prop.read_flag')
    a = Thumb(plan.address)
    a.load(3, 'extended_m_key', M900_KEY)
    a.emit('9842')            # cmp r0, r3
    a.branch(1, 'original')   # bne original
    a.emit('0120 0860 7047')  # movs r0, #1; str r0, [r1]; bx lr
    a.label('original')
    a.emit(expected.hex())
    a.load(3, 'continuation', (getter + len(expected)) | 1)
    a.emit('1847')            # bx r3
    hook = plan.alloc(a.finish())
    tramp = bytes.fromhex('004b1847') + struct.pack('<I', hook | 1)
    plan.edit(getter, tramp, 'Z50 m900: read extended M flag as enabled', expected)
    plan.features['m900'] = dict(
        getter=hex(getter), read_hook=hex(hook | 1), property_key=hex(M900_KEY),
        maximum_seconds=900, stored_setting_unchanged=True, camera_verified=False,
    )


# --- 2. mtp-fast: hold file record across MTP GetObjectPropList builder --------

MTP_FOLDER_KIND = 2
MTP_VIRTUAL_KIND = 7
MTP_CAPACITY = 128


def add_mtp_fast(plan):
    p = plan.profile
    builder, expected = p.export('mtp.prop_list_object')
    handle_to_file = p.export('mtp.handle_to_file')[0] & ~1
    acquire_record = p.export('mtp.record_acquire')[0] & ~1
    release_record = p.export('mtp.record_release')[0] & ~1
    count_only = p.export('mtp.count_only')[0]
    displaced = ','.join(str(v) for v in expected)
    addr = plan.address
    code = assemble(f'''
        push {{r3-r7,lr}}; mov r4,r0; mov r5,r1; mov r6,r2; movs r7,#0;
        lsrs r0,r4,#27; cmp r0,#{MTP_FOLDER_KIND}; beq run; cmp r0,#{MTP_VIRTUAL_KIND}; beq run;
        {constant('r0', count_only)} ldr r0,[r0]; cmp r0,#0; bne run;
        mov r0,r4; {invoke(handle_to_file)} {invoke(acquire_record)} mov r7,r0;
        run: mov r0,r4; mov r1,r5; mov r2,r6; bl body; mov r4,r0;
        cmp r7,#0; beq done; mov r0,r7; {invoke(release_record)}
        done: mov r0,r4; pop {{r3-r7,pc}};
        body: .byte {displaced}; {constant('r12', (builder + len(expected)) | 1)} bx r12;
    ''', addr, MTP_CAPACITY)
    plan.alloc(code)
    plan.edit(builder, jump(builder, addr, len(expected)),
              'Z50 mtp-fast: hold file record across MTP property list', expected)
    plan.features['mtp_fast'] = dict(
        builder=hex(builder), wrapper=hex(addr | 1), count_only=hex(count_only),
        skipped_handle_kinds=[MTP_FOLDER_KIND, MTP_VIRTUAL_KIND], camera_verified=False,
    )


# --- 3. wifi-5ghz: US/-1 Wi-Fi country requests for all 22 valid profiles ------

WIFI_SLOT_COUNT = 34
WIFI_RECORD_SIZE = 12
WIFI_VALID_PROFILES = tuple(range(1, 11)) + tuple(range(14, 26))
WIFI_RESERVED_PROFILES = tuple(i for i in range(WIFI_SLOT_COUNT) if i not in WIFI_VALID_PROFILES)
WIFI_REQUEST = struct.pack('<4si', b'US\0\0', -1)


def _z50_expected_wifi_table():
    """Z50 stores reserved slot indices in byte +2 instead of word +8."""
    rows = []
    for i in range(WIFI_SLOT_COUNT):
        if i in WIFI_VALID_PROFILES:
            rows.append(struct.pack('<4sII', b'AA\0\0', i, i))
        else:
            rows.append(struct.pack('<BBHII', 0, 0, i, 0, 0))
    return b''.join(rows)


WIFI_EXPECTED_TABLE = _z50_expected_wifi_table()


def add_wifi_5ghz(plan):
    lit_addr, lit_expected = plan.profile.export('wifi.country_table_ref')
    table_base, = struct.unpack('<I', lit_expected)
    if plan.image.read(table_base, len(WIFI_EXPECTED_TABLE)) != WIFI_EXPECTED_TABLE:
        raise ValueError('Unexpected stock Z50 Wi-Fi profile table')
    patches = [(WIFI_RECORD_SIZE * slot, WIFI_REQUEST, struct.pack('<4sI', b'AA\0\0', slot))
               for slot in WIFI_VALID_PROFILES]
    if getattr(plan, 'card', False):
        copy = plan.copy_table(table_base, len(WIFI_EXPECTED_TABLE), patches)
        plan.edit(lit_addr, struct.pack('<I', copy),
                  'Z50 wifi-5ghz: redirect country table literal to RAM copy', lit_expected)
    else:
        for (offset, replacement, expected), slot in zip(patches, WIFI_VALID_PROFILES):
            plan.edit(table_base + offset, replacement,
                      f'Z50 wifi-5ghz: profile {slot} US/-1', expected)
    plan.features['wifi_5ghz'] = dict(
        table_base=hex(table_base), table_literal=hex(lit_addr),
        profiles=list(WIFI_VALID_PROFILES), reserved=list(WIFI_RESERVED_PROFILES),
        requested_country='US', requested_revision=-1, camera_verified=False,
    )


# --- 4. video-rot: latch native orientation per movie mux context -------------

EXPECTED_MATRIX = bytes.fromhex(
    '00010000 00000000 00000000'
    '00000000 00010000 00000000'
    '00000000 00000000 40000000')
ROT90_MATRIX = bytes.fromhex(
    '00000000 ffff0000 00000000'
    '00010000 00000000 00000000'
    '00000000 00000000 40000000')
ROT180_MATRIX = bytes.fromhex(
    'ffff0000 00000000 00000000'
    '00000000 ffff0000 00000000'
    '00000000 00000000 40000000')
ROT270_MATRIX = bytes.fromhex(
    '00000000 00010000 00000000'
    'ffff0000 00000000 00000000'
    '00000000 00000000 40000000')
POSE_DEGREES = (0, 90, 270, 180)
POSE_MATRICES = (EXPECTED_MATRIX, ROT90_MATRIX, ROT270_MATRIX, ROT180_MATRIX)
VIDEO_MATRIX_OFFSET = 0x109  # Confirmed in Z50 at 0x102C49B6..0x102C49C2 (size 0x24)
ORIENTATION_PREFIX = bytes.fromhex('ee48c16804200129')
CONFIGURE_CAP = 192
COPY_CAP = 64


def add_video_rot(plan):
    p = plan.profile
    matrix_addr = p.export('video.stock_matrix')[0]
    get_orient = p.export('video.orientation')[0] & ~1
    configure, configure_prefix = p.export('video.mux_configure')
    configure_resume = configure + len(configure_prefix)
    configure_error = p.export('video.mux_configure_error')[0] & ~1
    matrix_copy, copy_prefix = p.export('video.matrix_copy')
    copy_resume = matrix_copy + len(copy_prefix)
    memcpy_arm = p.export('libc.memcpy_arm')[0]

    if plan.image.read(matrix_addr, 36) != EXPECTED_MATRIX:
        raise ValueError('Unexpected Z50 stock video matrix')
    if plan.image.read(get_orient, len(ORIENTATION_PREFIX)) != ORIENTATION_PREFIX:
        raise ValueError('Unexpected Z50 orientation getter')

    matrices = plan.alloc(b''.join(POSE_MATRICES))
    cfg_addr = plan.address
    cfg_code = assemble(f'''
        push {{r3-r7,lr}}; mov r4,r0; bl body; mov r6,r0;
        cmp r6,#0; bne done;
        {invoke(get_orient)}
        cmp r0,#3; bls known; movs r0,#0;
        known: movs r1,#36; mul r0,r0,r1;
        {constant('r1', matrices)} add r1,r0;
        addw r0,r4,#{VIDEO_MATRIX_OFFSET}; movs r2,#36;
        {invoke(memcpy_arm, thumb=False)}
        done: mov r0,r6; pop {{r3-r7,pc}};
        body: push {{r4-r8,lr}};
        cbz r0,invalid; cbz r1,invalid; ldr r2,[r1];
        {constant('r12', configure_resume | 1)} bx r12;
        invalid: {constant('r12', configure_error | 1)} bx r12;
    ''', cfg_addr, CONFIGURE_CAP)
    plan.alloc(cfg_code)

    cpy_addr = plan.address
    cpy_code = assemble(f'''
        cbz r4,stock; addw r1,r4,#{VIDEO_MATRIX_OFFSET}; b copy;
        stock: {constant('r1', matrix_addr)}
        copy: add r0,sp,#0x2c;
        {invoke(memcpy_arm, thumb=False)}
        {constant('r12', copy_resume | 1)} bx r12;
    ''', cpy_addr, COPY_CAP)
    plan.alloc(cpy_code)

    plan.edit(configure, jump(configure, cfg_addr, len(configure_prefix)),
              'Z50 video-rot: latch orientation on mux configure', configure_prefix)
    plan.edit(matrix_copy, jump(matrix_copy, cpy_addr, len(copy_prefix)),
              'Z50 video-rot: copy latched matrix into video tkhd', copy_prefix)
    plan.features['video_rot'] = dict(
        configure_hook=hex(cfg_addr | 1), copy_hook=hex(cpy_addr | 1),
        matrix_table=hex(matrices), matrix_slot_offset=hex(VIDEO_MATRIX_OFFSET),
        pose_degrees=list(POSE_DEGREES), camera_verified=False,
    )


# --- 5. focal-length: show focal length for every CPU lens (widget 0x3A) -----

FOCAL_SITE = 0x10400B94
FOCAL_EXPECTED = bytes.fromhex('0020019002900390')  # movs r0,#0; str r0,[sp,#4/#8/#0xc]
FOCAL_RESUME = 0x10400B9C
FOCAL_WIDGET = 0x3A
FOCAL_VALUE = 0xC2021418
FOCAL_RAM_LO, FOCAL_RAM_HI = 0xC1800000, 0xC3000000


def add_focal_length(plan):
    table = plan.profile.export('lv.widget_table')[0]
    entry = plan.address
    body = assemble(f'''
        movs r0,#0;str r0,[sp,#4];str r0,[sp,#8];str r0,[sp,#0xc];
        push {{r1-r3}};
        {constant('r0', table + FOCAL_WIDGET * 4)}ldr r0,[r0];
        {constant('r1', FOCAL_RAM_LO)}cmp r0,r1;blo skip;{constant('r1', FOCAL_RAM_HI)}cmp r0,r1;bhs skip;
        ldr r0,[r0,#0x30];
        {constant('r1', FOCAL_RAM_LO)}cmp r0,r1;blo skip;{constant('r1', FOCAL_RAM_HI)}cmp r0,r1;bhs skip;
        movs r1,#1;strb r1,[r0,#1];
        skip:
        pop {{r1-r3}};
        ldr.w pc,={FOCAL_RESUME | 1};
    ''', entry, 96)
    plan.alloc(body)
    plan.edit(FOCAL_SITE, jump(FOCAL_SITE, entry, len(FOCAL_EXPECTED)),
              'Z50 focal-length: show focal length for every CPU lens', FOCAL_EXPECTED)
    plan.features['focal_length'] = dict(
        site=hex(FOCAL_SITE), entry=hex(entry | 1), widget=hex(FOCAL_WIDGET),
        descriptor_table=hex(table), value_address=hex(FOCAL_VALUE),
        unit='0.1 mm', camera_verified=False,
    )


# --- 6. bitrate-uncap: raise 4K/1080p HIGH movie bitrates --------------------

MODE_TABLE = 0x106459CC
MODE_LITERAL = 0x10354408
MODE_RECORDS = 30
MODE_RECORD = 0x1C
MODE_RATES = 0x14
CEILING_MBPS = 400
BITRATES_MBPS = {
    '4K 30p HIGH': (200, 168),
    '4K 25p HIGH': (200, 168),
    '4K 24p HIGH': (200, 168),
    '1080 60p HIGH': (108, 90),
    '1080 50p HIGH': (108, 90),
    '1080 30p HIGH': (72, 60),
    '1080 25p HIGH': (72, 60),
    '1080 24p HIGH': (72, 60),
}
STOCK_MBPS = {
    '4K 30p HIGH': (144, 120), '4K 30p NORM': (72, 60),
    '4K 25p HIGH': (144, 120), '4K 25p NORM': (72, 60),
    '4K 24p HIGH': (144, 120), '4K 24p NORM': (72, 60),
    '1080 60p HIGH': (56, 48), '1080 60p NORM': (28, 24),
    '1080 50p HIGH': (56, 48), '1080 50p NORM': (28, 24),
    '1080 30p HIGH': (28, 24), '1080 30p NORM': (14, 12),
    '1080 25p HIGH': (28, 24), '1080 25p NORM': (14, 12),
    '1080 24p HIGH': (28, 24), '1080 24p NORM': (14, 12),
    '1080 120p HIGH': (144, 120), '1080 120p NORM': (72, 60),
    '1080 100p HIGH': (144, 120), '1080 100p NORM': (72, 60),
    '1080 30p x4 slow HIGH': (144, 120), '1080 30p x4 slow NORM': (72, 60),
    '1080 25p x4 slow HIGH': (144, 120), '1080 25p x4 slow NORM': (72, 60),
    '1080 24p x5 slow HIGH': (144, 120), '1080 24p x5 slow NORM': (72, 60),
}
MODE_INDICES = dict(zip(STOCK_MBPS, list(range(20)) + list(range(24, 30))))


def _rates(pair):
    return struct.pack('<2I', *(round(v * 1000000) for v in pair))


def add_bitrate_uncap(plan):
    # Verify every known row matches stock before copying/editing.
    for mode, stock_pair in STOCK_MBPS.items():
        off = MODE_INDICES[mode] * MODE_RECORD + MODE_RATES
        actual = plan.image.read(MODE_TABLE + off, 8)
        if actual != _rates(stock_pair):
            raise ValueError(f'Unexpected Z50 bitrate for {mode} at {MODE_TABLE + off:#x}')
    changed, patches = {}, []
    for mode, pair in BITRATES_MBPS.items():
        maximum, average = pair
        if not 0 < average <= maximum <= CEILING_MBPS:
            raise ValueError(f'Invalid bitrate pair for {mode}: {pair}')
        patches.append((MODE_INDICES[mode] * MODE_RECORD + MODE_RATES, _rates(pair), _rates(STOCK_MBPS[mode])))
        changed[mode] = dict(maximum_mbps=maximum, average_mbps=average)
    if getattr(plan, 'card', False):
        copy = plan.copy_table(MODE_TABLE, MODE_RECORDS * MODE_RECORD, patches)
        plan.edit(MODE_LITERAL, struct.pack('<I', copy),
                  'Z50 bitrate-uncap: redirect movie mode table to RAM copy',
                  struct.pack('<I', MODE_TABLE))
    else:
        for offset, replacement, expected in patches:
            plan.edit(MODE_TABLE + offset, replacement, 'Z50 bitrate-uncap row', expected)
    plan.features['bitrate_uncap'] = dict(
        mode_table=hex(MODE_TABLE), mode_literal=hex(MODE_LITERAL),
        changed_bitrates=changed, camera_verified=False,
    )


# --- 7. movie-limit-uncap (Z50 exclusive): lift 29:59 and 3:00 slow-mo caps ---

LIMIT_TABLE = 0x11382FB4
LIMIT_TABLE_SIZE = 0xA8          # 42 u32 entries (next sub-table starts at 0x1138305C)
LIMIT_TABLE_LITERAL = 0x1026F000  # ONLY reference to 0x11382FB4 in stock Z50
LIMIT_2959_INDICES = tuple(range(4, 28))  # 24 entries = 1,799,000 ms (29:59)
STOCK_2959_MS = 1799000
NEW_MOVIE_LIMIT_MS = 7500000     # 125 minutes (proven Z30 muxer ceiling)
SLOW_LIMIT_LITERAL = 0x1026EFFC  # loaded at 0x1026EEE4 for slow-motion modes
STOCK_SLOW_MS = 180000           # 3 minutes
NEW_SLOW_MS = 1500000            # 25 minutes (proven Z30 slow-motion safe ceiling)


def add_movie_limit_uncap(plan, *, movie_limit_ms=NEW_MOVIE_LIMIT_MS, slow_limit_ms=NEW_SLOW_MS):
    stock_2959 = struct.pack('<I', STOCK_2959_MS)
    new_2959 = struct.pack('<I', movie_limit_ms)
    patches = []
    for idx in LIMIT_2959_INDICES:
        off = idx * 4
        if plan.image.read(LIMIT_TABLE + off, 4) != stock_2959:
            raise ValueError(f'Unexpected Z50 movie limit at {LIMIT_TABLE + off:#x}')
        patches.append((off, new_2959, stock_2959))
    if getattr(plan, 'card', False):
        copy = plan.copy_table(LIMIT_TABLE, LIMIT_TABLE_SIZE, patches)
        plan.edit(LIMIT_TABLE_LITERAL, struct.pack('<I', copy),
                  'Z50 movie-limit-uncap: redirect 29:59 table literal to RAM copy',
                  struct.pack('<I', LIMIT_TABLE))
    else:
        for offset, replacement, expected in patches:
            plan.edit(LIMIT_TABLE + offset, replacement, 'Z50 movie-limit-uncap 29:59 slot', expected)
    plan.edit(SLOW_LIMIT_LITERAL, struct.pack('<I', slow_limit_ms),
              'Z50 movie-limit-uncap: slow-motion 3 -> 25 min limit',
              struct.pack('<I', STOCK_SLOW_MS))
    plan.features['movie_limit_uncap'] = dict(
        limit_table=hex(LIMIT_TABLE), limit_table_literal=hex(LIMIT_TABLE_LITERAL),
        replaced_slots=list(LIMIT_2959_INDICES),
        movie_limit_ms=movie_limit_ms, slow_limit_literal=hex(SLOW_LIMIT_LITERAL),
        slow_limit_ms=slow_limit_ms, camera_verified=False,
        note='Test >30 min recording on exFAT on camera first to confirm Z50 muxer index capacity.',
    )


# --- 8. grid-3x3: optional 3x3 framing grid (replaces 4x4 count in d8 templates) ---

GRID_3X3_SITES = (
    0x106627C2, 0x106627CE,
    0x106627E2, 0x106627EE,
    0x10662802, 0x1066280E,
)


def add_grid_3x3(plan):
    stock_u16 = struct.pack('<H', 3)
    new_u16 = struct.pack('<H', 2)
    for addr in GRID_3X3_SITES:
        if plan.image.read(addr, 2) != stock_u16:
            raise ValueError(f'Unexpected Z50 grid count at {addr:#x}')
        plan.edit(addr, new_u16, f'Z50 grid-3x3: 4x4 -> 3x3 count at {addr:#x}', stock_u16)
    plan.features['grid_3x3'] = dict(
        sites=[hex(a) for a in GRID_3X3_SITES],
        stock_lines=3, new_lines=2, menu_toggle='d8 Framing grid display',
        camera_verified=False,
    )
