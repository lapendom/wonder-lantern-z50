# SPDX-License-Identifier: LicenseRef-Wonder-Lantern-Community
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
# See licenses/Wonder-Lantern.txt and THIRD_PARTY_NOTICES.md.
"""CameraProfile: what the card loader, Core and the build tools need to know about one
camera firmware (Phase 5; docs/mod-framework-architecture.md section 5).

Only Nikon Z30 C 1.20 is ported. Zfc and Z50 are listed so tools can say what is
missing instead of failing somewhere deep inside a build: a port fills a profile from
its own firmware (memory map, natives, hook sites with their stock bytes) and must pass
CameraProfile.verify() against that firmware before anything is built for it.
"""
import binascii
import functools
import hashlib
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Anchor:
    name: str
    address: int            # runtime code address
    stock: bytes            # what the unmodified firmware holds there


# What a port must fill, by group: the build reads every one of these from the profile
# (features/card/loader.py and core_api.py), so a profile missing one cannot build.
REQUIRED = dict(
    natives=(
        # card loader (resident) and Core file access: FS object API, fd API, heap pool
        'memset', 'memcpy', 'set_path', 'open', 'read', 'close', 'fd_close', 'fd_write',
        'pool_alloc', 'pool_free',
        # ARM-mode SMP IPI calls the loader uses to park the peer core while it edits code
        'ipi_lock', 'ipi_unlock', 'ipi_call', 'ipi_wait_done',
        # the IMU accelerometer read the loader's tick rides on
        'accel_read',
        # Core: cache maintenance and the image pool behind leases
        'cache_clean', 'cache_clean_invalidate',
        'image_pool_inactive', 'image_pool_alloc', 'image_pool_free', 'image_pool_avail', 'image_pool_inner',
        # Core: overlay drawing (OpenVG), PTP replies and file delete / rename for the mod-file opcode
        'vg_rect', 'vg_image', 'vg_geti', 'vg_seti', 'ptp_respond', 'file_delete', 'file_rename',
        # Core: read a camera setting by key (the menu language picks mod menu text)
        'setting_read',
    ),
    data=(
        'loader_cell',          # u32 RAM word the loader keeps its state in (unused, zero in stock)
        'ui_service_phase',     # u8: 0 in early cold boot, 1/2 once the UI service is up
        'smp_registry', 'cpu_count', 'ipi_slot', 'ipi_handler',     # IPI preflight: where, and what is expected
        'imu_success', 'imu_failure',   # where the stock IMU task branches after accel_read
        'language_key', 'language_hans', 'language_hant',  # setting_read key, Simplified / Traditional values
        'fs_success', 'fs_create',      # stock FS return code for success, open() create mode
        'image_pool_count', 'image_pool_owner_tag', 'image_pool_dram',  # image pool slots, tag, (lo, hi)
        'jpeg_encode_calls',    # bl sites of the JPEG encode gateway the pre-JPEG bus answers
        'ms_clock', 'view_kind', 'overlay_busy',     # overlay bus: ms clock, live-view kind, setting-page flags
        'draw_target', 'osd_target', 'vg_blend', 'vg_blend_src',      # overlay drawing target and blend
    ),
    anchors=('imu_tick', 'pool_is_empty', 'pool_teardown', 'jpeg_encode'),
)


@dataclass(frozen=True)
class CameraProfile:
    key: str
    model: str
    firmware: str
    container_sha256: str   # the firmware file users download (Z_30_0120.bin)
    stock_sha256: str       # its decoded EG module
    stock_size: int
    base: int               # load address of the EG module
    scatter: tuple          # the initialized-data copy: (source, destination, length, next word)
    scatter_table: int      # where the EG holds that tuple
    code: tuple             # (lo, hi): EG code the camera runs from a writable DRAM copy
    alias: int              # add to a code address for its writable alias
    ram: tuple              # (lo, hi): main cacheable RAM
    card_dir: str           # A:\<card_dir>\WL.PATCH, A:\<card_dir>\MODS
    resident_name: str      # the EG file the camera flashes
    capacity: int = 0x2940000
    scatters: tuple = ()    # all scatter tuples when multiple exist (fallback: (self.scatter,))
    fonts: dict = field(default_factory=dict)       # font table literals, count, coverage JSON
    natives: dict = field(default_factory=dict)     # name -> stock function address
    data: dict = field(default_factory=dict)        # name -> stock data address or firmware value
    anchors: tuple = ()     # hook sites whose stock bytes the build relies on
    # What card mods may use by name (Core's "wl.stock" service, sdk/include/wl_stock.h):
    # name -> Anchor (a hook site: address + stock bytes, at most 16) or int (a stock
    # function with its Thumb bit, a data address or a firmware value). Optional per
    # port: a mod naming something its body does not export is refused at build time.
    exports: dict = field(default_factory=dict)

    def stock_image(self, data):
        """Construct the StockImage verifier for this profile."""
        if self.key == 'z30-c1.20':
            from . import z30_120
            return z30_120.StockImage(data)
        if self.key == 'z50-c2.60':
            from . import z50_0260
            return z50_0260.StockImage(data)
        raise ValueError(f'No StockImage implementation for {self.key!r}')

    def runtime(self, offset):
        """Runtime address of decoded-EG offset OFFSET (scatter data at its RAM copy)."""
        address = self.base + offset
        source, destination, length, _ = self.scatter
        return destination + address - source if source <= address < source + length else address

    def offset(self, address):
        """Decoded-EG offset of code ADDRESS."""
        if not self.code[0] <= address < self.base + self.stock_size:
            raise ValueError(f'{address:#x} is not in the {self.model} EG module')
        return address - self.base

    def anchor(self, name):
        for anchor in self.anchors:
            if anchor.name == name:
                return anchor
        raise KeyError(f'{self.model} profile has no anchor {name!r}')

    def export(self, name):
        """(address, stock bytes) of an exported name; stock is b'' for a plain value."""
        if name not in self.exports:
            raise KeyError(f'{self.model} {self.firmware} exports no {name!r}')
        value = self.exports[name]
        return (value.address, value.stock) if isinstance(value, Anchor) else (value, b'')

    def missing(self):
        """REQUIRED fields this profile does not fill (empty: complete)."""
        have = dict(natives=self.natives, data=self.data, anchors={a.name for a in self.anchors})
        return [f'{group}.{name}' for group, names in REQUIRED.items() for name in names if name not in have[group]]

    def verify(self, stock):
        """Problems found checking this profile against the decoded stock EG (empty: it fits)."""
        problems = [f'missing {name}' for name in self.missing()]
        if len(stock) != self.stock_size or hashlib.sha256(stock).hexdigest() != self.stock_sha256:
            return problems + [f'not the stock {self.model} {self.firmware} EG module']
        if binascii.crc_hqx(stock, 0):
            problems.append('the module CRC-16 does not check')
        at = self.offset(self.scatter_table)
        if tuple(int.from_bytes(stock[at + 4 * i:at + 4 * i + 4], 'little') for i in range(4)) != self.scatter:
            problems.append('the initialized-data mapping differs')
        for anchor in self.anchors:
            at = self.offset(anchor.address)
            if stock[at:at + len(anchor.stock)] != anchor.stock:
                problems.append(f'{anchor.name} at {anchor.address:#x} does not hold its stock bytes')
        for name, value in self.exports.items():
            if isinstance(value, Anchor):
                at = self.offset(value.address)
                if not 0 < len(value.stock) <= 16 or stock[at:at + len(value.stock)] != value.stock:
                    problems.append(f'export {name} at {value.address:#x} does not hold its stock bytes')
            elif not 0 <= value < 1 << 32:
                problems.append(f'export {name} is not a 32-bit value')
        for name, address in self.natives.items():
            if not self.code[0] <= address & ~1 < self.code[1]:
                problems.append(f'native {name} at {address:#x} is outside the code range')
        return problems


@functools.lru_cache(maxsize=None)
def z30_c120():
    from ..container import CONTAINER_SHA256
    from . import z30_120
    return CameraProfile(
        key='z30-c1.20', model='Nikon Z30', firmware='C 1.20',
        container_sha256=CONTAINER_SHA256, stock_sha256=z30_120.STOCK_SHA256, stock_size=z30_120.STOCK_SIZE,
        base=z30_120.BASE, scatter=z30_120.SCATTER, scatter_table=z30_120.BASE + 0x14000,
        code=(0x10020000, 0x10700000), alias=0xCC400000 - 0x10000000, ram=(0xC1800000, 0xC7A00000),
        card_dir='Z30', resident_name='EG209020.BIN',
        capacity=z30_120.CAPACITY,
        fonts=dict(
            table_literal=0x104530F4, table=0x109F62E4, count=25,
            sizes_literal=0x104530F8, sizes=0x109F6348,
            coverage_json='z30_120_fonts.json',
        ),
        natives=dict(
            memset=0x10199C40, memcpy=0x10199BDC,
            set_path=0x1033829E, open=0x103382A2, read=0x10338414, close=0x1033832E,
            fd_close=0x102C89EE, fd_write=0x102C8A6A,
            pool_alloc=0x10211F4C, pool_free=0x10211F5E,
            ipi_lock=0x10051978, ipi_unlock=0x100519A0, ipi_call=0x100519B0, ipi_wait_done=0x10051A54,
            accel_read=0x1021BC38,
            cache_clean=0x10204B0C, cache_clean_invalidate=0x10204B7C,
            image_pool_inactive=0x100CC4F2, image_pool_alloc=0x100CC512, image_pool_free=0x100CC588,
            image_pool_avail=0x100CC63C, image_pool_inner=0x100CC890,
            image_pool_unlock=0x100CC878, image_pool_check_locked=0x100CC6B6,
            vg_rect=0x1047743C, vg_image=0x10477C9C, vg_geti=0x1050A47C, vg_seti=0x1050A406,
            ptp_respond=0x1045AEB4, file_delete=0x10338460, file_rename=0x103384F6,
            setting_read=0x10465984),
        data=dict(
            loader_cell=0xC1832D30,         # +0x0C of the unused page-0 menu record
            debug_state_cell=0xC1832D40,    # +0x1C of the unused page-0 menu record
            ptp_lookup_call=0x103066CE,
            ptp_data_buffer=0x1045AD3C, ptp_data_capacity=0x1045AD50,
            ptp_data_header=0x1045AD84, ptp_data_out_getter=0x10306D2F,
            ptp_send_data=0x1045AF5A,
            pool_empty_locked=True,
            ui_service_phase=0xC181F6FC,
            smp_registry=0xC2ABC8B8, cpu_count=0xC18EB038, ipi_slot=0xC2A1C7F0, ipi_handler=0x100527A8,
            imu_success=0x1021C368, imu_failure=0x1021C2F8,
            fs_success=0x04370080, fs_create=0x301,
            language_key=0x1400, language_hans=26, language_hant=27,   # menu/text.py LANGUAGE_KEY
            image_pool_count=0x50, image_pool_owner_tag=0, image_pool_dram=(0x8A600000, 0xBF300000),
            jpeg_encode_calls=(0x100A6198, 0x100A6304, 0x100A6540, 0x100A66AE, 0x100A684A),
            ms_clock=0xC18EB098, view_kind=0xC18292AC, overlay_busy=(0xC2016904, 0xC20168F8),
            draw_target=0xC1808758, osd_target=2, vg_blend=0x1104, vg_blend_src=0x2000),
        anchors=(Anchor('imu_tick', 0x1021C360, bytes.fromhex('fff76afc0128c7d1')),
                 Anchor('pool_is_empty', 0x100CC704, bytes.fromhex('0446284600f0b6f8')),
                 Anchor('pool_teardown', 0x100CC710, bytes.fromhex('70b50124064600f0bbf8')),
                 Anchor('jpeg_encode', 0x10096EE6, bytes.fromhex('2de9f04101260546 0021')),
                 Anchor('ptp_lookup', 0x102F8C74, bytes.fromhex('70b5002406460df028fd')),
                 Anchor('fw_ver_value', 0x104D0550, bytes.fromhex('f8b50d0014460746'))),
        exports=_z30_c120_exports(),
    )


def _z30_c120_exports():
    """Names the card mods in mods/ use (the built-in features keep the same addresses:
    features/photo/long_exposure.py, connect/mtp_fast.py, connect/wifi_5ghz.py,
    video/rotation.py, photo/focal_length.py)."""
    return {
        # main RAM bounds, for pointer sanity checks
        'mem.ram_lo': 0xC1800000, 'mem.ram_hi': 0xC7A00000,
        # ARM-mode memcpy (r0 dst, r1 src, r2 bytes; any alignment)
        'libc.memcpy_arm': 0x10199CF0,
        # property read of the extended M-mode shutter flag (key 0x11A3 in r0, out pointer in r1)
        'prop.read_flag': Anchor('prop.read_flag', 0x100F303C, bytes.fromhex('38b50c4600212160')),
        # MTP GetObjectPropList per-object builder and the file record it reads properties through
        'mtp.prop_list_object': Anchor('mtp.prop_list_object', 0x1059E1B8, bytes.fromhex('2de9f05f92468346')),
        'mtp.handle_to_file': 0x10336526 | 1, 'mtp.record_acquire': 0x10461E40 | 1,
        'mtp.record_release': 0x10461B20 | 1, 'mtp.count_only': 0xC29BECE0 + 0x7C,
        # the code literal holding the Wi-Fi country request table (34 records of 12 bytes)
        'wifi.country_table_ref': Anchor('wifi.country_table_ref', 0x101F51EC, bytes.fromhex('bc374a11')),
        # movie mux: context configure, its error exit, the tkhd matrix copy and the stock matrix
        'video.orientation': 0x1021B5F6 | 1,
        'video.mux_configure': Anchor('video.mux_configure', 0x102EF402, bytes.fromhex('2de9f041f8b1f1b10a68')),
        'video.mux_configure_error': 0x102EF448 | 1,
        'video.matrix_copy': Anchor('video.matrix_copy', 0x102EE81E, bytes.fromhex('aff6f8110ba8abf6dae9')),
        'video.stock_matrix': 0x102EDE28,
        # live view: the focal-length widget gate call, the gate, and the widget table
        'lv.focal_gate_call': Anchor('lv.focal_gate_call', 0x1032AC58, bytes.fromhex('3b20fbf7edfa0028')),
        'lv.widget_gate': 0x10326238 | 1, 'lv.widget_table': 0x1073F830,
    }


@functools.lru_cache(maxsize=None)
def z50_c260():
    """Nikon Z50 C 2.60 profile (Phase 1 static port from eg1630_026000.bi).

    NOTE: Passes CameraProfile.verify() against stock eg1630_026000.bi, but
    hardware-dependent items (7 MiB runtime remap to 0xCC400000, ui_service_phase
    0xC181E58C live transition, language_hans/hant 26/27 enum readback, and the
    unlocked pool_is_empty gate difference in core_api.py) must be verified
    before flashing a camera.
    """
    from ..container import CONTAINERS
    from . import z50_0260
    return CameraProfile(
        key='z50-c2.60', model='Nikon Z50', firmware='C 2.60',
        container_sha256=CONTAINERS['z50-c2.60'].sha256,
        stock_sha256=z50_0260.STOCK_SHA256, stock_size=z50_0260.STOCK_SIZE,
        base=z50_0260.BASE, scatter=z50_0260.SCATTER, scatter_table=z50_0260.BASE + 0x14000,
        code=(0x10020000, 0x10700000), alias=0xCC400000 - 0x10000000, ram=(0xC1800000, 0xC9200000),
        card_dir='Z50', resident_name='EG163020.BIN',
        capacity=z50_0260.CAPACITY,
        scatters=z50_0260.SCATTERS,
        fonts=dict(
            table_literal=0x10411888, table=0x10917394, count=24,
            sizes_literal=0x1041188C, sizes=0x109173F4,
            coverage_json='z50_0260_fonts.json',
        ),
        natives=dict(
            memset=0x10172F6C, memcpy=0x10173068,
            set_path=0x102E3642, open=0x102E3646, read=0x102E37B8, close=0x102E36D2,
            fd_close=0x1029247E, fd_write=0x102924FA,
            pool_alloc=0x10172348, pool_free=0x1017235A,
            ipi_lock=0x10051978, ipi_unlock=0x100519A0, ipi_call=0x100519B0, ipi_wait_done=0x10051A54,
            accel_read=0x101AFA96,
            cache_clean=0x101DB010, cache_clean_invalidate=0x101DB080,
            image_pool_inactive=0x100E4DB2, image_pool_alloc=0x100E4DCC, image_pool_free=0x100E4E16,
            image_pool_avail=0x100E4E78, image_pool_inner=0x100E50D0,
            image_pool_unlock=0x10172F3E, image_pool_check_locked=0x100E4DB2,
            vg_rect=0x1045CEB0, vg_image=0x1045D710, vg_geti=0x104E1F1C, vg_seti=0x104E1EA6,
            ptp_respond=0x1041998A, file_delete=0x102E3804, file_rename=0x102E388E,
            setting_read=0x1041E0F4),
        data=dict(
            loader_cell=0xC18376EC,         # +0x0C of unused zeroed page-0 menu record (0xC18376E0)
            debug_state_cell=0xC18376FC,    # +0x1C of unused zeroed page-0 menu record (0xC18376E0)
            ptp_lookup_call=0x102F8556,
            ptp_data_buffer=0x10419810, ptp_data_capacity=0x10419824,
            ptp_data_header=0x10419856, ptp_data_out_getter=0x102F8B0F,
            ptp_send_data=0x10419A30,
            pool_empty_locked=False,
            ui_service_phase=0xC181E58C,    # u8: getter 0x10418FD4 -> 0/1/2 (0xC181E58E is +2 sub-state cleared on menu)
            smp_registry=0xC29913E0, cpu_count=0xC18FFF94, ipi_slot=0xC2974EAC, ipi_handler=0x100527A8,
            imu_success=0x101B0198, imu_failure=0x101B0128,
            fs_success=0x04390080, fs_create=0x301,
            language_key=0x1400, language_hans=26, language_hant=27,   # confirm enum on camera
            image_pool_count=0x64, image_pool_owner_tag=0, image_pool_dram=(0x8AF00000, 0xBF300000),
            jpeg_encode_calls=(0x100B95C8, 0x100B971A, 0x100B995C, 0x100B9ACC, 0x100B9C66),
            ms_clock=0xC18FFFF0, view_kind=0xC182C574, overlay_busy=(0xC2020F60, 0xC2020F54),
            draw_target=0xC180A6B4, osd_target=2, vg_blend=0x1104, vg_blend_src=0x2000),
        anchors=(Anchor('imu_tick', 0x101B0190, bytes.fromhex('fff781fc0128c7d1')),
                 Anchor('pool_is_empty', 0x100E4EE2, bytes.fromhex('70b501240546fff763ff08b1')),
                 Anchor('pool_teardown', 0x100E4F1E, bytes.fromhex('2de9f0410646012400eb4601')),
                 Anchor('jpeg_encode', 0x100A9EBA, bytes.fromhex('2de9f041012605460021')),
                 Anchor('ptp_lookup', 0x102E2C84, bytes.fromhex('70b50024064615f064fc')),
                 Anchor('fw_ver_value', 0x10475450, bytes.fromhex('f8b50d0014460746'))),
        exports=_z50_c260_exports(),
    )


def _z50_c260_exports():
    """Z50 C 2.60 equivalents of the card-mod stock exports."""
    return {
        'mem.ram_lo': 0xC1800000, 'mem.ram_hi': 0xC9200000,
        'libc.memcpy_arm': 0x1017306C,
        'prop.read_flag': Anchor('prop.read_flag', 0x100C487C, bytes.fromhex('38b50c4600212160')),
        'mtp.prop_list_object': Anchor('mtp.prop_list_object', 0x1053C0DC, bytes.fromhex('2de9f05f92468346')),
        'mtp.handle_to_file': 0x1035236E | 1, 'mtp.record_acquire': 0x103537B0 | 1,
        'mtp.record_release': 0x10353490 | 1, 'mtp.count_only': 0xC29247DC + 0x7C,
        'wifi.country_table_ref': Anchor('wifi.country_table_ref', 0x101DB308, bytes.fromhex('0c6d2b11')),
        'video.orientation': 0x101AF4CE | 1,
        'video.mux_configure': Anchor('video.mux_configure', 0x102C4EDA, bytes.fromhex('2de9f041f8b1f1b10a68')),
        'video.mux_configure_error': 0x102C4F20 | 1,
        'video.matrix_copy': Anchor('video.matrix_copy', 0x102C42FA, bytes.fromhex('aff6f8110ba8aef658ee')),
        'video.stock_matrix': 0x102C3904,
        'lv.focal_gate_call': Anchor('lv.focal_gate_call', 0x10400B9C, bytes.fromhex('3a20fbf774fd0028')),
        'lv.widget_gate': 0x103FC68A | 1, 'lv.widget_table': 0x10660138,
    }


# key -> profile factory; None: a body the framework is designed for but that is not ported yet.
PROFILES = {'z30-c1.20': z30_c120, 'zfc': None, 'z50': z50_c260, 'z50-c2.60': z50_c260}
DEFAULT = 'z30-c1.20'
NOT_PORTED = {'zfc': 'Nikon Zfc'}


def get(key=DEFAULT):
    if key not in PROFILES:
        raise ValueError(f'Unknown camera profile {key!r} (known: {", ".join(PROFILES)})')
    if PROFILES[key] is None:
        raise ValueError(f'{NOT_PORTED[key]} is not ported yet: it needs a CameraProfile filled from its own '
                         'firmware (docs/mod-framework-architecture.md section 5)')
    return PROFILES[key]()


def detect(container):
    """The profile of a downloaded firmware file, by its SHA-256."""
    digest = hashlib.sha256(container).hexdigest()
    for key, factory in PROFILES.items():
        if factory and factory().container_sha256 == digest:
            return factory()
    raise ValueError('Firmware not supported: only Nikon Z30 C 1.20 (Z_30_0120.bin) is ported')
