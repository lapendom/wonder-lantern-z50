"""Z50 host routing, card layout and compatibility with Z30 defaults."""
import hashlib
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from z30_extensions import card, container, gui
from z30_extensions.features import z50
from z30_extensions.host import photo_lut
from z30_extensions.platform import profile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'Z_50_0260.bin'
Z50 = profile.get('z50')


class HostCompatibility(unittest.TestCase):
    def test_model_paths_and_fat_alias(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'Z50/WL.PATCH'
            with patch.object(card, 'volume_filesystem', return_value='FAT32'):
                paths = card.patch_paths(path)
                self.assertEqual(paths, [path, path.with_suffix('.PAT')])
                card.write_patch_files(paths, b'first')
            with patch.object(card, 'volume_filesystem', return_value='APFS'):
                card.write_patch_files(card.patch_paths(path), b'second', overwrite=True)
                self.assertEqual(path.with_suffix('.PAT').read_bytes(), b'second')
                self.assertTrue(gui._drive_flags(root)['has_patch'])
                info = card.inspect_card_loader(root)
                self.assertTrue(info['has_patch'])
                self.assertEqual(info['patch_bytes'], 6)
                self.assertEqual([s['rel'] for s in info['lut_slots']], ['Z50/LUT/LUT01.YF4'])
                (root / 'Z30').mkdir()
                self.assertFalse(card.inspect_card_loader(root)['has_patch'])
                self.assertTrue(card.inspect_card_loader(root, profile=Z50)['has_patch'])
                self.assertEqual(len(card.inspect_lut_slots(root)), photo_lut.LUT_SLOTS)

    def test_z30_dltp_unchanged_and_z50_metadata_checked(self):
        block = bytes(range(256)) * 9 + bytes(256)
        with patch.object(photo_lut, 'dltp_permute', return_value=b''), patch.object(
                photo_lut, 'compress_yf4_payload_to_dltc', return_value=(block, {})):
            legacy = photo_lut.compress_yf4_payload_to_dltp(b'')
            checked = photo_lut.compress_yf4_payload_to_dltp(b'', z50=True)
        self.assertEqual(legacy, block + bytes(photo_lut.DLTP_TRAILER_BYTES))
        self.assertEqual(checked[:2304], legacy[:2304])
        self.assertEqual(checked[2312:], legacy[2312:])
        self.assertFalse(photo_lut.valid_z50_block(legacy))
        self.assertTrue(photo_lut.valid_z50_block(checked))
        self.assertFalse(photo_lut.valid_z50_block(b'X' + checked[1:]))

    def test_payload_guard_and_toolchain_flags(self):
        spec = importlib.util.spec_from_file_location('payloads', ROOT / 'tools/build_z50_payloads.py')
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        text = tool.HEADERS.read_text()
        count = tool.unmapped_count()
        stale = text.replace(f'Z50_UNMAPPED_COUNT {count}', f'Z50_UNMAPPED_COUNT {count + 1}')
        with patch.object(Path, 'read_text', return_value=stale), self.assertRaises(ValueError):
            tool.unmapped_count()
        with patch.object(tool.shutil, 'which', side_effect=lambda name, **kw: None if name.startswith('arm-') else name):
            cc, _, _ = tool.find_toolchain()
            self.assertNotIn('-fno-tree-switch-conversion', cc + tool.COMMON_FLAGS)

    def test_unsupported_options_rejected(self):
        from z30_extensions.build import build
        with self.assertRaisesRegex(ValueError, 'standalone'):
            build(b'', 'full', card=True, core_api=True, profile=Z50)
        with self.assertRaisesRegex(ValueError, 'Unknown Z50'):
            z50.resolve(['pre-capture'])


@unittest.skipUnless(SOURCE.is_file(), 'needs original Z_50_0260.bin')
class FirmwareIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = container.extract_any_eg(SOURCE.read_bytes())[1]
        cls.resident = card.build_resident(cls.stock, profile=Z50)

    def test_generic_dispatch(self):
        patch1, report = card.build_card(self.stock, 'm900', self.resident)
        self.assertEqual(report['enabled_features'], ['m900'])
        self.assertEqual(patch1.edits[0].address, 0x100C487C)
        full, report = card.build_card(self.stock, 'full', self.resident, profile=Z50)
        self.assertEqual(report['enabled_features'], list(z50.FEATURE_ORDER))
        offset = int(report['features']['photo_lut']['state'], 16) - card.LINK_BASE
        self.assertTrue(0 <= offset < len(full.tail))
        self.assertEqual(card.pack(full), card.pack(z50.build_patch(self.stock, self.resident, 'all')[0]))
        with self.assertRaisesRegex(ValueError, 'profiles differ'):
            card.build_card(self.stock, 'full', self.resident, profile=profile.get())

    def test_safe_probe_order_and_fat32(self):
        with TemporaryDirectory() as tmp, patch.object(card, 'build_resident', return_value=self.resident):
            root = Path(tmp)
            kit = card.write_kit(SOURCE, [], root, loader_only=True, safe_probe=True, fat32_compat=True)
            self.assertEqual(kit['written'][0], root / 'Z50/WL.SKIP')
            blob = (root / 'Z50/WL.PATCH').read_bytes()
            self.assertEqual(blob, (root / 'Z50/WL.PAT').read_bytes())
            self.assertEqual(card.parse(blob).edits, [])
            self.assertEqual(card.inspect_card_loader(root, self.resident)['status'], 'match')
            self.assertEqual(hashlib.sha256(kit['resident'].image).hexdigest(), kit['resident_sha256'])

    def test_probe_collision_prevents_partial_kit(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Z50').mkdir()
            old = root / 'Z50/WL.PAT'
            old.write_bytes(b'old')
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                card.write_kit(SOURCE, [], root, loader_only=True, safe_probe=True)
            self.assertEqual(old.read_bytes(), b'old')
            self.assertFalse((root / Z50.resident_name).exists())
            self.assertFalse((root / 'Z50/WL.PATCH').exists())

    def test_probe_rejects_existing_run_marker(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Z50').mkdir()
            marker = root / 'Z50/wl.run'
            marker.write_bytes(b'RUN1')
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                card.write_kit(SOURCE, [], root, loader_only=True, safe_probe=True)
            self.assertEqual(marker.read_bytes(), b'RUN1')
            self.assertFalse((root / 'Z50/WL.SKIP').exists())

    def test_probe_write_failure_leaves_skip(self):
        with TemporaryDirectory() as tmp, patch.object(card, 'build_resident', return_value=self.resident):
            root = Path(tmp)
            with patch.object(card, 'write_patch_files', side_effect=OSError), self.assertRaises(OSError):
                card.write_kit(SOURCE, [], root, loader_only=True, safe_probe=True)
            self.assertTrue((root / 'Z50/WL.SKIP').exists())

    def test_loader_lite_dispatch_and_z30_default_unchanged(self):
        lite = card.build_resident(self.stock, profile=Z50, include_cjk=False)
        self.assertLess(len(lite.image), 32 * 1024 * 1024)
        self.assertEqual(len(lite.image) - len(self.stock), 5472)
        self.assertFalse(lite.capabilities['unified_cjk'])
        self.assertEqual(lite.capabilities['glyphs'], {})
        self.assertNotIn('cjk_font_table', lite.symbols)
        full, report = card.build_card(self.stock, 'full', lite, profile=Z50)
        self.assertEqual(report['enabled_features'], list(z50.FEATURE_ORDER))
        self.assertEqual(full.resident_id, lite.identity)
        self.assertTrue(self.resident.capabilities['unified_cjk'])
        self.assertIn('cjk_font_table', self.resident.symbols)
