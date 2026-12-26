"""Run the firmware scenarios in isolated processes to bound Unicorn JIT memory."""
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless((ROOT / 'Z_50_0260.bin').is_file(), 'needs original Z_50_0260.bin')
class Z50Regression(unittest.TestCase):
    def scenario(self, name):
        env = os.environ.copy()
        env.pop('PYTHONOPTIMIZE', None)
        result = subprocess.run([sys.executable, '-Bu', str(ROOT / 'tests/z50' / name)],
                                cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=300)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_gate_layout(self):
        self.scenario('p2_verify_gates.py')

    def test_startup(self):
        self.scenario('p2_verify_startup.py')

    def test_screen_history(self):
        self.scenario('p2_verify_screen.py')

    def test_lite(self):
        self.scenario('p2_verify_lite.py')

    def test_diag_probes(self):
        self.scenario('p2_verify_diag.py')

    def test_resident(self):
        self.scenario('p2_verify_z50.py')

    def test_phase3(self):
        self.scenario('p3_verify_unicorn.py')

    def test_lut_kernels(self):
        self.scenario('p4_verify_lut.py')

    def test_lut_end_to_end(self):
        self.scenario('p4_verify_e2e.py')

    def test_direct_isp(self):
        self.scenario('p4_verify_direct_isp.py')

    def test_lut_menu(self):
        self.scenario('p4_verify_lut_menu.py')

    def test_starlight(self):
        self.scenario('p5_verify_starlight.py')
