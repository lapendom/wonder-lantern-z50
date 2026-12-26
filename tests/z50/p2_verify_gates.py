"""Verify actual Z50 hook windows and profile-specific pool and font metadata."""
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_GRP_CALL, CS_GRP_JUMP

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from z30_extensions import container
from z30_extensions.features.z50.photo_lut import add_photo_lut
from z30_extensions.plan import Plan
from z30_extensions.platform import fonts, profile

_, stock = container.extract_any_eg((ROOT / 'Z_50_0260.bin').read_bytes())
z50 = profile.get('z50')
z30 = profile.get()
plan = Plan(stock, card=True, tail_base=0x20000000, profile=z50)
add_photo_lut(plan, menu=False)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = True
windows = {}
for edit in plan.edits:
    site = z50.base + edit.offset
    assert stock[edit.offset:edit.offset + len(edit.expected)] == edit.expected
    assert len(edit.replacement) == len(edit.expected)
    insns = list(md.disasm(edit.expected, site))
    assert sum(i.size for i in insns) == len(edit.expected)
    assert all(not i.group(CS_GRP_CALL) and not i.group(CS_GRP_JUMP) for i in insns)
    windows[site] = site + len(edit.expected)

assert windows == {
    0x100A9EBA: 0x100A9EC4,
    0x100E19F2: 0x100E19FE,
    0x100E4F00: 0x100E4F08,
    0x100E4F1E: 0x100E4F2A,
}
assert z30.data['pool_empty_locked'] and not z50.data['pool_empty_locked']
assert z30.anchor('pool_teardown').address == 0x100CC710
assert fonts.spec(z50).FONT_COUNT == 24
