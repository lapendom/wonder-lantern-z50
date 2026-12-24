# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Nikon Z50 C 2.60 card-patch feature registry (Phase 3 low-risk batch).

Kept separate from Z30 feature modules so upstream Z30 behavior and hardcoded
addresses stay untouched while Z50 features develop and verify on hardware.
"""
from .low_risk import (
    add_bitrate_uncap,
    add_focal_length,
    add_m900,
    add_movie_limit_uncap,
    add_mtp_fast,
    add_video_rot,
    add_wifi_5ghz,
)
from .photo_lut import add_photo_lut
from .starlight import add_starlight

FEATURES = {
    'm900': add_m900,
    'mtp-fast': add_mtp_fast,
    'wifi-5ghz': add_wifi_5ghz,
    'video-rot': add_video_rot,
    'focal-length': add_focal_length,
    'bitrate-uncap': add_bitrate_uncap,
    'movie-limit-uncap': add_movie_limit_uncap,
    'photo-lut': add_photo_lut,
    'starlight': add_starlight,
}
STARLIGHT_MODES = {'starlight-low': 1, 'starlight-normal': 2, 'starlight-high': 3}
FEATURE_ORDER = tuple(FEATURES)
PHASE3_FEATURES = ('m900', 'mtp-fast', 'wifi-5ghz', 'video-rot', 'focal-length', 'bitrate-uncap', 'movie-limit-uncap')
PRESETS = ('phase3-all', 'all') + FEATURE_ORDER + tuple(STARLIGHT_MODES)


def resolve(names):
    """Expand preset groups and deduplicate while preserving FEATURE_ORDER."""
    selected = [names] if isinstance(names, str) else list(names)
    if not selected:
        selected = ['phase3-all']
    chosen = set()
    star_mode = 2
    for name in selected:
        if name == 'phase3-all':
            chosen.update(PHASE3_FEATURES)
        elif name == 'all':
            chosen.update(FEATURE_ORDER)
        elif name in STARLIGHT_MODES:
            chosen.add('starlight')
            star_mode = STARLIGHT_MODES[name]
        elif name in FEATURES:
            chosen.add(name)
        else:
            raise ValueError(f'Unknown Z50 feature {name!r} (known: {", ".join(PRESETS)})')
    ordered = [name for name in FEATURE_ORDER if name in chosen]
    return ordered, star_mode


def build_patch(source, resident, names=('phase3-all',), *, universal=False):
    """Link selected Z50 features into a CardPatch against RESIDENT."""
    from ... import card
    from ...platform import profile as camera_profile
    z50 = camera_profile.get('z50-c2.60')
    enabled, star_mode = resolve(names)

    def _add(plan):
        for name in enabled:
            if name == 'starlight':
                add_starlight(plan, default_mode=star_mode)
            else:
                FEATURES[name](plan)

    patch, features = card.link_standalone(source, resident, _add, name='z50-phase3', profile=z50)
    if universal:
        patch.resident_id = 0
    return patch, dict(enabled_features=enabled, features=features, profile=z50.key)
