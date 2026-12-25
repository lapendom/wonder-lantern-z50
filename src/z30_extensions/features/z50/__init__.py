# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Nikon Z50 C 2.60 card-patch feature registry.

Kept separate from Z30 feature modules so upstream Z30 behavior and hardcoded
addresses stay untouched while Z50 features develop and verify on hardware.
"""
from .low_risk import (
    add_bitrate_uncap,
    add_focal_length,
    add_grid_3x3,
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
    'grid-3x3': add_grid_3x3,
    'photo-lut': add_photo_lut,
    'starlight': add_starlight,
}
EXTRA_FEATURES = {
    'photo-lut-diag': lambda plan: add_photo_lut(plan, diag=True),
}
STARLIGHT_MODES = {'starlight-low': 1, 'starlight-normal': 2, 'starlight-high': 3}
FEATURE_ORDER = tuple(FEATURES)
PHASE3_FEATURES = ('m900', 'mtp-fast', 'wifi-5ghz', 'video-rot', 'focal-length', 'bitrate-uncap', 'movie-limit-uncap')
PRESETS = ('phase3-all', 'all', 'full') + FEATURE_ORDER + tuple(EXTRA_FEATURES) + tuple(STARLIGHT_MODES)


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
        elif name in ('all', 'full'):
            chosen.update(FEATURE_ORDER)
        elif name in STARLIGHT_MODES:
            chosen.add('starlight')
            star_mode = STARLIGHT_MODES[name]
        elif name in FEATURES or name in EXTRA_FEATURES:
            chosen.add(name)
        else:
            raise ValueError(f'Unknown Z50 feature {name!r} (known: {", ".join(PRESETS)})')
    if 'photo-lut-diag' in chosen:
        chosen.discard('photo-lut')
    ordered = ([name for name in FEATURE_ORDER if name in chosen]
               + [name for name in EXTRA_FEATURES if name in chosen])
    return ordered, star_mode


def add_to_plan(plan, names):
    enabled, mode = resolve(names)
    for name in enabled:
        if name == 'starlight':
            add_starlight(plan, default_mode=mode)
        elif name in EXTRA_FEATURES:
            EXTRA_FEATURES[name](plan)
        else:
            FEATURES[name](plan)
    return dict(enabled_features=enabled, features=plan.features, profile=plan.profile.key)


def build_patch(source, resident, names=('phase3-all',), *, universal=False):
    """Use the same three-base linker and feature selection as the generic CLI."""
    from ... import card
    from ...platform import profile
    return card.build_card(source, names, resident, profile=profile.get('z50'),
                           ready_banner=False, universal=universal)
