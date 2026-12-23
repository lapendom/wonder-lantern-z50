# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Decode supported stock Nikon firmware containers using input-derived XOR masks.

The known-zero offsets are version-specific observations, not bundled firmware
bytes or copied XOR tables. The full input hash is checked before mask recovery.
"""
import binascii
import json
import struct
from dataclasses import dataclass
from importlib.resources import files
from .platform import z30_120, z50_0260
from .platform.z30_120 import StockImage, sha256


@dataclass(frozen=True)
class ContainerSpec:
    key: str
    label: str
    filename: str
    sha256: str
    size: int
    zero_anchor: int
    samples_file: str
    module_count: int
    eg_name: bytes
    image_class: type


CONTAINERS = {
    'z30-c1.20': ContainerSpec(
        key='z30-c1.20',
        label='Nikon Z30 C 1.20',
        filename='Z_30_0120.bin',
        sha256='1a5449ef505f1f347ed4e066a6a3f588ea542240680e83f4ebcae3b16da3434a',
        size=34496798,
        zero_anchor=0x3A00,
        samples_file='z30_120_zero_samples.json',
        module_count=3,
        eg_name=b'eg2090_0120a0.bi',
        image_class=z30_120.StockImage,
    ),
    'z50-c2.60': ContainerSpec(
        key='z50-c2.60',
        label='Nikon Z50 C 2.60',
        filename='Z_50_0260.bin',
        sha256='69745c9e8f3156e936918e62a4a1fad18e7078e9ea3b95d8b8e08144b1542e49',
        size=31972272,
        zero_anchor=0x3A00,
        samples_file='z50_0260_zero_samples.json',
        module_count=3,
        eg_name=b'eg1630_026000.bi',
        image_class=z50_0260.StockImage,
    ),
}

# Legacy Z30 C 1.20 constants kept for existing callers and tests.
Z30_SPEC = CONTAINERS['z30-c1.20']
CONTAINER_SHA256 = Z30_SPEC.sha256
CONTAINER_SIZE = Z30_SPEC.size
ZERO_ANCHOR = Z30_SPEC.zero_anchor


def detect_container(encoded):
    """Return the matching ContainerSpec for an encoded firmware file, or raise."""
    encoded = bytes(encoded)
    digest = sha256(encoded)
    for spec in CONTAINERS.values():
        if len(encoded) == spec.size and digest == spec.sha256:
            return spec
    raise ValueError('Unsupported firmware container; expected stock Z30 C 1.20 or Z50 C 2.60')


def recover_mask(encoded_body, *, spec=None):
    spec = Z30_SPEC if spec is None else spec
    samples = json.loads(files('z30_extensions.platform').joinpath(spec.samples_file).read_text(encoding='utf-8'))
    anchor = spec.zero_anchor
    if len(encoded_body) <= max(samples + [anchor + 255]):
        raise ValueError('Body is too short for this version-specific decoder')
    # A known-zero 256-byte aligned span yields column mask differences.
    columns = bytes(value ^ encoded_body[anchor]
                    for value in encoded_body[anchor:anchor + 256])
    # At known-zero offsets: encoded[i] ^ columns[i & 255] = row ^ block.
    # Normalize row[0] to zero. Samples form a spanning tree of 512 nodes.
    values = [None] * 512
    values[0] = 0
    for offset in samples:
        row = (offset >> 8) & 255
        block = 256 + ((offset >> 16) & 255)
        value = encoded_body[offset] ^ columns[offset & 255]
        if values[row] is not None:
            recovered = values[row] ^ value
            if values[block] is not None and values[block] != recovered:
                raise ValueError('Inconsistent known-zero mask samples')
            values[block] = recovered
        elif values[block] is not None:
            values[row] = values[block] ^ value
        else:
            raise ValueError('Disconnected mask sample ordering')
    if any(value is None for value in values):
        raise ValueError('Incomplete mask recovery')
    return columns, bytes(values[:256]), bytes(values[256:])


def decode_body(encoded_body, *, spec=None):
    columns, rows, blocks = recover_mask(encoded_body, spec=spec)
    # Build 64 KiB column/row mask; the high-byte mask repeats every 16 MiB.
    pattern = b''.join(columns.translate(bytes(v ^ row for v in range(256))) for row in rows)
    body = bytearray(encoded_body)
    for start in range(0, len(body), 65536):
        high = blocks[(start >> 16) & 255]
        stop = min(start + 65536, len(body))
        low = max(start, 32)
        body[low:stop] = bytes(value ^ pattern[i - start] ^ high
                              for i, value in enumerate(encoded_body[low:stop], low))
    return bytes(body)


def extract_modules(encoded, *, spec=None):
    """Decode a container and return (spec, {module_name: bytes}) after full CRC verification."""
    encoded = bytes(encoded)
    if spec is None:
        spec = detect_container(encoded)
    elif len(encoded) != spec.size or sha256(encoded) != spec.sha256:
        raise ValueError(f'Original {spec.filename} SHA-256 mismatch; only stock {spec.label} is supported')
    body = decode_body(encoded[32:], spec=spec)
    header_size = 48 + spec.module_count * 32
    if body[:32] != b' ' * 32 or struct.unpack_from('>4I', body, 32) != (spec.module_count, header_size, 0, 0):
        raise ValueError('Unexpected decoded stock header')
    if body[-14:] != bytes(14) or binascii.crc_hqx(body[:-16], 0) != int.from_bytes(body[-16:-14], 'big'):
        raise ValueError('Decoded container CRC mismatch')
    cursor = header_size
    modules = {}
    for index in range(spec.module_count):
        raw_name, start, size, reserved0, reserved1 = struct.unpack_from('>16s4I', body, 48 + index * 32)
        name = raw_name.rstrip(b'\0')
        if name in modules or reserved0 or reserved1 or start != cursor or size < 2 or start + size > len(body) - 16:
            raise ValueError('Unexpected decoded module bounds')
        module = body[start:start + size]
        if binascii.crc_hqx(module, 0):
            raise ValueError('Decoded module CRC mismatch')
        modules[name] = module
        cursor += size
    if cursor != len(body) - 16 or spec.eg_name not in modules:
        raise ValueError('Missing EG module or incomplete body coverage')
    return spec, modules


def extract_eg_for(encoded, key):
    """Extract and verify the stock EG module for a specific ContainerSpec key."""
    if key not in CONTAINERS:
        raise ValueError(f'Unknown container key {key!r} (known: {", ".join(CONTAINERS)})')
    spec = CONTAINERS[key]
    _, modules = extract_modules(encoded, spec=spec)
    return spec.image_class(modules[spec.eg_name]).data


def extract_any_eg(encoded):
    """Detect Z30 C 1.20 or Z50 C 2.60 by SHA-256 and return (spec, verified_eg_bytes)."""
    spec, modules = extract_modules(encoded)
    return spec, spec.image_class(modules[spec.eg_name]).data


def extract_eg(encoded):
    """Legacy Z30 C 1.20 extractor (refuses other models so Z30-only tools stay safe)."""
    return extract_eg_for(encoded, 'z30-c1.20')
