# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Wonder Lantern Z30 contributors
# https://github.com/WonderLantern/wonder-lantern-z30
"""Mappings recovered from the unmodified Z50 C 2.60 EG module."""
import binascii
import hashlib
import struct

BASE = 0x10020000
STOCK_SHA256 = '57e834fac8f921c18c99abe0b1469edbaca71cb1957794bb9f138bd223d30fc1'
STOCK_SIZE = 31404090
CAPACITY = 0x2940000
SCATTER = (0x11D0D614, 0xC1800000, 0x101A00, 0x1002006C)
SCATTERS = (
    SCATTER,
    (0x11E0F040, 0xC29E0000, 0xE4C, 0x1002006C),
    (0x11E0FEC0, 0xC9200000, 0x3178, 0x1002006C),
    (0x11D0D614, 0x04008FE0, 0x20, 0x10020088),
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class StockImage:
    def __init__(self, data):
        self.data = bytes(data)
        if len(self.data) != STOCK_SIZE or sha256(self.data) != STOCK_SHA256:
            raise ValueError('Requires the unmodified Z50 C 2.60 EG module, not the outer Z_50 container')
        if binascii.crc_hqx(self.data, 0):
            raise ValueError('Invalid stock module CRC')
        if self.words(BASE + 0x14000, 4) != SCATTER:
            raise ValueError('Unexpected initialized-data mapping')

    def rom(self, address, size=1):
        if size < 0:
            raise ValueError('Negative read size')
        for source, destination, length, _ in SCATTERS:
            if destination <= address < destination + length:
                if address + size > destination + length:
                    raise ValueError('Read crosses initialized-data mapping')
                return source + address - destination
        if BASE <= address and address + size <= BASE + len(self.data) - 2:
            return address
        raise ValueError('Address is outside stock payload or initialized data')

    def read(self, address, size):
        offset = self.rom(address, size) - BASE
        if offset < 0 or offset + size > len(self.data) - 2:
            raise ValueError('Read is outside stock payload')
        return self.data[offset:offset + size]

    def words(self, address, count):
        if count < 0:
            raise ValueError('Negative word count')
        return struct.unpack('<' + 'I' * count, self.read(address, count * 4))
