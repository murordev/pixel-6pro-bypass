#!/usr/bin/env python3
"""Inspect a Dauntless/Titan M2 GSC full flash image (.ec.bin, 1 MiB).

Prints the four image headers (RO_A, RW_A, RO_B, RW_B) so you can match the
image against `fastboot oem gsc version` and pick the right `.ec.bin`
(evt / d3m2 / proto11) before building a rescue .rec.
"""
import argparse
import struct

SLOTS = [(0x00000, 'RO_A'), (0x20000, 'RW_A'), (0x80000, 'RO_B'), (0xA0000, 'RW_B')]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    args = ap.parse_args()
    d = open(args.image, 'rb').read()
    if len(d) != 0x100000:
        print(f'warning: size {len(d):#x}, expected 0x100000 (1 MiB)')
    for off, name in SLOTS:
        magic = struct.unpack_from('<I', d, off)[0]
        major, minor, ts = struct.unpack_from('<III', d, off + 0x360)
        rw_len, flash_off = struct.unpack_from('<II', d, off + 0x328)
        hs = d[off + 0x418:off + 0x498].split(b'\0')[0]
        try:
            hs = hs.decode('ascii')
        except UnicodeDecodeError:
            hs = ''
        print(f'{name} @ {off:#07x}: magic={magic:#010x} version={major}.{minor} '
              f'timestamp={ts:#010x} rw_length={rw_len:#x} flash_offset={flash_off:#x}'
              + (f' hash={hs}' if hs else ''))


if __name__ == '__main__':
    main()
