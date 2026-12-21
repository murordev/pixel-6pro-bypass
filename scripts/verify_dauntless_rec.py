#!/usr/bin/env python3
"""Verify a Dauntless .rec rescue image and summarise its frame ranges."""
import hashlib
import struct
import sys

FRAME = 0x420
PAYLOAD = 0x3D8


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    d = open(path, 'rb').read()
    if len(d) == 0 or len(d) % FRAME:
        print(f'FAIL: size {len(d)} is not a non-zero multiple of {FRAME}')
        return 1
    n = len(d) // FRAME
    bad = 0
    last_seq = None
    zero_ranges = []
    run_start = None
    run_end = None
    for i in range(n):
        f = d[i * FRAME:(i + 1) * FRAME]
        fh = f[:32]
        seq, off = struct.unpack_from('<II', f, 0x20)
        payload = f[0x28:0x400]
        ah = f[0x400:0x420]
        exp_fh = hashlib.sha256(struct.pack('<II', seq, off) + payload).digest()
        exp_ah = hashlib.sha256(f[:0x400]).digest().replace(b'\x00', b'\x01')
        if fh != exp_fh or ah != exp_ah:
            print(f'FAIL frame {i}: hash mismatch at offset {off:#x}')
            bad += 1
        if last_seq is not None and (seq & 0x7fffffff) != (last_seq & 0x7fffffff) + 1:
            print(f'WARN frame {i}: sequence jump {last_seq:#x} -> {seq:#x}')
        if i != n - 1 and (seq & 0x80000000):
            print(f'FAIL frame {i}: end bit set before last frame')
            bad += 1
        if i == n - 1 and not (seq & 0x80000000):
            print('FAIL last frame: end bit not set')
            bad += 1
        last_seq = seq
        for j, b in enumerate(payload):
            if b == 0:
                if run_start is None:
                    run_start = off + j
                run_end = off + j + 1
            else:
                if run_start is not None:
                    if zero_ranges and zero_ranges[-1][1] >= run_start:
                        zero_ranges[-1] = (zero_ranges[-1][0], run_end)
                    else:
                        zero_ranges.append((run_start, run_end))
                    run_start = None
    if run_start is not None:
        if zero_ranges and zero_ranges[-1][1] >= run_start:
            zero_ranges[-1] = (zero_ranges[-1][0], run_end)
        else:
            zero_ranges.append((run_start, run_end))
    first_seq, first_off = struct.unpack_from('<II', d, 0x20)
    last_seq, last_off = struct.unpack_from('<II', d, (n - 1) * FRAME + 0x20)
    print(f'frames={n} size={len(d)} first=({first_seq:#x}, {first_off:#x}) '
          f'last=({last_seq:#x}, {last_off:#x})')
    long_zero = [(a, b) for a, b in zero_ranges if b - a >= 256]
    if long_zero:
        for a, b in long_zero:
            print(f'zero-payload range: {a:#x}..{b:#x}')
    print('OK' if bad == 0 else f'FAILED ({bad} errors)')
    return 0 if bad == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
