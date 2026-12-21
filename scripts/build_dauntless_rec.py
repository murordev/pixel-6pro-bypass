#!/usr/bin/env python3
"""Build Dauntless (Titan M2) GSC rescue .rec images.

Frame format (1056 bytes):
  0x000  32  frame_hash = SHA256(seq_le32 || offset_le32 || payload[984])
  0x020   4  sequence (bit 31 set on the final frame)
  0x024   4  flash offset (file offset inside the 1 MiB GSC flash)
  0x028 984  payload
  0x400  32  ack_hash = SHA256(frame_hash || seq_le32 || offset_le32 || payload)
              with every 0x00 output byte replaced by 0x01
"""
import argparse
import hashlib
import struct

FRAME = 0x420
PAYLOAD = 0x3D8
RW_A_HDR = 0x20000
RW_LENGTH_OFF = 0x328


def frame(seq: int, offset: int, payload: bytes) -> bytes:
    assert len(payload) == PAYLOAD
    seq_b = struct.pack('<I', seq)
    off_b = struct.pack('<I', offset)
    fh = hashlib.sha256(seq_b + off_b + payload).digest()
    ah = hashlib.sha256(fh + seq_b + off_b + payload).digest().replace(b'\x00', b'\x01')
    return fh + seq_b + off_b + payload + ah


def build(image: bytes, extra: list[tuple[int, bytes]], pad_byte: int = 0xFF) -> bytes:
    rw_len = struct.unpack_from('<I', image, RW_A_HDR + RW_LENGTH_OFF)[0]
    data = image[RW_A_HDR:RW_A_HDR + rw_len]
    frames = []
    for i in range(0, len(data), PAYLOAD):
        chunk = data[i:i + PAYLOAD]
        if len(chunk) < PAYLOAD:
            chunk = chunk + bytes([pad_byte]) * (PAYLOAD - len(chunk))
        frames.append((RW_A_HDR + i, chunk))
    for off, chunk in extra:
        assert len(chunk) == PAYLOAD, (hex(off), len(chunk))
        frames.append((off, chunk))
    out = bytearray()
    for idx, (off, chunk) in enumerate(frames):
        seq = idx | (0x80000000 if idx == len(frames) - 1 else 0)
        out += frame(seq, off, chunk)
    return bytes(out)


def range_extra(start: int, length: int, byte: int, fill: int = 0xFF) -> list[tuple[int, bytes]]:
    """Cover [start, start+length) with 984-byte frames; gaps filled with pad_byte."""
    out = []
    pos = start
    end = start + length
    while pos < end:
        n = min(PAYLOAD, end - pos)
        out.append((pos, bytes([byte]) * n + bytes([fill]) * (PAYLOAD - n)))
        pos += PAYLOAD
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('output')
    ap.add_argument('--zero', action='append', default=[],
                    help='START:LENGTH hex range to zero (extra frames)')
    args = ap.parse_args()
    image = open(args.image, 'rb').read()
    assert len(image) == 0x100000, len(image)
    extra = []
    for spec in args.zero:
        s, l = spec.split(':')
        extra += range_extra(int(s, 0), int(l, 0), 0x00)
    rec = build(image, extra)
    open(args.output, 'wb').write(rec)
    rw_len = struct.unpack_from('<I', image, RW_A_HDR + RW_LENGTH_OFF)[0]
    print(f'rw_length={rw_len:#x} extra_frames={len(extra)} '
          f'total_frames={len(rec)//FRAME} size={len(rec)} -> {args.output}')


if __name__ == '__main__':
    main()
