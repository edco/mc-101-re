#!/usr/bin/env python3
#
# Copyright 2026 Ed Coffey
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
"""
lzss_roland.py - Roland "LZS" compressed-update wrapper decoder.

Several Roland update containers (observed on the GP-9 / CX21C package, files
r080_c1a_up.bin, r080_c1c_up.bin and r080_s0_up.bin) are wrapped as:

    offset 0x00  u32  footer_offset   (compressed stream ends here)
    offset 0x04  u32  uncompressed_size
    offset 0x08  u32  checksum/aux
    offset 0x0c  20 B zero padding
    offset 0x20  ...  compressed stream
    footer_off   ...  48-byte ASCII build string

The stream is the classic Haruhiko Okumura LZSS decoder:

    N = 4096, F = 18, THRESHOLD = 2
    ring buffer is zero-initialised
    write pointer r starts at N - F = 4078
    8 tokens per flag byte, flag bits consumed LSB first
      bit = 1 -> literal byte
      bit = 0 -> 2-byte match (b0, b1):
                   src = b0 | ((b1 & 0xF0) << 4)   # ABSOLUTE ring index
                   n   = (b1 & 0x0F) + 3           # copy count
                 copy n bytes from ring[(src + k) % N]

The subtle part is that the match field is an absolute ring index, not a
backward distance, and the ring pointer starts 18 bytes before the wrap point.
"""

import struct

RING_SIZE = 4096
F = 18


def decompress(comp: bytes, out_size: int, ring_size: int = RING_SIZE, fill: int = 0) -> bytes:
    """Decompress an Okumura LZSS stream to at most *out_size* bytes."""
    ring = bytearray([fill]) * ring_size
    r = ring_size - F
    out = bytearray()
    i = 0
    flags = 0
    nbits = 0
    n = len(comp)

    while len(out) < out_size:
        if nbits == 0:
            if i >= n:
                break
            flags = comp[i]
            i += 1
            nbits = 8
        bit = flags & 1
        flags >>= 1
        nbits -= 1

        if bit:
            if i >= n:
                break
            b = comp[i]
            i += 1
            out.append(b)
            ring[r] = b
            r = (r + 1) % ring_size
        else:
            if i + 1 >= n:
                break
            b0 = comp[i]
            b1 = comp[i + 1]
            i += 2
            src = b0 | ((b1 & 0xF0) << 4)
            count = (b1 & 0x0F) + 3
            for k in range(count):
                if len(out) >= out_size:
                    break
                c = ring[(src + k) % ring_size]
                out.append(c)
                ring[r] = c
                r = (r + 1) % ring_size

    return bytes(out)


def parse_wrapper(data: bytes):
    """Return (compressed_stream, uncompressed_size, footer_offset, aux_word, footer)."""
    if len(data) < 0x20:
        raise ValueError("file too small for LZS wrapper")
    footer_off, unc_size, aux = struct.unpack("<III", data[:12])
    if not (0x20 < footer_off <= len(data)):
        raise ValueError(f"implausible footer offset 0x{footer_off:x}")
    comp = data[0x20:footer_off]
    footer = data[footer_off:]
    return comp, unc_size, footer_off, aux, footer


def decompress_file(path):
    """Convenience helper: read a wrapped file and return (output, meta)."""
    data = open(path, "rb").read()
    comp, unc_size, footer_off, aux, footer = parse_wrapper(data)
    out = decompress(comp, unc_size)
    meta = {
        "footer_offset": footer_off,
        "uncompressed_size": unc_size,
        "aux_word": aux,
        "footer": footer,
        "compressed_size": len(comp),
    }
    return out, meta


if __name__ == "__main__":
    import sys

    for p in sys.argv[1:]:
        out, meta = decompress_file(p)
        print(f"{p}: {len(out):#x} bytes (want {meta['uncompressed_size']:#x}), "
              f"footer@{meta['footer_offset']:#x}, aux={meta['aux_word']:#x}")
