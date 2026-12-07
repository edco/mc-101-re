#!/usr/bin/env python3
#
# Copyright 2026 Ed Coffey
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v.2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
"""
probe_apertures.py — Zero-flash readability probe for the 12 MC-707-only Core 1
T2 transfer apertures (8-TRACK.md §10.9), plus the idm1 RAM control block and
positive/negative controls.

Read-only by construction: only Note 127 / Vel 26 `cmd_dma_probe_chunk` reads.

Goal: decide whether the MC-101 DSP bus exposes the 707-donor windows
(0x4112xxxx / 0x4186xxxx / 0x418Axxxx / 0x4190xxxx / 0x4191xxxx / 0x4194xxxx).
If 0x41xxxxxx is not readable at all, the DMA probe cannot answer the DSP-side
question and we must fall back to inference from the 101's own 0x4196/0x419A
rows (positive controls) and the DSP firmware image.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sysex_dump_client import RawMidiPort, dma_probe_single

# The 12 MC-707-only T2 rows (ap, len, ctl) from /tmp/opencode/core1/t2decode.txt.
# The MC-101 has none of these; its only ch7 rows are 0x41960000/0x10000 and
# 0x419A0000/0x4000 (positive controls below).
DONOR_ROWS = [
    (0x41860000, 0x10000, "707 ch6 trig4"),
    (0x418A0000, 0x04000, "707 ch6 trig6"),
    (0x41128000, 0x01000, "707 ch7 trig102"),
    (0x41129000, 0x01000, "707 ch7 trig3"),
    (0x4112A000, 0x01000, "707 ch7 trig4"),
    (0x41900000, 0x02000, "707 ch7 trig2 (blk0)"),
    (0x41902000, 0x02000, "707 ch7 trig3 (blk0)"),
    (0x41904000, 0x02000, "707 ch7 trig4 (blk0)"),
    (0x41910000, 0x02000, "707 ch7 trig2 (blk1)"),
    (0x41912000, 0x02000, "707 ch7 trig3 (blk1)"),
    (0x41914000, 0x02000, "707 ch7 trig4 (blk1)"),
    (0x41940000, 0x03000, "707 ch7 trig5"),
]

# Positive controls: the MC-101's own ch7 rows must be readable if 0x41 is mapped.
POSITIVE = [
    (0x41960000, 0x10000, "101 ch7 trig4 (control)"),
    (0x419A0000, 0x04000, "101 ch7 trig6 (control)"),
]

# Negative controls: near the donors but outside every known row.
NEGATIVE = [
    (0x41A00000, "unused 0x41A00000"),
    (0x41930000, "gap 0x41930000"),
    (0x41100000, "DSP base 0x41100000"),
    # Extra controls to decide whether 0x424D4342 ("BCMB") is the unmapped
    # marker rather than real DSP data: three more holes in the 0x41 window
    # space, plus two clearly-mapped regions (Core 0 DDR, Core 1 sdram) that
    # MUST NOT return the marker, and one likely-unmapped 0x04 region.
    (0x41A40000, "hole 0x41A40000"),
    (0x41B00000, "hole 0x41B00000"),
    (0x41FF0000, "hole 0x41FF0000"),
    (0x60020000, "mapped: Core 0 code"),
    (0x61020000, "mapped: Core 1 sdram1"),
    (0x04000000, "unmapped: 0x04000000"),
]

# idm1 record-walker RAM control block (pool 0x01123D14 = 0x200835A4).
RAM_BLOCKS = [
    0x20083580,
    0x200835A0,
    0x200835C0,
    0x200835E0,
    0x20083600,
]


def sample_addrs(ap: int, length: int) -> list[int]:
    """Window-aligned samples: head, mid, tail (dedup, 64-B aligned)."""
    addrs = [ap]
    if length >= 0x4000:
        addrs.append(ap + (length // 2 & ~0x3F))
        addrs.append(ap + ((length - 0x40) & ~0x3F))
    elif length >= 0x2000:
        addrs.append(ap + ((length - 0x40) & ~0x3F))
    # dedupe preserving order
    out = []
    for a in addrs:
        if a not in out:
            out.append(a)
    return out


def ascii4(v: int) -> str:
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in struct.pack("<I", v))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--dev", default=None, help="ALSA rawmidi path (auto-detect)")
    ap.add_argument("--out", type=Path, default=None, help="JSON output path")
    args = ap.parse_args()

    out_path = args.out or Path("/tmp/opencode/probe/aperture_probe.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    results: dict[str, dict] = {}
    midi = RawMidiPort(dev_path=args.dev)
    try:
        def read(label: str, addr: int) -> dict:
            res = dma_probe_single(midi, addr, timeout=1.0)
            if res is None:
                rec = {"label": label, "addr": f"0x{addr:08X}", "result": "NO_REPLY"}
            else:
                reported, words, status, magic = res
                rec = {
                    "label": label,
                    "addr": f"0x{addr:08X}",
                    "reported": f"0x{reported:08X}",
                    "status": status,
                    "magic": magic,
                    "words": [f"0x{w:08X}" for w in words],
                    "ascii": ["".join(chr(b) if 32 <= b <= 126 else "." for b in struct.pack("<I", w)) for w in words],
                    "result": "ONLINE" if (status == 1 and magic == "DPRB") else "FAULT",
                }
            results[rec["addr"] + "|" + label] = rec
            tag = rec["result"]
            print(f"  {tag:6s} {addr:08X}  {label}")
            if tag == "ONLINE":
                print("         " + " ".join(rec["words"][:8]))
            time.sleep(0.01)
            return rec

        print("[*] Positive controls (MC-101's own ch7 rows)")
        for a, ln, lbl in POSITIVE:
            for i, s in enumerate(sample_addrs(a, ln)):
                read(f"{lbl} +{s - a:#x}", s)

        print("[*] 12 MC-707-only donor rows")
        for a, ln, lbl in DONOR_ROWS:
            for s in sample_addrs(a, ln):
                read(f"{lbl} +{s - a:#x}", s)

        print("[*] Negative controls")
        for a, lbl in NEGATIVE:
            read(lbl, a)

        print("[*] idm1 RAM control block 0x200835A4")
        for a in RAM_BLOCKS:
            read(f"ram blk 0x{a:08X}", a)
    finally:
        midi.close()

    out_path.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n")
    print(f"[+] {len(results)} windows -> {out_path}")

    fails = [v for v in results.values() if v["result"] != "ONLINE"]
    print(f"[=] online {len(results) - len(fails)} / {len(results)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
