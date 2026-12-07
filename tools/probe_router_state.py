#!/usr/bin/env python3
#
# Copyright 2026 Ed Coffey
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v.2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
"""
probe_router_state.py — Zero-flash live snapshot of the MC-101 ESC2 audio router
and USB Audio IN bridge, for the NARROW-REG hardware attempt (8-TRACK.md §10.5).

Uses the Note 127 / Vel 26 `cmd_dma_probe_chunk` trigger from
tools/sysex_dump_client.py (hardware DMA read, zero CPU freeze, MMIO-safe).
Read-only by construction: no trigger in this script writes anything.

Run BEFORE and AFTER the NARROW-REG flash; the JSON snapshots diff cleanly.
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

# 64-byte DMA windows to read (14 useful words each). Chosen so every decoded
# register below lands inside a window; windows must be 64-byte aligned.
WINDOWS = [
    0x40026200,  # 0x6228 (stock 0xDAF) / 0x6248 (stock 0xF100) - NOT the bit-band words
    0x40026240,  # see s10.11: the real bit-band words are 0x400988A0/0x400988A4/0x40098924
    0x40026440,  # 0x6468/0x646C boot leaf pair (0x6001AE50: 0x800, 1)
    0x40026540,  # 0x6558/0x655C/0x6560/0x6564 (leaf 0x6001B074 writes)
    0x40026600,  # USB IN mux slots 0x6600..0x6634 (Core 1 boot init wrote 0x801; 8-TRACK.md s10.6)
    0x40026640,  # USB IN mux slots 0x6640..0x6654 tail (same Core 1 boot block)
    0x40026660,  # DAC-routed slots 0x6660..0x669C (REG-1 kill zone: READ ONLY)
    0x400266A0,  # Track 5/6/7 slots 0x66B0/0x66B4/0x66B8 + 0x66C0/0x66C4 (707 zeroes these)
    0x40026D00,  # 0x6D30/0x6D34: 707 power-up writes 0, ZERO pool words in 101 (untouched)
    0x40098880,  # bit-band word block A: 0x400988A0 (aliases 0x424C4500..451C), 0x400988A4 (0x424C4520..)
    0x40098900,  # bit-band word block B: 0x40098924 (aliases 0x424C4920/24/28/2C/3C)
    0x400267C0,  # Core 1 boot-init slot table 0x67C0..0x67F0 (0x801, 0x802, 0x806)
    0x40026A00,  # 0x6A30 (leaf: 6), 0x6A3C
    0x40026A40,  # 0x6A48 (audio-start leaf writes 1)
    0x40022000,  # streaming DMA CB, queue 4 (0x40021000 + 4*0x400) - 101 twin of the 707 queue-4 stream
    0x40022400,  # streaming DMA CB, queue 5 (the 707's B301 stream index) - expect free on MC-101
    0x40022800,  # streaming DMA CB, queue 6 (the MC-101's live USB IN stream; 707 = the 0xA101 stream)
    0x40022C00,  # streaming DMA CB, queue 7 - probe for a free queue for the track-8 stream
    0x60A85E00,  # stream ctrl-pointer table, 16 queues (101; 707 = 0x60B5E4C0)
    0x603A4A40,  # 0x603A4A70 = queue-6 ctrl block (live stream), 0x603A4A68/6C = descriptor halves
    0x603A4A80,  # 0x603A4A84 = queue-4 ctrl block (dead stream 0x600272E0), 0x603A4A8C = its strb flag
    0xE000ED00,  # SCB block: 0xE000ED08 = VTOR (live vector table: DMA ISRs land at +0x380..+0x390)
    0x40080340,  # bridge mask words 0x40080340 (set) / 0x40080344 (clear)
    0x40080900,  # bridge FIFO config block (USB-INIT/FIFO patches)
    0x40084740,  # bridge doorbell byte 0x40084771 (word 0x40084770 byte 1)
    0x603A4C80,  # RAM registration slot block: 0x603A4C98 = word +6
    0x603A4E80,  # RAM registration slot block: 0x603A4E98 = word +6
]

# Word address -> annotation. FIFO regs are READ ONLY (stock streaming state).
ANNOT = {
    0x40026228: "router word (stock 0xDAF); NOT the bit-band word - see 0x40098924",
    0x40026248: "router word (stock 0xF100, bit 9 CLEAR at baseline); NOT the bit-band word - see 0x40098924. HARDWARE FACT (Attempt 13): clearing bit 8 (the LB site's 0x424C4920 write) flipped USB ch 17-20 from stock silence to 100% repeating garbage => bit 8 gates the sampler-side path; the loopback-clear half of NARROW-REG is a net regression",
    0x400988A0: "bit-band word: alias 0x424C4500=bit0 (101 power-up writes 0), 0x424C4510=bit4 (707 sets on audio start; 101 = power-off latch, NEVER set), 0x424C451C=bit7",
    0x400988A4: "bit-band word: alias 0x424C4524=bit1 (707 dispatcher clears)",
    0x40098924: "bit-band word: aliases 0x424C4920/24/28/2C = bits 0/1/2/3, 0x424C493C = bit 7 (707 dispatcher clears bits 2/1; 101 audio-start leaf sets bit 1)",
    0x40026468: "boot leaf pair lo (stock 0x800)",
    0x4002646C: "boot leaf pair hi (stock 0x1)",
    0x40026558: "leaf 0x6001B074: stock 0",
    0x4002655C: "leaf 0x6001B074: stock 0x806",
    0x40026560: "leaf 0x6001B074: stock 0x800",
    0x40026564: "leaf 0x6001B074: stock 0x800",
    0x40026660: "DAC slot (REG-1 kill zone) boot 0x800",
    0x40026668: "DAC slot (REG-1 kill zone) boot 0xC02",
    0x4002666C: "DAC slot (REG-1 kill zone) boot 0xC01",
    0x40026678: "DAC slot (REG-1 kill zone) boot 0xC01",
    0x40026684: "DAC slot (REG-1 kill zone) boot 0xC01",
    0x40026688: "streaming FIFO reg - READ ONLY, never write",
    0x40026688: "streaming FIFO #1 control: 101 writes 0 (disable) + boot 0x800; 707 audio-start helper writes 0x803 - track-8 candidate",
    0x400266B0: "Track 5 USB IN router slot: WRITE-MASK FUSE (post-flash probe 2026-11-16): 0x2C00 writes land as 0x0C00 - bit 13 (DSP streaming-bus page) is fused off on MC-101 silicon (8-TRACK.md s11.9). 0x0C00 = enabled pin-page source 0 = mux-leak garbage on ch 11-12. NARROW-REG disabled.",
    0x400266B4: "Track 6 USB IN router slot: same write-mask fuse as 0x66B0 (0x2C00 -> 0x0C00, garbage ch 13-14). NARROW-REG disabled.",
    0x400266B8: "Track 7 USB IN router slot: same write-mask fuse as 0x66B0 (0x2C00 -> 0x0C00, garbage ch 15-16). NARROW-REG disabled.",
    0x400266BC: "streaming FIFO #2 control - READ ONLY, never write (leaf wrote 0x803)",
    0x400266C0: "707 power-up writes 0; 101 boot leaf 0x6001AD9C-region writes 0x800 x4",
    0x400266C4: "707 power-up writes 0; ZERO writers in 101",
    0x40026A3C: "707 audio-start helper writes 1; ZERO pool words in 101 (Attempt 4 root cause)",
    0x40026D30: "707 power-up writes 0; ZERO pool words in the whole 101 Core 0 image",
    0x40026D34: "707 power-up writes 0; ZERO pool words in the whole 101 Core 0 image",
    0x40026A30: "leaf 0x6001B074: stock 6",
    0x40026A48: "audio-start leaf: stock 1",
    0x40022000: "queue-4 DMA CB (101 twin stream 0x600272E0 = dead code): +0x00 = endpoint 0xB301, default 0xFFFF8000 = reset write",
    0x40022004: "queue-4 DMA CB: desc[0] >> 16",
    0x4002200C: "queue-4 DMA CB: desc[1] >> 16 = 0x030C",
    0x40022014: "queue-4 DMA CB: desc[1] & 0xFFFF = 0x0803 (transfer format)",
    0x40022018: "queue-4 DMA CB: desc[2] = 0x2000 (transfer length)",
    0x40022400: "queue-5 DMA CB (used by the 707's B301 stream; expect NULL/free on MC-101) - a candidate slot for the track-8 stream",
    0x40022414: "queue-5 DMA CB: format word (0x0803 if a stream is resident)",
    0x40022800: "queue-6 DMA CB = the MC-101's live USB IN stream (endpoint 0xB301). On the 707 this same CB is the 0xA101 stream",
    0x40022804: "queue-6 DMA CB: desc[0] >> 16",
    0x4002280C: "queue-6 DMA CB: desc[1] >> 16 = 0x0B3F",
    0x40022814: "queue-6 DMA CB: desc[1] & 0xFFFF = 0x0803 (transfer format)",
    0x40022818: "queue-6 DMA CB: desc[2] = 0x2000 (transfer length)",
    0x603A4A70: "queue-6 ctrl block [0] = pre-start cb (stock writes 0)",
    0x603A4A74: "queue-6 ctrl block [4] = post-start cb 0x6002E8ED (non-NULL => starter tail-calls it with r0 = queue)",
    0x603A4A78: "queue-6 ctrl block [8] = arg0 (caller-supplied)",
    0x603A4A84: "queue-4 ctrl block [0] of the DEAD 101 twin stream 0x600272E0 (stock writes 0)",
    0x603A4A88: "queue-4 ctrl block [4] = post-start cb 0x6002E951 (non-NULL => starter tail-calls it)",
    0x603A4A8C: "queue-4 ctrl block [8] = arg0 (caller-supplied; the dead stream's own `strb 1` goes to 0x602C9FF0, not here)",
    0x60A85E00: "stream ctrl-pointer table: index = queue number, value = ctrl block ptr (written by starter 0x6001E3F0); [ctrl+0] = pre-start cb, [ctrl+4] = post-start cb -> NULL = queue never registered. LIVE 2026-11-16 (post-flash probe): [4] = 0x603A4A84 (the queue-4 twin stream IS registered at runtime), [6] = 0x603A4A70 (live B301), [5] = NULL => QUEUE 5 IS FREE (the 707's B301-twin slot = the natural index for the second/track-8 stream). CB words read overlaid with hardware status 0xFFFF0000; live queue-6 CB endpoint = 0x3301, +0x18 length mutates per transfer (idle 0x000A, not the programmed 0x2000). 707: queue 5 -> 0x6046AD54, queue 6 -> 0x6046AD68 (the 0xA101 stream), queue 4 -> 0x6046AD7C",
    0xE000ED08: "SCB->VTOR: UNREACHABLE - the Vel-26 DMA probe returns status 2 for the whole 0xE000ED00 window (PPB is outside the DMA engine's reach, post-flash probe 2026-11-16). The live vector table (VTOR + 0x40 + (idx*4 + 0xC0 + 1)*4: queue 4 -> +0x384/IRQ 209, queue 5 -> +0x394/IRQ 213, queue 6 -> +0x3A4/IRQ 217) must be answered from static evidence, not this probe",
    0x40080340: "bridge channel-mask SET word (bit n = USB ch n+1)",
    0x40080344: "bridge channel-mask CLEAR word",
    0x40084770: "bridge doorbell: byte at 0x40084771 = (word >> 8) & 0xFF (mask callbacks write 1/0)",
    0x603A4C98: "RAM registration slot (mask accessor trio)",
    0x603A4E98: "RAM registration slot (mask accessor trio)",
}

VALUE_LEGEND = {
    0x2C00: "DSP streaming bus (707 event-0x3A value = NARROW-REG target)",
    0x0800: "loopback/test-noise source (stock Track 5/6 value)",
    0x0803: "streaming FIFO source",
    0x0806: "loopback/test source",
    0x0C01: "physical pin source (DAC/ADC)",
    0x0C02: "physical pin source",
    0x0000: "off",
}


def mask_channels(mask: int) -> str:
    chans = [n + 1 for n in range(32) if mask >> n & 1]
    return "[" + ",".join(str(c) for c in chans) + "]" if chans else "[]"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--dev", default=None, help="ALSA rawmidi path (auto-detect by default)")
    ap.add_argument("--out", type=Path, default=None,
                    help="JSON snapshot path (default: router_state_<epoch>.json next to this script)")
    args = ap.parse_args()

    snapshot: dict[str, int] = {}
    midi = RawMidiPort(dev_path=args.dev)
    try:
        for base in WINDOWS:
            res = dma_probe_single(midi, base, timeout=1.0)
            if res is None:
                print(f"[!] 0x{base:08X}: TIMEOUT (no SysEx reply)")
                continue
            reported, words, status, magic = res
            if magic != "DPRB" or status != 1:
                print(f"[!] 0x{base:08X}: status={status} magic={magic!r} (unmapped?)")
                continue
            words_hex = " ".join(f"{v:08X}" for v in words)
            print(f"  [0x{base:08X}] {words_hex}")
            for i, val in enumerate(words):
                wa = reported + i * 4
                snapshot[f"0x{wa:08X}"] = val
                note = ANNOT.get(wa)
                if note is None:
                    continue
                extra = ""
                if wa in (0x40080340, 0x40080344):
                    extra = f"  ch{mask_channels(val)}"
                if wa in (0x400266B0, 0x400266B4, 0x400266B8, 0x40026660, 0x40026668,
                          0x4002666C, 0x40026678, 0x40026684):
                    leg = VALUE_LEGEND.get(val)
                    if leg:
                        extra = f"  = {leg}"
                if wa in (0x400988A0, 0x400988A4, 0x40098924):
                    extra = "  bits=" + ",".join(
                        f"{b}:{val >> b & 1}" for b in range(12) if val >> b & 1)
                if wa == 0x40084770:
                    extra = f"  doorbell byte 0x40084771 = 0x{(val >> 8) & 0xFF:02X}"
                print(f"      {wa:08X} = 0x{val:08X}  {note}{extra}")
            time.sleep(0.01)
    finally:
        midi.close()

    out = args.out or Path(__file__).resolve().parent / f"router_state_{int(time.time())}.json"
    out.write_text(json.dumps(snapshot, indent=1, sort_keys=True) + "\n")
    print(f"[+] {len(snapshot)} words -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
