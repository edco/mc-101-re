# MC-101 Cross-Core Protocol (core0 ↔ core1 ↔ DSP)

Phase: ROADMAP §4.3 (cross-core protocol write-up), opened 2026-12-03.
This document consolidates the inter-processor contracts recovered by the
documentation + typing phases. Every claim cites a verified body (function
address) in the Ghidra corpus (`App1_Main_decrypted.bin` = core0 image) or in
`mc-1r1/DISPLAY.md` / `docs/mc101_core1_structural_map.md` (core1 images
`idm1` ITCM `0x01100000` + `sdram1` `0x61000000`).

## 1. Topology

| Processor | Image / execution space | Role |
|---|---|---|
| Core 0 (Cortex-M4) | App1 ITCM `0x01000000` (T-Kernel 2.0 / T-Stack K20) + SDRAM `0x60000000` (app) | sequencer / UI / kernel master |
| Core 1 (Cortex-M4) | idm1 ITCM `0x01100000` (boot / vector / **driver glue**) | DSP subsystem manager: kit/record relay, stream engine, owns the DSP peripheral driver |
| DSP (Zen-Core peripheral) | program = **`sdram1.bin`** ("Zen-Core DSP code", VA `0x61000000`, 3.71 MB) | audio engine; program image loaded/managed via the DRAM-IO PROG/PAGE writer (CH7) |
| Panel MCU (STM32G0) | external, BMC serial hop | display/encoder (see `mc-1r1/DISPLAY.md` §1) |

**All three images are extracted in this repo**:
`vendor/mc101_sys_v182/extracts/RPG69_C0A/App1_Main_decrypted.bin` (core0) and
`vendor/mc101_sys_v182/extracts/RPG69_C1A/{idm1.bin, sdram1.bin}` (core1/DSP),
mapped by `docs/mc101_core1_structural_map.md`.

**IMAGE-IDENTITY LAW (verified 2026-12-03, supersedes two earlier
hypotheses)**: the Ghidra program's core-1 segments **are the C1A files**.
`tools/ghidra/setup_ghidra_layout.py` creates `C1_ITCM_IDM1` from
`idm1.bin` at file offset `0x20` → VA `0x01100000` and `C1_SDRAM_SDRAM1`
from `sdram1.bin` at file offset `0x20` → VA `0x61000000`, so

> **file image VA = Ghidra VA + `0x20`** for every byte in both bands.

Verified: 12 sampled 64–128 B windows across both bands are **byte-exact**
at that shift (2 of 12 sampled windows fall in patched/relocated data
zones); witness functions match exactly — `DspBootKick` (Ghidra
`0x011227E0`) = idm1 bytes at file VA `0x01122800`,
`StackWriteDramIOProg` (Ghidra `0x0112C7B4`) = idm1 file VA `0x0112C7D4`,
and the vtbl at Ghidra `0x612C4BD8` (`df801201…` → `0x011280DE`) equals
sdram1.bin bytes at `0x612C4BF8` word-for-word.

Consequences:
- The 1,233 `0x011xxxxx` functions documented in the corpus (QueueSlot/
  doorbell, CBmcDspDrv, IRQ-slot, boot console — ledger windows #279–#337)
  **are core 1's own driver code**, and the 2,282 `0x61xxxxxx` functions
  **are the DSP program's (sdram1) code**. There is no second, App1-linked
  build of the DSP subsystem: `App1_Main_decrypted.bin` contains no code
  for `0x01100000` or `0x61000000` (it covers only `0x01000000–0x01043E14`
  and `0x60000000–0x603565B0`). The DSP subsystem runs on core 1 / the DSP
  peripheral only.
- The "sibling-build mirror" and "App1-linked twin (18.8 % equality)"
  readings from earlier probes were artifacts of sampling at equal VAs
  while ignoring the `0x20` import shift; both are retracted.
- Cite discipline: Capstone/scan sites quoted from the raw files (e.g.
  idm1 `0x01102994`, sdram1 `0x6101B84C`) equal Ghidra addresses `+0x20`
  lower (Ghidra `0x01102974`, `0x6101B82C`).

**LOAD-TABLE LAW (generalization, 2026-12-03)**: the `0x20` shift is one row
of a general mapping. Every `init` segment in `setup_ghidra_layout.py` is
loaded from `(source file, file offset) → VMA`, so for any segment
**Ghidra VA = file offset + VMA − offset**. Rows that matter: C1A
`idm1`/`sdram1` offset `0x20` (the law above); App0 overlay offset **`0x10`**
(→ `0x01000000`, Sector-0 family, out of scope §2, same trap); QSPI1
archives offset `0x0` (raw file view, **no** shift); App1 is multi-region
(`0x0`→`0x60000000`, `0x31279C`→`0x01000000`, `0x35583C`→`0x20000000`).
Discipline: never assume a base — read the row, and emit probe sites in
dual notation (`c1img.fmt()`: `0xRUNTIME=f:0xFILE`).
**NOTATION LAW (ledger #779)**: a file offset is written **`f:0x…`**
(never a bare `0x…`); a bare `0x…` is a Ghidra VA and MUST resolve in
a NON-OVERLAY block of `tools/ghidra/load_table.json` (cite_lint
R5/R6; helpers `va2file`/`file2va`; anchors: `python3
tools/ghidra/load_table.py test`).

This law is **not new**: `8-track/8-TRACK.md` §11.1 ("Core 1 payload VA
mapping settled", 4 independent proofs incl. "reading Ghidra at runtime
`0x61000000` == reading the file at offset `0x20`") settled it before the
#713 twin episode, and itself dissolved an earlier cousin ghost ("MC-707 =
MC-101 + `0x20` pointer relocation"). The twin theory happened because that
settlement lived only in the 8-track doc and was not linked from the
Ghidra-side workflow; this §1 is now the bidirectional hub.

Function census of the program (12,451): core0 kernel `0x010` = 1,468,
core1 ITCM `0x011` = 1,233, core0 SDRAM `0x600–0x603` = 6,573, DSP program
`0x610` = 2,282, BOOTROM `0x012` = 112, Sector-0 overlays = 1,776 (out of
scope, §2 law).

The DSP peripheral IPC bases `0x40002000` (core A) / `0x40031000` (core B,
PL080) with kick word `+0x30 = 1` (`DspBootKick 0x011227E0`) target the **DSP
peripheral**, not core 1. Core 1's release from reset is performed by the
boot-chain hardware: **no verified SYSCTRL writer exists in any image**
(`mc-1r1/DISPLAY.md` §2.2); a software core-1 re-reset bitmask is not
recoverable from firmware.

## 2. Channel index

| # | Channel | Address surface | Direction | Verified heads |
|---|---|---|---|---|
| CH1 | Boot publish (mailbox + SPM pool) | `0x60F00000/04/08`, `0x200003E0`, `0x01140000` | core0 → core1 | `KernelMainEntry 0x01008F28`, `InitIpcKernelPrep 0x01006044`, `PoolZoneInitIpc 0x0100544E` |
| CH2 | HW handshake lane | `0x400590C0` (C0/C4), `+0x10/+0x14` (D0/D4) | core0 ↔ peer | `IpcHandshakeC0Post 0x01102994`, `IpcHandshakeD0Spin 0x01102974` |
| CH3 | T-Kernel shared objects (mailbox/sem/MBF) | SPM pool + `0x2000045C` kit-queue link | core0 ↔ core1 | `QueueRecvSlotBlocking 0x01012ACC`, `KitMailboxLockTake 0x0101119C` |
| CH4 | Shared-SRAM data contract | `0x20019xxx`, `0x20080000` page, `0x20000xxx` | both | §11 (cell maps) |
| CH5 | DSP slot window + doorbell | `0x41280000` slots, `0x411023xx`, `0x41100008` | core0 → DSP | `QueueSlotPost*` family §5 |
| CH6 | Byte-IPC TX (SCI DMA, panel link) | `0x40026000` SCI, `0x2008390c/d` | core0 → panel | `IpcTxBytes 0x01124C5C` (#325) |
| CH7 | DSP DRAM-IO PROG/PAGE loader | `0x41440000`/`0x41444000` + ack word | core0 → DSP | `StackWriteDramIOProg 0x0112C7B4` (#336) |
| CH8 | Audio HW rings + cfg slots | `0xE0043000` ctl, `0xE0043138`/`0xE0043038` data, `0xE0043238` slots | core0 ↔ DSP lane hw | `LaneMsgRouteTry 0x011245D4`, `RxMsgPopOne 0x01124690` (#323/#324) |
| CH9 | IRQ stir bus | NVIC STIR `0xE000EF00` + vector tbl `0x6108A4E0` | local kick | `IrqSlotStirPulse 0x01101150` |

## 3. Boot / publish sequence (CH1)

1. **Loader DMA table** (boot ROM, `docs/core0_boot_and_memory_architecture.md`
   §4): `idm1.bin → ITCM 0x01100000` (32-byte header + vectors at
   `0x01100020`), **IPC block → `0x01140000`**, `sdram1.bin → 0x61000000`.
   Core 1 / IDM1 continues on flash chip 1.
2. **`KernelMainEntry 0x01008F28`** publishes the shared SDRAM mailbox list:
   `g_pIpcCore1MboxHdr (0x60F00000) = 0x60F00008` (head self-link),
   `g_pIpcCore1MboxTail (0x60F00004) = 0x61000000` (core-1 SDRAM base).
3. **`InitIpcKernelPrep 0x01006044`** stores the anchor `0x60F00008` into the
   RAM pointer cell `g_pIpcCore1AnchorPtr (0x200003E0)`, clamps the base
   `≥ 0x60000000` into `0x60F00000`, stores the end `0x61000000` into
   `0x60F00004`, and registers the IPC switch handler entry
   `KernelSwitchIpcHandler 0x01005DAC` (Thumb-tagged) at ITCM word
   `g_pfnIpcMboxHandler (0x0100031C)`. SysTick (IRQ `0xB7`) priority `0xE0`
   so kernel/IPC interrupts dominate the tick.
4. **`PoolZoneInitIpc 0x0100544E`** carves the T-Kernel shared pool
   (SPM zone) from `[0x60F00000 .. min(*0x60F00004, 0x61000000)]`; the payload
   allocator pair is `PoolPayloadIpcAlloc 0x0100537C` / `PoolFreeIpc 0x010053FA`.
5. **Core-1 side**: idm1 `0x011004B6` runs
   `bl 0x01129DA4 (base = 0x01140000, data = `f:+0x142000`)` — the
   core-1 local mailbox spans `0x01140000`–`f:+0x142000+` (8 KiB,
   beyond the 4 KiB loader block — runtime hypothesis, no declared
   block there, load-table audit #779;
   `docs/mc101_core1_structural_map.md` §3.6). App1 CRT0 seeds the
   `g_pC1IPCBase (0x01140000)` cell consumed at idm1 `0x01100496`.
6. **`KernelSwitchIpcHandler 0x01005DAC`** (RAM vector slot `0x01000038`):
   abandon the running task (`g_pRunTcbHead = 0`, ICSR `= 0x08000000`
   vendor scheduler-request clear) and join the shared PendSV switch tail at
   `0x01005DFE` — the IPC "switch request" entry of the vendor kernel.

## 4. Hardware handshake lane `0x400590C0` (CH2)

A 4-word hardware IPC register lane pair (C-lane = this core, D-lane = peer;
D base = C base + `0x10`):

| Offset | Name | Role |
|---|---|---|
| `0x400590C0` | `g_dwIpcHskLaneC0` | request/ack bit0 (this core's lane) |
| `0x400590C4` | `g_dwIpcHskWordC4` | marker word (posted `0x1A4`) |
| `0x400590D0` | `g_dwIpcHskWordD0` | peer marker word (spun `>= 0x1A4`) |
| `0x400590D4` | `g_dwIpcHskWordD4` | peer echo (cleared before post) |

- **Post** (`IpcHandshakeC0Post 0x01102994`): drain peer-ack bit0
  (`while (C0 & 1) C0 &= ~1`), `DMB 0x1f`, `D4 = 0`, `C4 = 0x1A4`,
  `C0 |= 1` (raise request).
- **Ack-wait** (`IpcHandshakeD0Spin 0x01102974`): spin `D0 >= 0x1A4`, then
  clear the boot handshake word `g_dwBootHskWord (0x20080218) = 0`.
- Callers: the queue-slot timed posts (`QueueSlotPostTry`,
  `QueueSlotTimedSendC`, `QueueSlotWipeD`, §5) and `SvcInitLateD 0x0111EAD4`.
  The marker `0x1A4` and the boot-ack word make this the boot-completion
  handshake plus a per-transaction lockstep leg for the DSP doorbell.
- **Timeout leg (verified 2026-12-03, raw-file decode)**: the D-spin body
  carries a per-iteration timeout counter (word `[r0+4]++` each spin step,
  compared against the `0x1A4` threshold) — an earlier note read this as a
  "peer-side idm1 twin" at a file site; under the image-identity law (§1)
  the file site is the *same code* as the Ghidra function, so it is one
  leg with a built-in timeout, not two variants. Raw-file pool literal
  sites: `0x40059000` @file `0x0110291C`, `0x400590C0` @file `0x01102A94`
  (= Ghidra `−0x20`).
- Only these four offsets are exercised in the corpus; the rest of the
  `0x400590xx` window is unmapped here (open item §13).

## 5. DSP slot window + doorbell (CH5)

### 5.1 Init

`SvcInitLateD 0x0111EAD4` (late service init, post-I/O phase):
1. `g_pdwQueueSlotBase2008108c = 0x41280000` (slot window base, DSP-side RAM
   aperture).
2. Fill **0x2000 slots × 0x20 bytes** from the stack template
   `{0,0,0,2,0,0,0,0}` — word[6] (offset `0x18`) = 2 (the *arm* nibble,
   `word >> 0x1e == 2`), word[7] (offset `0x1c`) = 0 (status word).
3. `g_dwDoorbellTimer41102324 = 0x84` (10-bit free-running timer, read
   `& 0x3ff`); `SlotEventCfgExt(0x1c, DspStirFlag2Kick+1)` (slot-event
   callback `0x1c` = the stir-kick veneer `0x0111EAD0`).
4. `IpcHandshakeC0Post()`; `g_bQueueInitFlag20081088 = 1`.

Slot-event callbacks live in the 31-entry table `g_dwSlotEvCb1WdD0C`
(`SlotEventCfgExt 0x0112E772`), fired by the `DspSlotEvDispatchLane0..30`
dispatcher family (ledger #337).

### 5.2 Cell map (DSP window, `0x4110_0000` aperture)

| Cell | Dir | Semantics |
|---|---|---|
| `0x41102320` `g_dwDoorbellCmdWord` | core0 → DSP write, DSP clears | `(op << 0x18) | slotIdx`; **bit31 = doorbell busy** (spin `& 0x80000000 == 0` before posting; DSP clears on accept) |
| `0x41102324` `g_dwDoorbellTimer` | DSP → core0 read | free-running 10-bit timer (`& 0x3ff`), timeout bound compares |
| `0x41102340` `g_dwSlotIdxReg` | DSP side | current slot index; read by SDRAM app fns (`6107F50E`, `6107F7E2`, `6100819C`) |
| `0x41102344` `g_dwDspDoorbellReq` | core0 → DSP, DSP clears | armed-request desc word; **bit31 = req busy** (spun clear in `QueueSlotWipeD`) |
| `0x41100008` `g_dwDspBusyWord` (window `[0]` = status, `+8` = busy) | DSP → core0 read | **bit31 = DSP busy** gate before each doorbell leg |
| `0x41280000 + idx*0x20` | shared | 0x20-byte slot record (see 5.3) |
| `0xE0043000 +0x34` | — | ring cnt3 leg (CH8, `Periph110DmaDoorbellLoop 0x0101185E` uses `KernelCtl +0x40` chan / `+0x50` ack for the DMA doorbell) |

### 5.3 Slot record layout (0x20 B, stride `0x20`, idx < `0x2000`)

- word[7] (offset `0x1c`) — **status word**: `& 0xf0000000 != 0` = **slot
  busy** (post gate); post stamp = `((status byte | 4) << 0x1c)` where the
  byte is `g_bMbox2Cur2008203c` (mbox-2 cursor); clear arms = `0`
  (`QueueSlotWipeD`) or `0x80000000` (timed posts).
- word[6] (offset `0x18`) — **arm nibble** (`>> 0x1e`): 2 = armed-idle
  (init), 3 = armed-timed (`QueueSlotTimedSendC` pass-through gate).
- words[0..5] — payload (DSP program data; per-slot semantics are DSP-side).
- Accessors: `QueueSlotBusy 0x0111ECF8` (IRQ-guarded busy test),
  `QueueSlotWordGet` / `QueueSlotFlagsGet 0x0111EE12` twins (#309/#311).
- **Write family** (ledger #746, `idm1.bin` Capstone of
  `QueueSlotBlkWrite 0x0111EB54` / `QueueStampWordWrite 0x0111EBC2` /
  `QueueParamWordWrite 0x0111ECCC` / `QueueSlotPostA/B/C/D 0x0111EEE2…`):
  common skeleton = `cpsid i` critical section, base
  `g_pdwQueueSlotBase` (ctrl `+4`), guards `base == 0 || idx >= 0x2000 ||
  (base + idx*0x20) == 0`, busy gate `word[7] & 0xF000_0000 == 0`
  (busy ⇒ reject counter ctrl `+0xC` `++`, no write), then one word leg,
  `cpsie i`. **Accessor
  twins pinned** (ledger #757, `QueueSlotFlagsGet 0x0111EE12` /
  `QueueSlotWordGet 0x0111EE30` bodies): guards
  `pool != 0 && (uint)idx < 0x2000 && (pool + idx*8) != 0` (decompiler
  stride-8 slip, window stride is 0x20 per the shift-group law), then
  `FlagsGet = word[7] >> 0x1c` (**status top nibble** = the post
  stamp's leg) and `WordGet = word[5]` (`+0x14`, payload-adjacent
  param word); both return **0** on guard failure (no reject counter —
  read legs). Rust `doorbell::slot_flags_nibble/slot_flags/
  slot_param_word/PARAM_WORD`.
  **Stride 0x20 pinned from bytes** (`adds.w r0, base, idx,
  lsl #5`; the decompiler's stride-8 legs in `QueueSlotPostTry`/
  `QueueSlotPtr` are `SmplInfoObjBlk` typing slips). **Shift-group law**:
  the word-1/word-2 legs (offsets `0x04`/`0x08`) store the source
  **pre-shifted `<< 2`** (`lsls r2, #2`); words 0/3/4 (`0x00`/`0x10`/
  `0x14`) store raw. Rust `protocol::SLOT_STRIDE/SLOT_COUNT/
  slot_word_shifted/slot_leg_shifted`.

### 5.4 Doorbell op table (cmd word `op = cmd >> 0x18`, slot `= cmd & 0xffff`)

All producers go through the **cmd ring**, not the doorbell directly
(exception: the lane-acquire spins, 5.6). Ring producer
`DspCmdRingPush 0x011214C8` writes `(cmd, val)` pairs into
`0x20098130` (2048 entries, stride 8; head `0x2008206C`, tail
`0x20082070`, count `0x20082074`), then `DspCmdStirKick` (kick flag
`0x2008208C |= 1`, NVIC STIR slot 9). Consumer =
`DspCmdDrainDispatch 0x01121744` (from the `swDspCtrKickVen 0x01121CBC`
handler):

| op | Producer leaf | Consumer action | Gate |
|---|---|---|---|
| 1 | — → `QueueSlotPostA 0x0111EEE2` | stamp slot + doorbell `idx|0x2000000` | slot **free** (busy → drop-cnt++) |
| 2 | — → `QueueSlotPostB 0x0111EF32` | stamp + `idx|0x1000000` | slot free |
| 3 | — → `QueueSlotPostC 0x0111EF82` | arm-spin(`word6>>0x1e==2`) + DMB + DSP-busy spin + `REQ = idx` + stamp + `idx|0x3000000` | slot **busy required** |
| 4 | — → `QueueSlotPostTry 0x0111EFFC` | timed: spin doorbell; `(status==0x80000000 && (timer&0x3ff) <= bound)` → **2 timeout**; else `slot[7] = status`, DMB, `IpcHandshakeD0Spin`, `idx|0x2000000`, `IpcHandshakeC0Post` → **1**; guard → **0** | slot free |
| 5 | — → `QueueSlotStatusWriteB 0x0111F070` | direct `slot[7] = status` + `idx|0x1000000` (no stamp byte) | slot free |
| 6 | — → `QueueSlotTimedSendC 0x0111F0B4` | arm nibble != 3: `REQ = idx` + DMB + DSP-busy spin; bit31 desc → pass 1; timed leg as op 4 with `idx|0x3000000` | slot busy |
| 7 | — → `QueueSlotPostD 0x0111F150` | doorbell spin + `idx|0x4000000` | slot **busy required** (free → drop-cnt `0x20081094`++ + bail, #312) |
| 8 | — → `QueueSlotWipeD 0x0111F194` | doorbell spin, `IpcHandshakeD0Spin`, `idx|0x4000000`, DMB, `IpcHandshakeC0Post`, spin `REQ & 0x80000000` clear, `slot[7] = 0` | slot **busy required** (free → drop-cnt++ + bail, **no wipe**, #312) |
| 9 | `DspCmdPost8` family → `MboxWordPostB 0x01121424` | word mailbox: `**(g_adMboxWordPtrs2008202C[cursor]) = val`, cursor `= (cursor+1)&3`, tot `0x20082040++` | IRQ-guarded |

Drain-loop rules (`DspCmdDrainDispatch`):
- pause byte `g_dwDspPostCntB20082068[0] != 0` → return (queue halted);
- op 4/6 spin cap **1,000,000** iterations; return 2 (timeout) → pause
  byte[0] = 1 + post-cnt `0x20082088++` + return; return 0 (busy) → busy-cnt
  `0x20082084++` + advance;
- the busy-cnt leg exists **only for ops 4/6** (the timed leaves return
  0/2); the void leaves 1/2/3/5/7/8/9 advance unconditionally (#318);
- advance: `tail = (tail+1) & 0x7ff`, `cnt--` under IRQ guard.
- **Drain pump / pause release**: `DspCmdDrainWait 0x01121706` —
  evaluated every tick (no pause gate): when
  `(timer & 0x3ff) >= int(cnt*0.25 + 0.5) + 1`: clear pause bytes [0]/[1] +
  `DspCmdStirKick()`; else clear [1] only.
- Drop accounting on the posting side: post-cnt `0x20081090`, drop-cnt
  `0x20081094`.

### 5.5 Canonical posted-doorbell sequence (op 3, `QueueSlotPostC`)

```
gate: slot busy (word7 & 0xf0000000)  else drop++ and bail
spin: word6 >> 0x1e == 2            (armed)
DMB(0x1f)
spin: 41100008 bit31 == 0           (DSP not busy)
spin: desc & 0x30000000 == 0
spin: 41102320 bit31 == 0           (doorbell idle)
41102344 = desc                    (REQ)
slot[7] = ((statusByte|4) << 0x1c) (stamp)
41102320 = desc | 0x3000000        (CMD: accept IRQ on DSP side)
```

The **producer side** of the doorbell (everything above: the
`QueueSlot*` family, `DspLaneAcq*`, the drain dispatcher) lives in the
`0x011xxxxx` band = **core 1's own ITCM code** (image-identity law, §1).
Core 0 reaches it through the CH3 relay (T-Kernel message queues + the
`0x01140000` mailbox), not by touching the doorbell cells directly — no
`411023xx` producer code exists in the core0 image.

The **consumer** is the **DSP peripheral hardware**, not sdram1 code
(byte-verified 2026-12-03, ledger #716):

- CMD/REQ cells are **never touched by sdram1 code**: a full linear scan
  of `sdram1.bin` finds **zero** users of `41102320`/`41102344`
  (checked exhaustively as base-`0x41102000` + `#0x320`/`#0x344` offset
  accesses and pool words; the sole `+0x320` hit at Ghidra `0x6101FBE4`
  is a RAM-array clear inside `EfctGateFlagClearLeg 0x6101FBD8`, base
  computed from call arguments, not a mailbox base).
- The slot window `0x41280000` has producer writes **only** in the idm1
  band (Ghidra `0x0111EB0C`/`0x0111EADE`, the QueueSlot fill band);
  sdram1 contains exactly **one** pool word equal to `0x41280000`
  (`0x6109B1F8`) and **zero** code references to it (dead data). The
  earlier 4-site "consumer literal" list is retracted: at three sites the
  words are not window values (`0x28000003` @`0x6101B82C`, `0x2053d`
  @`0x611CD950`, `0x4` @`0x6120D08C`).
- What sdram1 code *does* consume is the **STATUS word** `0x41102340`
  (base `0x41102000` + `0x340`): position-sync loops inside
  `QueueChainIntegrityDump 0x61008188`, `QueueSlotBitsFmt 0x61008436`,
  and the debug-box position render `MsgLcdDraw6107f4e4 0x6107F4E4` all
  extract the 13-bit frame position (`ubfx #0,#0xd`) and compare it
  against the engine object pair-word `[obj+0x18]` fields (bits 0–12 /
  16–28) — the **CH8 audio-ring position consumer**, reading the same
  word the producer-side busy gates key on. `Core1DevRegSetup
  0x6103238C` writes the per-channel window registers
  (`0x41104000..0x41109000` + `0x310`) at init.
- The engine accept/service/clear legs run on the DSP peripheral with
  **runtime-downloaded** program content: the engine payload is written
  via the DRAM-IO PROG loader (CH7, `StackWriteDramIOProg 0x0112C7B4` →
  `0x41440000`), so engine firmware is not a static image in this dump
  by construction. Its behaviour is characterized producer-side and
  completely: busy-gate = doorbell bit31, status = `41102340`, REQ clear
  `41102344` (§5.2–5.5 op-table).

### 5.6 Lane-acquire fast path (direct spin, no ring)

`DspLaneAcqKit 0x0111E1D2` (+ twin `DspLaneAcqIdx 0x0111E194`): for kit
lanes 1/2 — `DspLanePtrScale(10) → slot`, `DspCmdPost8(slot)` (op 8 wipe via
ring), then **IRQs off**: `41102344 = slot`, DMB, spin `41100008` bit31
clear, check `slot[7] & 0xf0000000 == 0` → acquired (1). The IRQ-guarded
direct doorbell write bypasses the ring for latency-critical lane
handoff.

## 6. Byte-IPC TX channel (CH6, panel/mixer link via SCI DMA)

Ledger #325. Init-once (`g_bIpcTxInit 0x2008390D`):
`NvicIprIrq91PrioSet(0x12)` + `IpcCbSlotInstall(0x01124C51)`.
- `IpcTxBytes 0x01124C5C(pData, len, block)`: chunk ≤ `0xfffe`,
  `IpcTxPost`; senders clear `g_bIpcTxDone 0x2008390C = 0` then
  `WaitForInterrupt`/spin until 1. `IpcTxMsDur 0x01124CBE` (ms×44.1 tick),
  `IpcTxDrainWait 0x01124D2C` tight spin.
- Panel packets ride the **lane-msg word bus**: `MsgSend44Packet
  0x01120E8E` packs 3 payload bytes/word with status nibble `0x44`
  (tails `0x45/0x46/0x47`) → `LaneMsgWordPush` + `IrqSlotStirPulse(2)`.
  Device-name pair: `IpcNameUpperSend41A 0x01128AF6`
  (`F0 41 10 <name> F7`) / `IpcNameClearSend41B 0x01128BCC`
  (`F0 41 12 F7`). The name payload is sanitized (null stop, high byte →
  `0x5F '_'`, cap 0x81).
- msg-emit context = `0x200800D4` (shared hot slot, §11).

## 7. DSP DRAM-IO PROG/PAGE loader (CH7)

Ledger #335/#336 — the core0 → DSP program/data DMA mailbox, and the loader
of the DSP program consumed by §5:
- Channel base tabs: `g_adDspDramIo1BaseTab180` =
  `0x41440000 + chan*0x10000`, `g_adDspDramIo2BaseTab198 = 0x41444000...`
- `StackWriteDramIOProg 0x0112C7B4`: small writes (`len < 0x40`) = 2-word
  unrolled copy; large writes: state 2 → spin `(g_dwDspAckWord 0x2009B9C &
  4)` then `&= ~4`, state = 1; enqueue via `DspListIdxClear 0x0112C202` /
  `DspListedMemcpy 0x0112C0E0`.
- NOP fill: `g_dwDspFillSrcWdB88 = 0x10001` (NOP pair `1 | 1<<0x10`),
  capacity `0x21`, chunk `0xfff`, ctl clear `0x7bfff000`.
- **Ack word RAM `0x2009B9C` bit 4** is the DSP→core0 handshake leg.
- Twin reader `ReadDramIOProg 0x0112C8A2`; page band copies (#336).
- **Mute-counter pair** (ledger #727, Ghidra read-through):
  `SetDramIOMuteCounter 0x0112D56C` gates `chan <= 5`, `(off & 7) == 0`,
  `val <= 0xfffff`, `(off & 8) == 0` (the odd-step warn bail citing the
  `g_szMuteCtrMsgT810` msg cell), then lane `(off & ~7) + 4` at
  `tab[chan] + lane` with a **triple volatile store** (area4 →
  `g_adDspDramIo4BaseTab1C8`, else area3 → `g_adDspDramIo3BaseTab1B0`),
  then a `0x41100000` status read + `dsb`.
  `GetDramIOMuteCounter 0x0112D5F6` gates `chan <= 5` + `(off & 7) == 0`,
  spins `0x41100008 & 0x80000000` (DSP busy), reads
  `(tab[chan] + lane) & 0xfffff` (area2 → `g_adDspDramIo2BaseTab198`,
  else area3).
- Area tabs (live-db tab words at `0x011381B0`/`0x011381C8`, #727):
  area3 = `0x41448000 + chan*0x100000`, area4 = `0x4144C000 +
  chan*0x100000` — 6 channels at a **1 MiB stride** (area1/2 keep
  `0x10000`). Rust leaves: `mmio::dram_io::{set,get}_mute_counter` +
  pure `mute_gates`/`mute_lane` (host-tested).
- **Register-window leaves** (ledger #728, Rust `mmio::dsp_drv`, tab
  words at `0x0113_81E0..0x0113_82B8` read live): coef slots
  `0x414A0000 + chan*0x100000 + idx*0x10` (the #336 prose `0x10000`
  stride is corrected by the tab words — probe §5.9 #13), counts
  `0x800/0x800/0x400x4`; `WriteDspCoefFloatWithEnv 0x0112D2CC` store
  order `slot[+8] = refType<<0x1c | ackClr<<0x18 | USAT4(TC)<<0x14 |
  0x08000000` then `slot[+0xc] = flVal` (gates 0x39a–d: chan ≤ 5, idx <
  count, **TC ≤ 0xF** (not ≤ 9 as the prose said), refType ≤ 8);
  `WriteDspCoefFloatWithoutEnv 0x0112D35E` order
  `[+8]=0x80000000, [+0xc]=0, [+4]=0, [+0]=val, [+8]=refType<<0x1c|
  0x0c000000, [+0xc]=val`; `DspEnvValKickSpin 0x0112D4D0` clears ack
  bit2, `[+8]=0x25000000`, `[+0xc] = val24*2^-24`; `StopEnv 0x0112D528`
  `[+8]=0x80000000` + `[+0xc]=[+0]` (no busy spin — body over prose);
  literal windows fixed `0x41104600`/float `0x41104400` (`+chan*
  0x10000`): `[0] = raw&0x7ffff | size<<0x1c`, `[+4]` data, gates chan
  ≤ 6 + size 2..=4, readers spin `0x41100008` bit31 first;
  `SetDspFlag 0x0112C30A` → `0x41104318+chan*0x10000 = flag&0x7f |
  refType<<0x1c`. The ack-cell identity (`0x2009B9C` plates vs
  `0x2009BA4` decompiler print) is probe §5.9 #12.
- **Typed data-memory sextet** (ledger #729, Rust `dsp_drv::mem_*`, full
  tab-of-tabs + 28 sub-tables read live): gates chan ≤ 6, type < 0xC
  (0x2c7/0x2c8), base-null (0x2d3) / `bound <= off` (0x2ce) asserts,
  store `[base + off*4] = val` (word offset). Live law: **types 0..5
  carry data, 6..11 all null**; fixed/raw types 2+4 null. Bases: t0/t1
  float `0x41400000/0x41410000+chan*0x100000` (bound 0x800), fixed
  `+0x2000` (0x800), raw `+0x4000` (0x800); t1 float/fixed/raw
  `0x41410000/0x41412000/0x41414000` (0x800); t2 float
  `0x41420000+chan*0x100000` (0x600); t3 chan-invariant
  `0x4113C000/D000/E000` (bound 0x100); t4 float irregular
  `0x411D0000,0x411D8000,0x41430000,0x41530000,0x41630000,0x41730000`
  (0x200); t5 `0x41114000/5000/6000 + chan*0x4000` (0x400).
  `ReadDspMemoryFloat 0x0112D0B0` type-6 coef-slot fallback:
  `coef_slot(chan, off)[+0]`, bound = coef count.
- **Page band** (ledger #729, Rust `dsp_drv::{copy,set,trigger}_dram_io_prog_page`):
  copy gates chan ≤ 5 + src/dst/len 0x400-align + `off+len <= 0x3000`
  (0x215–0x21a) → per page `[0x41104300+chan*0x10000] = src|0x10000`,
  `[+4] = dst`, spin `[+8] == 0`; set gates align + `< 0x3000`
  (0x22b–0x22f) → `0x41104200+chan*0x10000 + (off>>10)*4 = wd|0x80000000`;
  trigger chan < 6 → `[ctl+0x40] = (trig8?8:2)<<0x1c` + CH6
  `IpcTxBytes 0x01124C5C` notify (caller leg). 3 host tests added
  (`mem_region_table`, `mem_cell_law`, `page_gates`).
- **Raw literal + NOP-fill + bootstrap** (ledger #731, Rust
  `dsp_drv::{write,read}_literal_raw/dsp_prog_adrs/dram_io_prog_adrs/
  drv_init`, `nvic::irq_enable`): raw window `g_adDspLitPtrTab284` =
  `0x41104700+chan*0x10000`; writer gates chan ≤ 6 (0x287) + size 2..=4
  (0x288), `[win] = raw&0x7ffff|size<<0x1c`, `[+4] = val << ((4-size)*8
  & 0xff)` when align; reader = same store + spin `0x41100008` bit31 +
  `[+4] >> shift`. `GetDramIOProgAdrs 0x0112C9C4` gates chan ≤ 5 +
  8-align; `GetDspProgAdrs 0x0112C77A` chan ≤ 6; prog region
  `g_adDspProgBaseTab164` = `0x41480000+chan*0x100000`. `DspDrvInit
  0x0112C2A0` bootstrap law: init-cnt clamp → `BA0 = 0x20000000` +
  `0x41100004` mirror → state 0 → IRQ slots 8–0xd = `LblDspAckBit2Ven+1`
  (0x0112C289), 0x17 = `LblDspAckBit1Ven+1` (0x0112C295) → `0xE000E412 =
  0x20` → ISER0 = `0x40000` (IRQ 18) → 32-entry desc clear (3 words +
  the exact ctl mask ladder) → list ctl `0x8001`. The NOP-fill enqueue
  (`StackFillDspProgNop 0x0112CA0A`) rides `listed_memcpy` from the
  fill cell `g_dwDspFillSrcWdB88` with 2-byte head/tail
  `WriteLiteralRaw(chan, addr, 2, 1)` legs.
- **PROG writer band** (ledger #735, Rust `dsp_drv::{write_dsp_prog,
  fill_dsp_prog_nop,write_dsp_prog_all}`, bodies rule):
  `StackWriteDspProg 0x0112C3D2` gates chan ≤ 6 + **`(raw|len)&1`**
  (even bytes, NOT the dram-io twin's 8-align); dst = prog tab + raw;
  2-aligned dst → head 2-byte literal `(u16)*src` align-shifted (src
  advances one word), tail literal = last word's **high half**,
  unshifted; `len < 0x40` direct word copy; else state arm (state-2 →
  ack-4 spin + clear; state-1 → join armed; state-0 → arm + idx clear)
  + `DspListedMemcpy` from the post-shift pointers. `StackFillDspProgNop
  0x0112CA0A`: same gates, head/tail literals value 1 **both align-
  shifted**, enqueue when `len > 0x3f` **or** state == 1 (else direct
  NOP fill); the memset enqueue (`DSP_listed_memset 0x0112C268`-family)
  stores NOP word `0x10001` to the fill cell, align gate `(dst|len)&3`
  (0x18c), capacity `chunks+idx <= 0x20` (0x194), desc `[+0]` = **fill
  cell address** (src never advances), ctl mask **`0x7BFF_F000`** with
  NO `0x4000000` copy bit. `WriteDspProgAllImpl 0x0112EAA2`: prog-busy
  byte `BB0[0]` (0x2009BB0; byte[1] = dram-io busy), packet gates
  chan-match + mode 0, per-entry write, `fFlush → DspListFlush(true)`.
  RAM cells: `DSP_PROG_BUSY 0x2009BB0`, `DRAM_IO_PROG_FLAGS
  0x2008_5BB4` (per-chan flag bytes, full address from the #337
  decompiles — NOT the `0x2009BB4` name-suffix guess; set by
  `WriteUniqueDramIOProgSegmentPreImpl 0x0112F0D8`, cleared by
  `DramIOProgFlagClearKick 0x0112F2C6` after `DspListFlush` + the
  copy-pages vtable kick). Segment capacity pre-gate: packet entry
  lengths `<=` dev seg-table caps (0x113/0x165/0x166). 1 host test
  added (`prog_gates_and_fill_ctl`).
- **Seg-pages façade** (ledger #736, Rust `dsp_drv::set_dram_io_prog_seg_pages`
  + pure `seg_page_count`/`seg_pages_exec`/`seg_span`):
  `SetDramIOProgSegPagesImpl 0x0112F420` law: busy byte `BB0[2]` →
  `pages = (len+0x3ff)>>10`, clamp 12 — the per-page set loop
  (`SetDramIOProgPage(chan, src+i*0x400, dst+i*0x400)`) runs ONLY for
  `1 <= pages <= 0xc` (pages > 12 SKIPS all sets, BODY RULE),
  **trigger always fires** afterwards → busy clear. Segment word span
  law (`CopyDramIOProgSegPagesImpl 0x0112F554`/`DmaKickDramIOProgSegPages
  0x0112F48E`): `(addr+len+0x3ff)&~0x3ff − (addr&~0x3ff)`. 1 host test
  added (`seg_page_laws`).
- **dram-io prog band** (ledger #739, Rust `dsp_drv::{fill_dram_io_prog_nop,
  read_dram_io_prog,write_dram_io_prog_all}` + `dram_io_prog_gates`/
  `NOP_SCAN_MARK`, bodies rule): gates are `chan ≤ 5` + `(raw|len)&7`
  (**8-align**; DSP twin is ≤6 + `&1`). `StackFillDramIOProgNop
  0x0112CB3E`: state-2 warns only (0x1f9); `len < 0x40` unarmed =
  direct **zero-word** fill (dram-io NOP value = **0**, NOT `0x10001`);
  `len ≥ 0x40`/armed = arm + listed memset from fill cell 0 (same
  `0x7BFF_F000` ctl, capacity, link laws). `ReadDramIOProg 0x0112C8A2`:
  non-null dst gate (0x177); `len < 0x40` direct copy; else arm +
  `listed_memcpy` **prog→buffer** (direction flip) → armed → ack-4
  clear, state 2, `DspListKick(0x0112C27D ven)` (kick result ignored),
  ack-4 spin, state 0. `WriteDramIOProgAllImpl 0x0112EB48`: chan ≤ 5
  fatal (0xc0), busy byte **`BB0[1]`** (`_1_1_`, warn 0x47); NOP-scan
  pass entries+pairs DESCENDING — pair `[-0x7f800001, 0]` → 8-byte
  `StackWriteDramIOProg` leg; main pass ascending per-entry write +
  `StackFillDramIOProgNop` pad when `len(ent[+4]) < ent[+8]`;
  `fFlush → DspListFlush(true)`; busy clear. **Busy-byte correction**:
  `SetDramIOProgSegPagesImpl` sets `BB0._2_1_` = byte index 2 (bits
  `0x00FF_0000`) — the #736 Rust leg wrote byte 1; now fixed.
  1 host test extension (gates + marker).
- **Unique-segment façades** (ledger #740, Rust
  `dsp_drv::{write_unique_dsp_prog_segment,write_unique_dram_io_prog_segment_pre}`):
  `WriteUniqueDspProgSegmentImpl 0x0112EFA2` law — busy byte `BB0[0]`,
  per dev entry the DST address rides the **dev seg table**
  (`pDev->pSegTbl[i*2]`, the "unique" law; length = entry `+4`, data =
  entry `+0xc`), NO NOP pad, `fFlush` → flush. `WriteUniqueDramIOProg
  SegmentPreImpl 0x0112F0D8` — caps gates check entry `+4` AND `+8`
  (0x165/0x166), refuse while flag[chan] set (0x168), busy `BB0[1]`,
  **flag[chan] := 1**, per seg write at seg-tbl2 address + NOP pad,
  `fFlush` → flush + flag clear (flag SURVIVES unflushed — cleared
  later by `DramIOProgFlagClearKick 0x0112F2C6`), vtable kicks
  (`+0x60` page-set, `+0x5c` copy) are caller-side legs.
- **Segment-band closures** (ledger #742, bodies rule):
  `WriteDspProgSegImpl 0x0112ECC4` — gates segtbl(`dev+4`) non-null +
  chan ≤ 6 + pkt-entCnt ≥ base(`dev+8`)+cnt(`dev+9`) + caps
  (0xf4/0xf0/0xf1/0xf2) + mode 0 (0xfa); per entry the address rides
  **packet entry `+0`** (NOT the seg table — the discriminator vs the
  Unique twin) → identical legs to `write_dsp_prog_all`.
  `WriteDramIOProgSegImpl 0x0112EDE6` — segtbl(`dev+0xc`), base
  `dev+0x10`/cnt `dev+0x11`, refuses while flag[chan] set (0x135),
  mode 1 (0x13a); kick pair, flag := 1, per entry write at **entry
  `+0`** + NOP pad (`+4 < +8`), flush → flag clear + copy-kick —
  identical legs to the Pre façade. `FillDramIONopSegImpl 0x0112F350`
  (Rust `dsp_drv::fill_dram_io_nop_seg`): chan ≤ 5 + flag-clear gates,
  busy `BB0[1]`, flag := 1, per seg pair `(addr, len)` full
  `StackFillDramIOProgNop`, flush, flag clear, busy clear.

- **Desc-list PROG writer** (ledger #730, Rust `dsp_drv::listed_memcpy/
  list_kick/list_flush/write_dram_io_prog`, bodies rule over the #335
  prose): `DspListedMemcpy 0x0112C0E0` gates `(dst|src|len)&3` (0x153) +
  **capacity `(words+0xffe)/0xfff + idx < 0x21`** (0x159 — body rule,
  the prose `idx+chunks+2 <= 0x21` is superseded); per chunk
  `[desc+8] = &next-entry (idx+1)*0x10`, `[desc+0] = src (cpu)`,
  `[desc+4] = dst (dsp)`, `[desc+0xc] = prev&0x7ffff000 | chunk&0xfff |
  0x4000000`, words = `(len + ((len>>0x1f)>>0x1e))>>2`, chunk =
  `min(words, 0xfff)`, desc base `0x200A78A4` stride `0x10`.
  `DspListKick 0x0112C20A`: idx==0 no-op; B84 = event ctx; lane
  `0x200A789C + idx*0x10` = 0, `+4 |= 0x80000000`; kick regs
  `0x40031120..30` = desc **entry-0** words + list ctl B90.
  `DspListFlush 0x0112C4F4`: state byte B94 `'\x01'` gate → ack &= ~4 →
  state `'\x02'` → kick ctx `LblDspAck4Ven 0x0112C27D`; fWait = spin
  ack&4 + clear + state 0. `StackWriteDramIOProg 0x0112C7B4`: chan ≤ 5
  + `(raw|len)&7` gates (0x153/0x154), state-2 warn (0x155, NOT fatal),
  len<0x40 = direct word copy into `tab[chan]+raw`, else state-2 ack
  spin → state 1 → idx clear → enqueue. 1 host test added
  (`desc_list_arith`).

## 8. Audio HW rings + cfg slots (CH8)

Ledger #323/#324. HW-ring ctl block `0xE0043000`:

| Offset | Field | Accessor |
|---|---|---|
| `0x04` | heartbeat tick | `SdHeartbeatKick 0x0112474E` (++) |
| `0x08` | sample-ring enable | `SdBootPrepB 0x01124736` (clear head/tail/peak/overflow, set 1) |
| `0x0c/0x10/0x14/0x18/0x1c` | sample head/tail/peak/overflow/issued | `RingPeakCntGet 0x011246E8` etc. |
| `0x20` | hw-ring enable | `SdBootPrepA 0x01124724` (clear `0x24..0x30`, set) |
| `0x24/0x28/0x2c/0x30/0x34` | hw head/tail/max-occ/drop/push | `RingMaxOccGet 0x01124654` etc. |
| data | hw ring `0xE0043138`, sample ring `0xE0043038` | 64 entries, wrap mask `0x3f` |

- Push: `LaneMsgRouteTry 0x011245D4` — `(head+1)&0x3f == tail` → drop-cnt++
  fail; else store, head++, push-cnt++, peak = max(occupancy).
- Pop: `RxMsgPopOne 0x01124690` — `tail = (tail+1)&0x3f`.
- **CFG slots** `0xE0043238` (3 slots, stride `0x10`): busy words
  `[0x00]/[0x04]/[0x08]` (0 free, 1 claimed);
  `SlotBusyAcquireIrq 0x011247C4` (IRQ-guarded first-zero claim);
  pair slots `base + idx*0x90 + 8` (idx < 2) `PairSlotLookup 0x01124838`.

## 9. IRQ stir bus (CH9)

`IrqSlotStirPulse 0x01101150`: with IRQs off, write the slot's vector number
from `g_abwIrqSlotVecTbl 0x6108A4E0` (ushort[16]) into NVIC STIR
`0xE000EF00`; slot ≥ 0x10 bumps the over-count `0x200800BC`.
Known slot assignments: **2** = lane-msg word-bus drain
(`LaneMsgDrainSweep 0x01120C30` consumer; kick helpers `Slot2StirPulseOnly
0x01120D6C` / `IrqStirPulse2Send 0x01120D78`), **9** = DSP cmd drain
(`DspCmdStirKick 0x01121D10` flag 1 / `DspStirFlag2Kick 0x01121CF8` flag 2
on `g_dwDspKickFlag2008208C`), **6** = demo IRQ (`DemoIrq6PulseBit1/2`),
**1** = MIDI RX (`RxByteToMidiRingPush 0x011201B0`).

- **MIDI ring band** (ledger #738, Rust `mmio::midi_rings`, bodies rule):
  three lockstep rings, all IRQ-guarded. **RX byte ring**
  (`MidiRingIngestByte 0x0111FFBC` / `MidiRingPopByte 0x01120010`, data
  `0x2009_52D0`, cells `0x2008_1F88..`, 512 entries): FULL
  (`(wr+1)&0x1ff == rd`) self-sync-resets `wr := rd`, `cnt := 0` +
  over++ (log 0x112007C) — drops the span. **TX byte ring**
  (`MidiOutRingPushByte 0x011200A0`, data `0x2009_54D0`, cells
  `0x2008_1FA0..`): FULL drops only the new byte (log 0x1120158).
  **Msg ring** (`MidiMsgRingPush 0x01120514` / `Pop 0x0112055E`, data
  `0x2009_58FC`, cells `0x2008_1FC8..`, 1024 words): occupancy mirrors
  as a FREE counter (no seed xref — fill readout `0x400−free` is
  cosmetic), HIGH cell = MIN free. Msg word: type = `word & 0xf`,
  payload bytes `[1..4]`. Drain (`MidiMsgDrainFwd 0x01120256`, tick
  `0x2008_1FBC` +1 boot / +2 normal): types 4–7 pack lanes
  `0x2009_56FA/FB/FC` (idx resets when last type ≠ 4; 4: 3 bytes no
  flush, 5: 1, 6: 2, 7: 3); 5/6/7 flush `ni` TX bytes from lane 0
  (type 6 from lane **1** — reads past the window, vendor quirk) +
  ISPR pend IRQ 21 per byte (`IpcNotifyIrqPendOnly 0x01100FD8` writes
  ISPR `0xE000E100 = 0x200000`); sentcnt `0x2008_1FC0`++ when the pack
  idx lands on 0/4. The RX ingest producer (DIN-side byte arrival) is
  the stir-lane 1 ISR leg; DIN UART hardware init remains the top RE
  gap. **DIN-source census closed
  (ledger #748, image-wide byte scans):** `RxByteToMidiRingPush
  0x011201B0` (body = `MidiRingIngestByte` + `IrqSlotStirPulse(1)`) has
  **zero static callers** AND its literal `0x011201B1` occurs in NO
  extract image (`App1_Main_decrypted.bin`, `idm1.bin`) — the DIN byte
  producer is reached only through runtime-dispatched tables (kit
  codegen module), so it is a codegen-era study item, not a RE gap.
  Vector-table evidence: Core1 `idm1.bin` vectors (`0x01100058`+):
  **IRQ 1 (MIDI RX) = default stub `0x01100E67`** — Core1 takes no UART
  IRQ, bytes arrive via the stir-lane-1 IPC leg only; IRQ 6 =
  `0x0112C049` (demo). App1's own IRQ vector table
  (`App1_Main_decrypted.bin` file `0x312974` = VA `0x01001D8`, 128
  entries) is **all default stub `0x01005DAB`** — App1 IRQs are
  software-dispatched via the kernel band; the fault vectors precede it
  (`0x0100019C..` = `0x01011917/25/33/41`). 2 host tests added. Producer (ledger #741,
  `MsgSend9Packet 0x0112041E` = computed-jump lane of `BootSvcPostB
  0x01120404`, disasm-pinned since the decompiler fails on the lane):
  byte stream chunks **full 3-byte groups → type-4 words**, the final
  1..3-byte tail → **types 5/6/7** word; word = `type | b1<<8 |
  b2<<16 | b3<<24` (bfi legs); tail-jump `IrqSlotStirPulse(0)` after
  (slot 0). This closes the pairing with the drain pack law: groups of
  3 pack silently (type 4, no flush), the tail word flushes the
  message — MIDI message = 3-byte-group span + 1..3-byte tail. Rust
  `midi_rings::msg_send9_packet` + pure `msg_word`/`chunk_type`
  (stir-0 kick = caller leg, slot vec table is Phase 5 runtime data). **Accessor band verified on the
  Core1 image** (ledger #747, `idm1.bin` Capstone `0x0112008C..0x01120148`
  + `0x011201F8` region): the named leaves ARE the generic byte-ring
  primitive pair, compiled per ring with literal pools tagged by name
  strings `RXMIDI` (file `0x2009C`, cells `0x20081F88`/`0x200952D0`) and
  `TXMIDI` (file `0x20178`, cells `0x20081FA0`/`0x200954D0`). Control
  block field law (bytes-pinned, shared by every instance): `+0x00` wr,
  `+0x04` rd, `+0x08` cnt, `+0x0C` high, `+0x10` tot, `+0x14` over;
  idx law `ubfx #0,#9` = `& 0x1FF` (mask law = literal
  `mov.w r0, #0x200` capacity getter). Push skeleton: **full gate test
  runs BEFORE `cpsid i`** (`bxeq lr` on `wr == rd` for pop; the push
  full arm sits inside), overflow log call `bl 0x01100313_26`
  (`adr name, 5`) then over++ on the full arm; RX full additionally
  **self-sync resets** (`wr := rd`, `cnt := 0`) while TX drops-only —
  the two-instance law matches Rust `rx_ingest`/`tx_push` line-for-line.
  Accessor twins: `is_empty` = `wr == rd` (IRQ-free), `count_get` =
  `[+0x08]`, plus a 5-word **wipe** leaf (all ctrl fields := 0,
  `0x0112006C`). Rust leaves byte-verified; no Rust change needed.

## 10. T-Kernel shared-object layer (CH3)

The vendor kernel's message objects provide the core0↔core1 **record-relay**
protocol (kit/record sync). Verified pieces:

- **Object cores** (ITCM kernel band): `DefineMailbox 0x0100165C`,
  `MailboxRecvBlocking 0x010017DC`, `DefineMsgBuf 0x01001086` +
  `MsgBufSend 0x01001288`, `MpfAcquireBlockCore 0x010008B8`, `Smph*`
  semaphore pairs, all allocating payloads from the IPC pool (§3.4) via
  `PoolPayloadIpcAlloc 0x0100537C`.
- **Kit-queue lock**: `KitMailboxLockTake 0x0101119C` =
  `MailboxRecvBlocking(g_pdwKitQueueLink 0x2000045C, -1)` + lock-depth
  `0x20000460++`; twin `KitMailboxLockGive 0x010111B2`.
- **`MsgQueueCtl` relay record** (`QueueRecvSlotBlocking 0x01012ACC`,
  counted twin `0x01012B72`): owner-task gate `+0x2C` selects LOCAL ring
  (`+0x20` base, `+0x26` idx, fill `+0x28`/cap `+0x2A`) vs REMOTE ring
  (`+0x08` base, `+0x0E` idx, recv `+0x10`/cap `+0x12`, high-water `+0x14`,
  wrap-cnt `+0x16`, no-block byte `+0x30`); remote path =
  `SemaphoreAcquire(+0x18)` + `MailboxRecvBlocking(+0x1C)` then an 8-byte
  slot copy (`MsgSlotCopy2Words 0x010129AA`), counter/wrap/high-water
  maintenance. Slot post kinds 2–5 + var-payload (`MsgSlotPostKind2
  0x01012690` … `MsgSlotPostVarPayload 0x01012846`,
  `MsgSlotAcquireLive 0x010127B4`) form the 8-byte message-slot ABI. **Relay consumer leaves**
  (ledger #743, Rust `ipc_queue::relay_recv_local/relay_recv_remote_ring`
  + pure `relay_empty`/`relay_slot`, full body read): LOCAL gate is
  **counter-based** `fill == cap` (not index adjacency); slot copy =
  2 words at `base + idx*8`; `fill++`; the read idx **walks DOWN**
  (`slot = idx == 0 ? cap : idx; idx = slot - 1` → cycles
  `cap-1 → 0 → cap-1`); local leg returns 1 after a copy, 0 when
  empty. REMOTE ring bookkeeping: `recv++` (u16 wrap), idx walk,
  high = `max(high, recv)`, wrap-cnt++ when `recv == cap`, return
  `recv != cap` (the vendor's wrap signal); sem `+0x18` acquire +
  mailbox `+0x1C` recv = caller-side kernel-object legs (machinery,
  not modeled, cross_core §10). **Counted twin + copier
  direction** (ledger #744, firmware-image Capstone read of
  `extracts/RPG69_C0A/App1_Main_decrypted.bin` — both bodies are on-disk
  unique, 0xA6 apart at file `0x325268`/`0x32530E`; NOT a twin-mapping
  artifact): `MsgSlotCopy2Words 0x010129AA` is **(dst, src)**
  (`ldrd r1,r2,[r5]; str [r4]…`), and the twins pass args MIRRORED —
  the **blocking** twin leg copies **caller stamp words → cursor slot**
  (receipt stamp; it reads nothing out — the #743 Rust leaves are
  corrected to `stamp` writes), while the **counted** twin
  (`QueueRecvSlotCounted 0x01012B72`, Rust `relay_recv_counted_local/
  relay_recv_counted_remote_ring`) copies **slot → caller** and then
  **reseeds the slot from the ctl head** (`slot := ctl[0..8]`, vendor
  recycling). The record carries **two consumer cursor pairs**: counted
  idx `+0x0C`/`+0x24`, blocking idx `+0x0E`/`+0x26` (shared counters
  `+0x10`/`+0x28` walk OPPOSITE directions: blocking `++`, counted
  `--`; counted gates ready at count `!= 0`, blocking empties at
  `fill == cap`). Counted remote leg: mailbox recv only (no sem
  acquire), `SignalSemaphoreCount(+0x18, 1)` GIVE afterwards =
  caller-side machinery; counted local wrap = `idx == 0 → cap-1`
  (same walk law). **Producer side** (ledger
  #745, Rust `ipc_queue::msg_slot_post2/msg_slot_post_bytes` + pure
  `slot_tag`, disasm-pinned): the 8-byte slot ABI tag is **`byte7 =
  kind << 1 | obj-bit`** (`bfi r0, kind, #1, #7` legs) — the 2-word
  post (`MsgSlotPostKind2 0x01012690` → `MsgSlotPost2WordsTagged
  0x010129F8`) SETS the obj bit (`orr #1`, tag 5) after `strd`-copying
  the 2 source words into the slot; the byte post (`MsgSlotPostKind3
  0x010126B2` → `MsgSlotPostBytesTagged 0x01012A64`) CLARS it (`bic
  #1`, tag 6) after a `min(len, 7)`-byte memcpy. This is the exact
  producer of the consumer tag law closed in §13 item 5
  (`byte7 >> 1` = dispatch kind). The refcount pre-leg (`ObjRefDecr`
  family `0x0101E6AA`/`0x01030594` when the live slot carries the obj
  bit) = kernel-object machinery, not modeled. **Tpl field-record
  packer** (ledger #751, Rust `record::tpl_field_pack/tpl_field_width/
  tpl_delta_byte_index/tpl_field_fits` + host test): the per-record
  field map is **data-driven** — `RecRecordFieldsPack 0x01015AAC` /
  `RecRecordFieldsUnpack 0x01015CAC` (plate #669) walk `TplCtx.pFields`
  **16-byte field descriptors**: byte `0xE` high nibble = width
  (1/2/4/8 nibbles), byte `0xF` bit1 = delta leg
  `delta = g_adSmpDeltaTab[flag & 0x7C]` (byte-indexed table
  `0x010420B8`, pool cell `0x01015EF4`). Packed frame = `(value +
  delta)` nibble-packed big-endian: w1 lane0 = `v & 0x7F`; w2 =
  `(v>>4, v)` nibbles; w4 = low-16 nibbles MSB-first; w8 = `v>>16`
  nibbles then low-16 nibbles. Loop idx `(idx+1) & 0xffff`; budget gate
  per field `budget >= used + width` (break; bytes-used returned). The
  **rec-id → template content** maps (0x226/0x3c9/0x3ca/0x484…) ride
  the kit codegen templates — unchanged codegen item. Field-value eval
  (ledger #751 cont., `TplFieldReadEval 0x0101542C`, Rust
  `record::tpl_field_eval/tpl_accessor_width`): the descriptor's
  **low** nibble of byte `0xE` = accessor width (1/2/4 bytes, signed
  when descriptor word 1 `< 0`, else reads 0); read address =
  `pEntries[tplIdx*0x10]` fn `()(argA, argB)` result **+ descriptor
  byte `0xC` (u16)**; descriptor word 2 = **min**, word 3 = **max**,
  value passes only when `min <= v <= max` (signed), else **descriptor
  word 0 = default**; the entry/rec-desc gate legs (`pRecDescs` 6-byte
  cells, range ends at `+0`/`+2`) select the read leg. Producer-side
  siblings for the next read-through: `TplFieldWriteEval 0x01015366`,
  `TplFieldApplySet 0x010154A4`, `TplWinSend 0x0101FF7E`. Write-side pair
  (ledger #752, Rust `record::tpl_field_writable/tpl_set_clamp`):
  `TplFieldWriteEval 0x01015366` = **defaults flush** — walks the
  rec-desc u16 range (`pRecDescs[tpl.recIdx*6]`, `+0` start, `+1`
  end-limit `+2`), per field `*(base + desc[0xC]) := desc.word0` at
  the accessor width, returns `pwStartOut/pwEndOut` + end index.
  `TplFieldApplySet 0x010154A4` = **set leg** — gate
  `rec[+0] <= idx <= rec[+2]` AND desc byte `0xF` **bit0 clear**
  (locked when set); clamp `v = max(min(v, desc[+8]), desc[+4])`
  signed; entry setter `entry[+4](a, b, idx, &v, c, &changed)`; the
  write-back `*(base + desc[0xC]) := v` runs only when the `changed`
  byte returns **0** (vendor flag polarity quirk). **Win-session
  records** (ledger #753, Rust `record::WINSES_*/winses_send_bit/
  winses_close_word/winses_quiet_close_word`): `TplWinOpenA
  0x0101FD0C` session record `0x14` B = `+0x04` template-lane ptr
  (`WinBufTplALane(chan)`), `+0x08` start cursor (init `0x7FFF`),
  `+0x0A` end cursor (init 0), `+0x0C`/`+0x0D` chan bytes, `+0x10`
  flags. `TplWinSend 0x0101FF7E` fast-tag lane `tag - 0x1C3`:
  `0x1C3/0x1C4/0x1C5` → flags bit `0/1/2`, `0x1E4` → bit 3, then
  `TplWinFlagMap 0x0101FECE` per-tag sets (`0x1C8`→bits {1,0x12,0x13},
  `0x1C9`→2, `0x1CD`→5, `0x1D2`→4, `0x1E3`→0x12, `0x1E4`→0x13) on
  the per-slot flag word (`WinTplAFlagWord`). `TplWinCloseA
  0x0101FD7A`: close word `= (chan & 0x3F) | ((hdr >> 0x10 & 0x1FC)
  << 0x10) | flags&1 ? 0x8000 | flags&4 ? 0x2000`; **cursors-equal**
  quiet-close leg posts msg-slot kind-5 `start<<0x10 | 0x9F91` via
  `KitWordRelayDispatch(0x2000_0450)` (the app-relay cell; kit relay
  object cell is `0x2000_0458` for word legs, §13 item 5). **Dispatch legs**
  (ledger #754, `KitWordRelayDispatch 0x0101100A` full body):
  `kind = slot[7] >> 1` — kind 2 = relay **slot vtab** leg: lock
  `KitMailboxLockTake(2)` around `RelaySlotDispatchVtab(0x2000_0458)`;
  kind 3 = **word-relay vtab** leg: `MsgSlotFetch4Bytes` + stamp
  remap (add-form: hi nibbles {1,2,4,5,6,7,8}→`lo+0x10`, 9→`lo+0x20`,
  10→`lo+0x30`) + `VtableArg0Invoke(0x2000_0454)`; kind 5 = **record
  enqueue** leg: `MsgSlotCopy4Words` + same stamp (switch-form) →
  lock, enqueue-skip gate (`lo == 9 && ctl[0] != 0` → drop), then
  `while (!KitEnqArm(&word)) DisableDelayTask(2)` (unbounded retry,
  Rust `mmio::spin_until` class) → lock give. The `0x2000_0454` vtable
  cell (word-relay) joins the `0x2000_0458` (slot) / `0x2000_0E40`
  (sysex) trio. **Record-change
  broadcast** (ledger #755, `RecChangeRelayBroadcast 0x010148B6`, kit
  TplCtx global `0x60394A08`): per (key,val,sel) it walks the desc
  chain (`RecDescChainFind` → `RecFieldBudgetClamp` →
  `RecFieldPayloadOffset`), packs one segment with
  `RecRecordFieldsPack(start..end)` under the **budget law**
  `(0x1FE − hdrLen) & 0xFF`, builds the **SysEx header**
  `SysExPacketHeaderBuild(0x35E, g_bConnDevByte, val, buf+0x6C)`,
  terminates `SysExPacketChecksumTerm(buf+0x6C, hdrLen + packed)`,
  posts the var-payload msg-slot (`MsgSlotPostVarPayload`, length
  `hdr + packed + 2`) and relays it `RelayObjectDispatchKind(9)`;
  loop advances `descA = lastWritten + 1` until `descA` reaches
  `descB` (segment-band walk, same law family as the CH7 prog
  segments). Slot-flag stamp `0xD` on the live cell. **SysEx 0x35E frame
  builder** (ledger #756, Rust `record::sysex_id_pad/sysex_hdr_len/
  sysex_encode_7bit/sysex_encode_8bit/sysex_checksum`):
  `SysExPacketHeaderBuild 0x01014B74` writes `F0 41 dev`, then for
  ids `> 0x100` pads `(id-1)/256` **zero data bytes**, then `id &
  0x7F`, then marker `0x12`; value lanes = `RecMapTabLookup(id)` bytes:
  **7-bit mode** = MSB-first 7-bit lanes `v >> ((n-1-i)*7) & 0x7F`,
  **8-bit mode** (flag arg) = MSB-first raw bytes; return = header
  length `3 + pad + 2 + n`. `SysExPacketChecksumTerm 0x01014CA6`
  sums the frame past `F0 41 dev` (zero-pad legs skipped) and appends
  `(-sum) & 0x7F` + terminator `F7`. `RecMapTabLookup 0x01014D20`
  walks the 4-byte-cell table **from the caller-seeded cell holding
  id 0x35E** (`ldr r1,[0x01014D40] = 0x01041EF0`; cells u16 id, byte
  `+2` = value-byte count, walk ends at id 0) — the **runtime table
  content is codegen-seeded** (flash template cells are zeros),
  joining the rec-id content item. Kernel twins: `SysexIntParamBuild
  0x60327310`, `SysexChecksumScan 0x60327442`. **Kernel-side
  sysex twins** (ledger #758, RAM notation): `SysexIntParamBuild
  0x60327310` = the kernel header builder — byte-identical law to
  `SysExPacketHeaderBuild` (value bytes passed in a byte, map lookup
  `RecMapLookupById`); `SysexChecksumScan 0x60327442` = the kernel
  checksum leg (same zero-skip walk, `(-sum) & 0x7F` + `F7`).
  `RecSysexParamMsgBuild 0x60326F8A` = the **record-param msg
  builder**: `FileRecKeySlotFind(0x60394A08, recId, recIdx, mode)`
  (key-slot find; 0 ⇒ bail) → `RecRangeClampHigh` (clamp hi/lo pair)
  → `RecIndexWidthSum` (value byte assembly) →
  `SysexIntParamBuild(0x35E, g_bConnDevByte, val0, relayObj+0x6C)` →
  data pack → relay send. The kit TplCtx global `0x60394A08` is the
  same record-template context object as #755's broadcast walk. **Tpl band tail CLOSED**
  (ledger #759, Rust `record::tpl_rec_range_gate/tpl_wire_span`):
  `TplRecRangeGate 0x010155B8` = boundary-exclusion gate over the
  rec-desc cell (`lo = cell[+0]`, `hi = cell[+2]`): the `lo` pair-test
  is skipped when `lo == idx` (then `hi` decides) — passes
  `idx <= lo`, fails the interior `(lo, hi]`. `TplRecFieldsFlush
  0x01015692` = defaults flush over `[rec[+0] .. rec[+4]]` (**+4**
  limit, vs `+2` in `TplFieldWriteEval` #752). `TplMapFieldFillEval
  0x010155DA` = fill from static maps: mode 7 pair
  `(u16 @ idx*4 + 0x01041EF8, g_awSmpMapTabA_wE0[idx*2])`, mode 8
  `(g_awSmpMapTabB, ..._wE0)`, mode 9 `(g_awSmpMapTabC, ..._wE0)`;
  negative runtime index ⇒ rec-desc leg; then the defaults-fill walk
  (`*(w[base + desc[0xC]]) := desc.word0`, accessor width). The map
  tables sit on the same `0x01041EF0` template band as the
  `RecMapTabLookup` cells (#756) — runtime content = codegen item.
  `TplFieldWireSpanScan 0x01016042` = consecutive-field **budget scan**
  (widths = byte `0xE` high nibbles), stop-and-report truncation, then
  bracket post `pfnPost(wVal, sel-bytes, start, last, 1)` when ≥1 field
  consumed. `TplKindPostDispatch 0x01015550`/
  `TplKindPostNotify2 0x01015594` = `pfnPost` mode-0/mode-2 legs +
  entry `[+8]` dispatcher call. **Win B-variants**
  (ledger #760, Rust `record::winses_close_word_b/
  winses_cursor_expand/winses_flag_set`): `TplWinOpenB 0x0101EEDA`
  = OpenA shape, `WinBufTplBLane(chan)`, **no** `+0x10` flags init.
  `TplWinCloseB 0x0101EF46`: same cursors-equal quiet leg
  (`start<<0x10 | 0x9F91` kind-5 → `0x2000_0450`), then the close
  post word `= ((hdr >> 0x10 & 0x1FC0) | (chan & 0x3F)) << 0x10 |
  0xBC91`; `nB != 0 && start <= end` leg posts `0xBC`-tagged bytes
  over `[start .. end]`. `WinSendNote 0x0101E7C2` lane write +
  cursor law: value lands at `lane + desc[+0xC]` sized by desc word
  `+0x10` (1 byte / 2 half / 4 word, default byte), then
  `start = min(start, idx)`, `end = max(end, idx)` (u16 signed) —
  the A-record cursor band (init `0x7FFF`/`0`) is a min/max span.
  `TplWinFlagBitSet 0x0102FD30`: `flags |= 1 << (0x1F - bit)` —
  **MSB-first** bit numbering (the `TplWinFlagMap` bit ids of #753
  index from the top). **Relay vtab trio**
  (ledger #761): `RelaySlotDispatchVtab 0x01012D2A` (slot vtab
  cell `0x2000_0458`) — `kind = slot byte[7] >> 1`: kind 1 =
  mark-live + `MsgSlotFetch2Words` → `SysExStreamSplitter3
  0x01012C40` → acquire-live; kind 2 = `MsgSlotFetch4Bytes` →
  `vtab[0](ctl, &word)`; kind 3 = `MsgSlotCopy4Words` → **drop**
  when `(word & 0xF) == 1` (Rust `record::relay_vtab_drop`), else
  vtab. `VtableArg0Invoke 0x0101370A` (word-relay cell
  `0x2000_0454`) = bare `vtab[0](ctl, &word)`. The vtab ctl record
  `RelayVtabCtl` word 0 = function pointer (`dwVtab`).
  `RelayObjectDispatchKind 0x01012E18` (object cell `0x2000_0E40`)
  = the big kind switch: 0 = `StreamOpenCbFire(0x2001_5930)` +
  `StreamRelayDispatch(0x605C_6190)`; 1 = stream relay only; 2 =
  open-cb only; 5 = `OpenStreamNotify(0x6053_EA1C)`; 9 = the record
  broadcast leg (#755); stream ctx objects live in SDRAM kernel RAM. `SysExStreamSplitter3
  0x01012C40` (ledger #762, Rust `record::sysex_frag_tag`): the
  kind-1 RX leg splits the msg-slot payload into **3-byte chunks**,
  each dispatched through the slot vtab as a 4-byte packet: byte 0 =
  `stream * 0x10 + tag` (`stream` = msg-slot byte `@ word[6]`; tags
  4 = 3-byte continuation, 5 = 1-byte final, 6 = 2-byte final,
  7 = 3-byte final), bytes 1..3 = chunk. The fragment stream id
  rides the msg-slot producer cursor (slot word 6), closing the
  producer -> relay -> splitter chain for SysEx streams. **Tpl field-table content
  census** (ledger #763, disk scan of `App1_Main_decrypted.bin`):
  the **static** 16-byte field-descriptor tables (validator: stride
  16, byte `0xE` high nibble ∈ {1,2,4,8}, byte `0xF & 0xFC == 0`) live
  in the kit data band **`f:0x12043B0..0x120FD20+
  (RAM `0x6012_043B0..`, SDRAM row)**: runs of 325
  (`f:0x12043B0`), 37, 53, 13, 58, 12, 15, 7, 10, 21, 16, 9, 26, 59,
  20, 20, 19, 12, 20, 20, 20, 14, 19, 29, 11, 7, 10, **1508**
  (`f:0x1209030`, ~24 KiB — the main console-param map), 47, 18, 66,
  51 descriptors. Sample-verified `f:0x12043B0`: audio-param fields
  (`wbyte 0x42` = 4-byte accessor / 2-nibble pack, min `0x2EE0` max
  `0x7530` = 12000..30000, defaults in word 0/1) — descriptor shape
  exactly the #751/#752 law (`off` bytes at `+0xC`, min word 2, max
  word 3). **Zero static pointers** into the band (the 2 hits are
  string/compressed-data coincidences) ⇒ tables are consumed by the
  runtime codegen module only (same pattern as `RxByteToMidiRingPush`
  #748): the rec-id→table binding needs the on-device probe (TplCtx
  RAM `0x60394A08` walk) or the codegen module's table base register;
  content itself is now enumerable from flash. Validated subset
  (`tools/ghidra/worklog/tpl_field_tables.tsv`: per-run
  monotonic-offset + `min <= max` filters): **44 runs, 627
  descriptors**, bands `f:0x1204330..0x1208DF0` (RAM
  `0x6012_04330..`) with a **mirrored copy** at
  `f:0x1349140..0x134DB60` (RAM `0x6013_49140..`) — identical run-shape
  signature 19/12/20/20/20/14/11 AND byte-identical over 16 KiB
  (#779 load-table audit; the old `0x01349140..` pseudo-VA label
  = `f:0x1349140..`). **Rec-id service census**
  (ledger #764, artifact `tools/ghidra/worklog/param_recid_census.tsv`):
  the rec-id→template binding is **static code** — the kit band
  `0x60080000..0x6008AE00` (RAM notation) holds **171 codegen services**
  `ParamTbl<NNN>ValGetSvc<off>(pageObj, wKey)`, and the law
  **`rec_id = decimal(NNN) rendered as hex`** is verified on every
  decodable body (120 `MsgScanArm(&scan, TplCtx 0x60394A08, rec_id,
  *(u16)(pageObj+4))` + `MsgPickup(&scan, wKey)` + `MsgScanRelease`;
  49 imm-thunks stamp `movs r2, #rec_id` + accessor tail; 2 mov.w-form
  `0x113/0x114`). Single TplCtx context object (`0xca4060394a08` arg
  variants = the same literal with the `mov.w` top half folded). Ids
  `0x11..0x200`; twin services exist (rec 0x82/0x99 pairs) and one
  scanarm-anomaly (ParamTbl98 body carries 0x5e). This **solves the
  SS13 item 5 binding half**: rec-id → TplCtx template is enumerable
  from flash; content = the #763 flash descriptor bands; remaining
  probe = which flash band each TplCtx template slot points at
  (SS5.9 #16 narrowed to the TplCtx entry walk only). **Scan-record accessor chain**
  (ledger #765): the #764 services ride a 12-byte scan record —
  `MsgScanArm 0x60019F5E` → `RecDescOpen 0x01018A28` writes
  `{+0 TplCtx ptr, +4 u16 tplIdx (= rec id, entry stride 0x10),
  +6 u16 aux (page word 0), +8 byte = UNINITIALIZED stack byte
  (probe §5.9 #17)}` then invokes TplCtx vtab word 5
  (`VtabSlot14Invoke 0x01015346`); `MsgPickup 0x60019F68` →
  `RecDescGet 0x01018A4E` = `TplFieldReadEval(ctx, tplIdx, aux,
  byte@8, field)` — the membership gate is the rec-desc stride-6
  cell at `pRecDescs + (u16)entry[+3]*6` with **inclusive** bounds
  `cell[+0] <= field <= cell[+2]` (distinct boolean structure from
  the #759 exclusion gate); `MsgScanRelease 0x60019F72` →
  `RecDescClose 0x01018A40` invokes vtab word 6
  (`VtabSlot18Invoke 0x0101534A`). Rust leaves: `record::TplScanRec`
  (arm/eval_args/vtab words) + `tpl_rec_desc_gate` +
  `tpl_rec_desc_get` composition over the existing #751 eval leaf. **Im-thunk tail decode**
  (ledger #766, raw disasm of `ParamTbl32ValGetSvc 0x600819D8` +
  literal cell `0x60081A0C`): the 49 Ghidra-decompile-failed
  imm-thunks are the **identical** #764/#765 chain inlined —
  `aux = (u16)pageObj[+4]`; scan record at `sp+4` with
  `ldr [pool] = 0x6039_4A08` (kit TplCtx), `movs r2, #rec_id`
  (`uxth`), then `bl MsgScanArm 0x60019F5E` / `bl MsgPickup
  0x60019F68 (wKey)` / `bl MsgScanRelease 0x60019F72`. The
  `ldrb r0, [pageObj,#8]` + `str r0, [sp,#0]` pair is a **dead
  spill** (slot below the record, never reloaded before `pop`)
  ⇒ scan byte +8 remains uninitialized in ALL 171 services
  (probe §5.9 #17 stands); every ParamTbl parameter read funnels
  through one scan-record → `TplFieldReadEval` path. **Kernel win-sweep + map-copy band**
  (ledger #767): `TplMapFieldCopy030/054/02CSvc
  0x6005682C/0x6005688C/0x600568F0` per-slot block copies:
  `src = pdwFldOff + slot * STRIDE`; fill gate
  `pbSlotFlag[slot] == 0` ⇒ `TplMapFieldFillEval(0x6039_4A08,
  src, STRIDE, MODE)` with the **stride→mode binding 0x30→8,
  0x54→7, 0x2C→9** (completes the #759 mode census); the
  `MemcpyUnaligned(pRecDataBlk + dst, pRecDataBlk + src,
  dwBlkByteSize)` copy runs unconditionally. `TplWinSlotSweep16Svc
  0x600265FC`: 16-slot sweep — `WinRegSweepASvc(g_abWorkKitTblBase
  + slot*0x198)` + `PlaySlotPatternSendFull(slot, …)` + Win-A
  session on stack header word `0x6029_5228` (bytes 28 52 29 60):
  OpenA(hdr, slot), Send tag `0x1C3`/`0x1C8` lane 0, tag `0x1C6`
  lane 1, CloseA(hdr, 1). Rust leaves `tpl_map_copy_mode/
  tpl_map_copy_fill/tpl_map_copy_src` + sweep constants. `WinSendNote` **B copy**
  `0x0101F158` (ledger #768) is the **identical twin** of #760's A
  copy: early-return (value = desc row) when `recBuf = rec[+4] == 0`;
  store at `recBuf + desc[+0xC]` with desc row word `+0x10` selecting
  width `2 → 16-bit, 4 → 32-bit, 1/other → 8-bit` (the `!= 1` guard
  only skips the 2/4 checks for type 1, falling through to the byte
  leg); cursor law `start = min(start, idx)` /
  `end = max(end, idx)` (u16 signed) runs unconditionally after.
  Rust leaf `record::win_note_store_width` + cursor asserts. **Record factory band**
  (ledger #769, 105 flush sites / 22 factory functions): the
  **tplIdx space is shared with the rec-id space** — the ParamTbl
  services (#764) scan exactly the classes the factories seed via
  `TplRecFieldsFlush(ctx, tplIdx, recIdx, slot)`. Two contexts: kit
  `(TplCtx *)(&g_dwAdrsRecDescKit + 3)` and ParamTbl
  `0x6039_4A08`. Class map: `0x0`/`0x1` key-map, `0x2` gate, `0x3`/
  `0x4` rec tables, `0x5` pattern slot, `0x6`/`0x7` track-slot grid,
  `0xC`/`0xD`, `0xEE`/`0xEF` kit-slot spread, `0x113`/`0x114` track
  counters (= ParamTbl275/276 ids), `0x115`/`0x116` project kit
  (per-kit / per-kit×0x80-slot), unit params `0xFE..0x106`, track
  params `0x10A..0x112`. Seeds: `RecTable34BlockClear 0x600192EE`
  clears fields `0x2D1 + col + row*8` (rows/cols 0..7 ⇒
  `0x2D1..=0x310`, recIdx = row) + field `0x23F` (recIdx 10);
  `PatSlotCellInit 0x6001937A` seeds pat-ctl cell (`
  g_abPatCtlCellBase`, stride `0x100`) bytes `+1..+8 = 1..8` and cfg
  cell (`g_bSlot0Cfg234`) byte 0 = `slot + 0xC`. Rust leaves
  `pat_ctl_seed_byte`/`pat_cfg_seed_byte`/`rec34_field`. **Stream-ctx object census**
  (ledger #770, literal scan): the #761 CH10 stream objects
  `0x2001_5930` (shared SRAM), `0x605C_6190`/`0x6053_EA1C` (SDRAM
  kernel band) have **no contents in the flash image** (all three
  RAM bands are runtime-only) ⇒ they are built at runtime. Static
  referencing sites (literal occurrences): `0x2001_5930` @
  RAM `0x600A_9C40, 0x6031_B750, 0x6032_28C0, 0x6032_3128, 0x6032_56DC`;
  `0x605C_6190` @ `0x6002_F9A4, 0x6004_8CB0, 0x6032_56E0, 0x6032_D818`;
  `0x6053_EA1C` @ `0x6002_D850, 0x6002_EC64, 0x6002_F920, 0x600A_9C8C,
  0x6032_56E4` (file offsets = RAM − `0x6000_0000`; all 14 sites
  byte-verified at the SDRAM row, #779 audit — the former
  `0x010xxxxx/0x013xxxxx` labels were capstone-shorthand pseudo-VAs).
  The three literals sit **adjacent** (stride 4) at RAM
  `0x6032_56DC..E4` = a static object-pointer table in the codegen
  data band (nearest Boot ROM symbol `0x01203CC4`, same
  band as the #763 descriptor tables ⇒ one codegen data region).
  Object layout stays a RAM probe (§5.9 #18: live walk of
  `0x2001_5930` vtab + relay-kind dispatch args). **Grid factory laws**
  (ledger #771, `RecCellGridFlushMark 0x600194BC` /
  `RecRowGridFlushMark`): the runtime tplIdx form resolves — cell
  grid (gate `row < 0x11`): tplIdx = `code[cell*0x1C + lane]` u16
  code table, 7 lanes A..G (`g_awRecCellCodeA..G`), lanes E/F/G loop
  slots 0..0x80; row grid (gate `row <= 0x10`): tplIdx =
  `code[set*0x12 + lane]`, 7 lanes, slot loops 6 and 0x58. Lane 0
  base literal `0x010422D4`: those flash bytes decode as ARM code
  ⇒ the consumed tables are **runtime-materialized** RAM-twin
  copies (codegen pattern, §5.9 #16 family — the RAM twin pool is
  not in the flash image, table contents unresolvable statically).
  Dirty-mark leg `ItcmCellDirtyFlagMark(cell, row, row)`; grid ctl
  bytes seed at cell stride `0x5C40` (`g_bRecCtlGridA0..A2` =
  0x50/0x51/0x52…). Rust leaves `cell_grid_idx`/`row_grid_idx`. **Gate factory geometry**
  (ledger #772, `RecGateFactoryInitFull 0x6001A34C`): boot sequence
  = flush tplIdx 2 → `ThunkSampleStateEnsure` +
  `ThunkSampleDmaFill(&rec, 0x6180_0000)` (wave-RAM); **empty-sample
  leg** (`count < 1`) seeds key-map classes: tplIdx 0 flush, bytes
  `g_bRecKeyMapA0..A3 = 1, 0x60, 2, 4`, SysEx-ring key byte `= 0`,
  `g_bNoteRecKeyByte1..3 = 1, 2, 3`,
  `g_bRecKeyMapB0..B3 = 4, 5, 6, 7`, tplIdx 1 flush; then
  `RecDefaultsFactoryInit`, **64** unit bands (`ItcmUnitParamBandInit`,
  tplIdx 0xFE..0x106), **64** track bands
  (`ItcmTrackParamBandInit`, tplIdx 0x10A..0x112), track counters
  0x113/0x114 over ids **0..499** (500 tracks), project kit
  0x115/0x116. Rust consts `GATE_UNIT_COUNT/GATE_TRACK_COUNT/
  GATE_TRACK_ID_MAX` + `keymap_seed_byte`. **SCB sample-stream band map**
  (ledger #773; P4/P5 sample-loading material, bodies deferred):
  `ThunkSampleStateEnsure` → `DirScanLazyGateSvc` (scan runs once
  via init byte `0x6073_8200`) and `ThunkSampleDmaFill` →
  `SampleDmaFillSvc`. **`ScbDirScanSvc`** seeds the scan: SCB ctl
  block `dwStartPos = 0x0180_0020, dwChunkLen = 0x18` →
  `ScbStreamCompleteSvc(0, 0, &ctl)`, then the status block
  `g_awDspScbStreamIs` header must **memcmp `"RPG68   "`** (8-byte
  tag — the SCB stream signature). **`ScbStreamCompleteSvc`**
  (6.1 KiB decompiled): chunked transfer loop — chunk =
  `min(ctl.len, 0x10000 - (u16)ctl.pos)` (64 KiB window),
  `SemaphoreAcquire(g_dwCfgAttrReqSvc, 1, -1)` guard per chunk,
  unit/window legs on `g_abVoiceState`/
  `g_dwScbBootProbeSv`. **`SampleDmaFillSvc`**: gate
  `g_dwSampleDmaEnable > 0`, ctl = enable + `0x0180_0020`, len
  `0x400`, status → `g_awDspScbStreamIs`; verify status[0..0x14]
  == `g_dwSampleFillIssuA` and 10 bytes at `(&sig + 2)` (literal
  consts `0x5953_0000, 0xBB44_2053, 0xAFF5_0A50` = 'SY'/'S.D._..'
  token bytes) == `g_bDirWndKeyByte26073821A`; fill cursor
  `g_dwSampleFillIssuE = max(., g_dwDspScbStreamIsA)`; enable==1:
  window copy `0x6073_8230 → 0x6073_8618` (0x200, aligned) after
  `MemcpyUnaligned(nB, 0x6073_8230, 0x200)`; short-window leg sets
  `g_dwScanFlagWd14 |= 4`. Full transcription = P4/P5 work item. **Fmt-marker note-send law**
  (ledger #774, `FmtMarkerNoteSendCore`): scan rec **`0x3C9`**
  (msg-queue id space, #764 note) for the mode code — `1` ⇒
  S-band `g_bFmtMarkerNoteSA` stride **`0xD00`**, `0`/`2` ⇒ main
  band `g_bFmtMarkerNoteS` stride **`0x660`**, other ⇒ stop; band
  marker byte → send tag `0x52→0x4B6, 0x53→0x4BA, 0x57→0x4B4,
  0x5B→0x4B9` (other ⇒ stop); Win-A session header word
  `0x6029_4B24` (rec id = header low byte `0x24` = 36):
  `WinInitJ(band + idx*stride, idx)` + `WinSendNote(0, tag)` +
  `WinCloseJ(1)`. Rust leaves `fmt_marker_stride` /
  `fmt_marker_tag` / `FMT_MARKER_WIN_HDR`. **Grid code tables are static image content**
  (ledger #778, law-8 re-read): the #771 cell-grid code table at
  base literal `0x010422D4` lives at the ITCM row
  (`0x31279C→0x01000000`, §1 law) = file `0x354A70` —
  `0x11` cells × `0x1C` u32 words: cells 0..11 one note code per
  word (`0x0E..0xEF`, zero slots in cells 9..11), cells 12..16
  pair-packed (`0x0554_0544` = codes `0x544`,`0x554`); the
  `0x01042138` 8-pointer grid array = kit grid objects
  `0x6199_28F0 + t*0x62040`. The #771 'runtime-materialized'
  verdict and the #763 'mirror twin' label (pseudo-VA
  `0x01349140..` = `f:0x1349140..`) were base-law artifacts (overlay-only VA; real
  mirrored descriptor content = RAM band `0x6013_49140` =
  `f:0x1349140`, byte-identical to the primary band over 16 KiB,
  #779 audit).
  Rust `CELL_GRID_CODES` + `cell_grid_code`. Probe-family
  **grid-table items CLOSED (static)**; the live TplCtx-walk part
  of §5.9 #16 stays open.
- **Application relay**: `KitWordRelayDispatch 0x0101100A` (cmd nibble
  remap), `RecChangeRelayBroadcast 0x010148B6`, record pack/unpack
  (`RecRecordFieldsPack 0x01015AAC` / `Unpack 0x01015CAC`), relay objects
  `g_dwSysexRelayObj 0x20000E40`, tempo callback slots `0x20000E58/5C/60`.
- **IPC queue notify send** (SDRAM app): `IPCNotifySend 0x6032E934` =
  PairFlagStore + WinCellPtr slot + `0x90B` header memcpy +
  `MsgWrapTag5Build` tag + `KitRecordSendWord` + `MsgQueueRetire`; queue
  register `g_dwIpcQueueReg 0x40048000`, buffers `0x40048000` (head) /
  `0x40048128` (payload, stride `0x100`), slot struct `IPCQueueSlot`
  (0x90 B: `dwSlotHdr` + `pad[0x8c]`).
- **Debug box** (core0 service menu, ledger #523/#524):
  `DspCoreBoxItemListDraw 0x600746D8` renders the CORE0↔CORE1 mailbox:
  BUSY/---- status via `IpcQueueWordTest` + 16B head + 32B tail hex rows
  over `0x40048000`/`0x40048128`; `SendPacket 0x60074524` sends
  `+0x100`-stride payloads.

**MIDI kit-command translator + device-ctx injector** (ledger
  #780, ITCM row): `MidiKitStatusTranslate 0x0101B0AC` (file
  `f:0x31B0AC`) is **pointer-registered** — no BL callers — the only
  image reference is the function pointer word `0x0101B0AD` at RAM
  `0x6029_B2BC` (kernel data band). Law: cmd = byte at `[obj]`;
  nibble `2 ⇒` status rewritten to `0xB0` (CC) and injected into ctx
  `0x2001_95E8`; nibble `3 ⇒` `0xD0` (Aftertouch), ctx `0x2001_97F0`;
  other nibbles ⇒ no injection. `MidiEventInject 0x0101356A`: ctx
  `+4` mode gate (0 = full dispatcher, 1 = narrow, >1 ⇒ return 0);
  byte ring at `+5`, write count `wd16[+0x206]`, capacity `0x200`
  (overflow ⇒ `+4 := 0` + return 0); TBB dispatch on `ev[0] & 0xF`
  (note-on/off `0x90`/`0x80` share idx 0 ⇒ drop): idx4 + `byte[1] ==
  0xF0` ⇒ triple store `+5/+6/+7`, `count := 3`, return 1; idx4
  (mode 0) ⇒ append 3 bytes, `count += 3`, return 3; idx5 ⇒
  `byte[1] == 0xF6` ? consumer chain : `count := 0` + return 0;
  other idx ⇒ chain = frame prep `0x010128D4`/`0x010126B2` + vtab
  call `[[ctx]](ctx, frame)` (success leg stamps `+4 := 1`). ctx
  objects are shared SRAM (runtime-initialized ⇒ layout static,
  contents §5.9 #19). Rust `mmio::midi_rings::kit_status_translate`
  + `InjectState` (pure, host-tested).

**Core-1 codec consumer path** (ledger #781, register map §21):
  the DSP program (sdram1) writes codec registers **only via the
  core-1 send lane**: `C1CodecRegWrite 0x6101B4C2=f:0x1B4E2` (busy
  `0x2008_3804`, cb `0x2009_C998`, msg `{reg,val}`) →
  `C1ChanSend 0x6101AAB4=f:0x1ACAE(chan 1)` → lane cell
  `0x4005_6000 + chan*0x400` (busy `+4 & 3`) → core-0 consumer (the
  `AudioCtl*` mailbox band, #737) performs the physical codec access.
  Codec init = 15-pair sequence ×2 (`CODEC_INIT_PAIRS`). Core 1 also
  re-inits router cells after the kernel waves (`0xC01` to
  `0x4002_6450/6454`, `0xC02/0x801` to `0x4002_6660..6678`) — the
  §19 net-state resolution. Rust `mmio::audio_router`.

**Core-1 image-init + BMC ring-cell programming** (ledger #782,
  register map §22): sdram1 entry `0x61000020=f:0x20` runs an
  init/relocation-table walker (`ldm sl!,{r0..r3}; tst r3,#1; bx r3`,
  table bounds at `f:0x48/f:0x4C`) — the mechanism behind the
  no-BL-caller entry points. Core 1 writes the audio ring cell band
  `0x4002_65B0..67F0` directly: `C1BmcSetup 0x61000C40=f:0xC20` (84
  writes, tags `CORE1_BMCSetup`/`BMCInitWaveBus`) and
  `C1BmcInitEram 0x610011C0..=f:0x11A0` (30 writes, tags
  `BMCInitERAM/DAC/UDL`), route codes `0x801/0x802/0x806/0xC01`
  (§19 wave-2 encoding). All core-1 direct MMIO stores go through the
  **veneer band** `0x6107_D454..=f:0x7D434` (94 × `movw ip; movt ip;
  bx ip` → idm1 Thumb VA); the writer is idm1
  `0x0112_2972=f:0x22992` = `str r1,[r0]`. Rust
  `mmio::audio_router::{BMC_SETUP_WRITES, BMC_INIT_WRITES}`.

**Core-1 load law** (ledger #783, register map §23): before any
  traffic, the sdram1 head stub (`0x61000000=f:0x20`) walks a 10-record
  load table (`0x6138_97C4=f:0x3897A4`, records = `(src, dst, len,
  routine)`) and **zero-fills the `0x4004_8000` mailbox window
  (`0x250` bytes)**, fills the SRAM table at `0x2008_0000` (0x8C
  bytes, memcpy from idm1 `f:0x138768`), LZSS-decompresses 23,344
  bytes of coefficient data to `0x2008_008C`, and clears the DSP BSS
  (`0x2008_5BBC..0x200A_91C8`) plus the `0x6140_xxxx`/`0x6170_xxxx`
  SDRAM blocks. Rust `mmio::c1_loader` (table + LZSS port,
  host-tested).

**Core-0 IPC queue window law** (ledger #784, register map §24): the
  §10 queue is a pair of `0x128`-byte windows at `0x4004_8000` (A) /
  `0x4004_8128` (B), selected by `[obj + 8] == 0 ? A : B`; slot `i`
  base = `base + i*0x90`, record at `+8`, payload `0x80` at `+0x18`,
  and the two queue words **are** the slot flags (`base[0]`/`base[4]`).
  Accessor family `0x6003CAD4`/`0x6003CAE8`/`0x6003CAFC`/`0x6003CB14`;
  init `0x600A3E5C` (flag word + 4 head words + `memset(slot+0x18, 0,
  0x80)` via the App1→ITCM memset veneer `0x600199D2 → 0x0100FCA2`);
  producer `0x60074524` writes 12 stamps `c..c+11` (the `0x30`-byte
  record), bumps its counter by `0x100`, arms the slot. Supersedes the
  #734-era "head/payload, stride `0x100`" reading (`0x100` = stamp
  step, `0x4004_8128` = window B) and explains the §5 four-page census
  as {A base, A slot-1 record, B base, B slot-1 record}. Rust
  `mmio::ipc_queue`; scans via `tools/bl_callers.py` (BL T2 = 22-bit
  offset, `hi & 0x3FF`, sign bit `0x200000`; self-test in `make lint`).

**Core-0 serial-channel registration + vtable law** (ledger #785,
  register map §18.1): App1 `ChanReg 0x6001E3F4(chan, cfg, ctl)` stores
  `ctlTbl[chan] := ctl` (`ctlTbl = 0x60A8_5E00`), calls `ctl[+0](chan)`,
  tail-calls `ctl[+4](chan)`, and installs the vector
  `4*chan + (chan < 2 ? 0x17 : 0xC0) + 1` twice via `VectorInstall
  0x6001E850` = `*(VTOR + 0x40 + vec*4) := handler` (`0x6002_3905`,
  then the kernel thunk `0x0102_41B5` wins). `ChanRegExt 0x6001E364` is
  the extended block: table index `12 + chan`, same cell law, no vector
  install. Cell store order: presets `+0x00 = 0xFFFF_8000`, `+0x14 =
  0xC`, then `+0x14/+0x18/+0x04/+0x0C/+0xD0/+0xC0/+0x00 :=
  cfg[2/4/1/3/6/5/0]`. Object vtable: `+0x00` init, `+0x04` start,
  `+0x08` TX pump, `+0x0C` state ISR(`chan`) (App1 dispatcher
  `0x60023904`, chan law with `0x17`/`0xC8` thresholds — one slot below
  the kernel dispatcher — ack `cell[+0x14] &= ~(0x200|0x400)`),
  `+0x10` RX byte. The core-1 lane window `0x4005_6000` (#781) is SCI
  block channel 10. Rust `mmio::serial_chan` (host-tested).

**Msg-slot object-tag refcount law** (ledger #786, closes the band-#233
  gap `0x010128DC..0x010129AA`, Rust `mmio::ipc_queue`): the tag byte's
  **obj bit** (#745 law) marks word 0 as a refcounted cell, and the
  compare constant throughout is the idle sentinel `g_dwMsgSlotIdle
  0x2000_06E8` (`+4` = `g_dwMsgSlotLive`). `MsgSlotFlagClear 0x010128D4`
  = `byte7 &= ~0xFF` (byte operand ⇒ always 0, tag cleared).
  `MsgSlotAssignRelease 0x010128DE(dst, src)`: obj bit set and `dst[0]
  != g_dwMsgSlotLive` ⇒ `ObjRefDecr(dst[0])`; post-decrement 0 ⇒ free
  (trampoline `0x01030594 → 0x0103059C → 0x010305AC → 0x0101E56E`, a
  **heap-free**: heap-header word RAM `0x2000_0CDC`, loop `bl
  0x0101E544`, tail `blx` through the allocator free-fn pointer pool
  cell `0x010305D0 = 0x0100FE15`) + sentinel refcount decr; then
  `dst[0] :=
  g_dwMsgSlotLive`; 8-byte copy; retain `src`'s object (`[+7] & 1`, not
  the live sentinel) via `ObjRefIncr`. `MsgSlotAssignCopy
  0x0101292A(dst, src)` clears the tag **first** (`bics r0, r0, #0xff`
  of a byte = 0 ⇒ `beq` always taken) so its release leg is **dead**;
  copies 8 bytes tag-included (dst adopts src's tag), retains src's
  object, returns dst. Refcounts are `ldrex/strex` loops `ObjRefIncr
  0x0101E698` / `ObjRefDecr 0x0101E6AA` returning the new value; all
  family services are pointer-registered (0 BL callers, fixed 22-bit
  scanner). Rust: `ref_incr`/`ref_decr`/`flag_clear` + `AssignPlan`
  (`assign_release_plan`/`assign_copy_plan`, gate law: pointer compare
  for release, **post-decrement value** for the free leg); host-tested,
  suite 59.

**Import-veneer band law** (ledger #787, register map §25, Rust
  `mmio::import_veneer`, tool `tools/thunk_scan.py`): App1_Main has
  three 10-byte veneer bands (`movw ip,lo; movt ip,hi; bx ip`):
  App1→ITCM `0x6001993C..0x6001A90E` (406 entries — every App1→kernel
  call incl. #784 memset and #785 VectorInstall imports); master
  kernel→App1 import table `0x603380DC..0x60338A28` (239 entries);
  kernel-side copy in the ITCM row `0x01025940..0x0102628C`
  (byte-identical, `itcm_va = master_va − 0x5F31279C`). The kernel-side
  veneers have zero BL callers and zero ROM-side pointer refs — kernel
  code calls App1 through **RAM function-pointer tables**. Consequence
  for #785: `ChanReg 0x6001E3F4`/`ChanRegExt 0x6001E364` are **not**
  in the kernel import set and appear nowhere in ROM as literal/thunk;
  serial-chan registration is a runtime RAM pointer written by App1
  boot code, not a static kernel call. Tool law: decode via capstone
  ground truth (selftest asserts the #784/#785 thunks and the
  0-caller claim); wired into `make lint`.

**Msg-slot relay legs + append preparator** (ledger #788, register
  map §26, Rust `mmio::ipc_queue` + `mmio::midi_rings`): closes the
  open chain legs. `MsgSlotAcquireFlagged 0x0101297A(dst)` =
  obj-bit-gated acquire (release/free/adopt-live exactly as the #786
  assign family, standalone). `MsgSlotCopy2Words 0x010129AA(dst,src)`
  = acquire + 2-word copy + retain src (`tag&1`, guarded `!=
  g_dwMsgSlotLive` — `cmp/it ne/blne`). `MsgSlotPost2WordsTagged
  0x010129F8(dst,kind,src)` adds the tag stamp `bfi kind<<1` over a
  pre-set bit 0 ⇒ `kind*2+1` (mode-1; the `MsgSlotPostKind2` tail).
  `MsgSlotFetch2Words 0x01012A4C` = copy + guarded retain only.
  `MidiEventAppend 0x010133F6(ev,ctx)` (below the #780 injector):
  nibble 5 appends 3 bytes, 6 appends 2, 7/other return; capacity
  `wd16[+0x206] + n >= 0x200` bails silently; ring base `ctx+5`,
  per-byte `uxth` increments; stamps `ctx+6 := status>>4`, `ctx+7 :=
  status`; the `0x010134EE` tail stamps ring count = record byte
  count; completion rides ctx vtable word 0. Suite 63.

**AudioCtl band = kernel→App1 import block** (ledger #789, register
  map §27, Rust `mmio::import_veneer::K2A_AUDIOCTL_INDEX`): the
  #737/#781 codec-consumer gap closes through the #787 band law —
  the `AudioCtl*` SCB sample-transfer services sit **inside** the
  239-entry kernel→App1 import table: master indices **204..=208**
  (`0x603388AC..`) import `AudioCtlPollStateZeroSvc 0x6001FBA1`,
  `AudioCtlHwInitCall 0x60020A71`, `AudioCtlStateGet 0x6001F24F`,
  `AudioCtlCmdPump 0x6001FE19`, `0x6001F9DD`; kernel-side veneers
  `0x01026110..0x01026138` (invoked via RAM pointer tables, #787).
  Chain: core-1 `{reg,val}` → SCI lane-1 cell `0x4005_6000` (#781)
  → kernel SCI ISR (#785 vtable) → App1 AudioCtl pump (stages SCB
  reg cells `+0x9B0/+0x9AC/+0x684/+0x398`, spin `[reg+0x298]`, cmd
  bytes `6/0x66/0x99/0xF0`, timeout ⇒ `-2`) → SCB hardware leg.
  App1 computes the lane address (`0x4005_3800 + chan*0x400`); no
  `0x4005_6000` literal exists. The import block sits at indices
  **200..=204** of both bands (index-aligned; the per-entry
  `itcm_va = master_va − 0x5F31279C` law verified at four ends).
  Suite 64.

**MIDI device-ctx init + translator registration** (ledger #791,
  register map §28, Rust `mmio::midi_rings` devctx laws): closes the
  translator-registration gap. `MidiDevCtxInit 0x600A3A7C` (App1,
  pointer-registered boot init: 0 BL callers, 0 literals) per ctx
  (A `0x2001_95E8`, B `A+0x208`): `mode(+4) := 0`, `wd16[+0x206] :=
  0`, `vtab :=` ROM table (A `0x602A_5788`, B `0x602A_5794`), then
  RAM `0x2000_0CD4 := 0x6029_B2BC` — the cell holding `0x0101B0AD`,
  the `MidiKitStatusTranslate 0x0101B0AC` pointer (#780). The vtab
  rows are relay wrappers `movs r0, #9; b RelayObjectDispatchKind
  0x01012E18` (band #234): the #780 injector's consumer leg fires
  relay **kind 9** = `QueueRecvSlotBlocking (g_dwSendQVtWord)` +
  tail `g_pfnEvTailCore1R`, discarding call args. Suite 65.

**CH8 accessor census** (ledger #792, register map §29, Rust
  `mmio::audio_rings` cfg-family laws): full literal-sweep of
  `0xE004_3000` across App1/kernel-row/idm1/sdram1. App1 runs the
  same CFG-slot protocol as idm1 (`CfgBusyAcquireA1 0x60096510`
  IRQ-guarded claim with spin-restart; free scan 0/1/2/−1; busy
  read/write in-range gated) — CH8 is **tri-consumer** (App1, core-1
  kernel, kernel-row accessors). Dual pair-slot law over one block:
  A1/idm1 family idx<3 stride `0x90` **+0xC**; `0x01124838` family
  idx<2 **+8**. Producers pinned: idm1 `0x01124748` word-0 (only
  writer), `0x0112474E` heartbeat `+4`, boot preps `0x01124724`/
  `0x01124736` (enable `+0x20`/`+8` + stat clears); kernel-row
  accessors read max-occ/drop/push, free-space `0x40−occ`, clear
  push/max-occ/drop. Suite 66.

**DIN link bring-up (idm1)** (ledger #793, register map §30, Rust
  `mmio::serial_chan::{DIN_IRQ, DIN_INIT_WRITES}`): closes the §9
  DIN-producer gap and **corrects #748** — `RxByteToMidiRingPush
  0x011201B0` has a static BL caller at `0x01100F0A` (RX pump task
  `0x01100EE4`, task-table entry `0x01100EE5` @ `0x01100098`; gate
  `[obj+0x18]&0xFF00`, byte `[obj+8]`, ack `0xFE` bumps
  `0x2008_00A4`). Core-1 boot chain `0x01102404` fires
  `DinLaneInit 0x01100F48`: lane cell **chan 10** `0x4005_6000`
  chain-copy (5-word map), pinmux `0x4002_6458 := 6`,
  `0x4002_645C := 1`, NVIC ISER+ISPR **IRQ 22**, bit 9 of the
  `0x2008_00A4` word; then `0x01100FA0` pinmux `0x4002_6A78 :=
  0x803`. Pinmux write = plain `str` (`0x01122972`). Panel-MCU-side
  init stays probe #7. Suite 66 (asserts in `serial_chan_laws`).

**Kernel import-face census** (ledger #794, register map §31): the
  full 239-entry kernel→App1 table tabled with corpus names (every
  entry named in the Ghidra corpus at its master VA) + capstone
  targets. Clusters: RTOS services (Sem*/Flg*/EventFlag*/TaskId*),
  DSP chan/stream bands, MIDI send family **indices 81..85**
  (`MidiCc/AT/Bank/Bend/PcSendVeneer`), WavCtl/AudioCtl codec block
  200..204 (#789/#790), printf/float runtime, and the
  **`RamVecCallThunkA..D`** entries (indices 61, 133, 225, 228) —
  the RAM function-pointer call legs that consume the #787 band.
  ROM-side pointer scan: **zero static pointers** to any kernel-side
  veneer VA in the SRAM/ITCM rows → the RAM pointer tables are
  written by computed runtime stores (§5.9 device probe: dump the
  tables on-device to bind thunks→targets).

**MIDI status → record field map** (ledger #796, register map §32,
  Rust `mmio::midi_rings::STATUS_REC_MAP`): the §5-item-3 field-map
  codegen item's MIDI family closes statically.
  `DispatchMidiStatusRingEmit 0x60099594` maps 13 status bytes to
  8-byte records `{id u16, w u16, dw u32}` → `MsgRingEmitSvc`:
  0x81→5, 0x82→6, 0x84→7, 0x8A→9, 0x8D→0xE, 0x8C→0xF, 0x90→0x10,
  0x8F→0x11, 0xB5→0x1A/0x1B (i16 sign pick), 0xB8→0x1F, 0xBA→0x20,
  0xB9→0x21, 0x9D→0x2A (`w = uxth(b2 + b1·100)`) / 0x2B (`b3 ≠ 0`);
  feeder `DispatchMidiNibble89Svc 0x600994AE` gates `evt[7]>>1`
  class 3 (parse + nibble 8/9, `0xBA` stamp) / 4 (`MsgSlotCopy4Bytes`),
  `MsgRingDrainDispatchSvc` tail per emit. Suite 67.

**App1 msg ring (record consumer chain)** (ledger #797, register
  map §33, Rust `mmio::midi_rings` msg-ring laws): the §796 emits
  land in a **256×8-byte record ring** — base RAM `0x605C_4410`,
  ctl pair `0x602C_AD94` (`+0` head, `+4` count): emit drops on
  `(count+1)%0x100 == head`, stores at `count*8` else; drain pump
  `MsgRingDrainDispatchSvc 0x6001DE38` copies at `head*8`, advances,
  and dispatches via `MsgCmdDispatchSvc 0x6001DA18` — id census
  opening: idle class {0,1,2,3,4,8,0x18,0x19,0x27,0x28}; id 5 =
  note bitmap **set** (bit `(w&0x7ff)>>3`-indexed byte at
  `0x605C_40B0`, bit `w&7`) + tone-clear tracking + countdown
  (−100); id 6 = bitmap **clear**. Full case map = follow-up.
  Suite 68.

**`MsgCmdDispatchSvc` full case census** (ledger #798, register
  map §34): all 44 switch cases mapped — two mega-cases (id 9 =
  scene/ADR/pitch-zone family, 7967 B decompiled; id 0x21 =
  `EvCmdDispatchSvc` event fan-out, 3748 B), tone family
  {5,6,7,0xD}, node-walk family {0xC,0xF}, countdown-arm family
  {0xB,0x12..0x16,0x1A,0x1B,0x1C..0x1F,0x26,0x29}, pattern/play
  family {0x23,0x24,0x25}, kit-combo pair {0x2A,0x2B}, re-emit leg
  0x17 (`MsgEmit06Svc` re-posts id 6), idle fallthroughs
  {0..4,8,0x18,0x19,0x27,0xE,0x10}. §32's MIDI-status ids are a
  subset; panel/kit ctl events produce the rest.

## 11. Shared-SRAM data contract (CH4)

Cells are named + typed (typing phase); this is the *role map* of the hot
regions, cross-checked against the core1 images (`idm1`/`sdram1` site
counts from `docs/mc101_core1_structural_map.md` §3.8):

- **`0x20080000` page — inter-processor ring-descriptor region** (266 idm1
  sites, 120 sdram1 sites): producer/consumer stream descriptors
  (base/size/head/tail per stream). Hot slots: `0x200800D4` (msg-emit ctx),
  `0x20080094/9C`, `0x200800A0/A4`, `0x200800B8-C0`, `0x200800C8/CC`,
  `0x20080210/21C`, `0x20080218` (boot handshake word, §4), `0x2008031C`,
  `0x20080804/80C/828/82C/854`, `0x20080FC0`. The core1 driver block
  (`0x610014–0x610028` sites) and engine block (`0x610033–0x610040`)
  consume them.
- **`0x20019xxx` block (SHARED_SRAM, from `0x20019BF4`, ~1.9k named
  globals)** — core0-owned state mirrored for core1:
  `0x20019A44` window param array, `0x20019A84` ctrl-poll state
  (3-byte stride state/counter/flag), `0x20019A90` kit sysblk / fx-state
  mirror, `0x200199F8` tempo cache int[8], `0x20019A18..2C` sample asm
  band, `0x20019B84` **tempo ring** (12 pairs, stride 8: sum/cnt chain +
  adj `0x20019BE4` + idx `0x20019BE8` + init flag/value
  `0x20019BEC/F0`, `TempoAverageUpdate`), `0x20019B6E/72` slot mode /
  current slot, `0x20019A9A` play-slot step mirror, `0x200191B4` sysex
  reset target, `0x200195CC` core1 ring-slot word ctl.
- **`0x20000xxx` kernel control block**: `0x20000204` kernel param block,
  `0x200003E0` IPC anchor ptr (§3), `0x2000045C/460` kit-queue link/lock,
  `0x20000D30-0xE64` relay/callback slots (incl. tempo cb slots),
  `0x200002E8` flag pool id, `0x200003A0-A8` dispatch/run-tcb/wake-queue
  kernel words (also touched by `KernelSwitchIpcHandler`).

The producer/consumer *layout convention* per stream block (base, size,
head, tail words) is the structural-map §3.8 hypothesis; individual cells are
individually documented in the corpus.

## 12. Sequences (end-to-end)

**Boot → runtime handover**
1. Boot ROM DMA-loads core0 App1, idm1, IPC block, sdram1 (§3.1).
2. Core0 kernel: `KernelMainEntry` → mailbox publish → `InitIpcKernelPrep`
   (handler register) → `PoolZoneInitIpc` (SPM carve).
3. Core0 late init: `SvcInitLateD` fills the slot window + arms the
   doorbell timer; `IpcHandshakeC0Post` raises the boot request.
4. Peer posts `D0 = 0x1A4`; `IpcHandshakeD0Spin` clears boot hsk
   `0x20080218`; runtime traffic begins.
5. DSP program loads over CH7 (PROG/PAGE writer, ack word `0x2009B9C` bit4
   handshake); CH5 doorbell traffic begins.

**Record relay (core0 ↔ core1)**: app builds a record desc →
`IPCNotifySend`/`KitRecordSendWord` → MBF slot post (kind 2–5) on the
`MsgQueueCtl` remote ring → peer wakes via semaphore + mailbox →
`QueueRecvSlotBlocking` pops the 8-byte slot → relay dispatch
(`KitWordRelayDispatch`) → relay object broadcast
(`RecChangeRelayBroadcast`).

## 13. Open items (this phase's boundaries)

1. **DSP consumer service loops** — **CLOSED 2026-12-03 (ledger #716)**:
   topology resolved in §5.5 — consumer = the DSP peripheral hardware
   with runtime PROG-loader payload (CH7); sdram1 contains zero
   doorbell-cell code, one dead `0x41280000` pool word, and the
   STATUS-position sync loops (Ghidra `0x6100819C`, `0x610083CC`,
   `0x6107F50E/0x6107F518`), now documented. The earlier 4-site
   consumer-literal list is retracted (3 words are not window values).
2. **Full `0x400590xx` register map** — **CLOSED 2026-12-03 (ledger #719)**:
   per-cell xref census (band #719) enumerates every exercised offset;
   consolidated at `docs/mmio_register_map.md` §6 (incl. new `+0x40`
   boot-kick cell). Unexercised lane interiors: zero corpus refs, not
   claimed.
3. **SYSCTRL core-1 reset bitmask** — no verified vendor writer in any
   image; hardware probe required (`mc-1r1/DISPLAY.md` §2.2; census
   reconfirms zero code xrefs, `docs/mmio_register_map.md` §2.1).
4. **`0x01140000` core-1 mailbox internals** — **CLOSED 2026-12-03
   (ledger #716)**: the window is address-referenced only at boot. The
   core1 boot-init at Ghidra `0x01100470` (band artifact-name
   `FloatConvCore`; decode: `FpscrInit` leg → `LocNumStateGet` →
   `HeapAreaInit 0x01129D84(0x01140000, 0x01140000)` with the pool
   literal at `0x011004C8` → `LocWcharSizeGet`/`LocWcharMinGet` results
   stored to ctrl `+4`/`+0xC` → `CppStaticInitRun`) establishes the heap
   over the window and runs C++ static init. All Ghidra xrefs to
   `0x01140000` are boot-region pool words (`0x01100052/0x0110005C/
   0x01100496`, PARAM type); runtime traffic flows through T-Kernel
   object IDs (CH3 relay family, `QueueRecvSlotBlocking`/
   `KitWordRelayDispatch`, documented 0x011-band functions). There is
   no address-qualified mailbox service loop.
5. **`0x40048000` IPC queue slot content schema** — header word + 0x8C
   payload are characterized by the debug-box hex rows and
   `IPCNotifySend` packer; per-record field layout rides the CH3 record
   codec (rec ids 0x226/0x3c9/0x3ca/0x484…, record templates in the kit sys
   block). Queue mechanism + four-page layout census documented at
   `docs/mmio_register_map.md` §5; per-record field map stays a codegen item.
   **Record word law CLOSED 2026-12-04 (ledger #732, Rust `shared/src/record.rs`,
   bodies over prose):** message cell head payload (len clamp ≤ 7) +
   **byte[7] = type<<1** (`MsgTagBlockWrite 0x60325200`); dispatch
   `kind = byte[7]>>1` (`KitRecordSendWord 0x603237A6`): kind 2 →
   `KitWordRelaySend 0x603254C6` word leg `0x20000458`, kind 3 → event
   leg (`EventRecordCopy4 0x60324E70`), kind 5 → record leg:
   `RecordHeadCopy4 0x60324EC0` copies the cell's **first 4 bytes into a
   record word**, then byte0-high-nibble **kind-stamp remap**
   (`1,2,4,5,6,7,8,0xc→0x10; 9→0x20; 10→0x30`, else untouched) applied
   onto that nibble, byte0-low-nibble code `9` + non-zero ctx byte =
   enqueue-skip, enqueue loop `while(!KitSampleEnqueue(&rec))
   McSysTimeSet(2)` with push gate `SampleRingSpace 0x60336846() > 0x10`
   → `SampleRingPush 0x603367B6`. `IPCNotifySend 0x6032E934` kit cell
   `(1,8,slot,0)` = LE record word `1|8<<8|slot<<16` (no stamp, no gate).
   The per-record **field maps** (which rec ids carry which fields) stay
   the codegen item.

## 14. Source index

| Piece | Ledger / doc anchor |
|---|---|
| Doorbell + slot family | frozen-ledger MODEL APPEND #309–#312, #316, #318/#319 (windows `0x0111D240-0x01121FE1`) |
| Handshake pair, stir bus, core1 mailbox publish | MODEL APPEND #279, #284 (`0x01100E9E-0x011011CA`, `0x0110258C-0x01102BA6`) |
| IPC byte TX + panel packets | #325, #329 |
| DRAM-IO PROG/PAGE | #335, #336 |
| HW rings / cfg slots | #323, #324 |
| Kernel mailbox prep | boot-tree ledger batches #669 (KernelMainEntry/InitIpcKernelPrep/KernelSwitchIpcHandler), MsgSlot band, KitMailbox pair |
| IPC notify send + debug box | frozen-ledger batches #523/#524 |
| Core-1 bring-up + register card | `mc-1r1/DISPLAY.md` §2/§3 |
| Core-1 image surface | `docs/mc101_core1_structural_map.md` §3.5–§3.8 |
| Image-identity law (`−0x20` import shift) + handshake timeout leg + sdram1 window sites | literal scan + Capstone decode of `vendor/mc101_sys_v182/extracts/RPG69_C1A/{idm1,sdram1}.bin` vs `read_memory` samples, cross-checked against `tools/ghidra/setup_ghidra_layout.py` (ledger #714, 2026-12-03) |
| CH5 consumer closure (zero doorbell users in sdram1, dead slot pool word, STATUS position-sync loops) + mailbox boot-init decode | full-image offset-form scan + Capstone of `{idm1,sdram1}.bin` (dual notation), Ghidra `DumpXrefs`/`RefsTo` (ledger #716, 2026-12-03) |
| Boot loader DMA table | `docs/core0_boot_and_memory_architecture.md` §4/§167 |
