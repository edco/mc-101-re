# MMIO / register map — MC-101 (Roland BMC/ESC2 SoC)

Consolidated per-window register schemas for every memory-mapped I/O surface
the vendor firmware touches. Facts are **byte-verified**: each register row is
crossed by (a) enumerated code xrefs into the window (Ghidra per-cell
reference census, band #719, script `XrefCells.java`, §16), and (b) the documented accessor function
body (batch plates in `core0_tkernel_boot_tree.md`, channel write-ups in
`cross_core_protocol.md`). Peripheral-faithful reimplementation (§4.5) codes
against this file.

Conventions: all cells are 32-bit LE registers unless noted. "core0" = App1
application core, "core1" = IDM1/SDRAM1 DSP-adjacent core, "DSP" = Muse
PCMx sound-engine peripheral. Addresses are Ghidra VAs (program
`App1_Main_decrypted.bin`). Memory-block names in **bold** exist as Ghidra
blocks; `PERIPH_40000000` is the one 1 MiB catch-all block covering
`0x4000_0000–0x400F_FFFF` (uninitialized — the dump carries no peripheral
bytes).

## 1. Window index

| Window | Range | Block | Role |
|---|---|---|---|
| SYSCTRL | `0x40000000+0x34` | PERIPH_40000000 | system ctrl (reset bitmask — no verified writer, §2.1) |
| System Info | `0x40004000–0x400040EC` | PERIPH_40000000 | chip ID block; strict decode (probe §3) |
| QSPI0 ctrl | `0x40010000–0x4001012C` | PERIPH_40000000 | dual-CS flash controller profiles (§3) |
| DES/3DES cipher | `0x40020000` in / `0x40020200` out | PERIPH_40000000 | boot decryption FIFO (§4) |
| SCI (panel link) | `0x40026000` | PERIPH_40000000 | byte-IPC TX UART (§9, CH6) |
| Serial-chan IRQ table A | `0x4002_1000 + chan*0x100`, chan < 10 | PERIPH_40000000 | chan records + IRQ vectors (§18) |
| Serial-chan IRQ table B | `0x4005_3800 + chan*0x100`, chan ≥ 10 | PERIPH_40000000 | chan records, Boot-ROM template (§18) |
| SDRAM ctrl clock | `0x40030000` | PERIPH_40000000 | clocked-only access; un-clocked stalls APB (probe) |
| IPC queue SARAM | `0x40048000+` | PERIPH_40000000 | core0↔core1 message queue (§5) |
| IPC flag lanes | `0x40059000–0x400590FF` | PERIPH_40000000 | handshake/flag lane block (§6) |
| KernelCtl / SMC1 | `0x41100000–0x41100FFF` | **KernelCtl** | kernel SWI doorbell, IRQ-slot array, SMC1 cmd (§7) |
| DSP doorbell cells | `0x411023xx` | **DSP_Doorbell_41102000** | DSP command doorbell (§8) |
| DSP channel windows | `0x41104000–0x41109FFF` | PERIPH span (unblocked) | 6 × `0x1000` channel blocks (§8) |
| DSP lane windows | `0x41184000`, `0x411C0000`, `0x411CC000` | **DSP_LaneCtl_*/DSP_Param_411CC000** | per-lane voice mail/param/status (§11) |
| DSP DRAM-IO | `0x41440000+chan*0x10000`, `0x41444000+…` | **DSP_DramIo_41440000** | PROG/PAGE program loader (§12, CH7) |
| DSP slot window | `0x41280000 + idx*0x20`, idx < 0x2000 | **DSP_SlotWin_41280000** | 0x20-B slot records (§13, CH5) |
| Audio HW rings | `0xE0043000–0xE0043267` | (Cortex-ext aperture) | ring ctl + cfg slots (§14, CH8) |
| NVIC STIR | `0xE000EF00` | CORTEX_E0000000 | IRQ stir bus (§15, CH9) |

## 2. SYSCTRL `0x4000_0000`

### 2.1 Reset/bitmask state (open, probe-required)

- **No code in any vendor image writes SYSCTRL `0x4000_0000..0x4000_0034`**
  (exhaustive xref scan, `mc-1r1/DISPLAY.md` §2.2; the window xref census
  §16 finds zero core0/core1 writers). The "core 0 wakes core 1 via SYSCTRL"
  boot diagram line is **unsupported by code**: core-1 release is via the
  loader's ITCM publish + SMC1, see §7.3.
- Consequence for reimplementation: the core-1 reset/deassert bitmask is
  **not recoverable from firmware**; a software core-1 re-reset (warm
  restart) needs a live probe (`mc-1r1/DISPLAY.md` §2.2 procedure).
- Clocking words observed live on the SDRAM-controller path
  (`0x40030000`-family), not SYSCTRL.

## 3. QSPI0 flash controller `0x4001_0000`

Live-probe verified (`docs/probe_results.md` Range C), DMAC-safe reads:

| Offset | Value (live) | Meaning |
|---|---|---|
| `+0x44` | `0x00416638` | total flash boundary 4,286,008 B (~4.09 MiB window) |
| `+0x48` | `0x400100E0` | CS1 profile pointer |
| `+0x70/74/78` | `0x40032000 / 0x42640000 / 0x40030000` | links to auxiliary cipher engine |
| CS0 profile `+0x90…0xDC` | `C2 / EB / 06 / 100 / 10000 / D8` | Macronix ID; Fast-Read-Quad opcode `0xEB`; Write-Enable `0x06`; Page-Program 256 B (`0x100`); Block 64 KiB; Block-Erase `0xD8` |
| CS1 profile `+0xE0…0x12C` | same set | identical second-chip profile |

Both chips are Macronix NOR (JEDEC `0xC2`, CS0/CS1): 32 MiB + 16 MiB
(`firmware_format_and_contents.md`). Census (band #719) register roles:

| Cells | Consumer cluster | Role |
|---|---|---|
| `+0x0000` | `BootRomQspiFlashBoot`, App0 core init | controller base |
| `+0x130/134/138/13C/140/144/14C` | `QspiDescSubmit`, `QspiSpidXferEngine`, `QspiDescFlush`, `IspOpDispatch` | SPID descriptor submit/status engine + ISP leg |
| `+0x164/168/16C/170/174/178/17C` | `BootRomQspiBootHdlr`, `BootRomQspiSetup`, `BootRomFlashPageProg` | boot-ROM QSPI boot/flash-program leg |
| `+0x194/198/19A/1A0/1AC` | `BootRomUsbDescSetup`, `BootRomCodeEngineDispatch` | USB boot descriptor leg |
| profile heads `0x90/200/250/2A0` (CS0) and `0xE0/300/350/3A0` (CS1) | App0 DevProbe/geom sels, DSP ctl/scb window services | **six geometry profiles** = flash/DMA window geometry selector sets (boot tree DevProbe band) |

## 4. DES/3DES cipher engine `0x4002_0000`

- `0x40020000` = cipher **input** FIFO, `0x40020200` = **output** FIFO
  (`boot_rom_analysis.md` §1.1; `core0_boot_and_memory_architecture.md` §7).
- Streaming: 32-bit DMA words; each 64-bit DES block = two 32-bit words,
  byte-packed big-endian, **word-swapped** `[W1:W0]`.
- Producers: DMAC0 ch2 (App0 boot path decrypts App1_Main into SDRAM).
  App1-side runtime ping/pong pair: channel A → `0x40020000` (ping),
  channel B → `0x40020200` (pong) (boot tree §cipher band).
- Census (band #719): the FIFO cells `0x000/0x200` are referenced by the
  QSPI streaming legs (`QspiWindowChunkXfer`, `QspiSpidXferEngine`,
  `SampleDmaChanInitSvc`), and a **stream-config register block**
  `0x40020400–0x40020438` (14 cells) is written by `App0DspStreamSetup`,
  `QspiModeRegSet`, `App0SdramDmaIssue/Reset`, `QspiDescSubmit` —
  the DMA/stream mode setup surface beside the FIFOs.

## 5. IPC queue SARAM `0x4004_8000`

core0↔core1 shared message queue (§13.5 boundary, characterized):

- Cell = **0x90 bytes**: 16-word head + payload.
  Head word[0] = type (3 when `nType == 0` else 4), filler `-1`
  (`IpcQueueRegPost 0x0101C198`).
- Register queue via ITCM thunk `0x0102602a → FUN_6003CABA`; grab buffer via
  thunk `0x01026034 → FUN_6003CAD4`; post path memcpy's a 0x90 status
  message, then posts the kit message cell `(1, 8, slot, 0)`.
- Full gate: `dwBase + dwIdx*0x90 + 8`, 0 = full (boot tree queue
  notes) — that address is the **record address** of the slot
  (`IpcSlotPtr 0x6003CAD4`, §24).
- Per-record **field layout rides the CH3 record codec** (rec ids
  0x226/0x3c9/0x3ca/0x484…, templates in the kit sys block) — per-field map
  deferred to codegen (cross_core_protocol §13.5).
- Pool literal `g_dwIpcQueueReg 0x40048000` referenced by window-sweep send
  band (batch #166).
- Census (band #719): `IpcQueueRegFillSvc` writes the 5-word head prefix of
  **four queue pages** at `+0x000, +0x098, +0x128, +0x1C0` (fill pattern
  observed as stored; head word cells read as queue bases by
  `IpcQueueRegPost` / `PresetBlockIpcSend` / core-box debug walkers, the
  `+0x128` page being the one the core-box (debug page) queue services
  walk).
- **Window law (ledger #784, §24)**: two queue **windows**,
  `0x4004_8000` (A) and `0x4004_8128` (B), stride `0x128`; the caller
  picks one from a state byte (`[obj + 8] == 0 ⇒` A, else B). Slot `i`
  base = `base + i*0x90`; **slot 0's first two words are the queue
  words** (`base[0]` registered, `base[4]` = slot-1 flag); record at
  slot `+8`, payload `0x80` bytes at slot `+0x18`. The four-page
  census above is exactly {A base, A slot-1 record, B base, B slot-1
  record} (`+0x000/+0x098/+0x128/+0x1C0`).

## 6. IPC flag-lane block `0x4005_90xx`

Lane map (accessors in `IpcFlagLaneGet8 0x01102554`, boot tree IPC band):
the block is **8 lanes × 0x20 stride**; lane i base `0x40059000 + i*0x20`,
valid `i < 8`:

| Cell | Name | Role (verified access) |
|---|---|---|
| `+0x00` (lane 0) | `g_dwIpcFlagLane00` | bit0 = peer ack: consumer loop "while (lane0 & 1) { clear; … }" |
| `+0x0C` | `g_dwIpcTxReadLane0C` | TX read cursor: `TxWr = Read + 1 + len` (`IpcTxPostLegL1 0x01102890`) |
| `+0x20` (lane 1) | `g_dwIpcTxWrLane20` | TX write cursor post |
| `+0x40` (lane 2) | lane-2 word 0 | boot-time kick: written by `BootSvcLateKick` with the `+0x80` gate leg (census) |
| `+0x4C` | `g_dwIpcStatLane4C` | link status byte (`& 0xFF`) (literal `0x0110294C`) |
| `+0x80` (lane 4) | `g_dwIpcGateLane80` | core0 IPC gate lane, `|= 8` notify post |
| `+0xC0` | `g_dwIpcHskLaneC0` | CH2 request/ack bit0 (this core) |
| `+0xC4` | `g_dwIpcHskWordC4` | CH2 marker, posted `0x1A4` |
| `+0xD0` | `g_dwIpcHskWordD0` | peer marker, spun `>= 0x1A4` (per-iteration timeout counter) |
| `+0xD4` | `g_dwIpcHskWordD4` | peer echo, cleared before post |

Post/ack protocol = cross_core_protocol §4. Census additions (band #719,
per-cell xref scan): lane-0 word is read **and written** by the TX legs
(`IpcTxPostClamp`), `0x40059040` (lane 2 word 0) is written by
`BootSvcLateKick` alongside `+0x80`, and the §6 table is the **complete**
set of offsets with corpus xrefs (all other lane interiors: zero refs —
not claimed). The census dedupes overlay double-views by law
(`FUN_OVL_*_ALIAS_*` names reference the same base code).

## 7. KernelCtl / SMC1 block `0x4110_0000` (block **KernelCtl** 0x41100000–0x41100FFF)

Vendor kernel (T-Kernel port) + SMC1 service-cell aperture:

| Cell | Name | Role |
|---|---|---|
| `+0x08` | `g_dwDspBusyWord` | DSP busy gate (bit31), read before every doorbell leg (§8) |
| `+0x0C` | (census) | written by `Core1DevRegSetup` + App0_UPD writer pair |
| `+0x10` | SMC1 CMD | App1-side writer = `SampleDmaChanInitSvc` (census: 2 WRIT + 1 READ) — same cell as the boot ROM `=5 → poll → =0x16` sequence |
| `+0x20`, `+0x3C` | (census) | `Core1DevRegSetup` init writes |
| `+0x34` | `g_dwKernelCtlBusyWord` | kernel-service busy word (bit31 busy; spun by WaveEdmChanKick loops) |
| `+0x40` | `g_dwKernelCtlChanPort` | DMA doorbell channel port (`Periph110DmaDoorbellLoop`, ring cnt3 leg) |
| `+0x44` | mailbox CMD | `KernelCtlMailboxCmdFire` pair (with `+0x54` ack; census 34/33 refs — hot) |
| `+0x50` | `g_dwKernelCtlAckStrobe` | DMA doorbell ack strobe (register self-move render) |
| `+0x54` | mailbox ACK | `KernelCtlMailboxCmdFire` / `AsgnTickBarPage` read leg |
| `+0x80..+0x8C` | boot-msg bytes | `KernelBootMsgFire4301Svc`, `Core1RegModOneTail`, `KernelMsgBytePostSvc2` write legs (census) |
| `+0xC0..+0xC8` | cfg words | `Core1CfgBlkStore` writes (census) |
| `+0xE0` | `g_dwKernelSwiReq` | SWI request word |
| `+0xE4` | `g_dwKernelSwiStat` | SWI status (bit31 busy, spin-bump LoopDbg) |
| `+0xE8` | `g_dwKernelSwiNum` | SWI number (post value; `KernelSwiPostValue` hard-wires 0) |
| `+0xF0` | `g_dwAsgnTickLatch` | assignment tick latch (`word & 0xFFFFFF` compare leg) |
| `+0xF8` | SWI arg window | arg-word write-through cell (zero-fill vs arg-copy legs) |
| `+0x300` +N·4 | `g_adwKernelCtlIrqSlotArr` uint[] | IRQ-slot registration array (`IrqSlotClear` writes 0). Census: cell `+0x300+N*4` is written+read by `DspSlotEvDispatchLaneN` (N ≤ 30 → span `+0x300..+0x378`) — per-lane slot-event service stamps |
| `+0x380` +N·4 | lane-msg array (census) | `Core1DevRegSetup` init + `DspMsgLanesDispatch` write+read per lane (observed `+0x380..+0x3A4`) |

Accessors: `KernelSwiInvoke 0x0100…` / `KernelSwiPostValue 0x01011D28`
(write `SwiNum`, DMB, spin `SwiStat` bit31, write `SwiReq`);
`KernelMemReadMulti/Halfword` = remote reads over the same doorbell
(16×-unrolled + remainder). Base cells also reached via pool literal
`g_pdwKernelCtlBase` (boot tree #157).

## 8. DSP doorbell cells `0x4110_23xx`

Full protocol = cross_core_protocol §5.4/§5.5. Cell map:

| Cell | Name | Dir | Role |
|---|---|---|---|
| `0x41102320` | `g_dwDoorbellCmdWord` | core0→DSP | `(op << 0x18) | slotIdx`; bit31 = doorbell busy (spin clear before posting; DSP clears on accept) |
| `0x41102324` | `g_dwDoorbellTimer` | read | free-running 10-bit timer (`& 0x3ff`), timeout-bound compares (init `0x84`) |
| `0x41102340` | `g_dwSlotIdxReg` | DSP→core0 | current service slot index (SDRAM-side sync loops `0x6100819C/0x6107F50E/0x6107F7E2`) |
| `0x41102344` | `g_dwDspDoorbellReq` | core0→DSP | armed-request desc word; bit31 = req busy (spun clear in `QueueSlotWipeD`) |
| `0x41102310` | (census) | init | written by `Core1DevRegSetup` + `KernDataXfer01121eac` (= `SvcInitLateD` overlay twin) |
| `0x41102000` | window base | — | PARAM pool cell only (census) |

**Channel windows `0x4110_4000–0x4110_9FFF`** (census): six channel blocks
of stride `0x1000` (`0x41104000, 0x41105000, …, 0x41109000`). Each block's
`+0x310` word is written by `Core1DevRegSetup` + the `SvcInitLateD`
transfer leg; block 0 additionally takes an 8-word init cluster
`+0x20..+0x3C` (`Core1DevRegSetup` + App0_UPD twin). No runtime readers
in the corpus → DSP-side consumed.

Producers go through the cmd ring `0x20098130` (2048×8B entries, head/tail/
count `0x2008206C/70/74`, kick flag `0x2008208C` bit, NVIC STIR slot 9);
consumer `DspCmdDrainDispatch 0x01121744` (§5.4 op table).

## 9. SCI panel link `0x4002_6000` (CH6)

Byte-IPC TX via SCI DMA to the panel/mixer: TX clamp/post legs
`IpcTxClampL1 0x011028A2` / `IpcTxPostLegL1 0x01102890` (cursors §6),
`IpcTxBytes 0x01124C5C`; status byte lane `0x4005904C`; RX side →
`RxByteToMidiRingPush` (STIR slot 1).

## 10. Ghidra memory blocks (this band)

Ghidra blocks must not overlap, and `PERIPH_40000000` claims the whole
`0x4000_0000–0x400F_FFFF` span: the two windows inside it
(**IPC queue** `0x40048000`, **IPC flag lanes** `0x40059000`) therefore
keep `PERIPH_40000000` as their block — their register names live in this
doc, not in block names. The six apertures outside that span gained
uninitialized blocks (`BlockCreate.java`, band #719):

| Block | Range |
|---|---|
| DSP_Doorbell_41102000 | `0x41102000–0x411023FF` |
| DSP_LaneCtl_41184000 | `0x41184000–0x41185FFF` |
| DSP_LaneCtl_411C0000 | `0x411C0000–0x411C03FF` |
| DSP_Param_411CC000 | `0x411CC000–0x411CCFFF` |
| DSP_SlotWin_41280000 | `0x41280000–0x41280FFF` (first page; full span 0x40000) |
| DSP_DramIo_41440000 | `0x41440000–0x4144FFFF` |

(Existing stubs `PERIPH_41186040`, `PERIPH_411C0400`, `PERIPH_411CE040`,
`MMIO_41118000`, `MMIO_IDM_EDM`, **KernelCtl**, mbox blocks unchanged.)

## 11. DSP lane windows `0x41184000` / `0x411C0000` / `0x411CC000`

Per-voice-lane control triad (boot tree lane band, batches ~212-215):

- `0x411CC000 + idx*0x20` — **param/tag lane**: lane tag word; boot stamps
  8-word boot blocks; ack bit `0x10000000` at `+8` for the kill arm
  (`(w>>0x13)&0xF == 8`).
- `0x411C0000` — **status lane**: live bit `0x80000000` at
  `(idx*2 + 0x1F8)*4`; live&tag!=8 rewrite leg
  `| 0x1000000 + (w & 0xFF81FFFF) + 0x400000` (fold byte 0xFF); bit31 clear
  (rec 0x14), 13-mask chain `&= 0x83FFFFFF + 0x6000000`, `| 0x80000000`.
- `0x41184000 + idx*0x20` — **mail lane**: tag-change msg at `+8 >> 9`;
  stride-0x20 8-word zero fill (boot); lane release word at `+0x1FC`
  (`SlotRelease 0x…9fa6`).
- `PatchDspLaneBoot 0x…a610` boots a lane: tag word `0x411CC000` + the
  `0x411C0000`/`0x4131F000` pair + 8-word boot blocks.
- Census (band #719): the `0x411C0000` base is the hot cell (**230 pool
  refs** — `AssignMsgConsume` and the DSP msg-lane family take it as a
  literal and compute `+idx` legs); `0x41184000`/`0x411CC000` bases appear
  only as pool literals (`DspVoicePairKick`, `PatchDspProgLaneWrite`,
  `KickLaneInitPair`) — all per-lane offsets computed. Cells
  `0x411C0408/0x411C040C` are written by `SampleDmaChanInitSvc` (SMC1 DMA
  side; inside the existing `PERIPH_411C0400` stub).

## 12. DSP DRAM-IO PROG/PAGE loader `0x41440000` (CH7)

- Base tabs: `g_adDspDramIo1BaseTab180 = 0x41440000 + chan*0x10000`,
  `g_adDramIo2BaseTab198 = 0x41444000 + chan*0x10000`.
- `StackWriteDramIOProg 0x0112C7B4`: `len < 0x40` = 2-word unrolled copy;
  large: state 2 → spin (`ack word 0x2009B9C & 4`) → `&= ~4`, state 1;
  enqueue via `DspListIdxClear 0x0112C202` / `DspListedMemcpy 0x0112C0E0`.
- NOP fill: source word `0x10001` (`1 | 1<<0x10`), capacity `0x21`, chunk
  `0xfff`, ctl clear `0x7BFFF000`. Twin reader `ReadDramIOProg 0x0112C8A2`.
- Census (band #719): **zero static xrefs** to any `0x4144_xxxx` cell —
  every access is computed through the RAM base tabs, so no register
  offset is recoverable from the xref graph; per-cell layout rides the
  PROG/PAGE writer code paths above.

## 13. DSP slot window `0x41280000` (CH5)

- 0x2000 slots × 0x20 B; init template `{0,0,0,2,0,0,0,0}` — word[6] arm
  nibble (`>>0x1e`: 2 armed-idle, 3 armed-timed), word[7] status
  (`&0xF0000000 != 0` = busy; post stamp `((byte|4)<<0x1c)`; arm-clear 0 /
  `0x80000000`).
- Accessors + full op table: cross_core_protocol §5.3/§5.4.
- Consumer = DSP peripheral hardware (runtime PROG payload §12); zero
  doorbell-cell code in sdram1 (#716). One dead pool word references the
  window base in sdram1.

## 14. Audio HW rings + cfg slots `0xE004_3000` (CH8)

cross_core_protocol §8 table verbatim: ctl words `+0x04` heartbeat,
`+0x08` sample-ring enable, `+0x0C..0x1C` sample head/tail/peak/overflow/
issued, `+0x20` hw-ring enable, `+0x24..0x34` hw head/tail/max-occ/drop/
push; data rings hw `0xE0043138` / sample `0xE0043038` (64 entries, mask
`0x3f`); cfg slots `0xE0043238` (3× stride `0x10`, busy words `[0x00]/[0x04]/
[0x08]`), pair slots `base + idx*0x90 + 8` (idx < 2).

## 15. NVIC STIR stir bus `0xE000_EF00` (CH9)

`IrqSlotStirPulse 0x01101150`: IRQs off → write vector
`g_abwIrqSlotVecTbl 0x6108A4E0` (ushort[16]) slot entry → STIR. Slots:
1 = MIDI RX, 2 = lane-msg word-bus drain, 6 = demo, 9 = DSP cmd drain.
Slot ≥ 0x10 → over-count `0x200800BC`.

## 16. Census method + result (this band)

`XrefCells.java` queries `getReferencesTo` per register cell
(word stride; slot window sampled at `0x20` stride, DRAM-IO at `0x10000`
channel stride) and aggregates `cell → function|type ×count`, top 12 per
cell. Full aggregate rows: `/tmp/opencode/mmio_census.txt` (970 rows).
Overlay double-views (`FUN_OVL_*_ALIAS_*`, App0_UPD twins of the same
base code) count as the same accessor by the one-base law.

**1,760 register references total**:

| Window | cells | refs | headline finding |
|---|---|---|---|
| `0x400590xx` IPC lanes | 10 | 78 | §6 table = complete exercised set; `+0x40` boot-kick cell found |
| KernelCtl `0x41100000` | 118 | 746 | hot trio `+0xE0/E4/E8`; mailbox pair `+0x44/+0x54`; boot-msg cluster `+0x80..8C`; lane arrays `+0x300+N·4` (slot-ev) and `+0x380+N·4` (msg lanes); App1 SMC1 writer = `SampleDmaChanInitSvc` |
| Doorbell `0x411023xx` | 6 | 60 | §8 cells confirmed; init cell `+0x2310`; sdram1 sync loops read `+0x2340` |
| Channel windows `0x41104000+` | 14 | 35 | 6 × `0x1000` blocks, per-block `+0x310` init write |
| Slot window `0x41280000` | 2 | 8 | init writes only (runtime offsets computed) |
| Lane `0x41184000` | 1 | 22 | base literal only |
| Lane `0x411C0000` | 3 | 235 | hot base (230 pool refs); `0x411C0408/C` SMC1 DMA writes |
| Lane `0x411CC000` | 1 | 12 | base literals only (lane family) |
| QSPI `0x40010000` | 69 | 437 | SPID engine `+0x130..14C`; boot-ROM `+0x164..17C`; USB `+0x194..1AC`; six geometry profile heads |
| Cipher `0x40020000` | 14 | 73 | stream-config block `0x40020400..438` |
| IPC queue `0x40048000` | 24 | 54 | 4 queue pages fill heads |
| DRAM-IO `0x4144xxxx` | 0 | 0 | fully computed addressing |

Findings folded into the sections above (added cells marked "census").

## 17. Remaining register-level open items

1. SYSCTRL bitmask — probe-only (§2.1).
2. `0x40048000` per-record field layout — rides CH3 record codec, codegen.
3. Unexercised lane interiors of §6 — no corpus access; not claimed.

## 18. Serial-channel IRQ tables `0x4002_1000` / `0x4005_3800` (ledger #749)

Channel-record registration law (`IrqChanCallbackRegSvc 0x6001E3F0`,
kernel RAM notation, body rules):

- **Dual table blocks, stride 0x100** *(superseded by the #775
  dispatch body: stride **0x400**, see the ISR law below)*:
  `nChan < 10` → block A base
  `g_dwDcdcReg00Wd40021000` (`0x4002_1000` + chan*0x100);
  `nChan ≥ 10` → block B `g_dwChanTabBWd40053800` (`0x4005_3800` +
  chan*0x100). Boot ROM side: `BootRomChanDescBuild 0x01203CD2` uses
  `0x4005_3800` as the B-block template address (PARAM).
- **Per-chan control-table pointer array** at kernel RAM `0x60A8_5E00 +
  chan*4`: registration stores `dwCtlTbl` there and invokes
  `ctlTbl[0](chan)` (init callback) when non-null.
- **Record field law** (chan cell, 16-bit legs from a 5-word header):
  seed `word[0] := 0xFFFF_8000`, `word[+0x14] := 0xC`, then
  `+0x14 := hdr[2]`, `+0x18 := hdr[4]`, `+0x04 := hdr[1]`,
  `+0x0C := hdr[3]`, `+0x00 := hdr[0]` (u16 loads; field order
  permuted, decompiler struct names unreliable — bytes/offsets rule).
- **IRQ vector law** (`ScbVectorInstall 0x01025DD2`): vector base =
  `0x17 + chan` for chan 0–1, `0xC0 + chan` for chan ≥ 2; installs the
  RX vector at `base` (handler `0x60023905`) and the TX vector at
  `base + 1` (thunk `0x010241B5`).
- Known registrations: `IrqChan6CbRegSvc 0x6002666C`,
  `IrqChan4VoiceRegSvc 0x600272E0` (panel voice link),
  `DspImgXferSvc 0x60021D18`; dispatch `IrqChanDispatch 0x60336950`,
  trigger set `IrqChanTrigSet 0x0102423E`.
- **Chain law** (§9): the SCI panel link's RX side feeds
  `RxByteToMidiRingPush` (STIR slot 1) — DIN MIDI bytes ride the
  panel/sub-CPU serial link, there is no dedicated MIDI UART instance
  on the Core1 side (cross_core §9 census #748: Core1 IRQ1 = default
  stub).

- **ISR dispatch law** (ledger #775, `IrqChanDispatch
  0x60336950`, body rules): channel = `n = (ICSR[8:0] - 0x10) &
  0xFF; n < 0xC9 ? (n - 0x18) >> 2 : ((n - 0xC9) >> 2) + 2`
  (u32-wrapping; both legs agree in the overlap). **Cell stride is
  0x400** (base `0x4002_1000 + chan*0x400` / `chan >= 10` →
  `0x4005_3800 + chan*0x400`) — supersedes the "stride 0x100"
  note above (bytes rule). RX leg: `cell[+4] & 0x3800 != 0` ⇒
  byte = `(cell[+4] & 0x3FFF) >> 11` (3-bit data field) →
  `ctlTbl[+0x10](byte)` (`ctlTbl = [0x60A8_5E00 + chan*4]`);
  ack `cell[+4] |= 0x8000`, `cell[+0x14] |= 8 | 2`. TX leg: while
  `cell[+0x18] & 0xFF00 != 0`: `ctlTbl[+8]()`. Rust
  `mmio::serial_chan` (pure leaves, host-tested).
- **Chan-4 (panel voice link) registration constants** (ledger
  #775, `IrqChan4VoiceRegSvc 0x01025E90`): header words
  `{0xB301, 0x030C_0803, 0x2000}` → record legs via the #749 field
  law; ctx object band `0x603A_4A84..` (past `0x6035_65B0` =
  uninitialized BSS: content genuinely not in image, law 8): `+8` = callback fn
  (`0x6002_E951`-shaped literal), `+0x0C`/`+0x10` = caller cb/obj;
  init stamps `g_bVoiceState8Wd602C9FF0 = 1`.
- **MIDI → chan-4 registration chain** (ledger #776,
  `MidiXmitSemInit 0x60325F52` → `IrqChan4VoiceRegVeneer` →
  `IrqChan4VoiceRegSvc`; kernel-view ITCM copy
  `KernSvcChan4Reg010137aa 0x010137AA`, i.e. load-table row
  `0x31279C→0x01000000` = file `0x325F46`, cross_core §1 law, ledger
  #777 audit): MIDI init stores cfg word `g_dwMidiXmitCfgWd700 =
  initWord`, registers the chan-4 link with a **callback pair
  (cb, obj)** — **resolved** (ledger #778): the ITCM body's literal
  pool (file `0x3260A0`-side, `ldr` targets `0x01013884/894/898`)
  carries cfg object **`0x2000_06F0`**, **cb = `0x01013729`**,
  **obj = `0x0101371F`** (ITCM VAs, thumb bits). The cb is the DIN
  MIDI 3-byte capture handler: `arg & 0x80 ⇒` reset capture index
  `obj[+0x14] := 0`; else `idx < 3 ⇒` store byte
  `buf[idx] := arg`, `idx++`, and at completion `obj[+0x14] := -1`
  with a `0x80` leg — the STIR-slot-1 RX ring producer. (The #776
  "RAM-band-only pointers" reading was a base-law violation: the
  SDRAM row at file `0x1371E` is unrelated code.), then creates the TX semaphore
  `g_dwMidiXmitSemRam = DefineSemaphore({0,0,1,1})` (init 0, max 1).
  This ties the DIN MIDI RX ring (STIR slot 1) producer to the
  chan-4 RX callback leg of the #775 dispatch law; the RX arg is
  the 3-bit status field, byte data rides the SCI DMA buffer.
### 18.1 App1-side registration + control-object vtable (ledger #785)

The §18 services in the App1 SDRAM row (call sites found with
`tools/bl_callers.py`; the registrars have **no BL callers** — pointer-
registered):

- **Registrars**: `ChanReg 0x6001E3F4(chan, cfg, ctl)` (table index =
  `chan`) and `ChanRegExt 0x6001E364(chan, cfg, ctl)` — the **extended
  block**, same cell law, table index **`12 + chan`** (pool literal
  `0x6001E3E8 = 0x60A8_5E30` = base + `0x30`), and its vector-number
  computation is a **dead store** (no install). Both write the pointer
  `ctlTbl[chan] := ctl`, call `ctl[+0x00](chan)` when non-null, and
  tail-call `ctl[+0x04](chan)` when non-null.
- **Cell programming** (store order, u16 loads from a 7-halfword cfg):
  presets `cell[+0x00] := 0xFFFF_8000`, `cell[+0x14] := 0xC`, then
  `+0x14 := cfg[2]`, `+0x18 := cfg[4]`, `+0x04 := cfg[1]`,
  `+0x0C := cfg[3]`, **`+0xD0 := cfg[6]`**, **`+0xC0 := cfg[5]`**,
  finally `+0x00 := cfg[0]` (the two `+0xC0/+0xD0` fields extend the
  §18 five-word header law). Rust `mmio::serial_chan::reg_writes`.
- **Vector-install mechanics** `VectorInstall 0x6001E850(vec, handler)`:
  `vtor = *(0xE000_ED08)`; `*(vtor + 0x40 + vec*4) := handler` — the
  vector table base is **`VTOR + 0x40`**. `ChanReg` installs
  `vec = 4*chan + (chan < 2 ? 0x17 : 0xC0) + 1` **twice**: first
  `handler = 0x6002_3905` (the App1 dispatcher), then
  `handler = 0x0102_41B5` (kernel RAM thunk) — the second store wins.
- **Control-object vtable** (`ctlTbl` entry = the registered object):
  `+0x00` init(`chan`) (registration), `+0x04` start(`chan`)
  (registration tail-call), `+0x08` TX pump (kernel dispatcher, §18),
  `+0x0C` state ISR(`chan`) (App1 dispatcher below), `+0x10` RX byte
  handler (§18 RX leg).
- **App1 dispatcher `0x60023904`**: `n = (ICSR - 0x10) & 0xFF`;
  `n < 0xC8 ⇒ chan = (n - 0x17) >> 2`, else `chan = 2 + ((n - 0xC8) >>
  2)` (u8-truncated); **one vector slot below** the kernel dispatcher's
  `0x18`/`0xC9` law (§18) — the two dispatchers coexist. Body: dual
  cell base, `if (ctlTbl[chan][+0xC]) blx ctlTbl[chan][+0xC](chan)`,
  then ack `cell[+0x14] &= ~(0x200 | 0x400)`.
- **Block-family cross-link**: `chan_cell_base(10) = 0x4005_3800 +
  10*0x400 = 0x4005_6000` — the **core-1 codec lane window** of §21
  sits in this same 0x400-stride SCI block family (lane `chan` = SCI
  channel `10 + chan`).
- Rust: `mmio::serial_chan` (`CTL_TBL_BASE`, `ctl_slot`/`ctl_slot_ext`,
  `CFG_MAP`/`CELL_PRESETS`/`reg_writes`, `reg_vector`, `vector_slot`,
  `chan_from_icsr_app1`, `ISR_ACK_BITS`; host-tested, suite 58).


## 19. Audio crossbar router init `0x4002_64xx/65xx/66xx` (ledger #777)

Kernel band `0x6001ABB0..0x6001ADC8` = the `USB-ROUTER-INIT` of
`8-track/8-TRACK.md` §9.6 (hardware-verified write list), verified
byte-identical: SDRAM load row `0x0→0x60000000` ⇒ App1 file
`0x1ABB0..0x1ADC8` (raw capstone) equals the bridge read at
`0x6001ABB0`; the leading `str 0 → 0x424C4500` + pool words match
the documented register set. All router writes go through the store
veneer `RouterRegWrite` **`0x600220F0`** (file `0x220F0`, literally
`str r1,[r0]; bx lr`). The `0x800` value is materialized as
`lsls r1,r0,#0xb` and by `asrs r4,#0x13` (the register address
itself − 19 bits).

- **Wave 1 `0x6001ABB0`** (file `0x1ABB0`): clear bit-band
  `0x424C4500` (= `0x4002_6228` bit 0); then
  `0x4002_6660 = 0x800` (downmix L/R), `0x4002_6684 = 0xC01`,
  `0x4002_6678 = 0xC01`, `0x4002_666C = 0xC01` (tracks 2–4), tail
  call `0x4002_6668 = 0xC02` (track 1). Exactly the 8-TRACK list.
- **Wave 2 `0x6001AC6C`** (file `0x1AC6C`): per-group bit-band
  `str 1` enables + veneer writes. Enables (decoded per bit-band
  alias law `0x4200_0000 + (byte−0x4000_0000)*32 + bit*4`, same law
  as `memmap::PWR_SW_BITBAND`): `0x4002_6200{0..3}`,
  `0x4002_6208{12,13}`, `0x4002_6210{9}`, `0x4002_6218{16..20}`,
  `0x4002_6220{2,3}`, `0x4002_6228{7,8}`, `0x4002_6228{10,11}`,
  `0x4002_6248{8,12,13,14,15}`. Writes: `0x4002_6400/04/08/0C =
  0x800`; `0x4002_6450, 0x4002_6454 = 0`; `0x4002_6460 = 6`;
  `0x4002_64A0 = 0x800`; `0x4002_64A4 = 0`; `0x4002_64E4 = 0x800`;
  `0x4002_6540 = 0x800`; `0x4002_6544..50 = 0` (4);
  `0x4002_6588 = 0x800`; `0x4002_658C = 0`; `0x4002_667C = 0x800`;
  `0x4002_6680, 0x4002_6688, 0x4002_668C = 0`; `0x4002_66B0 =
  0x800`; `0x4002_66C0 = 0x800`; `0x4002_66C4 = 0x800` (×3 incl.
  tail call).
- **Net-state caveat — RESOLVED (ledger #781)**: the `0xC01`-class
  values are written by the **DSP program** (sdram1), not the kernel
  waves — see §21 (`C1RouterReinit` writes `0xC01` to
  `0x4002_6450/6454`, `0xC02/0xC02/0x801/0x801` to
  `0x4002_6660/6664/666C/6678` after the kernel waves).
  The `0x4002_6688/66BC` DMA-FIFO caveat stands: kernel writes only
  `0` to `0x6688`, and core 1 touches neither `0x6688` nor the
  `0x4002_6468/646C` poweroff cells.
- Rust: `mmio::audio_router` (pure wave tables + `bitband_alias`,
  host-tested). Ghidra symbol names in the span (`ClipRecFlagSetAll
  0x0101AB4C`, `KitPatternSendChunks 0x0101B0F8`) are blob
  artifacts of the ITCM-view reads; bytes rule (law 8).

## 20. MIDI device-ctx event injector + kit translator (ledger #780)

ITCM-row band (`0x31279C→0x01000000`): `MidiEventInject 0x0101356A`
(file `f:0x31356A`) + `MidiKitStatusTranslate 0x0101B0AC` (file
`f:0x31B0AC`). The translator is pointer-registered: the only image
reference is the Thumb pointer word `0x0101B0AD` at RAM
`0x6029_B2BC` (file `f:0x29B2BC`), inside a band of kernel-side
Thumb pointers (e.g. `0x6006_E237` decodes `push {r4,lr}`) — no BL
callers in the image.

- **Translator law**: `cmd = byte[0]` of the object at `[r1]`;
  `cmd >> 4 == 2 ⇒` status byte `bic 0xF0; add 0xB0` (CC) → injector
  ctx `0x2001_95E8`; `== 3 ⇒` `add 0xD0` (Aftertouch) → ctx
  `0x2001_97F0`; any other nibble ⇒ return without injecting.
- **Injector law** (ctx fields read directly from the body):
  `+4` = mode gate (0 dispatcher / 1 narrow / >1 closed ⇒ return 0);
  byte ring `+5..`; write count `wd16[+0x206]`; capacity `0x200`
  (`count + 3 >= 0x200` ⇒ `+4 := 0`, return 0). TBB dispatch on
  `ev[0] & 0xF` — **low nibble**: `0x80`/`0x90` share idx 0 (drop).
  idx4 + `ev[1] == 0xF0` ⇒ triple store `+5/+6/+7 := ev[1..4]`,
  `count := 3`, return 1. idx4 (mode 0, no 0xF0) ⇒ append `ev[1..4]`
  to the ring, `count += 3`, return 3. idx5 ⇒ `ev[1] == 0xF6` ?
  consumer chain (`0x010136B2`) : `count := 0`, return 0. Other idx
  ⇒ consumer chain: frame prep `0x010128D4`/`0x010126B2`,
  `blx [[ctx]](ctx, frame)`, success leg stamps `+4 := 1`.
- ctx objects `0x2001_95E8`/`0x2001_97F0` are shared-SRAM, runtime-
  initialized: field layout is static law (above), contents are
  §5.9 probe #19.
- Rust: `mmio::midi_rings::kit_status_translate` + `InjectState`
  (pure state machine, host-tested, suite 47).

## 21. Core 1 audio codec consumer path (sdram1; ledger #781)

The **DSP program** (sdram1) is the codec consumer the core-0
`AudioCtl*` mailbox band (#737) serves: literal-band census over
`idm1.bin`/`sdram1.bin` (dual notation `0xG = f:F`, Ghidra = file +
`0x61000000 − 0x20`) shows core 1 owns **no direct codec MMIO**; all
codec register access rides the core-1 send path.

- **Writer law (corrected, ledger #782)**: the call sites target
  veneer `0x6107D472=f:0x7D452` — a 10-byte import thunk
  `movw ip,lo; movt ip,hi; bx ip` in a **94-entry veneer band**
  `0x6107_D454..=f:0x7D434`; every veneer target is an **idm1 Thumb
  VA** (idm1 file = VA − `0x01100000` + `0x20`). This one lands on
  idm1 `0x0112_2972=f:0x22992` = `str r1, [r0]; bx lr`, i.e. a plain
  `*(u32 *)addr = val`. (The #781 label "C1RegWrite 0x6107D452"
  named the band head, not the call target.)
- **`C1RouterReinit 0x6101B360..=f:0x1B380`** (pool
  `0x6101B674..=f:0x1B694`): direct router writes, stream order
  (Rust `C1_ROUTER_WRITES`): `0x4002_6454/6450 = 0xC01`;
  codec mailbox regs `0x4002_6CEC = 0`, `0x4002_6CE8 = 0`,
  `0x4002_6D00 = 1`; `0x4002_6660/6664 = 0xC02`,
  `0x4002_666C/6678 = 0x801` (one `0x801` tail write). No poweroff
  (`0x6468/646C`) touches.
- **`C1CodecRegWrite 0x6101B4C2=f:0x1B4E2 (reg, val)`**: SRAM busy
  flag `0x2008_3804` (spin `!= 0`, then `:= 1`); control block
  `0x2009_C998`: `+4 := 2`, `+8 := 0`, `+C := 2`,
  `+0x14 := &msg{reg,val}` (2 bytes on stack); posts
  `C1ChanSend 0x6101AAB4=f:0x1ACAE(channel 1, cb)`.
- **`C1ChanSend 0x6101AAB4=f:0x1ACAE(chan, …)`**: per-channel control
  objects at tables `0x2008_37F4 + chan*4` (control) /
  `0x2008_37FC + chan*4` (registered sender obj); lane cell
  **`0x4005_6000 + chan*0x400`** (Rust `chan_lane_cell`), busy
  `cell[+4] & 3`; post = `blx obj[+0x20]` (vtable), gate
  `obj[+0x1C] := 0` (registered) / return 1 (armed).
- **`C1CodecInitSeq 0x6101B4F2/0x6101B5D0=f:0x1B512/f:0x1B5F0`**:
  15-pair `(reg, val)` codec sequence, executed **twice** (30
  sends): `(0x01,0x00) (0x01,0x80) (0x07,0x8A) (0x08,0x00)
  (0x09,0xF0) (0x0F,0x00) (0x10,0x00) (0x13,0x07) (0x16,0x07)
  (0x29,0xA2) (0x2B,0x00) (0x25,0xC0) (0x2F,0x80) (0x40,0x80)
  (0x33,0x0D)` (Rust `CODEC_INIT_PAIRS`).
- **Ring-band census (deferred interior)**: sdram1 literals reference
  the audio ring band `0x4002_65B0..65E8`, `0x4002_6600..6654`,
  `0x4002_6704..67F0` from one contiguous pool block
  `0x610010A8..0x610014D8=f:0x100C8..0x104F8` (CH8 HW-ring side,
  per-register bodies deferred); idm1 references `0x4002_6000`,
  `0x4002_6200/6400`, `0x4002_6458/645C` (poweroff-adjacent, boot
  band `0x01101038..`), and the `0x4002_6C28..6C94` cluster at
  `0x01102910..=f:0x2910` (SCI area).
- Rust: `mmio::audio_router` (`CODEC_INIT_PAIRS`,
  `C1_ROUTER_WRITES`, `chan_lane_cell`, host-tested).

## 22. Core 1 BMC setup: the ring-band route writer (sdram1; ledger #782)

The audio ring/FIFO cell band `0x4002_65B0..0x4002_67F0` (CH8 side,
§8) is programmed by the **DSP program**, not the kernel:

- **`C1ImageInit 0x61000020=f:0x20`** (sdram1 entry): decompressor +
  memcpy/memset helpers, then an **init/relocation-table walker** —
  `adr r0,#0x28; ldm.w r0,{sl,fp}` loads the table bounds (words at
  `f:0x48`/`f:0x4C`), loop `ldm sl!,{r0..r3}; tst r3,#1; bx r3`
  calls every Thumb entry (Thumb bit fixups). This is why the BMC
  setup functions have **no BL callers**: they run from the table.
- **`C1BmcSetup 0x61000C40=f:0xC20`** (debug tags `%08d:
  CORE1_BMCSetup()`, `BMCHardwareCheck() = %s`, `Check CORE0 Exists
  = %s`, `BMCInitWaveBus(%s/WROMx%d)`): **84 cell writes** (Rust
  `BMC_SETUP_WRITES`, stream order) over `0x4002_67C0..67F0`,
  `0x4002_6704..6768`, `0x4002_6780..67BC`, `0x4002_6600..6654`,
  `0x4002_65B0..65DC`. Route-code alphabet: `0x801` (majority),
  `0x802`, `0x806`, `0xC01` — the §19 wave-2 cell encoding (`0x800`
  = internal source). The tail (`0x61000F96..=f:0xF76`) is an
  unrolled pointer chain (`r5 = 0x4002_65BC`, `r6 = r5+4`, …) over
  the consecutive cell run, not a loop.
- **`C1BmcInitEram 0x610011C0..=f:0x11A0`** (tags `%08d:
  BMCInitERAM()`, `%08d: BMCInitDAC()`, `%08d: BMCInitUDL()`):
  **30 cell writes** (Rust `BMC_INIT_WRITES`): `0xC01` to
  `0x4002_65E4/65E8/65EC`, `0x801` to the ERAM cells
  `0x4002_6640/6648/664C/6650/6654` + `0x4002_6600..6638`, then
  `0xC01` over the ring run `0x4002_65B0..65EC`.
- **Rate helpers `0x610013BE/0x610013E6=f:0x139E/0x13C6`**: 4 calls
  each to veneer `0x6107D47C` → idm1 `0x0112_4CBE=f:0x24CDE` (rate
  math: `sdiv` by `1000`, literal float `0x4100_0000`).
- Veneer band census: 94 thunks, all targets inside idm1
  (`0x0110_0000..0x0112_FFFF`); other notable imports —
  `0x6107D45E` → idm1 `0x0110_2300=f:0x2320` (state-byte setter,
  guard `== 9`), `0x6107D468` → idm1 `0x0110_2350=f:0x2370`
  (6-way TBB state dispatcher).
- Rust: `mmio::audio_router` (`BMC_SETUP_WRITES`, `BMC_INIT_WRITES`,
  band + route-code invariants host-tested).

**Ledger #782 process note**: `mc-1r1/shared/src/mmio/audio_router.rs`
was never declared in `mmio/mod.rs` (ledgers #777/#778/#781), so the
module never compiled and its "host-tested" tests never ran. Fixed
here; enforcement is mechanized — `tools/mod_decl_lint.py` (in
`make lint`) fails any crate with a `.rs` file unreachable from the
crate root. Suite count jumps 47 → 51 (the four `audio_router` tests
run for the first time).

## 23. Core 1 self-extracting loader (sdram1 head; ledger #783)

`sdram1.bin` is a **self-extracting image**: the visible code section
(the codec/BMC paths of §21/§22) sits behind a loader in the image
head. Notation: Ghidra VA = file + `0x61000000 − 0x20`.

- **Entry `0x61000000=f:0x20`**: `f:0x0..f:0x20` = 8 zero header words.
  The stub reads the load-table bounds with `adr r0,#0x28;
  ldm.w r0,{sl,fp}` — the words at `f:0x54` (`0x389790`) / `f:0x58`
  (`0x389830`) are **offsets from the descriptor PC base
  `0x61000034`**, giving the table at `0x6138_97C4=f:0x3897A4` (10
  records). Loop: `ldm.w sl!,{r0,r1,r2,r3}; tst r3,#1; [subne r3,r7,
  r3; orr r3,#1]; bx r3` → calls record routine with `(r0, r1, r2)`.
  The Thumb-bit fixup leg never fires in this image (all routine
  fields are even image-internal VAs).
- **Routines**: memcpy `0x61000098=f:0xB8` (16B/8B/4B tails), LZSS
  `0x6100003C=f:0x5C` (below), zero-fill `0x610000B4=f:0xD4`
  (`r3..r6 := 0`, `r0` ignored). `0x610000D0..` = padding.
- **Load table** (Rust `mmio::c1_loader::LOAD_TABLE`, stream order):

  | src | dst | len | routine |
  | --- | --- | --- | --- |
  | idm1 `0x0113_8748=f:0x138768` | SRAM `0x2008_0000` | `0x8C` | memcpy |
  | idm1 `0x0113_87D4=f:0x1387F4` | SRAM `0x2008_008C` | `0x5B30` | LZSS |
  | idm1 `0x0113_B04C` | `0xE004_3000` | `0x38` | memcpy |
  | `0x6138_9B14` | `0x6140_0000` | 4 | memcpy |
  | `0x6138_9B18` | `0x617F_FFFC` | 4 | memcpy |
  | — | SRAM `0x2008_5BBC` | `0x2360C` | zero-fill |
  | — | **`0x4004_8000`** | `0x250` | zero-fill (the mailbox window, cross_core §10) |
  | — | `0xE004_3038` | `0x3BC` | zero-fill |
  | — | `0x6140_0004` | `0x6F550` | zero-fill |
  | — | `0x6170_0000` | `0xAC40` | zero-fill |

- **LZSS law** (`C1Lzss f:0x5C`, Rust `mmio::c1_loader::lzss`,
  byte-identical to the reference decode of record 2): control byte
  `c` → literal run `(c & 7) − 1` bytes (if `c & 7 == 0` the length
  byte follows, run = byte − 1); `m = c >> 4` (if 0, the next byte
  supplies it); if `c & 8` ⇒ one offset byte `o`, copy **`m + 3`**
  bytes from the output at `w − o` (when `w − o == 0` the code takes
  the zero leg ⇒ `m + 1` zeros); if `c & 8` clear ⇒ fill **`m + 1`**
  zeros. Repeats until the record length is produced.
- **Payload character**: the decompressed 23,344 bytes at SRAM
  `0x2008_008C` are **coefficient/parameter data, not code** — 0
  `bx lr` (`0x4770`) halfwords, 409 distinct `0x40xxxxxx` words that
  decode as IEEE-754 floats (e.g. `0x4110_0800`, `0x410C_0408`), and
  the "strings" are float byte patterns. The zero-fill records give
  the DSP its BSS (`0x2008_5BBC..0x200A_91C8`) and clear the
  `0x4004_8000` mailbox window before any core-0↔core-1 traffic.
- Rust: `mmio::c1_loader` (`LOAD_TABLE`, `MEMCPY`/`LZSS`/`MEMSET`,
  `lzss`, `MAILBOX_WINDOW`; host-tested, suite 53).

## 24. Core-0 IPC queue window law (App1 side; ledger #784)

The §5 queue's core-0 side is a 2-deep window pair served by a small
accessor family (App1 SDRAM row; call sites found with
`tools/bl_callers.py`, the BL T2 scanner):

- **Windows**: `0x4004_8000` (A) / `0x4004_8128` (B), stride `0x128`,
  selected by `[obj + 8] == 0 ? A : B` (the `ite` legs at
  `0x60074224`/`0x60074530`/`0x60074724`). The #734-era reading "head
  `0x40048000` / payload `0x40048128`, stride `0x100`" is superseded:
  `0x4004_8128` is window B, and `0x100` is the producer's **stamp
  counter step** (`[obj + 4] += 0x100`).
- **Geometry**: slot `i` base = `base + i*0x90`; `base[0]` = queue
  registered / slot-0 flag, `base[4]` = slot-1 flag; record address =
  `base + i*0x90 + 8`; slot payload = `0x80` bytes at slot `+0x18`.
- **Accessors**: `IpcSlotPtr 0x6003CAD4(base, slot)` = `slot >= 2 ⇒ 0`
  else `base + slot*0x90 + 8`; `IpcSlotBusy 0x6003CAE8` = `base[slot*4]
  != 0` (0 for `slot >= 2`); `IpcQueueState 0x6003CAFC(base)` = `base[0]
  == 0 ⇒ 0` (not registered), `base[4] == 0 ⇒ 1` (free slot = the index
  the producer takes), else `-1`; `IpcSlotFlagSet 0x6003CB14(base, slot,
  val)` (gate `slot < 2`). Queue-object services: ctor `0x6003CB60`
  (vtable `0x6003CB70`), list step `0x6003CB24`, list clear
  `0x6003CB42` (80 callers — the generic record-list service).
- **Init law** `IpcQueueWindowInit 0x600A3E5C`: per window, per slot:
  clear the flag word `base[slot*4]`, clear the 4 head words
  `slot+8..+0x1C`, then `memset(slot + 0x18, 0, 0x80)` through the
  **App1→ITCM import veneer** `0x600199D2 → 0x0100FCA2` (10-byte
  `movw ip; movt ip; bx ip`, the App1 mirror of the #782 sdram1 veneer
  band; ITCM file = VA − `0x01000000` + `0x31279C`; the target is a
  32B/16B/8B zero store). Slot 0's payload leg spills 8 bytes into slot
  1's head, which the loop clears next — vendor stream order.
- **Producer** `IpcSendPacket 0x60074524`: `slot = IpcQueueState(base)`;
  record = `IpcSlotPtr(base, slot)`; writes **12 consecutive stamps**
  `c..c+11` (4 words into the slot head, then 8 words at stride 8 into
  the payload = the `0x30`-byte span the debug dumper reads back at
  `0x60074210` / `DspCoreBoxItemListDraw 0x600746D8`, which also
  hex-dumps 16B head + 32B tail rows); counter `[obj + 4] += 0x100`;
  arms the slot with `IpcSlotFlagSet(base, slot, 1)`.
- **Loader cross-check**: the §23 record "zero-fill `0x4004_8000`,
  `0x250`" = exactly `2 × 0x128`, i.e. the two windows — core 1 clears
  the queue before any traffic.
- Rust: `mmio::ipc_queue` (`WINDOW_B`/`WINDOW_STRIDE`/`STAMP_STEP`,
  `INIT_CLEARS`/`INIT_PAYLOAD_CLEARS`, `slot_record`, `slot_busy`,
  `queue_state`, `flag_set`, `stamp_batch`; host-tested, suite 56).

## 25. App1_Main import-veneer bands (ledger #787)

The App1_Main image carries **three** contiguous bands of one 10-byte
law, `movw ip, lo; movt ip, hi; bx ip` (targets carry the Thumb bit).
Scanner: `tools/thunk_scan.py` (capstone decodes every window — no
hand-rolled field masks; self-tested in `make lint`).

- **App1 → ITCM** band `0x6001_993C..0x6001_A90E`, **406 entries**:
  every App1 call into the kernel goes through one, e.g. the memset
  import `0x600199D2 → 0x0100FCA2` (#784), the kernel VectorInstall
  thunk `0x60019C52 → 0x01003174` (#785), `0x6001993C → 0x0100C954`
  (boot-tree `PlatformInitPreKernel`).
- **Master kernel → App1** table `0x6033_80DC..0x6033_8A28`, **239
  entries** (10-byte stride, first entry imports `MemcpyThunk
  0x60017ADA` = the boot-tree `0x01025940` veneer target).
- **Kernel-side copy** of the master table in the ITCM load row:
  `0x0102_5940..0x0102_628C`, byte-identical, same order. Row-delta
  law: `itcm_va = master_va − 0x5F31_279C` (both ends verified).
- **Consumption law**: the kernel-side veneers have **zero BL callers**
  (fixed 22-bit scanner) and zero ROM-side pointer references — kernel
  code reaches them through **pointer tables in RAM** (the same
  pointer-dispatch pattern as the sdram1 init-table stub, §23).
- **#785 registration-path closure**: the serial-chan registrars
  `ChanReg 0x6001E3F4` / `ChanRegExt 0x6001E364` are **not** in the
  239-entry kernel import set, and no literal/thunk in ROM names them;
  the kernel therefore never registers serial channels statically —
  registration arrives through a RAM-resident function pointer that
  App1 boot code writes (the `0x6002E920+` install family's dual
  install, #785, is the App1-side face of the same law).
- Rust: `mmio::import_veneer` (band bounds, `K2A_ROW_DELTA`, entry
  counts, `veneer_target`; host-tested).

## 26. Msg-slot relay legs + MIDI append preparator (ledger #788)

The two open chain legs of the #780/#786 injector family are decoded
(ITCM row; band-#233 plates supply the names; disasm ground truth):

- `MsgSlotAcquireFlagged 0x0101297A(dst)`: obj-bit-gated acquire —
  tag bit 0 set and `dst[0] != g_dwMsgSlotLive` ⇒ `ObjRefDecr`, free
  leg on post-decrement 0 (+ sentinel decr), `dst[0] := live`; else
  inert.
- `MsgSlotCopy2Words 0x010129AA(dst, src)`: acquire-flagged, 2-word
  copy, retain `src` (`tag & 1`, guarded `!= live sentinel` via
  `cmp/it ne/blne ObjRefIncr`).
- `MsgSlotPost2WordsTagged 0x010129F8(dst, kind, src)`: as above, plus
  the tag stamp `bfi kind<<1` over a pre-set bit 0 ⇒ `kind*2 + 1`
  (mode-1 slot; the `MsgSlotPostKind2 0x01012690` tail target).
- `MsgSlotFetch2Words 0x01012A4C(dst, src)`: copy + sentinel-guarded
  retain only (no acquire legs).
- `MidiEventAppend 0x010133F6(ev, ctx)` (directly below the injector
  §20): dispatch on `ev[0] & 0xF` — 5 appends **3** ring bytes,
  6 appends **2**, 7 and everything else return; capacity gates
  (`wd16[+0x206] + n >= 0x200`) bail silently. Ring slots start at
  `ctx + 5`, write count `wd16[+0x206]` increments per byte (`uxth`);
  stamps ctx `+6 := status >> 4`, `+7 := status`; the tail family at
  `0x010134EE` stamps the ring count as the record byte count
  (`:= 3`). Completion rides ctx vtable word 0.
- Rust: `mmio::ipc_queue` (`acquire_flagged_plan`, `post2w_tag`,
  `post2w_tagged_plan`, `fetch2w_plan`), `mmio::midi_rings`
  (`APPEND_LEG_LEN`, `AppendState`; host-tested).

## 27. AudioCtl band = kernel→App1 import block (ledger #789)

The `AudioCtl*` band (#737, the SCB sample-transfer services, plate
window `0x6001FC50..0x600204BF`, `ScbXferObjC` rec/reg object law)
sits **exactly inside** the 239-entry kernel→App1 import table
(§25): five consecutive entries — indices **200..=204** (master
`0x603388AC..0x603388D4`, kernel-side veneers
`0x01026110..0x01026138`, the bands are **index-aligned**,
`itcm_va = master_va − 0x5F31279C` per entry) — of
`AudioCtlPollStateZeroSvc 0x6001FBA1`, `AudioCtlHwInitCall
0x60020A71`, `AudioCtlStateGet 0x6001F24F`, `AudioCtlCmdPump
0x6001FE19`, `0x6001F9DD`. The link
editor's own layout is the authority: these App1 services are part of
the kernel's import set, called via RAM function-pointer tables
(#787 consumption law).

Chain closure for §21 (core-1 codec consumer, #781): core 1 posts the
`{reg,val}` message through the SCI lane-1 cell `0x4005_6000`
→ the core-0 kernel SCI RX/state ISRs read the lane (#785 vtable
law) → the kernel dispatches the App1 `AudioCtl*` services through
the §25 veneer block → `AudioCtlCmdPump` stages and kicks the SCB
transfer object (reg cells `+0x9B0/+0x9AC/+0x684/+0x398`, spin
`[reg+0x298]`, cmd bytes `6/0x66/0x99/0xF0`, timeout ⇒ `-2`) —
the physical codec access is the SCB/DSP hardware leg, not App1
MMIO. App1's own lane-cell accesses compute the address (SCI base
`0x4005_3800 + chan*0x400`, §18; no `0x4005_6000` literal exists in
the App1 pool). Rust `mmio::import_veneer::K2A_AUDIOCTL_MASTER_INDEX`
(+ `k2a_master_va`/`k2a_itcm_va`) anchors the block.

**Corpus identity (ledger #790)**: the App1-side veneers of the block
are named in the corpus as the **`WavCtl*Veneer`** family — index 201
`WavCtlHandshakeVeneer 0x603388B6` (→ `AudioCtlHwInitCall`), 202
`WavCtlPollVeneer 0x603388C0` (→ `AudioCtlStateGet`), 203
`WavCtlInitVeneer 0x603388CA` (→ `AudioCtlCmdPump`), 204
`WavCtlCommandVeneer 0x603388D4` (→ `0x6001F9DD`), index 200
unnamed (→ `AudioCtlPollStateZeroSvc`). The vendor names the import
veneer after the **wave-control service the kernel imports from
App1** — the kernel's static face of the codec/sample chain. Rust
`import_veneer::K2A_AUDIOCTL_TARGETS`.

## 28. MIDI device-ctx init + translator registration (ledger #791)

The #780 translator-registration writer decoded: `MidiDevCtxInit
0x600A3A7C` (App1; pointer-registered boot init — 0 BL callers, 0
literals, boot-table family):

- Per device ctx (A = `0x2001_95E8`, B = `A + 0x208 = 0x2001_97F0`):
  `mode(+4) := 0`, `wd16[+0x206] := 0`, `word[0] :=` ROM
  constant-table pointer — A gets `0x602A_5788`, B gets
  `0x602A_5794`.
- The vtab rows are **relay wrappers**: `0x0101B0A1`/`0x0101B0A7` =
  `movs r0, #9; b RelayObjectDispatchKind 0x01012E18` (band #234
  plate law: kind 0-9 switch over slot flag). The wrapper discards
  the injector's call args and fires relay **kind 9** =
  `QueueRecvSlotBlocking (g_dwSendQVtWord)` + tail
  `g_pfnEvTailCore1R` (tail path ParseSysexTemplate /
  DispatchTemplateTickA/B) — so the #780 injector's consumer-chain
  leg `[[ctx]](ctx, frame)` hands the event to the blocking
  send-queue relay, not a direct per-frame callback.
- The same init writes the kit-band pointer: RAM `0x2000_0CD4 :=
  0x6029_B2BC` — the RAM cell (in the init image) holding
  `0x0101B0AD`, the pointer word of `MidiKitStatusTranslate
  0x0101B0AC` (#780). Registration chain: App1 boot init →
  `0x2000_0CD4` ← `0x6029_B2BC` → translator (kernel dispatches
  kit commands through the RAM pointer, #780/#787 pattern).
- Rust: `mmio::midi_rings::{MIDI_CTX_A/B, MIDI_CTX_VTAB_A/B,
  MIDI_RELAY_KIND, MIDI_TRANSLATOR_CELL, MidiDevCtx}` (host-tested).

## 29. CH8 `0xE004_3000` accessor census (ledger #792)

Literal scan of all four images for `0xE0043000..0xE004333C`
(pool-slot form; sdram1 non-aligned hits are byte-encoding noise) +
capstone decode (SKIPDATA-aware sweeps). Consumers of §14's cells:

- **App1 accessor family** (5-site `0xE0043238` literal cluster):
  `CfgBusyAcquireA1 0x60096510` — IRQ-guarded (veneer imports
  `0x6001A846` disable / `0x6001A850` enable) claim: scan busy
  `[0]/[4]/[8]` priority 0,1,2, **spin-restart** while slot 2 busy,
  `busy[idx] := 1`, return idx; `CfgPairPtrA1 0x60096548` —
  idx<3 → `0xE0043238 + idx*0x90 + 0xC` (out-of-range → 0);
  `CfgBusyReadA1 0x60096564` (idx<3 → busy[idx], else 0);
  `CfgFreeScanA1 0x60096578` (0/1/2 by first zero, all busy → −1);
  `CfgBusyWriteA1 0x600965A0` (in-range `busy[idx] := val`);
  `0x600965B0` byte-write capped gate (`val >= 0x80` → bail).
- **idm1 twin family** (core-1): `0x011247C4` acquire (`cpsid i`
  form of the same law), `0x01124770` free scan, `0x01124794`
  pair ptr (identical idx<3/+0xC), `0x011247B4` busy write,
  `0x011247B6` busy read. **Dual pair-slot law**: the A1/idm1
  family uses idx<3 stride `0x90` **+0xC**; `PairSlotLookup
  0x01124838` (cross_core §8) uses idx<2 **+8** — two windows over
  the same block, both real.
- **idm1 producers**: `0x01124748` is the only CH8 **word-0** writer
  (`CH8[0] := r0`); `0x0112474E` bumps `+4` (heartbeat);
  `0x01124724` hw-ring boot prep (clear `+0x24..0x30`, `+0x20 := 1`);
  `0x01124736` sample-ring boot prep (clear `+0x0C..0x18`,
  `+8 := 1`); `0x01124718` clears sample `+0x14/+0x18/+0x1C`
  (peak/overflow/issued); `0x01124700` tail = occupancy wrap law.
- **Kernel accessor family** (pool trio `0x01024180/84/88` =
  `{base, sample ring, hw ring}`): readers `0x0102412C/32/38` →
  `+0x2C/+0x30/+0x34` (max-occ/drop/push); `0x0102413E` hw
  free-space (`0x40 − occ`, §14 wrap law); `0x0102415C` clears
  `+0x34/+0x2C/+0x30` (push/max-occ/drop); `0x01024168/6E` read
  enables `+8`/`+0x20`; `0x01024174/7A` read words `[0]`/`[+4]`.
- Rust: `mmio::audio_rings::{cfg_pair_a1, cfg_free_scan,
  cfg_busy_read, cfg_busy_write, CFG_PAIR_COUNT_A1,
  CFG_PAIR_OFF_A1}` (host-tested).

## 30. DIN link bring-up (idm1; ledger #793)

The DIN-side byte producer chain of cross_core §9 decoded from
`idm1.bin` (raw capstone; SKIPDATA-style resumable sweep — the plain
linear sweep silently stops at pool bytes and HID this band, method
law of #792):

- **`RxByteToMidiRingPush 0x011201B0` HAS a static BL caller**:
  `0x01100F0A` (inside the RX pump task). The #748 census
  ("zero static callers") predates this band's discovery; the
  "literal `0x011201B1` occurs nowhere" leg stands (dispatch of the
  pump task rides a RAM-visible task table, below).
- **RX pump task `0x01100EE4`** (entry literal `0x01100EE5` in the
  task table `0x01100098`): gate `[obj+0x18] & 0xFF00` (obj =
  `*0x2008_00A0`); byte from `[obj+8]`; `bl RxByteToMidiRingPush`;
  ack byte `0xFE` bumps the counter word at `0x2008_00A4`
  (`0x0110102C` pool).
- **`DinLaneInit 0x01100F48`** (idm1 boot chain fn `0x01102404`,
  called at `0x01102420`): lane-cell chain — `*dst := 0x4005_6000`
  (chan 10, §18) + 5-word table map (src[0]→cell+0xC, src[1]→+4,
  src[2]→+0, src[3]→+0x14, src[4]→+0x18); pinmux `0x4002_6458 :=
  6` (`0x01100F68`), `0x4002_645C := 1` (`0x01100F74`); NVIC
  ISER+ISPR set **IRQ 22** (`str 0x400000` at `0xE000_E100/0x200`,
  `0x01100F82`); set bit 9 of `[0x2008_00A4]`-pointed word
  (`0x01100F92`). Boot chain fires `0x01100FA0` next: pinmux
  `0x4002_6A78 := 0x803`.
- **Byte poster `0x01100EA6(byte)`**: posts one byte into the lane
  cell window (spins `[r4]` nonzero, `strb`); entry family at
  `0x01100E90..` (self-pool code-data legs — not fully decoded).
- **Pinmux write fn `0x01122972`** = plain `str r1,[r0]` (idm1 pin
  fn table band `0x01122860..`: `0x01122996` orr, `0x0112299E` bic,
  `0x011229A8` and); **SysTick setup `0x011229B0`**:
  LOAD := n−1, VAL := 0.
- DIN lane = serial **chan 10** (`chan_cell_base(10) = 0x4005_6000`,
  #785 law). Rust: `mmio::serial_chan::{DIN_IRQ, DIN_INIT_WRITES}`.
  Panel-MCU-side init remains §5.9 probe #7.
- **Boot-argv main law (ledger #799)**: the boot chain fn
  `0x01102404` is an AC5-style **main with argv** — the prologue
  `0x011023E4` (`push {r0-r3}` = argv pointers, `sub sp, #0x104`
  frame) runs a `strtol` pair (`0x011294F4` with endptr, then
  `0x01129518`) into a frame buffer. The `DinLaneInit 0x01100F48`
  call at `0x01102420` takes **`dst`/`src` from the frame**
  (`mov r0, sp` region) — the lane-cell 5-word map values are
  **runtime boot parameters, not static ROM data** (the computed-
  store family of §5.9 probe #20). The boot loader passes them;
  the device-side dump of the argv strings closes the geometry.

## 31. Kernel import-face census (ledger #794)

The complete 239-entry kernel → App1 import table (§25/#787) with
corpus names: names read from the Ghidra corpus at each **master-**
table VA (every entry is named), targets from the capstone thunk
scan (`tools/thunk_scan.py list kernel`, Thumb bit intact). Family
clusters visible at face value: RTOS kernel services (Sem*/Flg*/
EventFlag*/TaskId*/KernelWait/KernelPtrCheck), DSP chan & stream
bands (DspChan*/DspRegion*/Stream*/Slot*), MIDI send family
(MidiCc/AT/Bank/Bend/PcSendVeneer, indices **81..85**), the WavCtl/
AudioCtl codec block (indices 200–204, #789/#790), printf/float
runtime (__printf*/_d*/_f2d/_ll_sdiv/strcmp..), RamVecCallThunk A–D
(the RAM function-pointer call legs that consume the #787 band —
the kernel's static import face of App1 services).

| idx | master VA | kernel-side VA | App1 target | corpus name |
|---|---|---|---|---|
| 0 | `0x603380DC` | `0x01025940` | `0x60017ADB` | `__veneer_strncpy` |
| 1 | `0x603380E6` | `0x0102594A` | `0x6000CB0D` | `EventFlagSet` |
| 2 | `0x603380F0` | `0x01025954` | `0x6000CB27` | `TempoCallA` |
| 3 | `0x603380FA` | `0x0102595E` | `0x6000CB41` | `TempoCallB` |
| 4 | `0x60338104` | `0x01025968` | `0x6000CB31` | `TempoCallC` |
| 5 | `0x6033810E` | `0x01025972` | `0x6000CACF` | `SemAcquireVeneer` |
| 6 | `0x60338118` | `0x0102597C` | `0x6000CAD9` | `SemSignalVeneer` |
| 7 | `0x60338122` | `0x01025986` | `0x6000CAEB` | `FlgCreateBlkDrv` |
| 8 | `0x6033812C` | `0x01025990` | `0x6000CAAD` | `SemDefineVecVeneer` |
| 9 | `0x60338136` | `0x0102599A` | `0x6000CB11` | `EventFlagClearVeneer` |
| 10 | `0x60338140` | `0x010259A4` | `0x6000CB23` | `DeadPadTargetVeneer` |
| 11 | `0x6033814A` | `0x010259AE` | `0x6000CB05` | `FlgDeleteDrv` |
| 12 | `0x60338154` | `0x010259B8` | `0x6000CACB` | `SemDeleteDrv` |
| 13 | `0x6033815E` | `0x010259C2` | `0x6000CB15` | `EventFlagBlockVeneer` |
| 14 | `0x60338168` | `0x010259CC` | `0x60004B8B` | `SlotSendStateVeneer` |
| 15 | `0x60338172` | `0x010259D6` | `0x60004BB3` | `SlotSendVeneer60338172` |
| 16 | `0x6033817C` | `0x010259E0` | `0x60004BD5` | `SlotStateReadVeneer` |
| 17 | `0x60338186` | `0x010259EA` | `0x60004BE5` | `Const512Drv` |
| 18 | `0x60338190` | `0x010259F4` | `0x60012DD7` | `MsgParamInit5cVeneer` |
| 19 | `0x6033819A` | `0x010259FE` | `0x60014677` | `PairCountPackVeneer` |
| 20 | `0x603381A4` | `0x01025A08` | `0x60014667` | `HwdByteCombineLeg` |
| 21 | `0x603381AE` | `0x01025A12` | `0x6001148F` | `DspChanQueryAVeneer` |
| 22 | `0x603381B8` | `0x01025A1C` | `0x600114A7` | `DspChanQueryBVeneer` |
| 23 | `0x603381C2` | `0x01025A26` | `0x6001150F` | `DspChanRecvStepVeneer` |
| 24 | `0x603381CC` | `0x01025A30` | `0x60011797` | `SlotCbPairStoreVeneer` |
| 25 | `0x603381D6` | `0x01025A3A` | `0x60011669` | `DspChanRecvExVeneer` |
| 26 | `0x603381E0` | `0x01025A44` | `0x60012F23` | `StreamPosRefreshVeneer` |
| 27 | `0x603381EA` | `0x01025A4E` | `0x60011621` | `DspChanRecvPeekVeneer` |
| 28 | `0x603381F4` | `0x01025A58` | `0x6000AC97` | `SlotFieldClearLoopA` |
| 29 | `0x603381FE` | `0x01025A62` | `0x600075EF` | `SlotFieldClearLoopB` |
| 30 | `0x60338208` | `0x01025A6C` | `0x6000AC6B` | `DspRegionZeroAVeneer` |
| 31 | `0x60338212` | `0x01025A76` | `0x600075A1` | `DspRegionZeroBVeneer` |
| 32 | `0x6033821C` | `0x01025A80` | `0x60004449` | `ConstOneReturn` |
| 33 | `0x60338226` | `0x01025A8A` | `0x6000444D` | `SelWordByFlag` |
| 34 | `0x60338230` | `0x01025A94` | `0x600149AD` | `TripleStoreVeneer` |
| 35 | `0x6033823A` | `0x01025A9E` | `0x600045BF` | `CodecEncodeAtOffset` |
| 36 | `0x60338244` | `0x01025AA8` | `0x600158D1` | `Dat3112fcClearVeneer` |
| 37 | `0x6033824E` | `0x01025AB2` | `0x6000C967` | `TaskIdCaptureVeneer` |
| 38 | `0x60338258` | `0x01025ABC` | `0x600044B3` | `StreamAvailBytes` |
| 39 | `0x60338262` | `0x01025AC6` | `0x60004631` | `StrUcaseCopySelSvc` |
| 40 | `0x6033826C` | `0x01025AD0` | `0x6001118D` | `ModObjQ2Svc` |
| 41 | `0x60338276` | `0x01025ADA` | `0x6001150B` | `ConstZeroSvc` |
| 42 | `0x60338280` | `0x01025AE4` | `0x600055CB` | `SlotCtxArm18Veneer` |
| 43 | `0x6033828A` | `0x01025AEE` | `0x6001305F` | `StreamFmtMsgBuildSvc` |
| 44 | `0x60338294` | `0x01025AF8` | `0x600114D7` | `ModObjModeSetSvc` |
| 45 | `0x6033829E` | `0x01025B02` | `0x60004495` | `StreamInitMode1` |
| 46 | `0x603382A8` | `0x01025B0C` | `0x60012DBB` | `StreamRateOutSetSvc` |
| 47 | `0x603382B2` | `0x01025B16` | `0x600133FB` | `WaveFmtPackSvc` |
| 48 | `0x603382BC` | `0x01025B20` | `0x60012D59` | `StreamInitCopyVeneer` |
| 49 | `0x603382C6` | `0x01025B2A` | `0x6000CB45` | `ZeroRetStubVeneer` |
| 50 | `0x603382D0` | `0x01025B34` | `0x6001109F` | `DspChanSendFlagVeneer` |
| 51 | `0x603382DA` | `0x01025B3E` | `0x6000CB49` | `ZeroRetCb48Veneer` |
| 52 | `0x603382E4` | `0x01025B48` | `0x60011117` | `DspChanRecvFlagVeneer` |
| 53 | `0x603382EE` | `0x01025B52` | `0x600113DB` | `StreamNodeHdrCopySvc` |
| 54 | `0x603382F8` | `0x01025B5C` | `0x60011753` | `ModObjPeek2Svc` |
| 55 | `0x60338302` | `0x01025B66` | `0x600112E1` | `DspChanEventVeneer` |
| 56 | `0x6033830C` | `0x01025B70` | `0x6000CA67` | `TaskIdGetVeneer` |
| 57 | `0x60338316` | `0x01025B7A` | `0x60017B31` | `strcmp` |
| 58 | `0x60338320` | `0x01025B84` | `0x600178F1` | `strlen` |
| 59 | `0x6033832A` | `0x01025B8E` | `0x60017893` | `strcpy` |
| 60 | `0x60338334` | `0x01025B98` | `0x600179C5` | `strcat` |
| 61 | `0x6033833E` | `0x01025BA2` | `0x600A9D45` | `RamVecCallThunkA` |
| 62 | `0x60338348` | `0x01025BAC` | `0x60017273` | `_printf_truncate_signed` |
| 63 | `0x60338352` | `0x01025BB6` | `0x60017285` | `_printf_truncate_unsigned` |
| 64 | `0x6033835C` | `0x01025BC0` | `0x600A9D25` | `_is_digit` |
| 65 | `0x60338366` | `0x01025BCA` | `0x600004B1` | `__printf_dispatch_veneer` |
| 66 | `0x60338370` | `0x01025BD4` | `0x60017225` | `__veneer_printf_pre_pad2` |
| 67 | `0x6033837A` | `0x01025BDE` | `0x60017251` | `__veneer_printf_post_pad2` |
| 68 | `0x60338384` | `0x01025BE8` | `0x60018BD3` | `RamLockTaskSvc` |
| 69 | `0x6033838E` | `0x01025BF2` | `0x600186C1` | `RamTaskSlotBaseSvc` |
| 70 | `0x60338398` | `0x01025BFC` | `0x60070B15` | `SemMbxCreateVeneer` |
| 71 | `0x603383A2` | `0x01025C06` | `0x60048D85` | `KeyClsRecScanSvc` |
| 72 | `0x603383AC` | `0x01025C10` | `0x6009979D` | `CtlEvClearHookVeneer` |
| 73 | `0x603383B6` | `0x01025C1A` | `0x600997C5` | `NibbleFanoutMidVeneer` |
| 74 | `0x603383C0` | `0x01025C24` | `0x6002E725` | `NoOpRetVeneer` |
| 75 | `0x603383CA` | `0x01025C2E` | `0x600492A9` | `NoteCntSweepFlushSvc` |
| 76 | `0x603383D4` | `0x01025C38` | `0x600A095D` | `MidiFlushActiveNotes` |
| 77 | `0x603383DE` | `0x01025C42` | `0x6000084F` | `KernelPtrCheckVeneer` |
| 78 | `0x603383E8` | `0x01025C4C` | `0x6001C0A9` | `ZeroRetC0a8Veneer` |
| 79 | `0x603383F2` | `0x01025C56` | `0x600490FB` | `MidiNoteSendGuardVeneer` |
| 80 | `0x603383FC` | `0x01025C60` | `0x60048D01` | `MidiNoteSendLoopVeneer` |
| 81 | `0x60338406` | `0x01025C6A` | `0x60048F91` | `MidiCcSendVeneer` |
| 82 | `0x60338410` | `0x01025C74` | `0x60048F0D` | `MidiAtSendVeneer` |
| 83 | `0x6033841A` | `0x01025C7E` | `0x60049005` | `MidiBankSendVeneer` |
| 84 | `0x60338424` | `0x01025C88` | `0x60048E09` | `MidiBendSendVeneer` |
| 85 | `0x6033842E` | `0x01025C92` | `0x60048FD1` | `MidiPcSendVeneer` |
| 86 | `0x60338438` | `0x01025C9C` | `0x6009CC91` | `MidiNoteOffScan` |
| 87 | `0x60338442` | `0x01025CA6` | `0x600999D5` | `DispatchPadNoteMsg` |
| 88 | `0x6033844C` | `0x01025CB0` | `0x6001AAD1` | `Dat392834SetVeneer` |
| 89 | `0x60338456` | `0x01025CBA` | `0x600A0A0D` | `MidiNoteCntAdjust` |
| 90 | `0x60338460` | `0x01025CC4` | `0x600276C1` | `SysExHandlerVeneer` |
| 91 | `0x6033846A` | `0x01025CCE` | `0x600264D9` | `ZeroRet64d8Veneer` |
| 92 | `0x60338474` | `0x01025CD8` | `0x60099845` | `ChkSysExEmptyNote` |
| 93 | `0x6033847E` | `0x01025CE2` | `0x600997D3` | `ParseSysExNoteWord` |
| 94 | `0x60338488` | `0x01025CEC` | `0x6002AF71` | `StsWdStoreVeneer` |
| 95 | `0x60338492` | `0x01025CF6` | `0x6002AF7D` | `PwStoreStsCbVeneer` |
| 96 | `0x6033849C` | `0x01025D00` | `0x600A09E1` | `MidiQueueBlkInitVeneer` |
| 97 | `0x603384A6` | `0x01025D0A` | `0x60099EB9` | `TempoEvCurveRebuildVeneer` |
| 98 | `0x603384B0` | `0x01025D14` | `0x60099CD9` | `ReleaseAllNotesOffSvc` |
| 99 | `0x603384BA` | `0x01025D1E` | `0x600A0ABD` | `MidiQueueDrainFlushSvc` |
| 100 | `0x603384C4` | `0x01025D28` | `0x6001DE1F` | `MsgSend24Veneer` |
| 101 | `0x603384CE` | `0x01025D32` | `0x6001D8DF` | `MsgSend25Veneer` |
| 102 | `0x603384D8` | `0x01025D3C` | `0x60092F57` | `ArmSlotKey` |
| 103 | `0x603384E2` | `0x01025D46` | `0x60092193` | `ReleaseKeyEventNode` |
| 104 | `0x603384EC` | `0x01025D50` | `0x6009CB2D` | `GetEvQueryValue` |
| 105 | `0x603384F6` | `0x01025D5A` | `0x6009C065` | `noteDelta` |
| 106 | `0x60338500` | `0x01025D64` | `0x6001D8C3` | `MsgSend23Veneer` |
| 107 | `0x6033850A` | `0x01025D6E` | `0x6009978D` | `ZeroFieldPlus4` |
| 108 | `0x60338514` | `0x01025D78` | `0x600220F1` | `WordStoreVeneer` |
| 109 | `0x6033851E` | `0x01025D82` | `0x600ACE69` | `_d2f` |
| 110 | `0x60338528` | `0x01025D8C` | `0x600ADA5D` | `_f2d` |
| 111 | `0x60338532` | `0x01025D96` | `0x600AD471` | `_dmul` |
| 112 | `0x6033853C` | `0x01025DA0` | `0x600ACECD` | `__dadd4` |
| 113 | `0x60338546` | `0x01025DAA` | `0x600AD36D` | `_dfix` |
| 114 | `0x60338550` | `0x01025DB4` | `0x600AD3CB` | `_dflt` |
| 115 | `0x6033855A` | `0x01025DBE` | `0x600AD045` | `_ddiv` |
| 116 | `0x60338564` | `0x01025DC8` | `0x600AD3F9` | `__dcmp4e` |
| 117 | `0x6033856E` | `0x01025DD2` | `0x6001E851` | `IrqVectorWriteVeneer` |
| 118 | `0x60338578` | `0x01025DDC` | `0x6009B1E1` | `GetElapsedBeats` |
| 119 | `0x60338582` | `0x01025DE6` | `0x6001BD71` | `PrintfStreamEmitSvc` |
| 120 | `0x6033858C` | `0x01025DF0` | `0x60000745` | `FopenCoreSvc` |
| 121 | `0x60338596` | `0x01025DFA` | `0x60000799` | `ModExecRunSvc` |
| 122 | `0x603385A0` | `0x01025E04` | `0x600007A7` | `PairRetStackVeneer` |
| 123 | `0x603385AA` | `0x01025E0E` | `0x60000839` | `ModPrepare5Svc` |
| 124 | `0x603385B4` | `0x01025E18` | `0x60000737` | `ModWord20ReadSvc` |
| 125 | `0x603385BE` | `0x01025E22` | `0x600007BD` | `ModExecParamSvc` |
| 126 | `0x603385C8` | `0x01025E2C` | `0x60000719` | `ModExecReadSvc` |
| 127 | `0x603385D2` | `0x01025E36` | `0x600008F5` | `ModOpenStreamSvc` |
| 128 | `0x603385DC` | `0x01025E40` | `0x60093A3F` | `OpenStreamNotify` |
| 129 | `0x603385E6` | `0x01025E4A` | `0x60096E31` | `DispatchTemplateTickA` |
| 130 | `0x603385F0` | `0x01025E54` | `0x60096E59` | `DispatchTemplateTickB` |
| 131 | `0x603385FA` | `0x01025E5E` | `0x60096E21` | `ParseSysexTemplate` |
| 132 | `0x60338604` | `0x01025E68` | `0x6009DEC9` | `VelocityCurveEval` |
| 133 | `0x6033860E` | `0x01025E72` | `0x600A07F9` | `RamVecCallThunkC` |
| 134 | `0x60338618` | `0x01025E7C` | `0x600A08C9` | `SetQueueWord` |
| 135 | `0x60338622` | `0x01025E86` | `0x600A0809` | `StoreEventWordPair` |
| 136 | `0x6033862C` | `0x01025E90` | `0x600272E1` | `IrqChan4VoiceRegVeneer` |
| 137 | `0x60338636` | `0x01025E9A` | `0x60038679` | `DispMsg83PostSvc` |
| 138 | `0x60338640` | `0x01025EA4` | `0x6001AB69` | `DspLockFlag64StoreVeneer` |
| 139 | `0x6033864A` | `0x01025EAE` | `0x6001ABA1` | `DspLockFlag60StoreVeneer` |
| 140 | `0x60338654` | `0x01025EB8` | `0x6001E605` | `IrqVectorTablePushVeneer` |
| 141 | `0x6033865E` | `0x01025EC2` | `0x600243D1` | `SendQTaskInitVeneer` |
| 142 | `0x60338668` | `0x01025ECC` | `0x60099795` | `SetObjWord38Access` |
| 143 | `0x60338672` | `0x01025ED6` | `0x600507D5` | `DspChanSnapshot16Veneer` |
| 144 | `0x6033867C` | `0x01025EE0` | `0x60050795` | `DspRingBurstPopVeneer` |
| 145 | `0x60338686` | `0x01025EEA` | `0x6005080D` | `KitEnq8cSendStub` |
| 146 | `0x60338690` | `0x01025EF4` | `0x6002732D` | `IrqChan6TrigQryVeneer` |
| 147 | `0x6033869A` | `0x01025EFE` | `0x60059DCD` | `DspChanSnapshotMidVeneer` |
| 148 | `0x603386A4` | `0x01025F08` | `0x60059DB9` | `RingCountVeneer` |
| 149 | `0x603386AE` | `0x01025F12` | `0x600171E1` | `GetcStreamVeneer` |
| 150 | `0x603386B8` | `0x01025F1C` | `0x60080351` | `AdrsTestSysExHdlr2Svc80350` |
| 151 | `0x603386C2` | `0x01025F26` | `0x60095B9D` | `ParamVectorThunkA` |
| 152 | `0x603386CC` | `0x01025F30` | `0x6009591D` | `ParamVectorThunkB` |
| 153 | `0x603386D6` | `0x01025F3A` | `0x6002E6EF` | `NoOpEmptyVeneer` |
| 154 | `0x603386E0` | `0x01025F44` | `0x6003E9E5` | `MbxRecvLazyVeneer` |
| 155 | `0x603386EA` | `0x01025F4E` | `0x600A132D` | `Pod8ZeroInit` |
| 156 | `0x603386F4` | `0x01025F58` | `0x600493BD` | `LaneKick16LoopSvc` |
| 157 | `0x603386FE` | `0x01025F62` | `0x600495DD` | `paramEvtCbEntry` |
| 158 | `0x60338708` | `0x01025F6C` | `0x6003C8BD` | `VtblSlotCallAVeneer` |
| 159 | `0x60338712` | `0x01025F76` | `0x6003C8CD` | `VtblSlotCallBVeneer` |
| 160 | `0x6033871C` | `0x01025F80` | `0x6004F165` | `SampleInitLazyVeneer` |
| 161 | `0x60338726` | `0x01025F8A` | `0x60050685` | `DspDmaSetupVeneer` |
| 162 | `0x60338730` | `0x01025F94` | `0x600171F9` | `PutcStreamVeneer` |
| 163 | `0x6033873A` | `0x01025F9E` | `0x60049A6D` | `PairChanFlush` |
| 164 | `0x60338744` | `0x01025FA8` | `0x600A1387` | `Pod12FillByte` |
| 165 | `0x6033874E` | `0x01025FB2` | `0x600268C1` | `KitQueueMbxDefineVeneer` |
| 166 | `0x60338758` | `0x01025FBC` | `0x6002F959` | `RelayStreamTaskInitVeneer` |
| 167 | `0x60338762` | `0x01025FC6` | `0x60093A71` | `OpenStrNotifyMidVeneer` |
| 168 | `0x6033876C` | `0x01025FD0` | `0x60048CB5` | `MbxDefineSlotStoreVeneer` |
| 169 | `0x60338776` | `0x01025FDA` | `0x600253D1` | `QspiWavePackLoadVeneer` |
| 170 | `0x60338780` | `0x01025FE4` | `0x60048C71` | `MbxRecvSlotCtxVeneer` |
| 171 | `0x6033878A` | `0x01025FEE` | `0x60068DD7` | `CtlTblWordSetGuardSvc` |
| 172 | `0x60338794` | `0x01025FF8` | `0x6002BC11` | `NopVoidSvcVeneer` |
| 173 | `0x6033879E` | `0x01026002` | `0x6005010D` | `PartFieldWrite` |
| 174 | `0x603387A8` | `0x0102600C` | `0x60096511` | `AllocPlaySlot` |
| 175 | `0x603387B2` | `0x01026016` | `0x60096549` | `GetPlayObjBase` |
| 176 | `0x603387BC` | `0x01026020` | `0x60030D9B` | `KernelWaitInfiniteVeneer` |
| 177 | `0x603387C6` | `0x0102602A` | `0x6003CABB` | `PairFlagStoreVeneer` |
| 178 | `0x603387D0` | `0x01026034` | `0x6003CAD5` | `WinCellPtrVeneer` |
| 179 | `0x603387DA` | `0x0102603E` | `0x60017A61` | `MoveWrapSvc` |
| 180 | `0x603387E4` | `0x01026048` | `0x600965A1` | `SetPlaySlotPtr` |
| 181 | `0x603387EE` | `0x01026052` | `0x60050885` | `SampleDescCopyVeneer` |
| 182 | `0x603387F8` | `0x0102605C` | `0x60050AD1` | `DspRefreshGuardVeneer` |
| 183 | `0x60338802` | `0x01026066` | `0x60071AD5` | `Msg91PackVeneer` |
| 184 | `0x6033880C` | `0x01026070` | `0x6002F6ED` | `WinDescPushLoopA` |
| 185 | `0x60338816` | `0x0102607A` | `0x6002F2AD` | `WinDescPushLoopB` |
| 186 | `0x60338820` | `0x01026084` | `0x6002431D` | `WinDescPushLoopC` |
| 187 | `0x6033882A` | `0x0102608E` | `0x6004A265` | `SmplDrvCtlBasePtrGet` |
| 188 | `0x60338834` | `0x01026098` | `0x6004AB35` | `StreamCtlInitVeneer` |
| 189 | `0x6033883E` | `0x010260A2` | `0x6003B749` | `RecCtlInitVeneer` |
| 190 | `0x60338848` | `0x010260AC` | `0x6003B779` | `RecStartFlowVeneer` |
| 191 | `0x60338852` | `0x010260B6` | `0x6004A119` | `ObjPtrPlus40Veneer` |
| 192 | `0x6033885C` | `0x010260C0` | `0x6003BF5D` | `FileNameSanAppendVeneer` |
| 193 | `0x60338866` | `0x010260CA` | `0x6002645D` | `WavImportScanVeneer` |
| 194 | `0x60338870` | `0x010260D4` | `0x6003BB25` | `SmplLoadProgressVeneer` |
| 195 | `0x6033887A` | `0x010260DE` | `0x6004F815` | `FileNameSanPadVeneer` |
| 196 | `0x60338884` | `0x010260E8` | `0x6000060D` | `rand` |
| 197 | `0x6033888E` | `0x010260F2` | `0x6003BADD` | `RecCtlStopResetVeneer` |
| 198 | `0x60338898` | `0x010260FC` | `0x6004AB59` | `StreamCtlResetVeneer` |
| 199 | `0x603388A2` | `0x01026106` | `0x600222D9` | `DspMicrosScaleVeneer` |
| 200 | `0x603388AC` | `0x01026110` | `0x6001FBA1` | `AudioCtlPollStateZeroSvc` |
| 201 | `0x603388B6` | `0x0102611A` | `0x60020A71` | `WavCtlHandshakeVeneer` |
| 202 | `0x603388C0` | `0x01026124` | `0x6001F24F` | `WavCtlPollVeneer` |
| 203 | `0x603388CA` | `0x0102612E` | `0x6001FE19` | `WavCtlInitVeneer` |
| 204 | `0x603388D4` | `0x01026138` | `0x6001F9DD` | `WavCtlCommandVeneer` |
| 205 | `0x603388DE` | `0x01026142` | `0x60046795` | `TempoMeasureVeneer` |
| 206 | `0x603388E8` | `0x0102614C` | `0x60032395` | `EvQuery226SetVeneer` |
| 207 | `0x603388F2` | `0x01026156` | `0x6009BFCD` | `SwGetState` |
| 208 | `0x603388FC` | `0x01026160` | `0x600540F1` | `ModeMapWrapVeneer` |
| 209 | `0x60338906` | `0x0102616A` | `0x6009D23D` | `SendCtlMsgBounded` |
| 210 | `0x60338910` | `0x01026174` | `0x60042665` | `PedalCtlUpdateVeneer` |
| 211 | `0x6033891A` | `0x0102617E` | `0x600A0885` | `ExprByteThunk` |
| 212 | `0x60338924` | `0x01026188` | `0x6001E835` | `CtlWinModeClrNotify` |
| 213 | `0x6033892E` | `0x01026192` | `0x6001E349` | `EvObjAccumWakeVeneer` |
| 214 | `0x60338938` | `0x0102619C` | `0x60017155` | `_ll_sdiv` |
| 215 | `0x60338942` | `0x010261A6` | `0x6002C889` | `QspiSlotStageSleepVeneer` |
| 216 | `0x6033894C` | `0x010261B0` | `0x6001AA5D` | `EvListDeadlineSweepVeneer` |
| 217 | `0x60338956` | `0x010261BA` | `0x60095961` | `SendLinkedCtlEvents` |
| 218 | `0x60338960` | `0x010261C4` | `0x60095E6D` | `SendSoloCtlEventHi` |
| 219 | `0x6033896A` | `0x010261CE` | `0x60095EC5` | `SendSoloCtlEventLo` |
| 220 | `0x60338974` | `0x010261D8` | `0x600AA9F9` | `SramEv46cStoreVen9F8` |
| 221 | `0x6033897E` | `0x010261E2` | `0x60017535` | `srand` |
| 222 | `0x60338988` | `0x010261EC` | `0x6009F673` | `RefreshModeSlotPlain` |
| 223 | `0x60338992` | `0x010261F6` | `0x6009F701` | `DrumKitSlotInit` |
| 224 | `0x6033899C` | `0x01026200` | `0x6009F621` | `DispSlotKeyLed` |
| 225 | `0x603389A6` | `0x0102620A` | `0x600A1377` | `RamVecCallThunkD` |
| 226 | `0x603389B0` | `0x01026214` | `0x6009BFDD` | `SwSetState` |
| 227 | `0x603389BA` | `0x0102621E` | `0x6009D2ED` | `ClearCellSyncKeyDesc` |
| 228 | `0x603389C4` | `0x01026228` | `0x6009F69D` | `RamVecCallThunkB` |
| 229 | `0x603389CE` | `0x01026232` | `0x6009F649` | `ApplyMode2SlotRecWrite` |
| 230 | `0x603389D8` | `0x0102623C` | `0x60021BF1` | `PostDisplayMsg` |
| 231 | `0x603389E2` | `0x01026246` | `0x600599B7` | `Msg4bSendVeneer` |
| 232 | `0x603389EC` | `0x01026250` | `0x6009B615` | `StepRecalcModMidVeneer` |
| 233 | `0x603389F6` | `0x0102625A` | `0x6009B5E1` | `StepRecalcModSlots` |
| 234 | `0x60338A00` | `0x01026264` | `0x60017BE5` | `HeapCbPtrCellVeneer` |
| 235 | `0x60338A0A` | `0x0102626E` | `0x6001840F` | `PureVirtualReport` |
| 236 | `0x60338A14` | `0x01026278` | `0x600177D5` | `EnqueueWorkerReq` |
| 237 | `0x60338A1E` | `0x01026282` | `0x60070B6B` | `ClearObjRunFlag` |
| 238 | `0x60338A28` | `0x0102628C` | `0x60059DE9` | `TmrCtlObjCtorVeneer` |

## 32. MIDI status → record map (ledger #796)

`DispatchMidiStatusRingEmit 0x60099594` (App1) is the **record
field-map** producer of the ring feed: a 4-byte event `b[0..4]`
(status `b[0]`) builds a stack record **`{id: u16, w: u16, dw: u32}`**
and calls `MsgRingEmitSvc(record)`. Status tree (exhaustive;
unmapped statuses return silently):

| Status | rec id | w leg | dw leg |
|---|---|---|---|
| `0x81` | 5 | `b1` | — |
| `0x82` | 6 | `b1` | — |
| `0x84` | 7 | `b1` | `u16@+2` (low half) |
| `0x8A` | 9 | `b1` | `u16@+2` (low half) |
| `0x8D` | 0xE | — | `CONCAT12(b1, u16@+2)` = `b2\|b3<<8\|b1<<16` |
| `0x8C` | 0xF | — | same CONCAT leg |
| `0x90` | 0x10 | `b1` | `u16@+2` (low half) |
| `0x8F` | 0x11 | `b1` | `u16@+2` (low half) |
| `0xB5` | `0x1A` if `(i16)(b2\|b3<<8) != 0` else `0x1B` | `b1` | — |
| `0xB8` | 0x1F | — | `(i16) u16@+2` (sign-extended) |
| `0xBA` | 0x20 | `b1` | `b2 \| b3<<8` |
| `0xB9` | 0x21 | `b2` | `b1` |
| `0x9D` | `0x2B` if `b3 != 0` (w := `b3`) else `0x2A` | `uxth(b2 + b1*100)` (0x2A) | — |

Feeder: `DispatchMidiNibble89Svc 0x600994AE` gates on event
`byte[7] >> 1`: class 3 = parse (veneer `0x6001A83C`) then nibble
`8/9` check with status rewrite `0xBA` stamp; class 4 =
`MsgSlotCopy4Bytes` + direct emit; then `MsgRingDrainDispatchSvc`
tail after every emit. These record ids ride the kit descriptor
bands (#778/#779 grid tables, rec ids decimal-named
`ParamTbl<NNN>` services #763/#764) — **this closes the static leg
of the §5 item 3 field-map codegen item** for the MIDI-status
record family (ids 5..0x2B). Rust: `mmio::midi_rings::{
STATUS_REC_MAP, status_rec_id, status_rec_w, kit_combo_w}`.

## 33. App1 msg ring (record consumer chain, ledger #797)

The emit target of §32, band #422 (`0x6001D8C2..0x6001DD23`):

- **`MsgRingEmitSvc 0x6001D938`**: null-guard; ring ctl = RAM pair
  `0x602C_AD94` (`+0` head cursor `g_dwMsgRingDrainDi`, `+4` write
  count `g_dwMsgRingDrainDiB`); `next = (count+1) % 0x100`;
  `next == head` ⇒ **full, drop** (count untouched); else 8-byte
  `ldrd/strd` copy of the record to **`0x605C_4410 + count*8`**,
  `count := next`.
- **`MsgRingDrainDispatchSvc 0x6001DE38`**: `ldrd` the head/count
  pair; empty (`head == count`) returns; else copy the record at
  `base + head*8`, advance `head` (wrap `0x100`), `bl
  MsgCmdDispatchSvc 0x6001DA18`, loop until drained.
- **`MsgCmdDispatchSvc 0x6001DA18`** (record-id switch, opening
  census — full case map is a follow-up item): ids
  **{0,1,2,3,4,8,0x18,0x19,0x27,0x28}** = idle class (zero the ctl
  state bytes `g_dwCtlToneSetSvcA/B`, lane-query bytes);
  **id 5** (status `0x81`) = note **bitmap set**: busy-guard veneer
  `0x605C_4C70`, byte `(w & 0x7ff) >> 3` at bitmap
  `0x605C_40B0`, bit `w & 7` (the #419–#421 bit-mask table),
  tone-clear tracking cell `0x602C_AD4C`-family + `0x605C_43D6`
  lookup, `CountdownExpiryTargetSvc(-100, 0x602CAD6C)` +
  `CtlFlushPostSvc`; **id 6** (status `0x82`) = bitmap **clear**
  (same geometry). Remaining ids dispatch deeper into the kit ctl
  band — full map rides a follow-up ledger.
- Rust: `mmio::midi_rings::{MSG_RING_BASE, MSG_RING_CTL,
  MSG_RING_SLOTS, MSG_SLOT_BYTES, msg_emit_gate, msg_drain_step}`.

## 34. `MsgCmdDispatchSvc` full case census (ledger #798)

Record-id switch of `MsgCmdDispatchSvc 0x6001DA18` (all 44 case
labels; size = decompiled segment bytes, signature calls in order —
`CountdownExpiryTargetSvc` is the ubiquitous ctl-arming leg,
`CtlFlushPostSvc`/`CtlSetFlushSvc` the tail flushes):

| id | size | signature |
|---|---|---|
| 0,1,2,3,4,8,0x18,0x19,0x27 | 0 | idle class (shared fallthrough, §33) |
| 5 | 1100 | bitmap set + tone-clear track (§33) |
| 6 | 1047 | bitmap clear (mirror of 5) + `ToneIdxTailVeneerSvc` |
| 7 | 382 | `ScrollStepDirtySvc` + tone-pair tail |
| 9 | **7967** | mega-case: `AdrsEnabledQuerySvc`, `SceneHdlWordTestSvc`, `PitchZoneRingRecSvc`, `TempoBandSlowChkSvc`, `DspCtlTailThunk` (scene/ADR/pitch-zone family) |
| 0xA | 293 | `CtlReleaseFlushSvc` + `DelClipTrackMsgSvc` |
| 0xB | 140 | countdown arm only |
| 0xC | 584 | node walk (`NodeStateGetS16`/`NthNodeDataGet`) |
| 0xD | 1334 | tone tracking (family of 5/6) |
| 0xE, 0x10 | 0 | fallthrough (with idle class) |
| 0xF | 1104 | node walk (family of 0xC) |
| 0x11 | 182 | `ToneCodeGateVeneerSvc` |
| 0x12–0x16 | 137–196 | countdown arms; 0x14 `ToneSelfReqVeneerSvc`, 0x16 `AdrsEnabledQuerySvc` |
| 0x17 | 531 | `SignFlagGetSvc` + `MsgEmit06Svc` (re-emit id 6) |
| 0x1A,0x1B,0x1C–0x1F | 101–430 | countdown/ctl-set legs |
| 0x20 | 175 | state store only |
| 0x21 | **3748** | `EvCmdDispatchSvc`, `SwSetState`, `SetEvQueryValue`, `PatNoteSlotInit15Svc` (event-command fan-out) |
| 0x22 | 54 | `CtlSetFlushSvc` |
| 0x23 | 135 | `PatNoteEventSetSvc` |
| 0x24 | 703 | `SnprintfSvc` + `PlayStartStep` + `PatternObjTestSvc` |
| 0x25 | 633 | ev-query read/write + `PlayStartStep` |
| 0x26 | 1193 | countdown + ctl-set flush |
| 0x29 | 137 | countdown arm |
| 0x2A, 0x2B | 247 | kit-combo legs (paired) |

Producers: §32 covers ids 5,6,7,9,0xE,0xF,0x10,0x11,0x1A,0x1F,
0x20,0x21,0x2A,0x2B; the rest arrive via the kit ctl band
(panel/kit control events). Full per-case field semantics ride
implementation (the switch is the authority).

## 34b. SCB AIRCR reboot law (ledger #830)

`0xE000_ED0C` proven-restart words on the BMC (capstone/decompile):

- Boot ROM `QspiBootJump 0x012025EA`: writes **`0x05FA_0005`**
  (key | VECTRESET | SYSRESETREQ), dsb, self-spin — executed on every
  QSPI boot; demonstrably resets the machine.
- Vendor kernel `AircSysReqKey 0x01100DBA`: writes
  `(read & 0xF8FF) | 0x05FA_0300 | 0x04` (key | PRIGROUP 0x300 |
  SYSRESETREQ), then Core1BootInit + WFI-forever — the kernel's
  in-system reboot.
- Plain `0x05FA_0004` (key | SYSRESETREQ alone) is inert on this
  silicon (mc-1r1 `reboot` observed dead); mc-1r1 writes the Boot ROM
  word, then the kernel word.
- Hardware `peek E000ED0C` = `FA050300` (#834 load): VECTKEYSTAT reads
  **`0xFA05`**, NOT the ARM-standard `0x05FA` — this SCB implements a
  byte-swapped key. Every standard-key write (`0x05FA…`) from live code
  is therefore silently REJECTED by the key check (explains the inert
  `reboot` in #830/#832/#833); PRIGROUP reads 3 (someone set it).
  mc-1r1 #834 fires the full key matrix: `0x05FA0005`, kernel RMW
  `…05FA0304`, swapped `0xFA050005`, swapped RMW `…FA050304`, snapshot
  + step marker after each (RET_RESET_TRY 0xA1..0xA4).
- #838 CONFIRMED ON HARDWARE: with the key matrix fired after a
  delivered `Rebooting...` reply, the USB device **detached and
  reattached** — a real warm reset lands from thread context. The
  standard-key words were proven inert loads #830/#832/#833 (device
  stayed attached), so the landing word is from the swapped-key pair,
  consistent with VECTKEYSTAT = 0xFA05. The SCI-gating theory is
  dead. Remote build -> push -> reboot dev loop is CLOSED.

- #834 law: the reset leg of the console must be timer-free and
  never-return (busy-poll `time::now_ms` + terminal spin): the old
  `Timer::after_millis` leg blacked out console RX for exactly one
  command (executor/timer interaction on this driver).

- #833 census: App0_UPD's three `0xE000ED0C` byte-pattern hits
  (file 0x2BC, 0x2CDC4, 0x30808) are ALL literal pools referenced by
  NO code (pc-literal sweep over the whole image: zero xrefs; 0x2CDC4
  sits right after a `bx lr`), so the update app never writes AIRCR
  either — it finishes via the Boot ROM's own QspiBootJump. The ONLY
  live AIRCR writer in the corpus is the kernel's `AircSysReqKey`.
- #833 probe: mc-1r1 fires both words, then reads AIRCR back into a
  retained SRAM0 cell (0x2001_FFF8) + boot-count (0x2001_FFF4) +
  attempt marker (0x2001_FFFC); census row 0 phase 3 shows
  `B<cnt4> A<aircr8> T<1>`. Request bit still set after the write =
  latched-but-gated (SCI power controller); cleared = consumed.

- #831 load: the Boot ROM word `0x05FA_0005` written from thread
  context (console `reboot`) was ALSO inert — its provenance is the
  Boot ROM's own pre-boot QSPI handoff. mc-1r1 #832 therefore fires
  the kernel word `(read & 0xF8FF) | 0x05FA_0304` immediately after
  (read key 0x05FA preserved by the kernel mask; mc-1r1 clears the
  readback key and re-stamps it — equivalent to the kernel write).

## 34c. USB OUT-FIFO tail law: byte reads only answer lane 0 (ledger #837)
- Wire-trace proof (#836 load, `log on` hex of every OUT packet):
  `reboot\n` [7 B] arrived `7265626f6f0000` (`reboo`+2 zero bytes),
  `gibberish\n` [10 B] lost only the `\n`, `log on` [6 B] lost `n`;
  packets with `len % 4 == 0` and `len % 4 == 1` were clean. The
  console line assembler then merged the NUL-padded residue into the
  next dispatched line (`gibberishreboohelp`).
- Law: the BMC OUT FIFO data register pops a WORD per read and returns
  zero on byte-lane reads at +1/+2. A byte-DMA tail transfer (1–3
  byte reads) therefore keeps only the first tail byte. Fix (mc-1r1
  `dma_read_fifo`): pop the partial word ONCE with a word read and
  unpack lanes in software.
- IN side is the mirror law NOT observed: byte writes with 2–3-byte
  tails pack correctly (hardware-proven: every console reply, e.g.
  `OK log on\r\n` = 11 B, arrives intact). Left untouched.

## 35. USB device controller (BMC) `0x4006_2000` — CFG + CFG-RAM law (ledger #813)

**Naming law (user, #815/#816):** the MC-101's SoC is **the BMC** —
**B**ehavior **M**odeling **C**ore, Roland's proprietary core processor:
two ARM Cortex-M4F cores + a bespoke DSP peripheral. The USB device
controller, QSPI engine, SCI/SRTC blocks all live on it. "ESC2" is
MC-107/8-track-era vocabulary (8-TRACK.md) and does not apply to this
device; the Fantom `bmcN_KY019_*` packages are BMC-SoC firmwares
(Fantom hosts several BMCs).

**Boot-ROM CDC law (#815/#817):** Boot ROM modes 6/8 ("UD Writer"
`0582:018F`, "UD Boot" `0582:0190`) enumerate **CDC-ACM on this
controller** — verified in ROM bytes (`dumps/bootrom_full_16k.bin`
`0x3D54`/`0x3D68`): iface 0 comm (02/02/01 ACM, header bcdCDC 1.10,
call mgmt, ACM, union 0/1) + **int-IN notification EP 0x0C, mps 64,
interval 15** + iface 1 data **bulk EP 0x03 OUT / 0x84 IN, 512 B**,
bcdUSB 2.00 (High Speed), cfg wTotalLength 0x43. The CDC EP numbers
match the vendor composite geometry (EP3/EP4 + EP12→slot 11);
EP1→slot 1 in the Boot-ROM slot table is a separate boot-path EP.
The Boot-ROM init sequence is ground truth for a CDC bring-up diff
(probe item).

Capstone ground truth from the kernel driver band
(`UsbApplyDescRecords 0x60023190`, record-type dispatch on `[rec+1]`
type 1/2/4/5; literals `0x60023308=0x40062000`, `0x6002330C=0x01200120`,
`0x60023310=0x40062204`, slot map `0x60023314=0x60219D28`).
Hardware-confirmed live: the MC-107 Vendor-mode device (PID `0x0229`)
enumerates a **4-interface** composite (bulk EP3 OUT + EP4 IN, iso EP
0x0D OUT + 0x8E IN, int pair alt1) at High Speed — the BMC supports
multi-interface composites; **no interface count is ever written to HW**.

- `+0xFC` = **SCI-channel config**, NOT an iface count. Fields
  [3:2], [7:4], [11:8], [13:12], [15:14], [17:16], [19:18] = per-channel
  enable slots (7 channels); `0x600230DC` `EvtMaskComposeSvc` reads them
  with a ubfx ladder (seed `0x7f`, alt `0x7e` when [3:2]>1) to compose
  the EP-misc enable mask stored at `+0x178` (`[+0x17C]=0` first).
  Type-4 records write the fields via the tbb ladder `0x6002323A`
  (stored value = value+1, index = `[rec+2]` 0..6); the type-2 leg
  writes field [31:28] (`0x600231F4`) and sets `+0x04` bits 4/3 from
  record flags 0x40/0x80.
- **CFG-RAM** (`+0x200`, 32 slots to `+0x27C`): word =
  `ep | IN<<4 | type<<5 | (1<<7) | mps<<19` — bit7 = configuration-
  enable, hardware-proven by mc-101-boot's bulk-IN (CSW) word; an EP slot
  programmed without it stays inert (STAT reads 0000, no IRQs) — the
  bulk-IN park in #826's census; #813's capstone reading omitted it (#827).
  (type-5 leg `0x60023294`:
  `bfi` [3:0], [4], [6:5], [29:19]). **No iface/alt field exists** —
  composite routing is software, by endpoint address. Slot = pair-table
  `0x60219D28` byte `[2*epn + dir]` (EP3→(2,3), EP13→(0x0C,0x15),
  EP14→(0x16,0x1F)). Slot 0 init `0x01200120`; EP0 MPS word → slot 1
  (`0x40062204`, `mps<<19`).
- EP-zone law (#826): interrupt endpoints are slotless (Boot ROM
  notification EP12 = (0,0) in the ROM slot table `0x0120_3E60`,
  register-driven); bulk endpoints take the vendor slot-pair map.
  Allocating a slotless EP's number into a slot-bearing role (or vice
  versa) yields a hardware-inert EP (STAT=0000, no IRQs) — the CDC
  data-IN wedge. mc-1r1 `alloc_ep` zones: Interrupt -> EP12, Bulk ->
  SLOT_PAIRS scan.
- Clock gates (`0x4005_4000 +0x28`): bit2 = boot-engine USB clock
  (`BootRomUsbEpInit`), bit3 = runtime USB clock (DescSetup/mc-101-boot/
  mc-1r1 all set `|= 8`). IRQ law: engine path pends 20/107/108; the
  software path uses 20 alone (hardware-verified).
- Speed is per driver mode: Vendor mode (PID `0x0229`) enumerates
  **High Speed** (bcdUSB 2.00, 512 B bulk, 524 B iso); class-compliant
  (PID `0x026b`) enumerates **Full Speed** (bcdUSB 1.10, 64 B bulk
  MIDI pair EP3/EP4, 360 B iso) — both 4-interface composites, same
  EP numbers. The type-2 record leg (`0x600231F4`) writing `+0xFC`
  field [31:28] is the mode-dependent PHY/speed selection. The
  bulk-pair console pattern is proven at both speeds.
- Rust law (`mc-1r1 usb.rs`): keep `+0xFC` at the boot-verified constant
  `(1<<24)|(1<<2)` in every build; the #811/#812 `(n<<24)` iface-count +
  CFG `iface<<11` stampings were inventions that corrupt this register
  (EP0 dies at the first descriptor read, `error -110`) and are removed.

## 34d. True-reset ladder exhaustion law (ledger #853)

Boot-chain re-entry (back to Mask ROM / App0 / SD re-read) listens ONLY
to POR / RESET_L — the regulator latch, i.e. the power button. Hardware-
tested ladder, every rung rejected:

- ROM Mode-4 finale word `poke E000ED0C 40051000`: **rejected live**
  (key `0x4005` is boot-phase-only; readback idle `FA050300`, `ver`
  uptime continuous across the write).
- Swapped-key `0x1000`-family (`FA051000/FA051300/FA051005/FA051305`):
  all rejected (same uptime-continuity discriminator).
- System block `0x4005_1000` = remap family only (`+0x50` ITCM→0
  remap, ROM API `0x012025CC`); no reset controller.
- `0x4005_2000` = Synergy WDT: arming (`WDCNTR=F`, `WDSTKIP=1`, TOR=3,
  STK=0, `WDCSR = 0xA600|0x20` → readback `0xA620` latched) **hangs
  the core, no reset** — not RESB-wired. Do not re-arm casually.
- Mask-ROM re-entry (`bootrom` jump to `0x0120_00D1`/MSP `0x0106_0000`,
  #851): dead — the mode strap `0x4002_6040` latches on RESET_L rising
  edge (live `0x2` = sleep decode); frozen-PC census proves ROM stalls.
- SRAM scrub moot: App0 == our own mc-101-boot source, no warm
  fast-path to scrub.

Consequence: the remote full-cycle loop is the **self-reload** (`flash`,
#852/#852b, POSTCARD law 4); `poweroff` + button is the only
loader-level escape.

## 34e. Self-reload entry law (ledger #852b, proven v0.2.9 -> v0.3.0)

Payload base `0x6000_0000` **is entry CODE** (`.text.entry`), NOT a
vector table (vectors live in ITCM). Reading SP/PC from payload base
jumps to garbage — the #852 hang. Loader handoff law (`mc-101-boot
handoff_to_target` + Rust `flash.rs relocate_and_jump`, .itcm stub):

1. `cpsid i`; SysTick disable; NVIC `ICER0/1/2` clear-all (zero IRQ
   sources across the stale-vector window); BASEPRI 0.
2. Word-copy image `0x6010_0000` (SDRAM staging) → `0x6000_0000`.
3. `MSP = 0x0105_0800`; `cpsie i`; `bx (0x6000_0000 | 1)` (plain
   Thumb fn).
Container law: 96-B `App1_Main` header, plen @ `+0x44`, CRC-32 @
`+0x50`, control @ `+0x54 == 0`; 512 KiB cap; stream + CRC-verify
BEFORE relocating over the live image.

## 34f. Core-0 SARAM view + console read-guard law (ledger #856)

- Core 0's SARAM window = `0x2008_0000..0x2008_C000` (reads proven at
  `0x2008_00DC/0218/203C`). The plates' `0x2009_xxxx` names (`g_dwDsp
  AckWordB9C` `0x2009_B9C`, `g_dwDspIrqCntWdBa4` `0x2009_BA4`) are
  **Core-1-view** addresses: unmapped on Core 0, and a blind read
  BusFaults -> fault park (observed on the #5.9 item-12 probe).
- Core-0-side probe targets for §5.9 #12: `0x2008_B9C` / `0x2008_BA4`
  (offset-identity hypothesis `0x2009_x -> 0x2008_x` — verify by
  readback, do not assume).
- Console law: `peek` enforces the read allowlist (ITCM0, ITCM1+IPC,
  Boot ROM < `0x4000`, SRAM0, SARAM Core-0 window, BMC MMIO, SDRAM
  32 MiB, PPB); `poke` keeps the #839 write allowlist. Faults
  (HardFault/unexpected IRQ) record the retained block + auto warm
  reboot; SafeMode parks (crash-loop breaker) — a probe can no longer
  kill the console.

## 35. `MsgCmdDispatchSvc` mega-case semantics (ledger #860)

Raw plates: `tools/ghidra/worklog/MSGCMD-CASE9-21-PLATES.md` (full
decompilation of id 9 = 7967 B and id 0x21 = 3748 B). Record law:
`+0` = cmd code, `+2` = s16 sub-id, `+4` = u16 value (§33/§34).

### id 9 — param/scene value-set + preview (scene/ADR/pitch family)

Five phases, in order:

1. **Lane-literal store (all ids)**: word array `0x605c4136 + id*4`
   (s16); on change, write value + set dirty byte `0x605c4138 + id = 1`.
2. **Scene legs (only when ADR is DISABLED, `AdrsEnabledQuerySvc`)**:
   - `id 0xC` (pitch zone): `PitchZoneRingRec(0x60ad3e9c, val)` +
     `TempoBandSlowChk`; slow-check `== 5` → `DspCtlTailThunk` (DSP kick).
   - `id 0xB` (tempo): `SceneHdlWordTest`/`CtrlObjPtrDeref` gate selects
     `TempoBandHysRec` vs `TempoBandZoneRec`; `QuadCharCodeMapQry` maps
     1→0, 2→1, 3→2, 4→3, 5→DSP-kick into the case state word
     `g_dwMsgCmdDispatchF`; a state CHANGE emits a ctl-set flush msg
     (id 6 for map 1, id 5 for map 3 when countdown `!= 0x50`) +
     countdown mask bits `|= 8` / `|= 4` + `g_bCtlCountdownSv = 0`.
3. **Tails (all ids)**: `SignFlagGet2(0x605c4c70)` → early return;
   `CountdownExpiryTarget(g_dwCountdownExpir)` → early return;
   `g_dwPlayCtlMode22ce != 0` → return 1 (playback owns the panel).
4. **Phantom-mode display** (`g_dwPhantomWd60a94194` 0=key,1..4=param
   banks; armed gate `g_dwPhantomWd60a94198 == -1`):
   - mode 0, `id 5/6`: `KeyLaneSet(0x603938dc, sel=id!=5, val)` +
     `KeyLblGate`/`OnValGate` → `PlayRunStep(…, 10000)` label readout
     + build-sample `|= 8`.
   - modes 1..4, `id 7..10` (param select): perform-mode query
     `GetEvQueryValue(4,0x112)`, `KitSlotSizeQuery`, `BuildParamNameList
     (0x6039370c, names 0x60a9419c)`, value→slot via magic-mul
     `val*(n-1)/127`, `ClearCellSyncKeyDesc` + name readout
     `PlayRunStep(…, 10000)`.
5. **Per-id tail switch**: `id 5/6` → `KeyLblGate`+`PairSfxGate(0/1)` →
   gated SFX-pair preview `PlayRunStep(…, 500)`; `id 7..10` (knob
   move): first-touch `SwSetState(0x88)` + `ToggleEvQueryBit(3,4)`,
   then display-mode `FormatParamDisplayText(0x6039370c)` readout
   (500 ms) when `HwBlkBit(0x36)==0 && HwBlkBit(0)!=0`, else
   `PadParamTrackSet(0x60a94430)`.

### id 0x21 — event-command fan-out (clip/pattern page enter)

Args: `+2` = s16 event id, `+4` = mode.

- Gate (`id 0x00/0x10`, sign edges) and `id > 0x9f`: clear the
  play-worker/lane-lit quintet (`0x602cbb4a` lane-lit byte,
  tone-set/clear words, DSP-lane glue, `0x602cbb5d`) and return
  `0x60a94430` (the pad-param track kit).
- `id 0x11`: mode!=0 → `EvCmdDispatchSvc(0x60a8f46c, 0x89)`; mode 0 →
  `SwSetState(0x89)` + `SetEvQueryValue(0xc,0x490,1)` + build-sample
  `|= 0x80`, return packed `0x605c4e10`.
- `id 0x20..0x9f`: `track = (id-0x20)/0x10`, `slot = %0x10`:
  mode 0/2 → `VtblBounceCd71(0x602f22ec, track)` +
  `PatNoteSlotInit15(track, slot, 1)` + fmt string (`0x600372e8+0xf8`
  / `0x600373bc`); mode 1 → clear quintet, return track base.
  Then the **clip-page paint leg** (gated `g_bClipPageEnterI`):
  `StrCopyCap(0x605c4f1b, fmt)`, lane-lit=1, play-worker cells
  (cnt 0 / arg 1000), DSP-lane glue=1, `SendFlashCfgPoll(4,0)`,
  display-object arm + `GuardedTextFieldAppend(0x605c4f1b)`, free,
  `DispatchPendingEvents()`.

Rust-side note: both cases are Core-0 UI-side services; the Rust
dispatcher (Phase 3 panel work) implements id 9 as
lane-literal + scene legs + preview tails, and id 0x21 as the
clip-page enter/naming fan-out; the play-worker mailbox base is
`0x602cbb58` with cells at `0x602cbb4c..0x602cbb5d` (§33).
