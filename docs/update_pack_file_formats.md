# MC-101 (`RPG69`) Firmware Update Pack: Complete File-Format Map

This document closes the ROADMAP §4.1 "patch / sample-file format" phase: every file packed
into the four MC-101 v1.82 update containers is classified into a format family, each
family's layout is specified (or pointed at the section that specifies it), and the
"where do samples live" hypothesis is settled with byte-level evidence.

Container transport formats (trailer, QSPI TOC, App1 96-byte header, 3DES) are specified in
[`firmware_format_and_contents.md`](firmware_format_and_contents.md) §2–§4 and are not
repeated here except where a gap is closed (§2.3). Record layouts of the Muse/PCMX tables
are specified in [`muse_pcmx_sound_table_formats.md`](muse_pcmx_sound_table_formats.md);
this document adds the remaining families and the full per-file census.

All byte values below were read directly from
`vendor/mc101_sys_v182/{RPG69_*_up.bin, extracts/}` at the stated file offsets. Per the
extraction convention (`muse_pcmx_sound_table_formats.md` §1), every file under
`extracts/` carries a 16-byte (0x10) + 16-byte zero wrapper: **true offset = extracted
file offset − 0x20**. File offsets are written `f:0x…` (true) below.

## 1. Update Inventory (4 containers, 31 packed files)

The update is four loose `.bin` containers (no outer package header exists — verified: the
shipped `mc101_sys_v182` package is the 4 files verbatim, `firmware_format_and_contents.md`
§1). Naming law: `C0`/`C1` = core, `A` = application, `C` = content.

| Container | Bytes | Packed files | Family |
|---|---|---|---|
| `RPG69_C0A_up.bin` | 3,499,600 | 1: `App1_Main` (encrypted) | Executable image (§6) |
| `RPG69_C0C_up.bin` | 8,388,576 | 12 (QSPI TOC @f:0x20) | 10 table containers, 1 LZS project, 1 text (§3–§7) |
| `RPG69_C1A_up.bin` | 4,194,144 | 2: `idm1.bin`, `sdram1.bin` | Raw code images (§6) |
| `RPG69_C1C_up.bin` | 4,194,144 | 16 (QSPI TOC @f:0x20) | 15 table containers, 1 text (§3–§7) |

There is **no `.SYS`/DFU/SREC naming scheme** for the update itself (verified: zero hits
repo-wide; the `SYSa` tag is a project-file section tag, §6).

## 2. Transport Layer Recap + One Closed Gap

- **Trailer** (all 4): 52 bytes = LE CRC-32 (IEEE 802.3, over `data[:-0x34]`) + 48-byte ASCII
  build stamp — `firmware_format_and_contents.md` §2.
- **QSPI TOC** (`C0C`/`C1A`/`C1C`): `"QSPI "` magic @f:0x20, `header_size=0x20`,
  `entry_size=0x20`, `num_files` @f:0x2C, then N × 32-byte entries
  `{name[16], u32 offset, u32 length, u32 checksum, u32 rsv}` — `firmware_format_and_contents.md`
  §3. Verified at `f:0x30` in `RPG69_C0C_up.bin` (12 entries, first
  `tone_pcmx_cmn.bi` @`0x1000`/`0x124A20`).
- **App1 container** (`C0A`): 96-byte header, 3DES-ECB payload, key slot 0xB6 —
  `firmware_format_and_contents.md` §4.

### 2.1 TOC `checksum` Field Algorithm (gap closed)

The per-file TOC checksum is the **sum of little-endian 16-bit words over the file's full
TOC region `[offset_i, offset_{i+1})`** (i.e. including the tail padding of the region).
Reproduced for `idm1.bin` = `0x348C`, `sdram1.bin` = `0x1DBD` by
`tools/repack_qspi_container.py` (docstring lines 10–45); previously documented only in
that tool, not in any doc section.

## 3. Table Container Family (25 of 31 files)

All 25 sound-data files (`tone_*`, `inst_*`, `kit_*`, `spf_*`, `wpf_*`, `metronome.bin`)
share the common 28-byte (0x1C) container header
(`muse_pcmx_sound_table_formats.md` §2 table, restated with this session's census):
outer 16 bytes `{u16 type, u16 ver, u32 header_size=0x10, u32 body_size}` + inner 12 bytes
`{u32 sub_flags, u16 rec_count, u16 rsv, u32 data_off=0xC, u32 rec_size}` at f:0x0C, with
the record array at f:0x1C and `body_size = 0x0C + rec_count × rec_size`. Type IDs:
1=WPF, 2=SPF, 3=INST, 4=TONE, 5=KIT; `sub_flags` 0x00 Muse / 0x1D PCMX / 0x27 PCM-EX.

Full census (decoded from the headers of every extracted file):

| File | type | ver | rec_count | rec_size | notes |
|---|---|---|---|---|---|
| `tone_pcmx_cmn.bin` | 4 | 0x14 | 837 | 0x598 | §4 |
| `tone_pcmEx_ky022.bin` | 4 | 0x17 | 459 | 0x660 | §4 |
| `tone_pcmEx_rpg68.bin` | 4 | 0x17 | 179 | 0x660 | §4 |
| `tone_pcmEx_slgnd.bin` | 4 | 0x17 | 128 | 0x660 | §4 |
| `tone_pcmEx_snsyn.bin` | 4 | 0x17 | 1109 | 0x660 | §4 |
| `tone_pcmEx_i5080.bin` | 4 | 0x17 | 896 | 0x660 | §4 |
| `tone_pcmx_test.bin` (C1C) | 4 | 0x14 | 3 | 0x598 | §4 |
| `inst_pcmx_cmn.bin` | 3 | 0x12 | 711 | 0xD8 | muse §5 |
| `inst_pcmx_rpg68.bin` | 3 | 0x12 | 7 | 0xD8 | muse §5 |
| `inst_pcmx_metro.bin` (C1C) | 3 | 0x12 | 28 | 0xD8 | muse §5 |
| `metronome.bin` (C1C) | 3 | 0x12 | 14 | 0xD8 | muse §5; chains a KIT chunk (below) |
| `kit_pcmx_cmn.bin` | 5 | 0x12 | 74 | 0xD00 | muse §6 |
| `kit_pcmx_rpg68.bin` | 5 | 0x12 | 59 | 0xD00 | muse §6 |
| `kit_pcmx_metro.bin` (C1C) | 5 | 0x12 | 1 | 0xD00 | muse §6 |
| `spf_muse_cmn.bin` (C1C) | 2 | 0x20 | 963 | 0x110 | muse §4 |
| `spf_muse_snsyn.bin` (C1C) | 2 | 0x20 | 357 | 0x110 | muse §4 |
| `spf_muse_ax_jd.bin` (C1C) | 2 | 0x20 | 620 | 0x110 | muse §4 |
| `spf_muse_rpg68.bin` (C1C) | 2 | 0x20 | 850 | 0x110 | muse §4 |
| `spf_muse_metro.bin` (C1C) | 2 | 0x20 | 13 | 0x110 | muse §4 |
| `wpf_muse_cmn.bin` (C1C) | 1 | 0x11 | 4857 | 0x24 | muse §3 |
| `wpf_muse_snsyn.bin` (C1C) | 1 | 0x11 | 2287 | 0x24 | muse §3 |
| `wpf_muse_ax_jd.bin` (C1C) | 1 | 0x11 | 3165 | 0x24 | muse §3 |
| `wpf_muse_rpg68.bin` (C1C) | 1 | 0x11 | 4125 | 0x24 | muse §3 |
| `wpf_muse_metro.bin` (C1C) | 1 | 0x11 | 13 | 0x24 | muse §3 |
| `wromInfo_KY022.bin` (C1C) | 2 | 0x00 | 0 | — | §5 |

Verified consequences:

- **Chaining**: every table file is single-chunk **except `metronome.bin`**, which chains
  an INST chunk (14 × 0xD8, `body_size = 3,036`) followed by a KIT chunk at
  true `f:0xBEC` = `0x10 + body_size` (type 5, ver 0x12, 1 × 0xD00, `body_size = 3,340`;
  verified: chunk-2 end `0x10 + 0xBEC + 3,340 = 0x1908` = exact file end). This is the
  `FileRecRead35Chain` type-3→type-5 hop documented in muse §2.
- **No table file contains PCM samples** (verified against §9): `wpf` records are
  *descriptors* whose `wave_start/loop_start/wave_end` are 24.8 fixed-point byte offsets
  into the external Wave ROM (muse §7).
- Family version tags are stable per type: TONE PCMX 0x14, TONE PCM-EX 0x17, INST 0x12,
  KIT 0x12, SPF 0x20, WPF 0x11.

## 4. `tone_pcmx` / `tone_pcmEx` Record Runtime Semantics (gap closed)

The tone record layouts are the last un-documented member of the family (muse covers
1/2/3/5 only). The boot loader consumes them through the content-slot reader
`TonePcmExSlotRead` (App0 ITCM `0x0110DA9A`):

- The RAM slot vector (`g_adTonePcmxTbl` / `g_adTonePcmExTbl`, stride 7 words) carries
  `[+3]=file ver, [+4]=rec_count, [+5]=data base, [+6]=copy size` (band #294/#295 law).
- **Records are raw, not encoded.** The `ver < 0x23` branch
  (`0x0110DC54: ldr r0,[r6,#0xc]; cmp r0,#0x23; bcs …` → PC-EX ver 0x17 path) is *not* a
  decoder: `0x0110DC64: bl 0x0112442E` is `FileRecCopy` into a 1,616-byte (0x650) stack
  buffer, four init bytes are written, and `0x0110DC84: bl 0x011299E6` is
  `MemCpyAlignedUnroll` (word-aligned libc memcpy, window #331) with `len = 0x650`.
  **Ledger correction:** the #295 plate comment named that callee
  "MuseSlotDecode" — the name drifted from a misread; the callee is the memcpy core.
- **Runtime object composition** (verified from the stack arithmetic at
  `0x0110DC58–0x0110DC84`): the copied region splits into a **694-byte (0x2B6) record
  content** prefix + a **922-byte (0x39A) auxiliary block** (694+922 = 1,616 = 0x650).
  The loader's init loop (`movs r2,#2; addw r1,sp,#0x2B6; strb r3,[r1,#0x18];
  strb r3,[r1,#0x30]! ×2`) forces four bytes inside the aux block to 1 at composite
  offsets `+0x2CE`, `+0x2E6`, `+0x2FE`, `+0x316` (two 0x30-stride pairs). Verified in
  `tone_pcmEx_snsyn.bin` record 0 (data @f:0x28): the first three file bytes at the
  corresponding content offsets are 0 (boot overrides to 1).
- **File stride vs runtime size:** PC-EX records stride at `rec_size = 0x660`; the loader
  materializes a `0x650` object (16-byte tail per record is not copied). PCMX tone
  records (ver 0x14, `rec_size = 0x598`) take the direct `FileRecCopy(dst, base + i*stride)`
  legs (`kind 4` → slot words [4]/[5]/[6]; `kind 6` → slot words [0xB]/[0xC]/[0xD] = the
  second table) with no aux composition.

Field-level semantics of the 694-byte PC-EX content and 0x598-byte PCMX tone record
(voice lists, part routing) remain a per-field mapping exercise for the codegen phase —
the container and runtime-object formats above are fully pinned.

## 5. `wromInfo_*.bin` Wave-ROM Descriptor (gap closed)

`wromInfo_KY022.bin` (64 B, in C1C): standard §3 header with `type=2, ver=0x00,
rec_count=0, rec_size=0, body_size=0x20` (verified from the file's f:0x0–0x1B), so the
0x20-byte body at true f:0x10–0x2F is a single **fixed-size descriptor payload** — the MC-101
factory content is **all zero** (verified: extracted file 0x30–0x4B, all 0x00), consistent
with the reader pair:

- `WromKy022SlotCnt` (`0x0110DA4A`) / `WromKy022SlotRead` (`0x0110DA1A`): 2-slot gate
  (`nIdx < 2`), count bound from RAM slot word [4], **fixed 0x10-byte copy** via
  `FileRecCopy` — the 16-byte payload size.
- `AppSvcKickA` opens `wromInfo_KY022.bin → 0x2008C588` and `wromInfo_EXP.bin →
  0x2008C5A4` (`core0_tkernel_boot_tree.md` lines 16320–16332). `wromInfo_EXP.bin`
  (wave expansion descriptor) is **never present in any shipped archive** — the expansion
  hook for the reserved Chip-1 windows (§9.3).

## 6. `init.lzs` — LZS-Compressed Factory Project (`PRJ5`)

C0C's `init.lzs` (TOC len 969,045 @`0x60E000`) is an **LZS stream with no wrapper**:
unlike the sibling GP-9 `LZSS` packages (wrapper @f:0x0 = footer_offset/size/checksum,
`tools/lzss_roland.py` docstring), the file's first 0x20 bytes are the standard zero
extraction wrapper and the Okumura LZSS stream (N=4096, F=18, 8 tokens/flag byte, LSB-first,
absolute ring index) starts at true f:0x0. Verified decode with
`tools/lzss_roland.decompress(raw[0x20:], …)` → **0x7C689D (8,153,245) bytes**.

Decompressed image = a **`PRJ5` factory-default project image**:

- f:0x00: `0x7E 0x00` + ASCII `"PRJ5"` (f:0x02) + zero pad.
- f:0x10: **section TOC**, 16-byte entries `{tag[4] + "MC77", u32 offset, u32 length}`,
  7 entries, terminated by non-matching tag. Verified table:

  | Tag | offset | length | Content hint (verified strings) |
  |---|---|---|---|
  | `PRJa` | 0x000080 | 0x634090 | project data ("INIT PRJ" name @0x90) |
  | `STPa` | 0x634110 | 0x00210 | scene/step defaults |
  | `SYSa` | 0x634320 | 0x00210 | system settings |
  | `USRa` | 0x634530 | 0x191420 | user data ("InitTone" names) |
  | `LPPa` | 0x7C5950 | 0x00810 | license/parts (first rec `ffffffff 00000000`) |
  | `LPDa` | 0x7C6160 | 0x00820 | license/data ("DIK0" names, stride 0x20) |
  | `USDa` | 0x7C6980 | 0x00010 | user settings |

- Each section begins with a 16-byte subheader `{u32 count(=1), u32 size, u32 stride,
  u32 rsv}` (e.g. `PRJa`: `01000000 80406300 10000000 00000000` @f:0x80) then a 16-byte
  name field, then records at `stride`.

The section tags match the firmware's SD-card project file-pattern table
`SVD5.MC77.PATa.SYSa.PRJa.STPa.USRa.LPPa.LPDa.USDa.DIFa`
(`tools/ghidra/worklog/CHECKPOINT-FUNC-DOC.md:6351`) — `init.lzs` is the factory seed of
the same `.prj` project format the SD writer band (`0x6003E500–0x60046000`,
`8-track/8-TRACK.md` §9.5) reads/writes. Per-section record field maps (the project/patch
record schema) are the remaining deep sub-task; the container format is fully pinned.

## 7. `qspi_ver_def.h` (C0C + C1C)

123-byte ASCII build stamp (TOC-truncated, verified full content, CRLF-terminated lines):

```c
// QSPI Version
T(TARGET,    PCM-EX)
T(PRM_VER,   0.039)
T(QSPI_DATA, 0.058)
T(PCMEX_WA
```

The final token is cut mid-name by the 123-byte TOC length (`PCMEX_WA…` = PCM-EX wave
version). Informational only; not parsed by the loader.

## 8. Executable Images (`App1_Main`, `idm1.bin`, `sdram1.bin`)

Not table-container format (their "headers" decode as garbage through the §3 schema —
verified: `idm1.bin` f:0x20 = code bytes, type field 0x91E8). They are raw ARM images:

- `App1_Main` (C0A payload): encrypted ELF-like image → SDRAM 0x60000000 + ITCM; full
  analysis in `firmware_format_and_contents.md` §4 and the Core-0 docs.
- `idm1.bin` → ITCM 0x01100000, `sdram1.bin` → SDRAM 0x61000000, loaded at file offset
  0x20 (load-table law, `cross_core_protocol.md` §1 + `8-TRACK.md` §11.1); structure in
  `mc101_core1_structural_map.md`.

## 9. Sample Data Location — Verdict (ROADMAP §4.1 hypothesis closed)

**Hypothesis:** update files carry no raw sample PCM; samples live in a dedicated
read-only sample flash ~256 MB. **Verdict: half confirmed, with the mechanism pinned.**

1. **No update file contains raw PCM** — CONFIRMED. All 31 files are code images, table
   containers (descriptors only), the LZS project, and two text stamps (§1–§8). Largest
   tables (`tone_pcmEx_snsyn` 1.81 MB, `sdram1` 3.71 MB) are program data.
2. **There is no third SPI flash chip** — CONFIRMED. The hardware has exactly two
   Macronix NOR chips (JEDEC ID 0xC2 on CS0 + CS1, `probe_results.md` lines 284–302):
   Chip 0 = 32 MB, Chip 1 = 16 MB `MX25L128` — **48 MB total SPI NOR**
   (`firmware_format_and_contents.md` §7). The user's "~256 MB flash" recollection maps to
   the next item, not to a SPI chip.
3. **The ~256 MB read-only sample store is the external Wave ROM**: the BMC PCM Wave
   Generator addresses **16 ROM bank slots × 16 MiB = 256 MiB (2 Gbit)** of
   factory-programmed waveform ROM through `0x41184000`/`0x411CC000` voice registers
   (full bus proof + bank table: `muse_pcmx_sound_table_formats.md` §7; the
   `ITGR7 WRom00v100–WRom15v100` descriptor table lives in `sdram1.bin @0x2BA2CC`).
   ~160 MiB of the 256 MiB is referenced by shipped `wpf` banks. The ROM is off-bus
   except through the Wave Generator — it is never memory-mapped and never in the update
   path.
4. **User samples** (SD-card WAV import, band #468) are converted to 16-bit linear PCM in
   the SDRAM wave RAM (`0x61800000–0x61FC5890`) at runtime and **do not persist in SPI
   flash**; persistence is the project + WAV files on SD (`8-track/8-TRACK.md` §9.5).
5. **Wave expansion reservation:** Chip 1 `0x00800000–0x00FFFFFF` (8 MB, factory erased)
   is the documented WV0/WV1 window, with the unshipped `wromInfo_EXP.bin` hook (§5) as
   its descriptor path — the only writable wave-related flash region, and it is empty.

## 10. Open Sub-Items Leaving This Phase

- Field maps of `tone`/`tone_pcmEx` record contents (§4) and `PRJ5` section records (§6) —
  per-field documentation, scheduled with the codegen phase (ROADMAP §4.5).
- Wave-ROM internal compression format (`wpf` bit-11 "ROM-compressed"): the ROM image is
  not dumpable from the current dumper (not memory-mapped), so the format stays
  descriptor-adjacent; no action possible.
