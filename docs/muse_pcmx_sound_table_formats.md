# Roland Muse & PCMX Sound Table Binary Formats (`wpf`, `spf`, `inst`, `kit`)

This document specifies the binary container and record formats of the Roland Muse and PCMX sound data tables extracted from the MC-707 (`RPG68`) / MC-101 (`RPG69`) QSPI flash images:

- `vendor/mc707_sys_v182/extracts/RPG68_C0C/inst_pcmx_rpg68.bin`
- `vendor/mc707_sys_v182/extracts/RPG68_C0C/kit_pcmx_rpg68.bin`
- `vendor/mc707_sys_v182/extracts/RPG68_C1C/spf_muse_rpg68.bin`
- `vendor/mc707_sys_v182/extracts/RPG68_C1C/wpf_muse_rpg68.bin`

All four files share a common little-endian table container header (`0x1C` bytes) followed by an array of fixed-size records that form the drum/sample playback hierarchy:

```
kit_pcmx (Drum Kits, 88 MIDI keys)
  └─► inst_pcmx (Drum Instruments, 4 velocity/stereo partials)
        └─► spf_muse (Sample Patch / 128-key LUT)
              └─► wpf_muse (Wave ROM Descriptors & Muse DSP registers)
```

Field semantics below were verified against both the raw binary images (`RPG68_C0C_up.bin`, `RPG68_C1C_up.bin`) and the decompiled Core 0 firmware (`App1_Main_decrypted.bin`).

---

## 1. Extraction Offset Caveat (`0x20`-Byte Shift)

> **Warning:** The extracted files under `vendor/mc707_sys_v182/extracts/` have a `0x20`-byte alignment shift relative to the true files inside the `*_up.bin` images.

In `RPG68_C0C_up.bin` and `RPG68_C1C_up.bin`:
- Bytes `0x00..0x1F` are a 32-byte update-file wrapper (`payload_len` + 28 bytes of zero padding).
- The `"QSPI"` filesystem image begins at offset `0x20`, and all QSPI TOC `Offset` fields are relative to `0x20` (confirmed by `FileOpenFind` at `0x01123BD0`, which reads `"QSPI"` at flash offset `0`).
- Slicing `raw[toc_offset : toc_offset + toc_len]` instead of `raw[0x20 + toc_offset : 0x20 + toc_offset + toc_len]` prepends **32 zero bytes** to each extracted `.bin` file and **truncates the last 20–32 bytes** (cutting off the final record).

All offsets in the tables below are relative to the **true start of the file** (offset `0x20` in the current extracted files, or `0x20 + toc_offset` in the `*_up.bin` images).

---

## 2. Common Container Header (`0x1C` = 28 Bytes)

Loaded at boot by `AppSvcKickA` (`0x0110D6C0`), `FileRecRead35Chain` (`0x0110D54A`), and `FileRecReadType3` (`0x0110D5F0`). The firmware copies these 28 bytes (7 `uint32_t` words) into RAM descriptor slots (`g_adSpfMuseTbl`, `g_adWpfMuseTbl`, `g_adInstPcmxRec`, `g_adKitPcmxRec`) and resolves `data_offset` to an absolute flash offset via `slot[5] = slot[5] + slot[1] + file_base_offset`.

| Offset | Type | Field | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | `uint16_t` | `type` | Table type: `1` = WPF, `2` = SPF, `3` = INST, `4` = TONE, `5` = KIT |
| `0x02` | `uint16_t` | `version` | Format version (`0x11` WPF, `0x20` SPF, `0x12` INST/KIT, `0x14` TONE PCMX, `0x17` TONE PCMEx) |
| `0x04` | `uint32_t` | `header_size` | Outer header size (`0x00000010` = 16 bytes) |
| `0x08` | `uint32_t` | `body_size` | Payload size after outer header: `0x0C + record_count * record_size` |
| `0x0C` | `uint32_t` | `sub_flags` | `0x00` for Muse (`spf`/`wpf`), `0x1D` for PCMX (`inst`/`kit`/`tone`), `0x27` for PCMEx |
| `0x10` | `uint16_t` | `record_count` | Number of fixed-size records in the table |
| `0x12` | `uint16_t` | `reserved` | Typically `0x0000` (`0x0002` in `inst_pcmx_rpg68.bin`) |
| `0x14` | `uint32_t` | `data_offset` | Offset from `header_size` (`0x10`) to the first record (`0x0000000C`, placing records at `0x1C`) |
| `0x18` | `uint32_t` | `record_size` | Size of each record in bytes |

### Chunk Chaining

The container supports chaining multiple typed chunks in a single file: `FileRecRead35Chain` (`0x0110D54A`) checks if `type == 3`; if so, it hops to `file_offset + body_size + 0x10` to locate a chained `type == 5` chunk (used by `metronome.bin`, which bundles a Type 3 instrument table followed by a Type 5 kit table).

### Summary of the Four RPG68 Files

| File | QSPI Offset | File Length | `type` | `version` | `record_count` | `record_size` | True Payload End | Tail Pad |
| :--- | :---: | :---: | :---: | :---: | ---: | :---: | :---: | :---: |
| `wpf_muse_rpg68.bin` | `0x120000` | `0x024430` | `1` | `0x11` | `4125` | `0x24` (36 B) | `0x024430` | 0 B |
| `spf_muse_rpg68.bin` | `0x0E7000` | `0x038740` | `2` | `0x20` | `850` | `0x110` (272 B) | `0x03873C` | 4 B (`0x00`) |
| `inst_pcmx_rpg68.bin` | `0x60C000` | `0x000610` | `3` | `0x12` | `7` | `0xD8` (216 B) | `0x000604` | 12 B (`0x00`) |
| `kit_pcmx_rpg68.bin` | `0x5DC000` | `0x02FF20` | `5` | `0x12` | `59` | `0xD00` (3328 B) | `0x02FF1C` | 4 B (`0x00`) |

---

## 3. `wpf_muse_rpg68.bin` — Wave Parameter File (`0x24` = 36 Bytes / Record)

- **Firmware reader:** `CurveParamApply` (`0x0110D96A`) — **0-based** indexing (`index < record_count`).
- **Firmware consumer:** `PatchDspProgLaneWrite` (`0x0110A106`), `PatchRecParamCurveA` (`0x01104F06`), `PatchRecParamCurveB` (`0x01105D1E`).

Each 36-byte record describes a single ROM waveform segment and is written directly into the Muse DSP voice hardware registers (`0x41184000+` and `0x411CC000+`).

| Offset | Type | Field | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | `uint32_t` | `dsp_ctrl` | DSP voice control / playback flags (OR'd with `0x800` → `0x41184000`). Bit 27 (`0x08000000`) = Forward, Bit 28 (`0x10000000`) = Reverse; Bit 11 (`0x00000800`) = ROM compressed format (clear for 16-bit linear SDRAM user samples); Bit 8 (`0x00000100`) = one-shot vs loop. Observed ROM values: `0x08000800`, `0x08000900`, `0x08000B00`, `0x10000800`. |
| `0x04` | `uint32_t` | `wave_start` | Wave ROM start address, 24.8 fixed-point byte offset (`byte_offset << 8` → `0x41184008`) |
| `0x08` | `uint32_t` | `loop_start` | Wave ROM loop start address, 24.8 fixed-point byte offset (`byte_offset << 8` → `0x4118400C`) |
| `0x0C` | `uint32_t` | `wave_end` | Wave ROM end / loop end address, 24.8 fixed-point byte offset (`byte_offset << 8` → `0x41184010`) |
| `0x10` | `uint8_t` | `rom_bank` | Local 16 MiB bank select (`partition_base + rom_bank * 0x01000000` → `0x41184004`) |
| `0x11` | `uint8_t` | `root_key` | Original/root MIDI note (`17..127`; subtracted as `root_key * 1000` in pitch calculation) |
| `0x12` | `uint16_t` | `gain` | Waveform amplitude scale factor (multiplied into `0x411CC010`) |
| `0x14` | `uint32_t` | `dsp_param` | DSP playback/rate/filter word (`→ 0x411CC018`, typically `0x10000000`) |
| `0x18` | `int16_t` | `fine_tune_1` | Pitch fine-tune offset 1 in `0.001`-semitone (`0.1` cent) units (`-500..+500`) |
| `0x1A` | `int16_t` | `fine_tune_2` | Pitch fine-tune offset 2 in `0.001`-semitone units (`-6670..+1467`) |
| `0x1C` | `uint32_t` | `reserved_1c` | Always `0x00000000` in `wpf_muse_rpg68.bin` |
| `0x20` | `uint32_t` | `reserved_20` | Constant `0x00210278` across all 4125 records |

---

## 4. `spf_muse_rpg68.bin` — Sample Patch / Keymap File (`0x110` = 272 Bytes / Record)

- **Firmware reader:** `CurveParamCalc` (`0x0110D9B8`) — **1-based** indexing (`index != 0` and `(index - 1) < record_count`).
- **Firmware consumer:** `PatchDspProgLaneWrite` (`0x0110A106`), `PatchRecParamCurveA` (`0x01104F06`), `PatchRecParamCurveB` (`0x01105D1E`).

Each 272-byte record maps a multisample name and any MIDI note (`0..127`) to a 0-based `wpf_muse` record index.

| Offset | Type | Field | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | `char[16]` | `name` | Null-padded ASCII multisample name (e.g., `"Ult.P*mp A L\0\0\0\0"`) |
| `0x10` | `uint16_t[128]` | `key_to_wpf` | 128-entry LUT mapping MIDI note `0..127` → 0-based `wpf_muse` index (`0..4124` in `rpg68`) |

---

## 5. `inst_pcmx_rpg68.bin` — PCMX Drum Instrument File (`0xD8` = 216 Bytes / Record)

- **Firmware reader:** `InstPcmxSlotRead` (`0x0110DCC6`) — **0-based** indexing.
- **Firmware consumers:** `VoicePresetApply` (`0x01110850`), `KitSlotLoadGate` (`0x01110972`), `PatchRecParamCurveA` (`0x01104F06`), `PatchDspProgLaneWrite` (`0x0110A106`).

Contains 7 RPG68-specific drum instruments (`Off`, `TR-808 ClapS2 PS`, `TR-909 Clap 1 PS`, `TR-909 Clap 2 PS`, `TR-909 Clap 3 PS`, `Trill Claves`, `INIT INST`).

### Record Layout (`0xD8` Bytes)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 16 B | `char[16]` | `name` | Space-padded ASCII instrument name |
| `0x10` | 1 B | `uint8_t` | `category` | Instrument category / flags |
| `0x11` | 1 B | `uint8_t` | `inst_level` | Instrument level (`0..127`, indexed into `g_awModCurveSrc[level + 0x181]`) |
| `0x12` | 1 B | `int8_t` | `coarse_tune` | Base pitch / coarse tune (`0x3C` = 60 / C4) |
| `0x13` | 1 B | `int8_t` | `fine_tune` | Fine tune offset (multiplied by 10 → `0.1`-cent units) |
| `0x14` | 6 B | `uint8_t[6]` | `common_params` | Instrument-level common flags |
| `0x1A` | 1 B | `uint8_t` | `vel_range_sw` | Velocity range/crossfade enable (`1` = evaluate per-partial velocity windows) |
| `0x1B` | 1 B | `uint8_t` | `pad_1b` | Reserved / padding |
| `0x1C` | 112 B | `Partial[4]` | `partials` | 4 velocity/stereo partials, `0x1C` (28) bytes each (`0x1C..0x8B`) |
| `0x8C` | 76 B | `uint8_t[76]` | `synth_params` | Velocity curve/sensitivity (`+0x95`, `+0x96`), Pitch/TVF/TVA envelopes, filter cutoff/resonance, pan/output |

### Partial Entry Layout (`0x1C` = 28 Bytes)

| Offset | Type | Field | Description |
| :--- | :--- | :--- | :--- |
| `+0x00` | `uint8_t` | `enable` | Partial switch (`0` = off, `1` = on) |
| `+0x01` | `uint8_t` | `wave_src` | Wave source type (`0` = ROM SPF/WPF via Muse, `1` = synth/VA, `2` = user sample, `3` = off/invalid) |
| `+0x02` | `int16_t` | `wave_bank` | Wave bank / group selector (`4`, `8`, `10`, `0xB`, `0x14`, `0x15` → maps to `g_dwCurveSel*` ROM tables) |
| `+0x04` | `int16_t` | `wave_num_l` | Wave L / Mono SPF index (**1-based**; e.g., `0x0352` = 850) |
| `+0x06` | `int16_t` | `wave_num_r` | Wave R SPF index (**1-based**; `0` = mono) |
| `+0x08` | `int8_t` | `wave_gain` | Wave gain (`val - 3` → bit-shift in 6 dB steps; `3` = 0 dB) |
| `+0x09` | `uint8_t[3]` | `unk_09` | Wave flags / reverse / FXM |
| `+0x0C` | `int8_t` | `coarse_tune` | Partial coarse tune offset (semitones) |
| `+0x0D` | `int8_t` | `fine_tune` | Partial fine tune offset (scaled `× 10` → `0.1`-cent units) |
| `+0x0E` | `uint8_t[3]` | `unk_0e` | Partial tuning / pan params |
| `+0x11` | `uint8_t` | `level` | Partial level (`0..127`, indexed into `g_awModCurveSrc`) |
| `+0x12` | `uint8_t[6]` | `unk_12` | Partial env / filter offsets |
| `+0x18` | `uint8_t` | `vel_lower` | Velocity range lower bound (`1..127`) |
| `+0x19` | `uint8_t` | `vel_upper` | Velocity range upper bound (`1..127`) |
| `+0x1A` | `uint8_t` | `vel_fade_lower` | Velocity fade width lower |
| `+0x1B` | `uint8_t` | `vel_fade_upper` | Velocity fade width upper |

---

## 6. `kit_pcmx_rpg68.bin` — PCMX Drum Kit File (`0xD00` = 3328 Bytes / Record)

- **Firmware reader:** `KitPcmxSlotRead` (`0x0110DCE0`) — **0-based** indexing.
- **Firmware consumers:** `KitSlotLoadGate` (`0x01110972`), `VoicePresetApply` (`0x01110850`), `PatchDspProgLaneWrite` (`0x0110A106`).

Contains 59 RPG68 drum kits (`TR-909 3`, `TR-808 2`, `Future Bass Kit`, `EDM Kit  5`, `Trap Kit`, etc.). Each kit defines **88 (`0x58`) MIDI key slots**, corresponding to MIDI notes `21..108` (`0x15..0x6C`, A0–C8).

### Record Layout (`0xD00` Bytes)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x000` | 16 B | `char[16]` | `name` | Space-padded ASCII kit name (e.g., `"TR-909 3        "`) |
| `0x010` | 96 B | `uint8_t[96]` | `kit_common` | Kit-level parameters, including `kit_level` at `+0x14` (`uint8_t`, e.g., `0x78` = 120) |
| `0x070` | 48 B | `uint32_t[12]` | `comp_slots` | `6 × 8`-byte kit bus / compressor parameter blocks (copied to `g_awModeParamWord1cdc` in `KitSlotLoadGate`) |
| `0x0A0` | 1760 B | `KeySlot[88]` | `key_slots` | 88 key assignment entries, `0x14` (20) bytes each (`0x0A0..0x77F`, MIDI note `21 + i`) |
| `0x780` | 1408 B | `KeyEq[88]` | `key_eq` | 88 per-key 3-band EQ / FX entries, `0x10` (16) bytes each (`0x780..0xCFF`, MIDI note `21 + i`) |

### Key Slot Layout (`0x14` = 20 Bytes, `0x0A0 + i * 0x14`)

| Offset | Type | Field | Description |
| :--- | :--- | :--- | :--- |
| `+0x00` | `uint16_t` | `inst_id` | Instrument index (`0` = Off; passed to `InstPcmxSlotRead`) |
| `+0x02` | `uint8_t` | `inst_mode` | Instrument source (`0` = ROM `inst_pcmx`, `1` = user sample) |
| `+0x03` | `uint8_t` | `pad_03` | Uninitialized struct padding (`0xCD`) |
| `+0x04` | `int16_t` | `inst_bank` | Instrument bank / kind (`nKind` passed to `InstPcmxSlotRead`) |
| `+0x06` | `uint8_t` | `key_level` | Per-key level (`0..127`, indexed into `g_awModCurveSrc`) |
| `+0x07` | `uint8_t` | `pad_07` | Uninitialized struct padding (`0xCD`) |
| `+0x08` | `int8_t` | `coarse_tune` | Per-key coarse tune offset (semitones) |
| `+0x09` | `int8_t` | `fine_tune` | Per-key fine tune offset (scaled `× 10` → `0.1`-cent units) |
| `+0x0A` | `uint8_t` | `key_param_0a` | Pan / key parameter (e.g., `0x1E`, `0x3C`, `0x7F`) |
| `+0x0B` | `uint8_t` | `mute_group` | Mute / choke group (`0` = none; e.g., `1` on closed/open hi-hat MIDI 42 & 46) |
| `+0x0C` | `uint8_t[8]` | `key_aux` | Output assign, envelope mode, reverb/chorus send levels |

### Per-Key EQ Layout (`0x10` = 16 Bytes, `0x780 + i * 0x10`)

Default bytes observed across unedited keys:
```
00 00  00 00  00 00  c8 00  e8 03  d0 07  0a 00  00 00
```
Decoded as little-endian 16-bit integers:
- `+0x00..+0x05` (`int16_t[3]`): Low / Mid / High EQ gains (`0`, `0`, `0`)
- `+0x06` (`uint16_t`): Low frequency (`200` Hz)
- `+0x08` (`uint16_t`): Mid frequency (`1000` Hz)
- `+0x0A` (`uint16_t`): High frequency (`2000` Hz)
- `+0x0C` (`uint16_t`): Mid Q factor (`10` = `1.0`)
- `+0x0E` (`uint16_t`): Reserved / flags (`0`)

---

## 7. Wave ROM Architecture, Addressing, and Size

None of the firmware update packages (`*_C0A_up.bin`, `*_C0C_up.bin`, `*_C1A_up.bin`, `*_C1C_up.bin`) contain raw PCM audio. The actual waveforms reside in a separate factory-programmed hardware **Wave ROM** addressed by the BMC's PCM Wave Generator.

### 7.1 Hardware PCM Wave Generator MMIO (`0x41184000` / `0x411C0000` / `0x411CC000`)

The BMC DSP subsystem (`0x41100000`–`0x419FFFFF`) shares the same outer layout as the Roland SYSTEM-8 BMC (`Sys Control` at `0x41100000`, `DPC`/`IOMD` at `0x41110000`–`0x4113FFFF`, `MXM0/1` at `0x411D0000`/`0x411D8000`, `DSPM`/`WMEM` at `0x41200000`–`0x413FFFFF`, `DSP0–5` at `0x41400000+`). On the MC-101/MC-707, the otherwise unused `0x41160000`–`0x411CFFFF` window hosts the hardware PCM Wave Generator voice registers (written by `PatchDspProgLaneWrite` at `0x0110A106`):

- **`0x41184000 + voice * 0x20`** (32 B/voice): `dsp_ctrl`, `partition_base + rom_bank * 0x01000000`, `wave_start`, `loop_start`, `wave_end`.
- **`0x411C0000 + voice * 4`** (4 B/voice): Voice trigger/status word (`0x84000000` key-on, bit 31 active).
- **`0x411CC000 + voice * 0x20`** (32 B/voice): Voice pitch/rate, gain/amplitude, and `dsp_param` (`0x10000000`).

### 7.2 Byte-Addressed Bus Proof & Total Capacity

In `PatchRecSlotWalk` (`0x61002AA0`), 16-bit linear PCM user samples in SDRAM are converted into WPF descriptors by multiplying sample indices by **2** before shifting `<< 8`:

```c
start_byte = (start_sample * 2) + 0x40;
loop_byte  = (loop_sample  * 2) + 0x40;
end_byte   = (end_sample   * 2) + 0x3E;   // last sample = end_sample*2 + 0x40 - 2
```

Because each 16-bit sample advances the address by `2` units (`0x40 - 0x3E = 2`), **1 address unit (`addr >> 8`) equals 1 byte**:

- **Bank size:** `0x01000000` bytes = **16 MiB** per bank (each partition begins at local offset `0x008000`, reserving 32 KiB at the start of the bank).
- **Referenced data across all five `wpf_muse_*.bin` tables:** **~160 MiB** across 12 local bank slots (10 full + 2 partial):

| File | Records | Local Banks Used | Max Offset (`>> 8`) in Last Bank | Referenced Span |
| :--- | ---: | :---: | :---: | ---: |
| `wpf_muse_cmn.bin` | 4,857 | `0..3` (4) | `0xFF94E7` | ~63.9 MiB |
| `wpf_muse_ax_jd.bin` | 3,165 | `0..2` (3) | `0x2FB393` | ~35.0 MiB |
| `wpf_muse_rpg68.bin` | 4,125 | `0..1` (2) | `0xFCC8EE` | ~31.8 MiB |
| `wpf_muse_snsyn.bin` | 2,287 | `0..1` (2) | `0xCF2CFC` | ~29.0 MiB |
| `wpf_muse_metro.bin` | 13 | `0` (1) | `0x028A91` | ~0.16 MiB |
| **Total** | **14,447** | **12 bank slots** | — | **~160 MiB** |

- **Total addressable Wave ROM:** 16 bank slots (`ITGR7 WRom00v100`–`WRom15v100`) × 16 MiB = **256 MiB** (2 Gbit).

---

## 8. MC-101 (`RPG69`) vs. MC-707 (`RPG68`) Equivalence

The MC-101 and MC-707 share the **exact same Wave ROM and sound tables** (verified on `v1.82`):

1. **All `C0C` and `C1C` QSPI files are bit-for-bit identical** (SHA-256 match) between `RPG69_C0C_up.bin`/`RPG69_C1C_up.bin` and `RPG68_C0C_up.bin`/`RPG68_C1C_up.bin`, including all `wpf_muse_*`, `spf_muse_*`, `wromInfo_KY022.bin`, `inst_pcmx_*`, `kit_pcmx_*`, `tone_pcmx_*`, and `tone_pcmEx_*` files.
2. **The 16-entry `ITGR7 WRom00v100`–`WRom15v100` descriptor table** in Core 1 (`sdram1.bin`, `@0x2BA2CC` on MC-101 vs. `@0x2BA4CC` on MC-707) contains identical ROM names, checksums (`0x042E`, `0x314A`, …, `0x1F8D`), sizes, and 16-byte ROM signature bytes; only the 4-byte `sdram1` pointers shift by `+0x218` between builds.

