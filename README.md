# Roland MC-101 Firmware & Hardware Reverse Engineering (v1.82)

Reverse engineering documentation, firmware analysis tools, and memory dumper payloads for the Roland MC-101 groovebox (symmetrical dual-core ARM Cortex-M4 architecture: Core 0 host processor and Core 1 sound engine).

> **Reimplementation roadmap:** for the current analysis status and what to work on next,
> start at [`docs/ROADMAP.md`](docs/ROADMAP.md) — the entry point that links to the
> architecture docs, the operating rules, the subsystem models, and the coverage tools.

---

## Prerequisites

- **Python 3** with `capstone` and `pycryptodomex`:
  ```bash
  pip install capstone pycryptodomex
  ```
- **ARM GNU Toolchain** (`arm-none-eabi-as`, `arm-none-eabi-ld`, `arm-none-eabi-objcopy`):
  ```bash
  sudo apt install binutils-arm-none-eabi gcc-arm-none-eabi
  ```

---

## Setup & Building the Patched Firmware

### 1. Download Stock Firmware Update
Download the official **MC-101 System Program Version 1.82** archive (`mc101_sys_v182.zip`) from Roland:
- [Roland MC-101 Updates & Drivers](https://www.roland.com/global/support/by_product/mc-101/updates_drivers/)

### 2. Extract into Vendor Directory
Create the target directory and extract the archive:
```bash
mkdir -p vendor/mc101_sys_v182
unzip mc101_sys_v182.zip -d vendor/mc101_sys_v182/
```

Verify that the vendor directory contains the update binaries:
- `vendor/mc101_sys_v182/RPG69_C0A_up.bin`
- `vendor/mc101_sys_v182/RPG69_C0C_up.bin`
- `vendor/mc101_sys_v182/RPG69_C1A_up.bin`
- `vendor/mc101_sys_v182/RPG69_C1C_up.bin`

### 3. Generate the Patched Image
Run the firmware patcher:
```bash
python3 tools/patch_reader_firmware.py
```

This assembles `src/sysex_hook.s`, injects the SysEx memory and QSPI dumper hook into the unused ITCM padding of `RPG69_C1A_up.bin`, updates the QSPI TOC entry checksum, and recalculates the CRC-32 trailer.

The resulting patched update file is written to:
```
build/RPG69_C1A_up.bin
```

---

## Installing on the Device

To install the patched Core 1 sound engine image onto the MC-101:

1. Copy `build/RPG69_C1A_up.bin` to the root directory of an SD card.
2. Insert the SD card into the MC-101 while powered off.
3. Hold `[SHIFT]` and power on the MC-101 to enter update mode (`==== update ====`).
4. The on-screen prompts will show the progress of the update.

---

## Extracting Memory and ROM Dumps

Once the MC-101 is running the patched firmware, connect the device to your PC via USB and ensure it is powered on in normal operating mode (with the USB driver set to Generic / Vendor mode that exposes USB-MIDI).

Ensure you have access to the ALSA RawMIDI device (typically `/dev/snd/midiC1D0`).

### 1. Extract the Silicon Mask Boot ROM (16 KB)
The on-chip Boot ROM is mapped at `0x01200000 - 0x01203FFF`:
```bash
python3 tools/sysex_dump_client.py --target bootrom --out vendor/mc101_sys_v182/dumps/bootrom_full_16k.bin --no-resume
```
Expected SHA-256 hash:
`2ac61a90d721a87753917c49fde45df2703e03fdaf6301adb00456093759d0b2`

### 2. Extract Physical SPI Flash Sector 0 (768 KB)
Physical Flash Sector 0 contains the Stage 1 bootloader (`BMC 0.10`), device calibration, individual ID code, and Stage 2 update binary (`App0_UPD`):
```bash
python3 tools/sysex_dump_client.py --dump-sector0
```
This dumps 786,432 bytes directly to:
`vendor/mc101_sys_v182/dumps/physical_sector0_768k.bin`

---

## Unpacking and Decrypting Vendor Firmware

### 1. Extract All Four Containers
Unpack all stock vendor update containers (`vendor/mc101_sys_v182/*.bin`) into subdirectories under `vendor/mc101_sys_v182/extracts`:

```bash
python3 tools/unpack_roland_update.py
```

This unpacks each container and generates manifest metadata:
- `vendor/mc101_sys_v182/extracts/RPG69_C0A/`: Core 0 host processor application container (`header.bin`, `App1_Main.enc`, `footer.bin`, `manifest.json`)
- `vendor/mc101_sys_v182/extracts/RPG69_C0C/`: System samples, PCM sound expansions, and instruments (`init.lzs`, `tone_*.bin`, `kit_*.bin`, `inst_*.bin`, `manifest.json`)
- `vendor/mc101_sys_v182/extracts/RPG69_C1A/`: Core 1 sound engine executable components (`idm1.bin`, `sdram1.bin`, `manifest.json`)
- `vendor/mc101_sys_v182/extracts/RPG69_C1C/`: Metronome samples, synth tone wavepools, and preset filters (`wpf_*.bin`, `spf_*.bin`, `manifest.json`)

### 2. Decrypt App1_Main.enc
After extracting the containers and dumping the Silicon Mask Boot ROM (`vendor/mc101_sys_v182/dumps/bootrom_full_16k.bin`), decrypt the encrypted Core 0 payload (`App1_Main.enc`):

```bash
python3 tools/decrypt_c0a.py \
    --input vendor/mc101_sys_v182/extracts/RPG69_C0A/App1_Main.enc \
    --bootrom vendor/mc101_sys_v182/dumps/bootrom_full_16k.bin \
    --output vendor/mc101_sys_v182/extracts/RPG69_C0A/App1_Main_decrypted.bin
```

This dynamically derives the 3DES cryptographic key from the Silicon Boot ROM master key table (offset `0x012023B0`, slot index `0xB6` latched from `header.bin`) without hardcoding keys in the source code, producing a pristine decrypted ARM binary (3,499,440 bytes) matching live SDRAM execution.

---

## Unpacking and Decrypting Physical Flash Sector 0

Once Sector 0 has been extracted to `vendor/mc101_sys_v182/dumps/physical_sector0_768k.bin`, unpack its 4 primary regions and decrypt the embedded `App0_UPD` recovery updater:

```bash
python3 tools/unpack_sector0.py
```

This extracts into `vendor/mc101_sys_v182/extracts/sector0/`:
1. `part1_reset_vectors.bin`: Initial Cortex-M4 vector table and bootstrap stub (8 KB)
2. `part2_app0_bootloader.bin`: Primary unencrypted bootloader `RPG69_C0L` (`BMC 0.10`, 16.25 KB)
3. `part3_App0_UPD_up.bin`: Encrypted recovery updater container `RPG69_C0U` (198.9 KB)
4. `part4_indiv_code.bin`: Unit serial number, board ID, and hardware ADC calibration block (64 KB)

The script then unpacks `part3_App0_UPD_up.bin` into `vendor/mc101_sys_v182/extracts/sector0/App0_UPD/` (`header.bin`, `App0_UPD.enc`, `footer.bin`) and decrypts the payload using the Silicon Boot ROM key table at slot index `0xB5`, generating `App0_UPD_decrypted.bin` (198,736 bytes).

---

## Building Patched Core 0 Firmware (Custom LCD Boot Splash)

After unpacking containers and decrypting `App1_Main.enc` to `vendor/mc101_sys_v182/extracts/RPG69_C0A/App1_Main_decrypted.bin`, you can generate a patched, unencrypted Core 0 update container:

```bash
python3 tools/patch_boot_string.py
```

This tool:
1. Patches the LCD boot splash format string at offset `0x0004F1C4` (from `"        Ver.%4s"` to `"r/MC707 Ver.%4s"`).
2. Recalculates the internal payload CRC-32 token (Word 20).
3. Packages the modified binary into an **unencrypted Roland update container** using control word `0x00000000` (which instructs the bootloader to bypass hardware 3DES cipher decryption and DMA-load the code directly into SDRAM).
4. Recalculates the container trailer IEEE 802.3 CRC-32 and writes the ready-to-flash update file to:
   ```
   build/RPG69_C0A_up.bin
   ```

To flash this custom Core 0 host build onto the device, copy `build/RPG69_C0A_up.bin` to the root of an SD card, insert it into the MC-101, hold `[SHIFT]`, and power on into update mode.

---

## Recreating the Ghidra Project

Two things about this project have opposite rules:

- **The memory map is reproducible.** It is generated from vendor artifacts by a script, so anyone who owns an MC-101 can dump their own firmware, run the command below, and get the identical 30-block layout as a starting point for their own analysis. Its only inputs are the files the sections above produce — `vendor/mc101_sys_v182/dumps/bootrom_full_16k.bin`, `dumps/physical_sector0_768k.bin`, and the `extracts/` outputs (`App1_Main_decrypted.bin`, the Core 1 `idm1.bin`/`sdram1.bin`, the decrypted `App0_UPD` payload) — so your own extract yields your own map. Recreate it freely.
- **The documentation is not reproducible.** Function names, plate and EOL comments, global-structure notes and the analysis records are the product of hundreds of hours of work across 207 documentation batches. The generator writes none of it, so there is no command that rebuilds it. `ghidra_project/` is therefore **git-tracked**, and the committed copy is the only record of that work. Never treat it as a disposable build artifact: deleting it and regenerating destroys the documentation permanently. If you want a clean slate, keep the tracked project intact and point a separate `project_location` at your own extract.

The verified 30-block memory map can be rebuilt from the vendor artifacts with Ghidra 12.1.2 and PyGhidra 3.1.0. If Ghidra is installed somewhere other than the default path below, set `GHIDRA_INSTALL` (and optionally `PYGHIDRA_PYTHON`) first:

```bash
R="$(git rev-parse --show-toplevel)"; I="${GHIDRA_INSTALL:-$HOME/dev/reverse-engineering/tools/ghidra_12.1.2_PUBLIC}"; PY="${PYGHIDRA_PYTHON:-$HOME/.config/ghidra/$(basename "$I")/venv/bin/python3}"; "$PY" -c 'import sys,tempfile; from pathlib import Path; import pyghidra; I=Path(sys.argv[1]); R=Path(sys.argv[2]); T=Path(tempfile.gettempdir())/"MC101_sys_v182"; P=R/"ghidra_project"; T.write_bytes(b"\0"*4); pyghidra.start(install_dir=I); pyghidra.run_script(T,R/"tools/ghidra/setup_ghidra_layout.py",project_location=P,project_name="MC101_sys_v182",script_args=[str(R),"--clean"],analyze=False,lang="ARM:LE:32:Cortex",loader="ghidra.app.util.opinion.BinaryLoader",program_name="MC101_sys_v182",nested_project_location=False,install_dir=I)' "$I" "$R"
```

This creates or rebuilds `ghidra_project/MC101_sys_v182.gpr` (and the adjacent `.rep` directory). The `--clean` argument removes any existing memory blocks first, so the command is idempotent with respect to the **memory map**. The resulting program is `MC101_sys_v182` with language `ARM:LE:32:Cortex` and 30 memory blocks (24 physical plus 6 overlays).

The command builds layout only: it runs with `analyze=False`, writes no function names, comments, bookmarks, or typedefs, and reproduces none of the documentation. The documentation lives inside the project's data store (`.rep/idata/00/~*.db/db.*.gbf`), which is why the directory is committed rather than ignored — the previous blanket `ghidra_project/` ignore rule hid that work. Ghidra's transient files are ignored instead: locks (`*.lock*`), journals and backups (`*.bak`), scratch files (`tmp*`), and the empty `.rep/user/` layout. Note that `.rep/temp/` and `~journal.dat` are not matched by those rules — a `temp` directory is not covered by `tmp*` — so stage project changes explicitly rather than with `git add -A`. Everything else under `ghidra_project/` is tracked.

Tracking this work has a cost. The committed payload is 149 MB of binary GBF across three program streams, which zlib-compresses to ~54 MB: that commit grew `.git` from 230 MB to 284 MB. Ghidra rewrites these streams wholesale when the program is saved, and there is little for delta compression to reuse between versions, so expect a comparable cost on each project commit — commit at documentation milestones rather than after every script run.

The working analysis copy in that project is the flat import **`App1_Main_decrypted.bin`**, which carries the same layout (30 script blocks plus 4 hand-added segments: `C0_SDRAM_APP1_shifted@0x602F0000`, `C0_SDRAM_APP1.split.split@0x60300000`, `EXT_0A180000@0x0A180000`, `KernelCtl@0x41100000`) and is the **only program open in the GhidraMCP server** (127.0.0.1:8089). It is the sole documentation target — the project's third program, `RPG68_C0A_clean_decrypted.bin`, is the MC-707 (RPG68) sibling firmware, kept as a read-only cross-reference. See `docs/toolchain_fingerprint_ac5.md` §0 for the full scope rules. Per-segment documentation coverage can be re-probed live with `python3 tools/ghidra/coverage_probe.py`.

---

## License

Copyright 2026 Ed Coffey

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0. If a copy of the MPL was not distributed with this
file, You can obtain one at https://mozilla.org/MPL/2.0/.

