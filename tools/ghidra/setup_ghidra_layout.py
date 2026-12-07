#@runtime PyGhidra
#@category MC101
#@description Create the verified MC-101 Core 0 / Core 1 memory map, using overlays for time-multiplexed address collisions.
"""
setup_ghidra_layout.py

Import/create an empty program with language ARM:LE:32:Cortex (e.g. in a
sibling `../mc-101-ghidra/ghidra_project` directory), then run this
script. It creates initialized blocks from the verified artifact slices and
uninitialized blocks for BSS, reserved, and MMIO regions.

Overlays are used for addresses reused at different boot stages:
  0x00000000  cold-boot flash stub / C0 ITCM alias / C1 ITCM alias
  0x01000000  App0 boot image / App1 ITCM image / QSPI0 C0C file view
  0x60000000  App1 runtime / App0_UPD recovery image

Usage:
  Ghidra: Tools > MC101 > Setup Ghidra Layout
  Script args (optional):
    <repo-root>   repository root (default: auto-detect or $MC101_REPO)
    --clean       remove every existing memory block before creating the map
"""

import os
import struct

from java.io import FileInputStream

try:
    _log = println
except NameError:  # pragma: no cover - only when imported outside Ghidra
    _log = print

try:
    _MON = monitor
except NameError:  # pragma: no cover
    from ghidra.util.task import TaskMonitor
    _MON = TaskMonitor.DUMMY


def _find_repo():
    args = [str(a) for a in getScriptArgs()]
    for a in args:
        if a.startswith("--"):
            continue
        p = os.path.abspath(a)
        if os.path.isdir(os.path.join(p, "vendor", "mc101_sys_v182")):
            return p
    env = os.environ.get("MC101_REPO")
    if env and os.path.isdir(os.path.join(env, "vendor", "mc101_sys_v182")):
        return os.path.abspath(env)
    starts = []
    if "__file__" in globals():
        starts.append(os.path.dirname(os.path.abspath(__file__)))
    starts.append(os.getcwd())
    for start in starts:
        p = start
        for _ in range(8):
            if os.path.isdir(os.path.join(p, "vendor", "mc101_sys_v182")):
                return p
            parent = os.path.dirname(p)
            if parent == p:
                break
            p = parent
    raise RuntimeError(
        "Could not find repo root. Pass it as a script arg or set MC101_REPO."
    )


REPO = _find_repo()
V = os.path.join(REPO, "vendor", "mc101_sys_v182")

p_bootrom = os.path.join(V, "dumps", "bootrom_full_16k.bin")
p_sector0 = os.path.join(V, "dumps", "physical_sector0_768k.bin")
p_app0 = os.path.join(V, "extracts", "sector0", "part2_app0_bootloader.bin")
p_app0upd = os.path.join(V, "extracts", "sector0", "App0_UPD", "App0_UPD_decrypted.bin")
p_app1 = os.path.join(V, "extracts", "RPG69_C0A", "App1_Main_decrypted.bin")
p_idm1 = os.path.join(V, "extracts", "RPG69_C1A", "idm1.bin")
p_sdram1 = os.path.join(V, "extracts", "RPG69_C1A", "sdram1.bin")
p_c1a = os.path.join(V, "RPG69_C1A_up.bin")
p_c1c = os.path.join(V, "RPG69_C1C_up.bin")
p_c0c = os.path.join(V, "RPG69_C0C_up.bin")


def _b(name, kind, path, off, length, vma, overlay, perm, vol=False, comment=""):
    r, w, x = perm
    return (name, kind, path, off, length, vma, overlay, r, w, x, vol, comment)


# (name, kind, source, file-offset, length, VMA, overlay, R, W, X, volatile, comment)
SPECS = [
    # --- Core 0 physical blocks (App1 runtime view) ---
    _b("BOOTROM_01200000", "init", p_bootrom, 0x0, 0x4000, 0x01200000,
       False, (1, 0, 1), comment="Boot ROM. SP=0x01060000 reset=0x012000D0 poll=0x012001BA"),
    _b("C0_ITCM_VECTORS", "init", p_app1, 0x31279C, 0x400, 0x01000000,
       False, (1, 0, 1), comment="App1 vector table. SP=0x01050800 reset=0x60000001 VTOR=0x01000000"),
    _b("C0_ITCM_KERNEL", "init", p_app1, 0x312B9C, 0x42CA0, 0x01000400,
       False, (1, 0, 1), comment="App1 ITCM kernel. CRT0 copy src 0x60312B9C"),
    _b("C0_ITCM_BSS", "zero", None, 0, 0xCF60, 0x010430A0, False, (1, 1, 0),
       comment="ITCM BSS to 0x01050000"),
    _b("C0_ITCM_STACK", "zero", None, 0, 0x800, 0x01050000, False, (1, 1, 0),
       comment="Stack grows down from MSP 0x01050800"),
    _b("C0_ITCM_RESERVED", "zero", None, 0, 0xF800, 0x01050800, False, (1, 1, 0),
       comment="Reserved to 0x01060000"),
    _b("C0_ITCM_FREE", "zero", None, 0, 0x20000, 0x01060000, False, (1, 1, 0),
       comment="Unused ITCM to 0x01080000"),
    _b("C0_SDRAM_APP1", "init", p_app1, 0x0, 0x3565B0, 0x60000000,
       False, (1, 0, 1), comment="App1_Main image. Flash LMA 0x000C0060"),
    _b("C0_SDRAM_BSS", "zero", None, 0, 0x809A50, 0x603565B0, False, (1, 1, 0),
       comment="BSS to 0x60B60000. Runtime zero begins 0x6031279C"),
    _b("C0_SDRAM_61700000", "zero", None, 0, 0xAC40, 0x61700000, False, (1, 1, 0),
       comment="Zeroed by App1 scatter entry [8]"),
    _b("C0_SDRAM_61800000", "zero", None, 0, 0x7C5890, 0x61800000, False, (1, 1, 0),
       comment="Zeroed by App1 scatter entry [9]"),
    _b("C0_SRAM_DATA", "init", p_app1, 0x35583C, 0xD3C, 0x20000000,
       False, (1, 1, 0), comment="CRT0 copy src 0x6035583C"),
    _b("C0_SRAM_BSS", "zero", None, 0, 0x18EB8, 0x20000D3C, False, (1, 1, 0),
       comment="Zeroed by App1 scatter entry [11]"),
    _b("SHARED_SRAM_20019BF4", "zero", None, 0, 0x8F5D4, 0x20019BF4, False, (1, 1, 0),
       comment="Shared SRAM to C1 stack top 0x200A91C8"),
    _b("SHARED_SRAM_TOP", "zero", None, 0, 0x16E38, 0x200A91C8, False, (1, 1, 0),
       comment="Shared SRAM to 0x200C0000"),
    _b("PERIPH_40000000", "zero", None, 0, 0x100000, 0x40000000, False, (1, 1, 0),
       vol=True, comment="DMA 0x40001000, flash 0x40054000, 0x40048000, 0x40068000"),
    _b("CORTEX_E0000000", "zero", None, 0, 0x100000, 0xE0000000, False, (1, 1, 0),
       vol=True, comment="SCB/AIRCR/VTOR and CoreSight 0xE0043000"),

    # --- Core 1 physical blocks ---
    _b("C1_ITCM_IDM1", "init", p_idm1, 0x20, 0x3B064, 0x01100000,
       False, (1, 0, 1), comment="Core1 ITCM. SP=0x200A91C8 reset=0x01100DE4"),
    _b("C1_ITCM_TAIL", "zero", None, 0, 0x4F9C, 0x0113B064, False, (1, 1, 0),
       comment="To IPC base 0x01140000"),
    _b("C1_IPC_01140000", "zero", None, 0, 0x1000, 0x01140000, False, (1, 1, 0),
       vol=True, comment="C0/C1 IPC. Size assumed"),
    _b("C1_SDRAM_SDRAM1", "init", p_sdram1, 0x20, 0x389AFC, 0x61000000,
       False, (1, 0, 1), comment="Core1 SDRAM engine"),
    _b("C1_SDRAM_TAIL", "zero", None, 0, 0x376504, 0x61389AFC, False, (1, 1, 0),
       comment="To 0x61700000"),

    # --- QSPI1 XIP archives ---
    _b("QSPI1_C1A_0C000000", "init", p_c1a, 0x0, 0x3FFF60, 0x0C000000,
       False, (1, 0, 0), comment="QSPI1 C1A archive. idm1@0x1000 sdram1@0x3D000"),
    _b("QSPI1_C1C_0C400000", "init", p_c1c, 0x0, 0x3FFF60, 0x0C400000,
       False, (1, 0, 0), comment="QSPI1 C1C archive"),

    # --- Overlays for time-multiplexed addresses ---
    _b("OVL_BOOTSTUB_00000000", "init", p_sector0, 0x0, 0x2000, 0x0,
       True, (1, 0, 1), comment="Cold-boot flash stub. SP=0x01060000 reset=0x000000C0"),
    _b("OVL_APP0_01000000", "init", p_app0, 0x10, 0x3F30, 0x01000000,
       True, (1, 0, 1), comment="App0 BMC 0.10. reset=0x0100164C"),
    _b("OVL_APP0UPD_60000000", "init", p_app0upd, 0x0, 0x30850, 0x60000000,
       True, (1, 0, 1), comment="Recovery updater. First word is code"),
    _b("OVL_C0_ITCM_ALIAS_00000000", "init", p_app1, 0x31279C, 0x430A0, 0x0,
       True, (1, 0, 1), comment="Post-remap C0 ITCM alias"),
    _b("OVL_C1_ITCM_ALIAS_00000000", "init", p_idm1, 0x20, 0x3B064, 0x0,
       True, (1, 0, 1), comment="C1 local ITCM alias used for vector fetch"),
    _b("OVL_QSPI0_C0C_FILEVIEW_01000000", "init", p_c0c, 0x0, 0x7FFFE0, 0x01000000,
       True, (1, 0, 0), comment="QSPI0 C0C at FLASH offset 0x01000000. File view only"),
]

VERIFY = [
    ("Boot ROM", p_bootrom, 0x0, 0x01060000, 0x012000D1),
    ("Sector0 stub", p_sector0, 0x0, 0x01060000, 0x000000C1),
    ("App0 payload", p_app0, 0x10, 0x01060000, 0x0100164D),
    ("App1 ITCM vectors", p_app1, 0x31279C, 0x01050800, 0x60000001),
    ("Core1 idm1", p_idm1, 0x20, 0x200A91C8, 0x01100DE5),
]


def _addr(value):
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value)


def _skip(stream, offset):
    left = offset
    while left > 0:
        n = stream.skip(left)
        if n <= 0:
            raise IOError("could not skip to file offset 0x%X" % offset)
        left -= n


def _create(mem, spec):
    (name, kind, path, off, length, vma, overlay, r, w, x, vol, comment) = spec
    if mem.getBlock(name) is not None:
        _log("skip (exists): %s" % name)
        return False
    start = _addr(vma)
    if kind == "init":
        if not path or not os.path.isfile(path):
            raise IOError("missing source file: %s" % path)
        stream = FileInputStream(path)
        try:
            _skip(stream, off)
            blk = mem.createInitializedBlock(name, start, stream, length, _MON, overlay)
        finally:
            stream.close()
    else:
        blk = mem.createUninitializedBlock(name, start, length, overlay)
    blk.setPermissions(bool(r), bool(w), bool(x))
    if vol:
        blk.setVolatile(True)
    if comment:
        try:
            blk.setComment(comment)
        except Exception:
            pass
    _log("created %-7s %s" % ("overlay" if overlay else "physical", name))
    return True


def _verify_vectors():
    _log("\nVector table verification (from source files):")
    for label, path, off, sp, reset in VERIFY:
        try:
            with open(path, "rb") as f:
                f.seek(off)
                data = f.read(8)
            got_sp, got_reset = struct.unpack("<II", data)
            status = "PASS" if (got_sp == sp and got_reset == reset) else "MISMATCH"
            _log("  %-22s %-8s SP=0x%08X reset=0x%08X" %
                 (label, status, got_sp, got_reset))
        except Exception as exc:
            _log("  %-22s ERROR %s" % (label, exc))


def main():
    args = [str(a) for a in getScriptArgs()]
    clean = "--clean" in args

    _log("MC-101 repo: %s" % REPO)
    _log("Program language: %s" % currentProgram.getLanguageID())
    if "ARM" not in str(currentProgram.getLanguageID()):
        _log("WARNING: expected an ARM Cortex-M program (ARM:LE:32:Cortex)")

    mem = currentProgram.getMemory()
    tx = currentProgram.startTransaction("MC-101 memory layout")
    ok = False
    created = 0
    try:
        if clean:
            for blk in list(mem.getBlocks()):
                mem.removeBlock(blk, _MON)
            _log("removed all existing memory blocks")
        for spec in SPECS:
            if _create(mem, spec):
                created += 1
        ok = True
    finally:
        currentProgram.endTransaction(tx, ok)

    _log("\nCreated %d blocks" % created)
    _verify_vectors()


main()
