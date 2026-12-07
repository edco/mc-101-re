#!/usr/bin/env python3
#
# Copyright 2026 Ed Coffey
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
"""
extract_roland_packages.py - Extract / decrypt Roland sibling update packages.

Processes the non-MC-101/707 vendor packages:

    fantom678ex_sys_v111   FANTOM_UPA.BIN
    gp9_9m_sys_v108        R080_UPA.BIN
    hplx_sys_v115          R066_UPA.BIN
    integra7_sys_121       integra7_up.bin
    jupiter08nvision_sys_v101  BQ7_UPA_up.bin

Each outer archive is a POSIX tar containing per-core update containers.  Every
inner container is classified and, when encrypted, decrypted with the key table
from the MC-101 Silicon Boot ROM (slot 0xB6 for App1_Main, 0xB5 for App0_UPD).

Outputs are written to vendor/<package>/extracts/ :

    _outer/                 raw tar extraction (inner containers)
    <container-stem>/       header.bin / *.enc / footer.bin / *_decrypted.bin
                            or unpacked QSPI / FAT / LZSS sub-files
    summary.json            machine-readable per-package report
    ENCRYPTION_SUMMARY.md   human-readable per-package report

A combined report is written to docs/sibling_package_extraction_summary.md.
"""

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from decrypt_c0a import derive_3des_key, decrypt_firmware  # noqa: E402
from lzss_roland import decompress_file  # noqa: E402

BOOTROM = ROOT / "vendor/mc101_sys_v182/dumps/bootrom_full_16k.bin"

PACKAGES = {
    "fantom678ex_sys_v111": {
        "archives": ["FANTOM_UPA.BIN"],
        "ancillary": ["_DATA", "update"],
    },
    "gp9_9m_sys_v108": {"archives": ["R080_UPA.BIN"]},
    "hplx_sys_v115": {"archives": ["R066_UPA.BIN"]},
    "integra7_sys_121": {"archives": ["integra7_up.bin"]},
    "jupiter08nvision_sys_v101": {"archives": ["BQ7_UPA_up.bin"]},
}


def u32(b, o=0):
    return struct.unpack("<I", b[o:o + 4])[0]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def clean_qspi_name(raw_name):
    """Reconstruct a filename truncated to the 16-byte TOC name field."""
    name = raw_name
    if len(name) == 16:
        if name.endswith(".bi"):
            name += "n"
        elif name.endswith(".b"):
            name += "in"
        elif name.endswith("."):
            name += "bin"
        elif "." not in name:
            name += ".bin"
    return name


def footer_info(data):
    """Parse the standard Roland 48-byte build string / 4-byte CRC trailer."""
    info = {"build_string": None, "crc_valid": False}
    if len(data) < 0x34:
        return info
    expected = u32(data, len(data) - 0x34)
    actual = zlib.crc32(data[:-0x34])
    info["build_string"] = (
        data[-0x30:].decode("latin1", "replace").rstrip("\x00 \r\n")
    )
    info["expected_crc32"] = f"0x{expected:08x}"
    info["actual_crc32"] = f"0x{actual:08x}"
    info["crc_valid"] = expected == actual
    return info


def detect_type(data):
    n = len(data)
    # App executable container
    if n >= 0x60:
        name = data[:16].split(b"\x00")[0]
        ctrl = u32(data, 0x54)
        plen = u32(data, 0x44)
        if (name.startswith(b"App") and all(32 <= c < 127 for c in name)
                and (ctrl & 0xFFFF) in (0, 1) and 0 < plen <= n):
            return "APP"
    if n >= 0x24 and data[0x20:0x24] == b"QSPI":
        return "QSPI"
    if n >= 3 and data[:3] == b"\xEB\x3C\x90":
        return "FAT"
    if n >= 0x23 and data[0x20:0x23] == b"\xEB\x3C\x90":
        return "FAT_HDR"
    if n >= 10 and data[:1] == b":" and all(
            c in b"0123456789ABCDEFabcdef:\r\n" for c in data[:64]):
        return "IHEX"
    if n >= 0x20:
        w0, w1 = u32(data, 0), u32(data, 4)
        # LZSS wrapper: footer offset, uncompressed size, zero padding
        if 0x20 < w0 <= n and w1 > 0 and data[0x0C:0x20] == bytes(0x14):
            return "LZSS"
        # Raw image with 0x20-byte "size-0x30" header
        if w0 == n - 0x30 and data[4:0x20] == bytes(0x1C):
            return "RAW_HDR"
    # ESC2 / SSC raw image: big-endian (size - 0x30) at offset 0
    if n >= 0x30 and struct.unpack(">I", data[:4])[0] == n - 0x30:
        return "ESCC2"
    sp, rv = u32(data, 0), u32(data, 4)
    if (sp >> 24) in (0x20, 0x21) and (rv >> 24) == 0x08:
        return "ARM"
    return "UNKNOWN"


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def process_app(data, outdir, rec):
    name = data[:16].split(b"\x00")[0].decode("latin1")
    plen = u32(data, 0x44)
    ctrl = u32(data, 0x54)
    enc = (ctrl & 0xFF) == 1
    key_idx = (ctrl >> 24) & 0xFF
    mode = (ctrl >> 16) & 0xFF
    payload = data[0x60:0x60 + plen]

    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "header.bin").write_bytes(data[:0x60])
    (outdir / f"{name}.enc").write_bytes(payload)
    (outdir / "footer.bin").write_bytes(data[0x60 + plen:])

    outputs = ["header.bin", f"{name}.enc", "footer.bin"]
    dec_status = "not encrypted"
    first_word = None
    if enc:
        key = derive_3des_key(str(BOOTROM), key_idx=key_idx)
        plain = decrypt_firmware(payload, key)
        (outdir / f"{name}_decrypted.bin").write_bytes(plain)
        outputs.append(f"{name}_decrypted.bin")
        first_word = u32(plain, 0)
        dec_status = "decrypted"
    else:
        (outdir / f"{name}_payload.bin").write_bytes(payload)
        outputs.append(f"{name}_payload.bin")

    manifest = {
        "container_filename": rec["container"],
        "format": "Roland App executable container",
        "header": {
            "app_name": name,
            "build_timestamp": data[16:32].split(b"\x00")[0].decode("latin1", "replace"),
            "version": data[32:44].split(b"\x00")[0].decode("latin1", "replace"),
            "flash_source": f"0x{u32(data, 0x40):08x}",
            "payload_len_bytes": plen,
            "load_destination": f"0x{u32(data, 0x48):08x}",
            "entry_point": f"0x{u32(data, 0x30):08x}",
            "crypto_ctrl": f"0x{ctrl:08x}",
            "encrypted": enc,
            "cipher": "3DES-ECB (3-key)" if mode == 2 else f"mode {mode}",
            "key_index": f"0x{key_idx:02x}" if enc else None,
        },
        "footer": footer_info(data),
        "decryption": dec_status,
        "first_plaintext_word": f"0x{first_word:08x}" if first_word is not None else None,
        "extracted_files": outputs,
    }
    write_json(outdir / "manifest.json", manifest)

    rec.update({
        "encrypted": enc,
        "cipher": "3DES-ECB (3-key)" if enc else None,
        "key_index": f"0x{key_idx:02x}" if enc else None,
        "decryption": dec_status,
        "outputs": [str((outdir / o).relative_to(outdir.parent.parent)) for o in outputs],
        "first_plaintext_word": manifest["first_plaintext_word"],
        "build_string": manifest["footer"]["build_string"],
    })
    return rec


def process_qspi(data, outdir, rec, label="QSPI"):
    entry_size, num_files = u32(data, 0x28), u32(data, 0x2C)
    outdir.mkdir(parents=True, exist_ok=True)
    files = []
    for i in range(num_files):
        e = data[0x30 + i * entry_size:0x30 + (i + 1) * entry_size]
        raw_name = e[:16].split(b"\x00")[0].decode("latin1")
        name = clean_qspi_name(raw_name)
        off, length, csum, reserved = struct.unpack("<IIII", e[16:32])
        payload = data[off:off + length]
        target = outdir / name
        target.write_bytes(payload)
        files.append({
            "index": i,
            "name": name,
            "raw_name": raw_name,
            "offset": f"0x{off:08x}",
            "size_bytes": length,
            "checksum_field": f"0x{csum:04x}",
            "reserved": reserved,
            "sha256": sha256(payload),
        })
    manifest = {
        "container_filename": rec["container"],
        "format": f"Roland {label} filesystem image (unencrypted)",
        "footer": footer_info(data),
        "toc": {"num_files": num_files, "entry_size": entry_size, "files": files},
    }
    write_json(outdir / "manifest.json", manifest)
    rec.update({
        "encrypted": False,
        "cipher": None,
        "key_index": None,
        "decryption": "not encrypted (plain QSPI image)",
        "inner_files": num_files,
        "outputs": [str((outdir / f["name"]).relative_to(outdir.parent.parent)) for f in files],
        "build_string": manifest["footer"]["build_string"],
    })
    return rec


def process_fat(data, outdir, rec, fs_offset=0):
    outdir.mkdir(parents=True, exist_ok=True)
    files_dir = outdir / "files"
    if files_dir.exists():
        shutil.rmtree(files_dir)
    files_dir.mkdir(parents=True)
    tmp_path = None
    if fs_offset:
        # Container has a 0x20-byte size header; the FAT image ends before the
        # 48-byte build string at (len - 0x30).
        import tempfile
        fd, tmp_path = tempfile.mkstemp(suffix=".fat", dir="/tmp/opencode")
        os.close(fd)
        Path(tmp_path).write_bytes(data[fs_offset:len(data) - 0x30])
        image_path = tmp_path
    else:
        image_path = str(rec["_path"])
    try:
        subprocess.run(["7z", "x", "-y", f"-o{files_dir}", image_path],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        extracted = [p for p in files_dir.rglob("*") if p.is_file()]
        ok = True
    except Exception as exc:  # pragma: no cover - depends on 7z presence
        extracted = []
        ok = False
        print(f"    [!] FAT extraction failed: {exc}")
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    manifest = {
        "container_filename": rec["container"],
        "format": "Roland FAT16 filesystem image (unencrypted)",
        "filesystem_offset": f"0x{fs_offset:02x}",
        "footer": footer_info(data),
        "extraction_tool": "7z",
        "extraction_ok": ok,
        "num_files": len(extracted),
    }
    write_json(outdir / "manifest.json", manifest)
    rec.update({
        "encrypted": False,
        "cipher": None,
        "key_index": None,
        "decryption": "not encrypted (plain FAT image)",
        "inner_files": len(extracted),
        "outputs": [str(files_dir.relative_to(outdir.parent.parent))],
        "build_string": manifest["footer"]["build_string"],
    })
    return rec


def process_lzss(data, outdir, rec):
    outdir.mkdir(parents=True, exist_ok=True)
    out, meta = decompress_file(rec["_path"])
    dec_path = outdir / f"{Path(rec['container']).stem}_decompressed.bin"
    dec_path.write_bytes(out)
    footer_str = meta["footer"].decode("latin1", "replace").rstrip("\x00 \r\n")
    outputs = [str(dec_path.relative_to(outdir.parent.parent))]
    inner = None
    if out[0x20:0x24] == b"QSPI":
        files_dir = outdir / "files"
        files_dir.mkdir(exist_ok=True)
        entry_size, num_files = u32(out, 0x28), u32(out, 0x2C)
        files = []
        for i in range(num_files):
            e = out[0x30 + i * entry_size:0x30 + (i + 1) * entry_size]
            raw_name = e[:16].split(b"\x00")[0].decode("latin1")
            name = clean_qspi_name(raw_name)
            off, length, csum, reserved = struct.unpack("<IIII", e[16:32])
            payload = out[off:off + length]
            (files_dir / name).write_bytes(payload)
            files.append({"index": i, "name": name, "offset": f"0x{off:08x}",
                          "size_bytes": length, "checksum_field": f"0x{csum:04x}"})
            outputs.append(str((files_dir / name).relative_to(outdir.parent.parent)))
        inner = {"format": "QSPI", "num_files": num_files, "files": files}
    manifest = {
        "container_filename": rec["container"],
        "format": "Roland LZSS-compressed wrapper (unencrypted)",
        "wrapper": {
            "compressed_size": meta["compressed_size"],
            "uncompressed_size": meta["uncompressed_size"],
            "footer_offset": f"0x{meta['footer_offset']:08x}",
            "aux_word": f"0x{meta['aux_word']:08x}",
        },
        "build_string": footer_str,
        "decompressed_file": dec_path.name,
        "decompressed_sha256": sha256(out),
        "inner": inner,
    }
    write_json(outdir / "manifest.json", manifest)
    rec.update({
        "encrypted": False,
        "cipher": None,
        "key_index": None,
        "decryption": "not encrypted (LZSS-compressed; decompressed successfully)",
        "inner_files": inner["num_files"] if inner else 0,
        "outputs": outputs,
        "build_string": footer_str,
        "uncompressed_size": meta["uncompressed_size"],
    })
    return rec


def process_raw(data, outdir, rec, kind):
    outdir.mkdir(parents=True, exist_ok=True)
    if kind == "RAW_HDR":
        payload = data[0x20:len(data) - 0x30]
        target = outdir / f"{Path(rec['container']).stem}_payload.bin"
        target.write_bytes(payload)
        rec["outputs"] = [str(target.relative_to(outdir.parent.parent))]
        rec["payload_size"] = len(payload)
        fmt = "Raw image with 0x20-byte size header (unencrypted)"
    elif kind == "ESCC2":
        target = outdir / rec["container"]
        target.write_bytes(data)
        rec["outputs"] = [str(target.relative_to(outdir.parent.parent))]
        rec["payload_size"] = len(data)
        fmt = "Roland ESC2/SSC raw engine image (unencrypted)"
    else:  # ARM / IHEX
        target = outdir / rec["container"]
        target.write_bytes(data)
        rec["outputs"] = [str(target.relative_to(outdir.parent.parent))]
        rec["payload_size"] = len(data)
        fmt = "Raw ARM firmware image (unencrypted)" if kind == "ARM" else "Intel HEX (unencrypted)"
    # ARM / IHEX images do not carry a Roland build-string trailer.
    build_string = (footer_info(data)["build_string"]
                    if kind in ("RAW_HDR", "ESCC2") else None)
    manifest = {
        "container_filename": rec["container"],
        "format": fmt,
        "size_bytes": len(data),
        "build_string": build_string,
    }
    write_json(outdir / "manifest.json", manifest)
    rec.update({
        "encrypted": False,
        "cipher": None,
        "key_index": None,
        "decryption": "not encrypted",
        "build_string": manifest["build_string"],
    })
    return rec


def process_container(path, out_root):
    data = path.read_bytes()
    stem = path.stem
    if stem.endswith("_up"):
        stem = stem[:-3]
    outdir = out_root / stem
    rec = {
        "container": path.name,
        "size_bytes": len(data),
        "_path": str(path),
        "extract_dir": str(outdir),
    }
    kind = detect_type(data)
    rec["type"] = kind
    if kind == "APP":
        process_app(data, outdir, rec)
    elif kind == "QSPI":
        process_qspi(data, outdir, rec)
    elif kind == "FAT":
        process_fat(data, outdir, rec)
    elif kind == "FAT_HDR":
        process_fat(data, outdir, rec, fs_offset=0x20)
    elif kind == "LZSS":
        process_lzss(data, outdir, rec)
    elif kind in ("RAW_HDR", "ESCC2", "ARM", "IHEX"):
        process_raw(data, outdir, rec, kind)
    else:
        rec.update({"encrypted": None, "decryption": "unrecognised container"})
    rec.pop("_path", None)
    return rec


def process_ancillary(pkg_dir, names):
    out = []
    for name in names:
        p = pkg_dir / name
        if not p.exists():
            continue
        data = p.read_bytes()
        head = data[:16]
        if head.startswith(b"Salted__"):
            kind = "OpenSSL salted ciphertext (password unknown)"
            status = "could not decrypt (no password)"
            enc = True
        elif data[257:262] == b"ustar" or b"ustar" in data[:1024]:
            kind = "POSIX tar archive (factory data, not firmware)"
            status = "not encrypted"
            enc = False
        else:
            kind = "unknown ancillary file"
            status = "not encrypted"
            enc = False
        out.append({"file": name, "size_bytes": p.stat().st_size,
                    "type": kind, "encrypted": enc, "status": status})
    return out


def extract_archives(pkg_dir, archives, outer_dir):
    outer_dir.mkdir(parents=True, exist_ok=True)
    for arc in archives:
        src = pkg_dir / arc
        if not src.exists():
            print(f"    [!] missing archive {src}")
            continue
        print(f"    [*] extracting {arc} ...")
        with tarfile.open(src, "r:") as tf:
            try:
                tf.extractall(outer_dir, filter="fully_trusted")
            except TypeError:  # Python < 3.11.4
                tf.extractall(outer_dir)
    return sorted(p for p in outer_dir.rglob("*") if p.is_file())


def render_markdown(pkg, records, ancillary):
    lines = [f"# {pkg} - extraction & encryption summary", ""]
    lines.append("| Container | Type | Encrypted | Key | Decryption | Inner files | Build string |")
    lines.append("|---|---|---|---|---|---|---|")
    for r in records:
        key = r.get("key_index") or "-"
        enc = "yes" if r.get("encrypted") else ("no" if r.get("encrypted") is False else "?")
        inner = r.get("inner_files", "-")
        bs = (r.get("build_string") or "").strip()
        if len(bs) > 46:
            bs = bs[:43] + "..."
        lines.append(
            f"| `{r['container']}` | {r['type']} | {enc} | {key} | "
            f"{r.get('decryption', '-')} | {inner} | {bs} |"
        )
    if ancillary:
        lines += ["", "## Ancillary files", ""]
        lines.append("| File | Type | Encrypted | Status |")
        lines.append("|---|---|---|---|")
        for a in ancillary:
            lines.append(f"| `{a['file']}` | {a['type']} | "
                         f"{'yes' if a['encrypted'] else 'no'} | {a['status']} |")
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--package", action="append", choices=sorted(PACKAGES),
                    help="limit to one or more packages")
    args = ap.parse_args()

    selected = args.package or list(PACKAGES)
    combined = ["# Roland sibling firmware packages - extraction & encryption summary", ""]
    combined.append("All encrypted App containers use 3-key 3DES-ECB with keys taken "
                    "from the MC-101 Silicon Boot ROM key table at `0x012023B0`.")
    combined.append("")

    for pkg in selected:
        cfg = PACKAGES[pkg]
        pkg_dir = ROOT / "vendor" / pkg
        out_root = pkg_dir / "extracts"
        print("=" * 78)
        print(f"[*] {pkg}")
        print("=" * 78)
        inner_files = extract_archives(pkg_dir, cfg["archives"], out_root / "_outer")
        records = []
        for f in inner_files:
            print(f"    [*] {f.name}")
            rec = process_container(f, out_root)
            records.append(rec)
            print(f"        -> {rec['type']:8s} {rec.get('decryption')}")
        ancillary = process_ancillary(pkg_dir, cfg.get("ancillary", []))
        write_json(out_root / "summary.json", {"package": pkg, "containers": records,
                                               "ancillary": ancillary})
        md = render_markdown(pkg, records, ancillary)
        (out_root / "ENCRYPTION_SUMMARY.md").write_text(md)
        combined.append(md.replace(f"# {pkg}", f"## {pkg}", 1))
        combined.append("")

    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/sibling_package_extraction_summary.md").write_text("\n".join(combined))
    print("=" * 78)
    print(f"[✓] combined report: {ROOT / 'docs/sibling_package_extraction_summary.md'}")


if __name__ == "__main__":
    main()
