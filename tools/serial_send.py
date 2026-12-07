#!/usr/bin/env python3
"""Push a firmware container to the MC-1R1 debug console over CDC-ACM serial.

Speaks the `mc1r1_shared::console` wire protocol:

    send <path> <len> <crc32-hex>   -> device replies "DATA <offset>"
    frames: [u32 LE offset][u32 LE len][payload]  (len <= 4096)
    terminator: [0][0xFFFFFFFF]     -> device replies "OK saved" / "ERR ..."

Usage:
    python3 tools/serial_send.py /dev/ttyACM1 mc1r1-0.bin \
        /firmware/mc1r1/MC1R1-0.BIN

The device publishes to the final path only after a full byte count + CRC
verify, so an aborted run never breaks the boot image. Pair with:
    echo reboot > /dev/ttyACM1   (after the OK)
"""
import binascii
import struct
import sys
import time

FRAME_HDR = 8
FRAME_MAX = 4096
FRAME_END = 0xFFFFFFFF


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    port, local, remote = sys.argv[1:4]

    data = open(local, "rb").read()
    crc = binascii.crc32(data) & 0xFFFFFFFF
    line = f"send {remote} {len(data)} {crc:08X}\r\n".encode()

    import serial  # pip install pyserial

    ser = serial.Serial(port, baudrate=0, timeout=2)  # baud ignored on CDC
    ser.reset_input_buffer()
    ser.write(line)

    deadline = time.time() + 30
    while True:  # wait for the first DATA prompt
        ln = ser.readline()
        if not ln and time.time() > deadline:
            print("timeout waiting for DATA", file=sys.stderr)
            return 1
        s = ln.decode(errors="replace").strip()
        if s.startswith("DATA"):
            break
        if s:
            print("dev:", s)

    t0 = time.monotonic()
    off = int(s.split()[1])
    while off < len(data):
        chunk = data[off : off + FRAME_MAX]
        # Coalesce header + payload into a single USB write (PktStream handles
        # arbitrary packet boundaries).
        ser.write(struct.pack("<II", off, len(chunk)) + chunk)
        # Non-blocking resync check: the device answers "DATA <n>" only on
        # offset mismatch; any pending bytes are drained here.
        if ser.in_waiting:
            s2 = ser.readline().decode(errors="replace").strip()
            if s2.startswith("DATA"):
                off = int(s2.split()[1])
                print("resync to", off)
                continue
            print("dev:", s2)
        off += len(chunk)
        if off % (512 * 1024) < FRAME_MAX:
            print(f"{off * 100 // len(data)}%")

    ser.write(struct.pack("<II", 0, FRAME_END))
    # The device verifies CRC then publishes .NEW -> final at SD write
    # speed: multi-MiB copies take tens of seconds. Be patient (#829).
    ser.timeout = 60
    while True:
        ln = ser.readline()
        if not ln:
            print("timeout waiting for result", file=sys.stderr)
            return 1
        s = ln.decode(errors="replace").strip()
        print("dev:", s)
        # "OK verify (publishing/saving)" is an intermediate progress reply.
        if s.startswith(("OK", "ERR")) and "publishing" not in s and "saving" not in s:
            dt = max(time.monotonic() - t0, 1e-3)
            print(f"done: {len(data)} B in {dt:.2f}s ({len(data) / dt / 1024:.1f} KB/s)")
            return 0 if s.startswith("OK") else 1


if __name__ == "__main__":
    sys.exit(main())
