#!/usr/bin/env python3
"""One-shot MC-1R1 console command: open, read greeting, send, read replies."""
import sys, time
import serial

port = "/dev/ttyACM0"
cmd = sys.argv[1]
wait = float(sys.argv[2]) if len(sys.argv) > 2 else 2.0

ser = serial.Serial(port, baudrate=0, timeout=0.2)
time.sleep(0.4)                      # let the DTR-edge greeting stream
ser.reset_input_buffer()
ser.write(f"{cmd}\r\n".encode())
end = time.time() + wait
buf = b""
while time.time() < end:
    buf += ser.read(4096)
sys.stdout.write(buf.decode(errors="replace"))
sys.stdout.flush()
