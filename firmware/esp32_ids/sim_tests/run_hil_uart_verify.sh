#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PORT="${1:-/dev/ttyUSB0}"
GEN_BIN="${2:-/tmp/build_ids_core_rel/tests/gen_wire_vectors}"

if [[ ! -e "$PORT" ]]; then
  echo "Serial device not found: $PORT"
  exit 1
fi

if [[ ! -x "$GEN_BIN" ]]; then
  cmake -S "$ROOT_DIR/libs/ids_core_embedded" -B /tmp/build_ids_core_rel -DCMAKE_BUILD_TYPE=Release
  cmake --build /tmp/build_ids_core_rel --target gen_wire_vectors -j4
  GEN_BIN="/tmp/build_ids_core_rel/tests/gen_wire_vectors"
fi

VECTORS_FILE="/tmp/hil_esp32_vectors.txt"
HIL_LOG="/tmp/hil_esp32_console.log"
HIL_AUDIT="/tmp/hil_esp32_audit.log"
"$GEN_BIN" --raw-hex > "$VECTORS_FILE"

python3 - "$PORT" "$VECTORS_FILE" "$HIL_LOG" <<'PYEOF'
import fcntl
import os
import select
import struct
import sys
import termios
import time

port, vec_path, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(vec_path, "r") as f:
    vectors = [line.strip() for line in f if line.strip()]

fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
try:
    attrs = termios.tcgetattr(fd)
    attrs[0] = 0  # iflag
    attrs[1] = 0  # oflag
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] = 0  # lflag
    attrs[4] = termios.B115200
    attrs[5] = termios.B115200
    attrs[6][termios.VMIN] = 0
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)

    # Pulse EN (RTS) to hard-reset ESP32 cleanly while holding IO0 (DTR) high
    TIOCM_DTR = 0x002
    TIOCM_RTS = 0x004
    def set_lines(dtr, rts):
        bits = struct.unpack("I", fcntl.ioctl(fd, termios.TIOCMGET, struct.pack("I", 0)))[0]
        bits = (bits | TIOCM_DTR) if dtr else (bits & ~TIOCM_DTR)
        bits = (bits | TIOCM_RTS) if rts else (bits & ~TIOCM_RTS)
        fcntl.ioctl(fd, termios.TIOCMSET, struct.pack("I", bits))

    # Note on CP210x auto-reset circuit: DTR=0, RTS=1 pulls EN low without pulling IO0 low
    set_lines(False, True)
    time.sleep(0.1)
    set_lines(False, False)

    captured = bytearray()
    def drain(duration_s):
        end = time.monotonic() + duration_s
        while time.monotonic() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if fd in r:
                try:
                    chunk = os.read(fd, 4096)
                    if chunk:
                        captured.extend(chunk)
                except BlockingIOError:
                    pass

    # Wait for ESP32 boot banner
    drain(1.4)

    for idx, line in enumerate(vectors):
        os.write(fd, (line + "\n").encode("ascii"))
        print(f"[HIL TX {idx+1}/{len(vectors)}] {line[:42]}...")
        drain(0.35)

    # Wait >1.5s for hardware/companion heartbeat timeout
    drain(2.0)

    text = captured.decode("utf-8", errors="replace")
    with open(log_path, "w") as out:
        out.write(text)
    print(text)
finally:
    os.close(fd)
PYEOF

grep -a "^AUDIT:" "$HIL_LOG" | sed 's/^AUDIT://' | tr -d '\r' > "$HIL_AUDIT" || true

echo "=== Verifying Physical ESP32 Silicon Detections ==="
test -s "$HIL_AUDIT"
grep -aq "ESP32 IDS Ready" "$HIL_LOG"
grep -aq "INIT -> MONITORING | STO=1" "$HIL_LOG"
grep -aq "WIRE_REPLAY" "$HIL_LOG"
grep -aq "ROGUE_BOUNDS" "$HIL_LOG"
grep -aq "WATCHDOG_TIMEOUT" "$HIL_LOG"

if [[ -x "$ROOT_DIR/install/ids_core/lib/ids_core/verify_audit_log" ]]; then
  "$ROOT_DIR/install/ids_core/lib/ids_core/verify_audit_log" "$HIL_AUDIT"
fi
echo "✅ PHYSICAL ESP32 HARDWARE-IN-THE-LOOP (HIL) PASSED ALL CHECKS!"
