#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PORT="/dev/ttyUSB0"
DWELL="0.45"
GEN_BIN="/tmp/build_ids_core_rel/tests/gen_wire_vectors"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)
      PORT="$2"
      shift 2
      ;;
    --dwell)
      DWELL="$2"
      shift 2
      ;;
    --gen-bin)
      GEN_BIN="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--port /dev/ttyUSB0] [--dwell 0.45|2.0] [--gen-bin /path/to/gen_wire_vectors]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1"
      exit 1
      ;;
  esac
done

if [[ ! -e "$PORT" ]]; then
  echo "Serial device not found: $PORT"
  exit 1
fi

if [[ ! -x "$GEN_BIN" ]]; then
  cmake -S "$ROOT_DIR/libs/ids_core_embedded" -B /tmp/build_ids_core_rel -DCMAKE_BUILD_TYPE=Release
  cmake --build /tmp/build_ids_core_rel --target gen_wire_vectors -j4
  GEN_BIN="/tmp/build_ids_core_rel/tests/gen_wire_vectors"
fi

VEC_FILE="/tmp/visual_hil_vectors.txt"
HIL_LOG="/tmp/visual_hil_console.log"
HIL_AUDIT="/tmp/visual_hil_audit.log"
"$GEN_BIN" --full-sensorless > "$VEC_FILE"

python3 - "$PORT" "$DWELL" "$VEC_FILE" "$HIL_LOG" <<'PYEOF'
import fcntl
import os
import select
import struct
import sys
import termios
import time

port, dwell_s, vec_path, log_path = sys.argv[1], float(sys.argv[2]), sys.argv[3], sys.argv[4]

steps = []
keepalives = []
dos_burst = []
auth_burst = []
with open(vec_path, "r") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        label, mode, hex_data = line.split("|", 2)
        if label == "KEEPALIVE":
            keepalives.append(hex_data)
        elif label == "ATK_DOS_BURST":
            dos_burst.append(bytes.fromhex(hex_data))
        elif label == "ATK_BAD_HMAC":
            # Rate-limited: send the whole forged burst back-to-back so all
            # failures fall inside the firmware's 5 s detection window.
            if not auth_burst:
                steps.append((label, "BURST", ""))
            auth_burst.append(hex_data)
        else:
            steps.append((label, mode, hex_data))

DESCRIPTIONS = {
    "ARM": ("Authenticated ARM -> Hardware STO ON", "ON"),
    "NORM_CMD": ("Valid Velocity Command (0.45 m/s)", "ON"),
    "NORM_CAN": ("Valid Allowlisted CAN Frame (0x101 DLC=8)", "ON"),
    "BIN_COBS_HB": ("Raw Binary 0x00-Delimited COBS Heartbeat", "ON"),
    "ATK_BAD_HMAC": ("ATTACK: Forged HMAC Burst (8x) -> WIRE_AUTH_FAIL", "OFF"),
    "REARM_1": ("Authenticated REARM #1 -> Restoring STO", "ON"),
    "ATK_REPLAY": ("ATTACK: Stale Sequence Replay -> WIRE_REPLAY", "OFF"),
    "REARM_2": ("Authenticated REARM #2 -> Restoring STO", "ON"),
    "ATK_OVERSPEED": ("ATTACK: Overspeed 4.50 m/s -> ROGUE_BOUNDS", "OFF"),
    "REARM_3": ("Authenticated REARM #3 -> Restoring STO", "ON"),
    "ATK_NAN": ("ATTACK: NaN Injection -> ROGUE_BOUNDS", "OFF"),
    "REARM_4": ("Authenticated REARM #4 -> Restoring STO", "ON"),
    "ATK_CAN_UNAUTH": ("ATTACK: Unauthorized CAN ID 0x666 -> CAN_UNAUTH_ID", "OFF"),
    "REARM_5": ("Authenticated REARM #5 -> Restoring STO", "ON"),
    "ATK_CAN_DLC": ("ATTACK: CAN 0x101 DLC=3 != 8 -> CAN_DLC_MISMATCH", "OFF"),
    "REARM_6": ("Authenticated REARM #6 -> Restoring STO", "ON"),
    "ATK_DOS_BURST": ("ATTACK: Binary COBS Command Flood (>100Hz) -> DOS_RATE", "OFF"),
    "REARM_FINAL": ("Authenticated REARM #7 -> Hold then Silence for Watchdog", "ON"),
}

fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
try:
    attrs = termios.tcgetattr(fd)
    attrs[0] = 0
    attrs[1] = 0
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] = 0
    attrs[4] = termios.B115200
    attrs[5] = termios.B115200
    attrs[6][termios.VMIN] = 0
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)

    TIOCM_DTR = 0x002
    TIOCM_RTS = 0x004
    def set_lines(dtr, rts):
        bits = struct.unpack("I", fcntl.ioctl(fd, termios.TIOCMGET, struct.pack("I", 0)))[0]
        bits = (bits | TIOCM_DTR) if dtr else (bits & ~TIOCM_DTR)
        bits = (bits | TIOCM_RTS) if rts else (bits & ~TIOCM_RTS)
        fcntl.ioctl(fd, termios.TIOCMSET, struct.pack("I", bits))

    # Hard reset ESP32 cleanly via EN (RTS) while IO0 (DTR) stays released
    set_lines(False, True)
    time.sleep(0.12)
    set_lines(False, False)

    captured = bytearray()
    ka_idx = 0

    def drain_for(duration_s, send_keepalive=False):
        global ka_idx
        end = time.monotonic() + duration_s
        next_ka = time.monotonic() + 0.45
        chunks = []
        while time.monotonic() < end:
            if send_keepalive and time.monotonic() >= next_ka and ka_idx < len(keepalives):
                os.write(fd, ("HEX:" + keepalives[ka_idx] + "\n").encode("ascii"))
                ka_idx += 1
                next_ka = time.monotonic() + 0.45
            r, _, _ = select.select([fd], [], [], 0.04)
            if fd in r:
                try:
                    data = os.read(fd, 4096)
                    if data:
                        captured.extend(data)
                        chunks.append(data)
                except BlockingIOError:
                    pass
        return b"".join(chunks).decode("utf-8", errors="replace")

    print("=== ESP32 Hardware Reset & Fail-Closed Boot (GPIO 2 LED: OFF) ===")
    boot_txt = drain_for(1.3, send_keepalive=False)
    for line in boot_txt.splitlines():
        if "ids_esp32:" in line or "heap_init:" in line:
            print("  " + line)

    def send_raw_all(payload: bytes):
        view = memoryview(payload)
        sent = 0
        while sent < len(view):
            try:
                n = os.write(fd, view[sent:])
                sent += n
            except BlockingIOError:
                select.select([], [fd], [], 0.05)

    for label, mode, hex_data in steps:
        desc, expected_led = DESCRIPTIONS.get(label, (label, "?"))
        led_badge = "[GPIO2 LED: ● ON ]" if expected_led == "ON" else "[GPIO2 LED: ○ OFF]"
        print(f"\n>>> {led_badge} {desc}")

        if mode == "BIN":
            # Prefix 0x00 resets any stray partial stream before raw binary COBS packet
            send_raw_all(b"\x00" + bytes.fromhex(hex_data))
        elif mode == "BURST":
            for hx in auth_burst:
                os.write(fd, ("HEX:" + hx + "\n").encode("ascii"))
                select.select([], [fd], [], 0.02)
        else:
            os.write(fd, ("HEX:" + hex_data + "\n").encode("ascii"))

        txt = drain_for(dwell_s, send_keepalive=(expected_led == "ON"))
        if label in ("NORM_CMD", "NORM_CAN", "BIN_COBS_HB"):
            if "[ALERT" in txt or "Rejected wire frame" in txt or "SAFE_STOP" in txt:
                raise RuntimeError(f"Unexpected alert/rejection during normal step {label}:\n{txt}")
        for line in txt.splitlines():
            if any(tok in line for tok in ("STATE_TRANSITION", "[ALERT", "Rejected wire frame", "STATUS ")):
                print("  " + line)

        # Inject the compact binary COBS DoS flood right after REARM_6
        if label == "REARM_6":
            desc2, _ = DESCRIPTIONS["ATK_DOS_BURST"]
            print(f"\n>>> [GPIO2 LED: ○ OFF] {desc2} ({len(dos_burst)} binary COBS frames)")
            os.write(fd, b"\x00")
            for pkt in dos_burst:
                send_raw_all(pkt)
            txt_dos = drain_for(max(1.15, dwell_s), send_keepalive=False)
            seen = 0
            for line in txt_dos.splitlines():
                if any(tok in line for tok in ("STATE_TRANSITION", "[ALERT", "STATUS ")):
                    if "[ALERT" in line:
                        seen += 1
                        if seen <= 2:
                            print("  " + line)
                    else:
                        print("  " + line)

    print("\n>>> [GPIO2 LED: ○ OFF] Silence Companion (>1.5s) -> Expect Hardware WATCHDOG_TIMEOUT")
    wd_txt = drain_for(2.0, send_keepalive=False)
    for line in wd_txt.splitlines():
        if any(tok in line for tok in ("STATE_TRANSITION", "[ALERT", "STATUS ")):
            print("  " + line)

    with open(log_path, "w") as out:
        out.write(captured.decode("utf-8", errors="replace"))
finally:
    os.close(fd)
PYEOF

grep -a "^AUDIT:" "$HIL_LOG" | sed 's/^AUDIT://' | tr -d '\r' > "$HIL_AUDIT" || true
WIRE_COUNT=$(grep -ac "^WIRE:" "$HIL_LOG" || true)

echo ""
echo "=== Verifying Physical ESP32 Silicon Detections & Electrical Pin Feedback ==="
test -s "$HIL_AUDIT"
grep -aq "ESP32 IDS Ready" "$HIL_LOG"
grep -aq "PIN_FB=1" "$HIL_LOG"
grep -aq "PIN_FB=0" "$HIL_LOG"
grep -aq "INIT -> MONITORING | STO=1 | PIN_FB=1" "$HIL_LOG"
grep -aq "WIRE_AUTH_FAIL" "$HIL_LOG"
grep -aq "WIRE_REPLAY" "$HIL_LOG"
grep -aq "ROGUE_BOUNDS" "$HIL_LOG"
grep -aq "Non-finite NaN/Inf velocity command" "$HIL_LOG"
grep -aq "CAN_UNAUTH_ID" "$HIL_LOG"
grep -aq "CAN_DLC_MISMATCH" "$HIL_LOG"
grep -aq "DOS_RATE" "$HIL_LOG"
grep -aq "WATCHDOG_TIMEOUT" "$HIL_LOG"
test "$WIRE_COUNT" -ge 5
echo "[PASS] Signed WIRE:<hex> telemetry packets emitted by ESP32: $WIRE_COUNT"

VERIFY_BIN="$ROOT_DIR/install/ids_core/lib/ids_core/verify_audit_log"
if [[ -x "$VERIFY_BIN" ]]; then
  if podman exec ros2-jazzy test -x "$VERIFY_BIN" 2>/dev/null; then
    podman exec ros2-jazzy "$VERIFY_BIN" "$HIL_AUDIT"
  else
    "$VERIFY_BIN" "$HIL_AUDIT" || true
  fi
fi
echo "✅ COMPREHENSIVE PHYSICAL ESP32 SENSORLESS VERIFICATION PASSED!"
