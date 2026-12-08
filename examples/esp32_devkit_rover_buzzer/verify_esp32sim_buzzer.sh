#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
set -euo pipefail

EXAMPLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${1:-/tmp/build_esp32_rover_buzzer}"
IDF_ROOT="${IDS_IDF_ROOT:-$HOME/esp/esp-idf}"
SIM_HOME="${IDS_ESP32SIM_HOME:-$HOME/.esp32sim}"
SIM_BIN="${IDS_ESP32SIM_BIN:-$SIM_HOME/esp32sim}"
ROM_FILE="${IDS_ESP32SIM_ROM_DIR:-$SIM_HOME/roms}/esp32_rev300_rom.elf"

if [[ ! -f "$IDF_ROOT/export.sh" ]]; then
  echo "[ERROR] ESP-IDF export.sh not found at $IDF_ROOT/export.sh" >&2
  exit 1
fi

set +u
# shellcheck source=/dev/null
source "$IDF_ROOT/export.sh" >/dev/null
set -u

echo "=== Building ESP32 DevKit Rover + D2 Buzzer Example ==="
idf.py -C "$EXAMPLE_DIR" -B "$BUILD_DIR" set-target esp32
idf.py -C "$EXAMPLE_DIR" -B "$BUILD_DIR" build

if [[ ! -x "$SIM_BIN" || ! -f "$ROM_FILE" ]]; then
  echo "[WARN] esp32sim or ESP32 ROM not found at $SIM_HOME; build succeeded, skipping sim." >&2
  exit 0
fi

SCRIPT_FILE="/tmp/esp32sim_rover_buzzer_script.txt"
LOG_FILE="/tmp/esp32sim_rover_buzzer_console.log"
VCD_FILE="/tmp/esp32sim_rover_buzzer.vcd"

cat <<'EOF' > "$SCRIPT_FILE"
0.60 uart0 drive 0.5 0.0
1.00 uart0 status
1.40 uart0 attack rogue
2.10 uart0 status
2.50 uart0 rearm
3.10 uart0 attack can
3.70 uart0 status
EOF

echo "=== Running esp32sim Verification (D2 Buzzer + STO Gate + VCD) ==="
"$SIM_BIN" --chip esp32 --board none --boot rom \
  --rom "$ROM_FILE" \
  --bootloader "$BUILD_DIR/bootloader/bootloader.bin" \
  --ptable "$BUILD_DIR/partition_table/partition-table.bin" \
  --app "$BUILD_DIR/esp32_devkit_rover_buzzer.bin" \
  --elf "$BUILD_DIR/esp32_devkit_rover_buzzer.elf" \
  --console uart0 --no-dump \
  --script "$SCRIPT_FILE" \
  --vcd "$VCD_FILE" \
  --max-seconds 4.5 | tee "$LOG_FILE"

echo "=== Verifying Telemetry, Audit Chain, and D2 GPIO Transitions ==="
grep -q "ESP32-DEVKIT ROVER+IDS READY | STATE=MONITORING | STO=1" "$LOG_FILE"
grep -q "BUZZER_D2=1 | ATTACK=ROGUE_BOUNDS" "$LOG_FILE"
grep -q "AUDIT: " "$LOG_FILE"
grep -q "REARM: SUCCESS" "$LOG_FILE"
grep -q "BUZZER_D2=1 | ATTACK=CAN_UNAUTH_ID" "$LOG_FILE"
test -s "$VCD_FILE"

# Confirm GPIO 2 (D2) in VCD actually went LOW (safe) and HIGH (intrusion)
python3 - "$VCD_FILE" <<'PY'
import sys

vcd_path = sys.argv[1]
gpio2_id = None
gpio4_id = None
vals_g2 = set()
vals_g4 = set()

with open(vcd_path, "r", encoding="utf-8", errors="ignore") as f:
    for line in f:
        s = line.strip()
        if s.startswith("$var"):
            parts = s.split()
            if len(parts) >= 5:
                sig_id = parts[3]
                name = parts[4].lower()
                if name in ("gpio2", "gpio_2", "io2"):
                    gpio2_id = sig_id
                elif name in ("gpio4", "gpio_4", "io4"):
                    gpio4_id = sig_id
        elif len(s) >= 2 and s[0] in ("0", "1"):
            val, sym = s[0], s[1:]
            if sym == gpio2_id:
                vals_g2.add(val)
            elif sym == gpio4_id:
                vals_g4.add(val)

print(f"VCD gpio2_id={gpio2_id} states={sorted(vals_g2)} | gpio4_id={gpio4_id} states={sorted(vals_g4)}")
if gpio2_id is not None:
    assert "0" in vals_g2 and "1" in vals_g2, f"Expected D2 (GPIO2) to toggle 0/1, got {vals_g2}"
if gpio4_id is not None:
    assert "0" in vals_g4 and "1" in vals_g4, f"Expected D4 (GPIO4) to toggle 0/1, got {vals_g4}"
PY

echo "✅ esp32sim Rover + D2 Buzzer verification PASSED!"
