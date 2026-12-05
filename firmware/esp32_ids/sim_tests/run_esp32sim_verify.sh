#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TARGET="${1:-esp32s3}"
BUILD_DIR="${2:-/tmp/build_${TARGET}}"
GEN_BIN="${3:-/tmp/build_ids_core_rel/tests/gen_wire_vectors}"

if [[ ! -x "$GEN_BIN" ]]; then
  echo "Building host vector generator..."
  cmake -S "$ROOT_DIR/libs/ids_core_embedded" -B /tmp/build_ids_core_rel -DCMAKE_BUILD_TYPE=Release
  cmake --build /tmp/build_ids_core_rel --target gen_wire_vectors -j4
  GEN_BIN="/tmp/build_ids_core_rel/tests/gen_wire_vectors"
fi

SCRIPT_FILE="/tmp/esp32sim_${TARGET}_script.txt"
LOG_FILE="/tmp/esp32sim_${TARGET}_console.log"
VCD_FILE="/tmp/esp32sim_${TARGET}_sto.vcd"
"$GEN_BIN" > "$SCRIPT_FILE"

SIM_BIN="$HOME/.esp32sim/esp32sim"
ROM_FILE="$HOME/.esp32sim/roms/esp32s3_rev0_rom.elf"
BOARD_ARG="--board none"
CHIP_ARG="--chip s3"

if [[ "$TARGET" == "esp32" ]]; then
  ROM_FILE="$HOME/.esp32sim/roms/esp32_rev300_rom.elf"
  CHIP_ARG="--chip esp32"
  BOARD_ARG="--board none"
fi

echo "Running $TARGET IDS verification on esp32sim..."
"$SIM_BIN" $CHIP_ARG $BOARD_ARG --boot rom \
  --rom "$ROM_FILE" \
  --bootloader "$BUILD_DIR/bootloader/bootloader.bin" \
  --ptable "$BUILD_DIR/partition_table/partition-table.bin" \
  --app "$BUILD_DIR/esp32_ids.bin" \
  --elf "$BUILD_DIR/esp32_ids.elf" \
  --console uart0 --no-dump \
  --script "$SCRIPT_FILE" \
  --vcd "$VCD_FILE" \
  --max-seconds 6.5 | tee "$LOG_FILE"

echo "=== Verifying Expected Security Detections & Transitions ==="
grep -q "ESP32 IDS Ready" "$LOG_FILE"
grep -q "INIT -> MONITORING | STO=1" "$LOG_FILE"
grep -q "WIRE_REPLAY" "$LOG_FILE"
grep -q "WIRE_AUTH_FAIL" "$LOG_FILE"
grep -q "ROGUE_BOUNDS" "$LOG_FILE"
grep -q "WATCHDOG_TIMEOUT" "$LOG_FILE"
grep -q "AUDIT:IDX=0" "$LOG_FILE"
test -s "$VCD_FILE"
echo "✅ esp32sim ($TARGET) PASSED all attack, crypto, replay, watchdog, and VCD STO checks!"
