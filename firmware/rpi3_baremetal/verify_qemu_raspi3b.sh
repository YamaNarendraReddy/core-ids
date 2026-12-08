#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_PATH="${1:-/tmp/build_rpi3_bm/rpi3_ids.bin}"
GEN_BIN="${2:-/tmp/build_ids_core_rel/tests/gen_wire_vectors}"

if [[ ! -x "$GEN_BIN" ]]; then
  cmake -S "$ROOT_DIR/libs/ids_core_embedded" -B /tmp/build_ids_core_rel -DCMAKE_BUILD_TYPE=Release
  cmake --build /tmp/build_ids_core_rel --target gen_wire_vectors -j4
  GEN_BIN="/tmp/build_ids_core_rel/tests/gen_wire_vectors"
fi

VECTORS_FILE="/tmp/rpi3_bm_vectors.txt"
OUT_LOG="/tmp/rpi3_bm_qemu.log"
"$GEN_BIN" --raw-hex > "$VECTORS_FILE"

echo "Booting RPi3 Baremetal AArch64 IDS on qemu-system-aarch64 -M raspi3b..."
(
  sleep 0.6
  while IFS= read -r line; do
    printf '%s\n' "$line"
    sleep 0.25
  done < "$VECTORS_FILE"
  sleep 2.2
) | timeout -s KILL 8 qemu-system-aarch64 \
      -M raspi3b \
      -display none \
      -monitor none \
      -serial stdio \
      -kernel "$BIN_PATH" > "$OUT_LOG" 2>&1 || true

cat "$OUT_LOG"
echo "=== Verifying RPi3 Baremetal QEMU Detections ==="
grep -q "RPi3 Baremetal AArch64 IDS (BCM2837 MMIO) Ready" "$OUT_LOG"
grep -q "state=MONITORING sto=1" "$OUT_LOG"
grep -q "WIRE_REPLAY" "$OUT_LOG"
grep -q "ROGUE_BOUNDS" "$OUT_LOG"
grep -q "WATCHDOG_TIMEOUT" "$OUT_LOG"
grep -q "AUDIT:IDX=0" "$OUT_LOG"
echo "✅ RPi3 Baremetal AArch64 (qemu-system-aarch64 -M raspi3b) PASSED all MMIO, MMU, crypto, replay, bounds & watchdog checks!"
