#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
# Physical hardware HIL runner for the ESP32 / ESP32-S3 IDS firmware.
#
# This script is intentionally separate from scripts/verify_all.sh: the
# automated suites use esp32sim/QEMU, while this one requires a real board on a
# serial port. It performs preflight checks, optionally flashes the firmware,
# and then runs the UART, visual, and ROS 2 bridge HIL checks.
#
# Usage:
#   ./scripts/run_hardware_hil.sh --port /dev/ttyUSB0
#   ./scripts/run_hardware_hil.sh --port /dev/ttyACM0 --flash --dwell 2.0
#   ./scripts/run_hardware_hil.sh --port /dev/ttyUSB0 --skip-ros2
#   ./scripts/run_hardware_hil.sh --preflight-only
#
# Exit codes: 0 = all attempted checks passed, 1 = a check failed,
#             2 = hardware/preflight blocked, 3 = passed but ROS 2 bridge skipped.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=""
DWELL="2.0"
HOLD="1.5"
FLASH=0
SKIP_ROS2=0
PREFLIGHT_ONLY=0
BUILD_DIR=""
EVIDENCE_DIR="/tmp/ids_hardware_hil_$(date +%Y%m%d_%H%M%S)"

usage() {
    cat <<'EOF'
Usage: run_hardware_hil.sh [options]

  --port <dev>       Serial device (default: auto-detect /dev/ttyUSB* or /dev/ttyACM*)
  --flash            Build and flash the detected ESP32/ESP32-S3 target first
  --build-dir <dir>  ESP-IDF build dir used with --flash (default /tmp/build_hil_<chip>)
  --dwell <sec>      visual_hil_check dwell per step (default 2.0)
  --hold <sec>       ROS 2 bridge hold time (default 1.5)
  --skip-ros2        Skip the ROS 2 <-> edge daemon <-> ESP32 bridge check
  --preflight-only   Detect the board and exit without running HIL checks
  -h, --help         Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port) PORT="${2:?missing value}"; shift 2 ;;
        --flash) FLASH=1; shift ;;
        --build-dir) BUILD_DIR="${2:?missing value}"; shift 2 ;;
        --dwell) DWELL="${2:?missing value}"; shift 2 ;;
        --hold) HOLD="${2:?missing value}"; shift 2 ;;
        --skip-ros2) SKIP_ROS2=1; shift ;;
        --preflight-only) PREFLIGHT_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ -z "$PORT" ]]; then
    for candidate in /dev/ttyUSB* /dev/ttyACM*; do
        if [[ -e "$candidate" ]]; then
            PORT="$candidate"
            break
        fi
    done
fi

if [[ -z "$PORT" || ! -e "$PORT" ]]; then
    echo "[BLOCKED] No physical ESP32/ESP32-S3 serial device found."
    echo "          Connect the board over USB and pass --port /dev/ttyUSB0 (Linux)"
    echo "          or --port /dev/ttyACM0 (native USB-JTAG)."
    echo "          No hardware was attached when this run was attempted."
    exit 2
fi

if [[ ! -r "$PORT" || ! -w "$PORT" ]]; then
    echo "[BLOCKED] $PORT is not readable/writable by $(id -un)."
    echo "          Add your user to the 'dialout' group, then re-login:"
    echo "            sudo usermod -aG dialout $(id -un)"
    exit 2
fi

echo "============================================================"
echo " Physical ESP32/ESP32-S3 HIL preflight"
echo "  port: $PORT"
echo "============================================================"

if [[ -z "${IDF_PATH:-}" ]]; then
    if [[ -f "$HOME/esp/esp-idf/export.sh" ]]; then
        set +u
        # shellcheck disable=SC1091
        source "$HOME/esp/esp-idf/export.sh" >/dev/null
        set -u
    else
        echo "[BLOCKED] ESP-IDF not found. Set IDF_PATH or install ESP-IDF at ~/esp/esp-idf."
        exit 2
    fi
fi

if ! command -v esptool.py >/dev/null 2>&1 && ! command -v esptool >/dev/null 2>&1; then
    echo "[BLOCKED] esptool not found on PATH after sourcing ESP-IDF."
    exit 2
fi

ESPTOOL=esptool.py
command -v esptool.py >/dev/null 2>&1 || ESPTOOL=esptool

echo "[1/3] Reading chip identity from the board..."
CHIP_OUT="$(timeout 25 "$ESPTOOL" --port "$PORT" chip_id 2>&1 || true)"
if ! grep -qi "Chip is ESP32" <<<"$CHIP_OUT"; then
    echo "$CHIP_OUT" | tail -20
    echo "[BLOCKED] Could not identify an ESP32-family chip on $PORT."
    echo "          Check USB cable/power, close any monitor holding the port, and"
    echo "          put the board in download mode if needed (hold BOOT, tap EN)."
    exit 2
fi
grep -iE "Chip is|Chip type|Detecting chip type|MAC:" <<<"$CHIP_OUT" || true

CHIP_TARGET=""
if grep -qi "ESP32-S3" <<<"$CHIP_OUT"; then
    CHIP_TARGET="esp32s3"
elif grep -qi "ESP32" <<<"$CHIP_OUT"; then
    CHIP_TARGET="esp32"
else
    CHIP_TARGET="esp32"
fi
echo "[2/3] Detected target: $CHIP_TARGET"
echo "[3/3] Preflight OK. Evidence dir: $EVIDENCE_DIR"
mkdir -p "$EVIDENCE_DIR"

if [[ "$PREFLIGHT_ONLY" -eq 1 ]]; then
    echo "[DONE] Preflight completed; no HIL checks were run."
    exit 0
fi

if [[ "$FLASH" -eq 1 ]]; then
    BUILD_DIR="${BUILD_DIR:-/tmp/build_hil_${CHIP_TARGET}}"
    SDKCONFIG="$BUILD_DIR/sdkconfig"
    DEFAULTS="sdkconfig.defaults"
    if [[ "$CHIP_TARGET" == "esp32s3" ]]; then
        DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3"
    else
        DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32"
    fi
    echo
    echo "=== Flash requested: building $CHIP_TARGET into $BUILD_DIR ==="
    echo "NOTE: bench HIL requires CONFIG_IDS_ALLOW_HEX_WIRE_CLI=y (the"
    echo "      sdkconfig.production.defaults overlay disables it by design)."
    (
        cd "$ROOT/firmware/esp32_ids"
        if [[ ! -f "$SDKCONFIG" ]]; then
            idf.py -B "$BUILD_DIR" -D SDKCONFIG="$SDKCONFIG" \
                -D SDKCONFIG_DEFAULTS="$DEFAULTS" set-target "$CHIP_TARGET"
        fi
        idf.py -B "$BUILD_DIR" -D SDKCONFIG="$SDKCONFIG" build
        idf.py -B "$BUILD_DIR" -D SDKCONFIG="$SDKCONFIG" -p "$PORT" flash
    )
fi

FAILED=0
ROS2_SKIPPED=0

run_check() {
    local name="$1"
    shift
    echo
    echo "============================================================"
    echo " HIL check: $name"
    echo "============================================================"
    if "$@"; then
        echo "[PASS] $name"
    else
        echo "[FAIL] $name"
        FAILED=1
    fi
}

run_check "raw UART wire vectors (auth/replay/bounds/watchdog)" \
    "$ROOT/firmware/esp32_ids/sim_tests/run_hil_uart_verify.sh" "$PORT"

run_check "visual GPIO/LED HIL attack walkthrough" \
    "$ROOT/firmware/esp32_ids/sim_tests/visual_hil_check.sh" --port "$PORT" --dwell "$DWELL"

if [[ "$SKIP_ROS2" -eq 1 ]]; then
    ROS2_SKIPPED=1
    echo
    echo "[SKIP] ROS 2 <-> edge daemon <-> ESP32 bridge (--skip-ros2)"
elif ! command -v podman >/dev/null 2>&1 || ! podman exec ros2-jazzy true >/dev/null 2>&1; then
    ROS2_SKIPPED=1
    echo
    echo "[SKIP] ROS 2 bridge requires a running 'ros2-jazzy' podman container."
    echo "       Start it and re-run without --skip-ros2 to complete full-stack HIL."
else
    run_check "ROS 2 + edge daemon + SOC bridge" \
        "$ROOT/firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh" "$PORT" "$HOLD"
fi

for f in /tmp/hil_esp32_console.log /tmp/hil_esp32_audit.log \
         /tmp/visual_hil_console.log /tmp/visual_hil_audit.log \
         /tmp/bridge_daemon.log /tmp/bridge_ipc_stream.jsonl /tmp/bridge_edge_audit.log; do
    [[ -f "$f" ]] && cp "$f" "$EVIDENCE_DIR/" 2>/dev/null || true
done

echo
echo "============================================================"
echo " Hardware HIL summary"
echo "  evidence: $EVIDENCE_DIR"
echo "============================================================"
if [[ "$FAILED" -ne 0 ]]; then
    echo "❌ One or more hardware HIL checks failed."
    exit 1
fi
if [[ "$ROS2_SKIPPED" -ne 0 ]]; then
    echo "⚠️  UART/visual HIL passed, but the ROS 2 bridge was skipped (incomplete)."
    exit 3
fi
echo "✅ Physical ESP32/ESP32-S3 HIL passed: UART wire, visual attacks, and ROS 2 bridge."
