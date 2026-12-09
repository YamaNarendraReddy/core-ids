#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
# Unified multi-platform verification. Usable locally and from CI.
#
#   ./scripts/verify_all.sh                      # all suites
#   ./scripts/verify_all.sh --suite core,edge    # selected suites
#   ./scripts/verify_all.sh --list
#
# Environment overrides:
#   IDS_IDF_ROOT        ESP-IDF checkout (default: $HOME/esp/esp-idf)
#   IDS_ESP32SIM_HOME   esp32sim install dir (default: $HOME/.esp32sim)
#   IDS_AARCH64_PREFIX  baremetal AArch64 toolchain prefix
#                       (default: aarch64-zephyr-elf-)
#   IDS_ROS_CONTAINER   podman/docker container name (default: ros2-jazzy)
#   IDS_CMAKE_JOBS      parallel build jobs (default: 4)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JOBS="${IDS_CMAKE_JOBS:-4}"
IDF_ROOT="${IDS_IDF_ROOT:-$HOME/esp/esp-idf}"
ESP32SIM_HOME="${IDS_ESP32SIM_HOME:-$HOME/.esp32sim}"
AARCH64_PREFIX="${IDS_AARCH64_PREFIX:-aarch64-zephyr-elf-}"
ROS_CONTAINER="${IDS_ROS_CONTAINER:-ros2-jazzy}"

usage() {
    cat <<'EOF'
Usage: verify_all.sh [--suite <all|core|edge|rpi3|esp32|ros2>[,<suite>...]] [--list]

  --suite   Run only the selected comma-separated suites (default: all)
  --list    List suite names and exit
EOF
}

SUITES="${IDS_VERIFY_SUITES:-all}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --suite) SUITES="${2:?missing value for --suite}"; shift 2 ;;
        --suite=*) SUITES="${1#*=}"; shift ;;
        --list)
            echo "core   Portable core: ASan/UBSan, GTest, cppcheck, benchmark"
            echo "edge   Linux edge daemon: CTest, Valgrind, cppcheck, optional ARM64 cross-build"
            echo "rpi3   RPi3 baremetal AArch64 build + QEMU raspi3b verification"
            echo "esp32  ESP32/ESP32-S3 firmware build + esp32sim attack verification"
            echo "ros2   ROS 2 Jazzy colcon test + E2E + SROS2 (native or podman/docker container)"
            exit 0
            ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

declare -A RUN=([core]=0 [edge]=0 [rpi3]=0 [esp32]=0 [ros2]=0)
if [[ "$SUITES" == "all" ]]; then
    for suite in core edge rpi3 esp32 ros2; do RUN[$suite]=1; done
else
    IFS=',' read -ra requested <<<"$SUITES"
    for suite in "${requested[@]}"; do
        suite="${suite// /}"
        [[ -n "${RUN[$suite]+x}" ]] || {
            echo "Unknown suite '$suite' (use --list)" >&2
            exit 1
        }
        RUN[$suite]=1
    done
fi

run_core() {
    echo "============================================================"
    echo " Portable Core Engine (ASan + UBSan + Zero-Heap + Cppcheck)"
    echo "============================================================"
    cmake -S "$ROOT/libs/ids_core_embedded" -B /tmp/build_ids_core_asan \
        -DIDS_EMBEDDED_ENABLE_SANITIZERS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
    cmake --build /tmp/build_ids_core_asan -j"$JOBS"
    ctest --test-dir /tmp/build_ids_core_asan --output-on-failure
    cppcheck --enable=warning,performance,portability --error-exitcode=1 \
        -I "$ROOT/libs/ids_core_embedded/include" "$ROOT/libs/ids_core_embedded/src"

    cmake -S "$ROOT/libs/ids_core_embedded" -B /tmp/build_ids_core_rel \
        -DCMAKE_BUILD_TYPE=Release
    cmake --build /tmp/build_ids_core_rel -j"$JOBS"
    /tmp/build_ids_core_rel/tests/ids_benchmark
}

run_edge() {
    echo "============================================================"
    echo " RPi/Jetson Native Linux Edge Daemon (CTest + Valgrind + Cppcheck)"
    echo "============================================================"
    cmake -S "$ROOT/platform/linux_edge_ids" -B /tmp/build_linux_edge \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo
    cmake --build /tmp/build_linux_edge -j"$JOBS"
    ctest --test-dir /tmp/build_linux_edge --output-on-failure
    valgrind --leak-check=full --error-exitcode=1 /tmp/build_linux_edge/ids_edge_tests
    cppcheck --enable=warning,performance,portability --error-exitcode=1 \
        -I "$ROOT/platform/linux_edge_ids/include" \
        -I "$ROOT/libs/ids_core_embedded/include" \
        "$ROOT/platform/linux_edge_ids/src"

    if command -v aarch64-linux-gnu-g++ >/dev/null 2>&1 &&
       [[ -f "$ROOT/platform/linux_edge_ids/cmake/aarch64-linux-gnu.cmake" ]]; then
        echo "--- Optional AArch64 cross-build (aarch64-linux-gnu) ---"
        cmake -S "$ROOT/platform/linux_edge_ids" -B /tmp/build_linux_edge_arm64 \
            -DCMAKE_TOOLCHAIN_FILE="$ROOT/platform/linux_edge_ids/cmake/aarch64-linux-gnu.cmake" \
            -DCMAKE_BUILD_TYPE=Release
        cmake --build /tmp/build_linux_edge_arm64 -j"$JOBS"
    else
        echo "[INFO] aarch64-linux-gnu-g++ not found; skipping optional ARM64 cross-build"
    fi
}

run_rpi3() {
    echo "============================================================"
    echo " RPi3 Baremetal AArch64 Build + QEMU raspi3b Verification"
    echo "============================================================"
    local cc="${AARCH64_PREFIX}gcc"
    local cxx="${AARCH64_PREFIX}g++"
    local objcopy="${AARCH64_PREFIX}objcopy"
    if ! command -v "$cc" >/dev/null 2>&1 &&
       [[ -d "$HOME/zephyr-sdk-1.0.1/gnu/aarch64-zephyr-elf/bin" ]]; then
        export PATH="$HOME/zephyr-sdk-1.0.1/gnu/aarch64-zephyr-elf/bin:$PATH"
    fi
    if ! command -v "$cc" >/dev/null 2>&1; then
        echo "[ERROR] AArch64 baremetal compiler not found: $cc" >&2
        echo "        Set IDS_AARCH64_PREFIX (e.g. aarch64-none-elf-)." >&2
        return 1
    fi
    cmake -S "$ROOT/firmware/rpi3_baremetal" -B /tmp/build_rpi3_bm \
        -DCMAKE_SYSTEM_NAME=Generic -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
        -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
        -DCMAKE_C_COMPILER="$cc" \
        -DCMAKE_CXX_COMPILER="$cxx" \
        -DCMAKE_ASM_COMPILER="$cc"
    cmake --build /tmp/build_rpi3_bm -j"$JOBS"
    "$objcopy" -O binary /tmp/build_rpi3_bm/rpi3_ids.elf /tmp/build_rpi3_bm/rpi3_ids.bin
    "$ROOT/firmware/rpi3_baremetal/verify_qemu_raspi3b.sh" /tmp/build_rpi3_bm/rpi3_ids.bin
}

run_esp32() {
    echo "============================================================"
    echo " ESP32 & ESP32-S3 Firmware Build + esp32sim Verification"
    echo "============================================================"
    if [[ ! -f "$IDF_ROOT/export.sh" ]]; then
        echo "[ERROR] ESP-IDF export.sh not found at $IDF_ROOT" >&2
        echo "        Set IDS_IDF_ROOT to your ESP-IDF checkout." >&2
        return 1
    fi
    set +u
    # shellcheck disable=SC1091
    source "$IDF_ROOT/export.sh" >/dev/null
    set -u
    (
        cd "$ROOT/firmware/esp32_ids"
        if [[ ! -f /tmp/build_esp32s3/sdkconfig ]]; then
            idf.py -B /tmp/build_esp32s3 -D SDKCONFIG=/tmp/build_esp32s3/sdkconfig \
                -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" \
                set-target esp32s3
        fi
        idf.py -B /tmp/build_esp32s3 -D SDKCONFIG=/tmp/build_esp32s3/sdkconfig build
        if [[ ! -f /tmp/build_esp32/sdkconfig ]]; then
            idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig \
                -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" \
                set-target esp32
        fi
        idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig build
    )
    IDS_ESP32SIM_HOME="$ESP32SIM_HOME" \
        "$ROOT/firmware/esp32_ids/sim_tests/run_esp32sim_verify.sh" esp32s3 /tmp/build_esp32s3
    IDS_ESP32SIM_HOME="$ESP32SIM_HOME" \
        "$ROOT/firmware/esp32_ids/sim_tests/run_esp32sim_verify.sh" esp32 /tmp/build_esp32
}

run_ros2() {
    echo "============================================================"
    echo " ROS 2 Jazzy (colcon test + E2E + SROS2)"
    echo "============================================================"
    local container_cmd=""
    if command -v podman >/dev/null 2>&1 && podman exec "$ROS_CONTAINER" true >/dev/null 2>&1; then
        container_cmd="podman"
    elif command -v docker >/dev/null 2>&1 && docker exec "$ROS_CONTAINER" true >/dev/null 2>&1; then
        container_cmd="docker"
    fi

    if [[ -n "$container_cmd" ]]; then
        echo "[INFO] Using $container_cmd container '$ROS_CONTAINER'"
        "$container_cmd" exec "$ROS_CONTAINER" bash -c '
            set -e
            set +u
            source /opt/ros/jazzy/setup.bash
            set -u
            cd '"$ROOT"'
            colcon build --symlink-install --base-paths src
            colcon test --event-handlers console_direct+
            colcon test-result --verbose
            ./install/ids_bringup/lib/ids_bringup/e2e_verify_ros2.sh "'"$ROOT"'"
        '
    elif [[ -f /opt/ros/jazzy/setup.bash ]]; then
        echo "[INFO] Using native ROS 2 Jazzy installation"
        (
            set +u
            # shellcheck disable=SC1091
            source /opt/ros/jazzy/setup.bash
            set -u
            cd "$ROOT"
            colcon build --symlink-install --base-paths src
            colcon test --event-handlers console_direct+
            colcon test-result --verbose
            ./install/ids_bringup/lib/ids_bringup/e2e_verify_ros2.sh "$ROOT"
        )
    else
        echo "[ERROR] No ROS 2 Jazzy installation and no running '$ROS_CONTAINER'" >&2
        echo "        container (podman or docker) was found." >&2
        return 1
    fi
}

[[ "${RUN[core]}" -eq 1 ]] && run_core
[[ "${RUN[edge]}" -eq 1 ]] && run_edge
[[ "${RUN[rpi3]}" -eq 1 ]] && run_rpi3
[[ "${RUN[esp32]}" -eq 1 ]] && run_esp32
[[ "${RUN[ros2]}" -eq 1 ]] && run_ros2

if [[ "${RUN[core]}" -eq 0 && "${RUN[edge]}" -eq 0 && "${RUN[rpi3]}" -eq 0 &&
      "${RUN[esp32]}" -eq 0 && "${RUN[ros2]}" -eq 0 ]]; then
    echo "No suites selected (use --list)" >&2
    exit 1
fi

echo "🎉 SELECTED MULTI-PLATFORM VERIFICATION SUITES PASSED!"
