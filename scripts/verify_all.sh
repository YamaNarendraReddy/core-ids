#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "============================================================"
echo "1/5: Portable Core Engine (ASan + UBSan + Zero-Heap + Cppcheck)"
echo "============================================================"
cmake -S "$ROOT/libs/ids_core_embedded" -B /tmp/build_ids_core_asan -DIDS_EMBEDDED_ENABLE_SANITIZERS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build /tmp/build_ids_core_asan -j4
ctest --test-dir /tmp/build_ids_core_asan --output-on-failure
cppcheck --enable=warning,performance,portability --error-exitcode=1 -I "$ROOT/libs/ids_core_embedded/include" "$ROOT/libs/ids_core_embedded/src"

cmake -S "$ROOT/libs/ids_core_embedded" -B /tmp/build_ids_core_rel -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/build_ids_core_rel -j4
/tmp/build_ids_core_rel/tests/ids_benchmark

echo "============================================================"
echo "2/5: ESP32 & ESP32-S3 Firmware Build + esp32sim Verification"
echo "============================================================"
(
  set +u
  source "$HOME/esp/esp-idf/export.sh" >/dev/null
  set -u
  cd "$ROOT/firmware/esp32_ids"
  if [[ ! -f /tmp/build_esp32s3/sdkconfig ]]; then
    idf.py -B /tmp/build_esp32s3 -D SDKCONFIG=/tmp/build_esp32s3/sdkconfig \
      -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" set-target esp32s3
  fi
  idf.py -B /tmp/build_esp32s3 -D SDKCONFIG=/tmp/build_esp32s3/sdkconfig build
  if [[ ! -f /tmp/build_esp32/sdkconfig ]]; then
    idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig \
      -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" set-target esp32
  fi
  idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig build
)
"$ROOT/firmware/esp32_ids/sim_tests/run_esp32sim_verify.sh" esp32s3 /tmp/build_esp32s3
"$ROOT/firmware/esp32_ids/sim_tests/run_esp32sim_verify.sh" esp32 /tmp/build_esp32

echo "============================================================"
echo "3/5: RPi3 Baremetal AArch64 Build + QEMU raspi3b Verification"
echo "============================================================"
export PATH="$HOME/zephyr-sdk-1.0.1/gnu/aarch64-zephyr-elf/bin:$PATH"
cmake -S "$ROOT/firmware/rpi3_baremetal" -B /tmp/build_rpi3_bm \
  -DCMAKE_SYSTEM_NAME=Generic -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
  -DCMAKE_C_COMPILER=aarch64-zephyr-elf-gcc \
  -DCMAKE_CXX_COMPILER=aarch64-zephyr-elf-g++ \
  -DCMAKE_ASM_COMPILER=aarch64-zephyr-elf-gcc
cmake --build /tmp/build_rpi3_bm -j4
aarch64-zephyr-elf-objcopy -O binary /tmp/build_rpi3_bm/rpi3_ids.elf /tmp/build_rpi3_bm/rpi3_ids.bin
"$ROOT/firmware/rpi3_baremetal/verify_qemu_raspi3b.sh" /tmp/build_rpi3_bm/rpi3_ids.bin

echo "============================================================"
echo "4/5: RPi/Jetson Native Linux Edge Daemon (CTest + Valgrind + Cppcheck)"
echo "============================================================"
cmake -S "$ROOT/platform/linux_edge_ids" -B /tmp/build_linux_edge -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build /tmp/build_linux_edge -j4
ctest --test-dir /tmp/build_linux_edge --output-on-failure
valgrind --leak-check=full --error-exitcode=1 /tmp/build_linux_edge/ids_edge_tests
cppcheck --enable=warning,performance,portability --error-exitcode=1 \
  -I "$ROOT/platform/linux_edge_ids/include" -I "$ROOT/libs/ids_core_embedded/include" \
  "$ROOT/platform/linux_edge_ids/src"

echo "============================================================"
echo "5/5: ROS 2 Jazzy (ros2-jazzy Distrobox: colcon test + E2E + SROS2)"
echo "============================================================"
podman exec ros2-jazzy bash -c '
  set -e
  set +u
  source /opt/ros/jazzy/setup.bash
  set -u
  cd /home/indra/ids
  colcon build --symlink-install
  colcon test --event-handlers console_direct+
  colcon test-result --verbose
  /home/indra/ids/install/ids_bringup/lib/ids_bringup/e2e_verify_ros2.sh /home/indra/ids
'

echo "🎉 ALL 5 MULTI-PLATFORM VERIFICATION SUITES PASSED!"
