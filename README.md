# Industry-Grade Multi-Platform Cyber-Physical IDS

English | [日本語](README.ja.md)

A deterministic, zero-heap, standards-aligned Intrusion Detection & Active Safe-Stop System targeting **Baremetal MCUs/SoCs (ESP32, ESP32-S3, RPi3 AArch64)**, **Embedded Linux Edge Gateways (Raspberry Pi 3/4/5, NVIDIA Jetson)**, and **ROS 2 Jazzy**.

Designed against **IEC 62443-4-2**, **ISO/SAE 21434**, **ISO 13849-1 / IEC 61508** safety separation, **IPA/METI IoT Security Guidelines**, and **MISRA/AUTOSAR C++** deterministic coding standards.

---

## Architecture

1. **[libs/ids_core_embedded](libs/ids_core_embedded)** — Portable zero-heap C++20 core (`-fno-exceptions -fno-rtti`):
   - $O(1)$ fixed-capacity sliding-window rate & Welford IAT tracker (`FixedRingBuffer`, `RateWindowTracker`, `LockFreeSpscQueue`)
   - Physics-based 2-DOF/3-channel **Kalman Innovation $\chi^2$ Detector** + UAV tilt/gyro guard
   - Two-sided **CUSUM** drift detector + ego-motion-gated LiDAR consistency checker (`RangeConsistencyChecker`)
   - **CAN / TWAI Bus Guard** (`CanBusGuard` — ID allowlist, DLC validation, inter-frame timing, flood ceiling)
   - **Authenticated Binary Wire Protocol** (`IdsWireFrame`: COBS + CRC32 + 128-bit HMAC-SHA256 + `ReplayGuard`)
   - **Keyed HMAC-SHA256 Chained Audit Ledger** (`AuditLedgerEngine`) with boot-epoch restart continuity
2. **[firmware/esp32_ids](firmware/esp32_ids)** — ESP-IDF v5.5.4 firmware for **ESP32** and **ESP32-S3**:
   - Fail-closed hardware **STO GPIO** with `GPIO_MODE_INPUT_OUTPUT` electrical pin readback (`PIN_FB`), `esp_task_wdt` watchdog, static task allocation (`24576`-byte stack, sized from high-water-mark telemetry), and **UART + TWAI CAN + WiFi UDP** transports.
   - Verification scripts: [run_esp32sim_verify.sh](firmware/esp32_ids/sim_tests/run_esp32sim_verify.sh), [run_hil_uart_verify.sh](firmware/esp32_ids/sim_tests/run_hil_uart_verify.sh), [visual_hil_check.sh](firmware/esp32_ids/sim_tests/visual_hil_check.sh), and [verify_ros2_esp32_bridge.sh](firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh).
3. **[firmware/rpi3_baremetal](firmware/rpi3_baremetal)** — True no-OS AArch64 BCM2837 MMIO baremetal reference (identity MMU, PL011 UART0, ARM Generic Timer, GPIO STO, PM Watchdog), verified in `qemu-system-aarch64 -M raspi3b` via [verify_qemu_raspi3b.sh](firmware/rpi3_baremetal/verify_qemu_raspi3b.sh).
4. **[platform/linux_edge_ids](platform/linux_edge_ids)** — Portable `systemd` C++20 edge daemon for **Raspberry Pi / NVIDIA Jetson / Linux**:
   - Raw **SocketCAN** (`can0`/`vcan0`), **UART** (`0x00`-delimited COBS + `WIRE:<hex>`), **UDP**, Linux `/proc/net/tcp` (`SYN_RECV`) & `/proc/net/dev` monitor, persistent HMAC audit continuation, Unix IPC (`edge_status` & `mcu_status` JSON), and optional `--bridge-udp-uart` ROS 2 bridge.
5. **[src/](src)** — **ROS 2 Jazzy** workspace (`ids_msgs`, `ids_core`, `ids_network`, `ids_dashboard`, `ids_attacks`, `ids_bringup`):
   - `rclcpp_lifecycle::LifecycleNode`, inline **Safety Gate** (`/cmd_vel_raw -> /cmd_vel_safe`, with the plant consuming only the gated topic), **ROS 2 Graph / Publisher GID Policy Guard**, `diagnostic_msgs/DiagnosticArray`, **SROS2** signed permissions provisioning, and zero-external-dep hardened C++20 HTTP+WebSocket SOC server.

---

## Verified Performance & Footprint

- **Embedded Core Throughput (`ids_benchmark`, `100,000` frames, Release):** `0.071 us` mean latency (`P99: 0.114 us`), **`10,579,455 frames/sec`**, `IdsEngine` state footprint `32,112 bytes`, `0` heap allocations on hot path (`ASan+UBSan` + `cppcheck` clean).
- **Classic ESP32 (`ESP32-D0WDQ6` 4MB flash):**
  - Default UART/HIL build: `217,712` bytes (`0x35270` B; `86%` app partition free).
  - Full UART + TWAI CAN + WiFi UDP build: `802,581` bytes (`49%` app partition free), `70,864` B DRAM used (`109,872` B remaining), `102,275` B IRAM used (`28,797` B remaining).
- **Linux Edge Daemon:** `0 bytes in 0 blocks` leaked under `valgrind` (`68 allocs, 68 frees`, `0 errors`).

---

## Quick Verification

```bash
# Run all 5 automated multi-platform verification suites
./scripts/verify_all.sh

# Physical ESP32 DevKit comprehensive sensorless HIL check + visual GPIO 2 LED cycle
./firmware/esp32_ids/sim_tests/visual_hil_check.sh --port /dev/ttyUSB0 --dwell 2.0

# Live Physical ESP32 <-> Host Edge Daemon <-> ROS 2 Jazzy + Hardened SOC Dashboard
./firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh /dev/ttyUSB0 1.5
```

---

## Documentation
- [Threat Analysis & Risk Assessment (TARA)](docs/TARA.md) / [日本語](docs/ja/TARA.md)
- [System Architecture Overview](docs/ARCHITECTURE.md) / [日本語](docs/ja/ARCHITECTURE.md)
- [Hardware-in-the-Loop Deployment & Flashing Guide](docs/HIL_DEPLOYMENT.md)
