# Kore-IDS (`kore-ids`) — Baremetal-First Cyber-Physical IDS

English | [日本語](README.ja.md)

**License:** `Apache-2.0` (see [LICENSE](LICENSE))  
**Repository:** [github.com/YamaNarendraReddy/kore-ids](https://github.com/YamaNarendraReddy/kore-ids)

A deterministic, zero-heap, fail-closed **Intrusion Detection & Active Safe-Stop System** built baremetal-first for **no-OS AArch64 SoCs (Raspberry Pi 3 BCM2837)** and **MCUs (ESP32 / ESP32-S3)**, with optional companion bridges for **Embedded Linux Gateways (KoraOS, Raspberry Pi 3/4/5, NVIDIA Jetson)** and **ROS 2 Jazzy**.

Engineered for alignment with **IEC 62443-4-2**, **ISO/SAE 21434**, **ISO 13849-1 / IEC 61508** safety-security separation, **IPA/METI IoT Security Guidelines**, and **MISRA/AUTOSAR C++** deterministic coding discipline *(design alignment only; does not imply formal third-party certification)*.

---

## Core Design Principles

| Principle | Implementation |
|---|---|
| **Baremetal-First & Zero-Heap** | Hot paths forbid `new` / `malloc` and compile with `-fno-exceptions -fno-rtti`; fixed-capacity rings and $O(1)$ per-frame math keep WCET bounded. |
| **Zone 0 Safety Separation** | Hardware watchdog (`TWDT` / PM watchdog) and fail-closed **Safe Torque Off (STO)** GPIO readback execute independently on baremetal MCUs/SoCs even if Linux/ROS 2 halts or is compromised. |
| **Defense in Depth** | Authenticated COBS+CRC32+HMAC-SHA256 / ChaCha20-Poly1305 AEAD wire framing, CAN/TWAI E2E guard, Kalman $\chi^2$ + CUSUM anomaly detectors, and ROS 2 GID-pinned SROS2 policies. |
| **Tamper-Evident Auditability** | Keyed HMAC-SHA256 chained audit ledger (`AuditLedgerEngine`) with boot-epoch monotonic tracking and power-loss durable persistence. |

---

## Architecture (Baremetal Core -> Companion Layers)

1. **[libs/ids_core_embedded](libs/ids_core_embedded)** — Portable Zero-Heap C++20 Baremetal Core (`-fno-exceptions -fno-rtti`):
   - $O(1)$ fixed-capacity sliding-window rate & Welford IAT tracker (`FixedRingBuffer`, `RateWindowTracker`, `LockFreeSpscQueue`)
   - Physics-based 2-DOF/3-channel **Kalman Innovation $\chi^2$ Detector** + UAV tilt/gyro guard
   - Two-sided **CUSUM** drift detector + ego-motion-gated LiDAR consistency checker (`RangeConsistencyChecker`)
   - **CAN / TWAI Bus Guard** (`CanBusGuard` — ID allowlist, DLC validation, inter-frame timing, flood ceiling, E2E CRC-8 + alive counter, scalar bounds)
   - **Authenticated Binary Wire Protocol** (`IdsWireFrame`: COBS + CRC32 + 128-bit HMAC-SHA256 + AEAD v2 + `ReplayGuard`)
   - **Keyed HMAC-SHA256 Chained Audit Ledger** (`AuditLedgerEngine`) with boot-epoch restart continuity
2. **[firmware/rpi3_baremetal](firmware/rpi3_baremetal)** — True No-OS AArch64 Baremetal Target (BCM2837 MMIO):
   - Identity MMU, PL011 UART0, ARM Generic Timer, hardware GPIO STO interlock, and PM Watchdog executing directly on metal without an OS.
   - Verified in `qemu-system-aarch64 -M raspi3b` via [verify_qemu_raspi3b.sh](firmware/rpi3_baremetal/verify_qemu_raspi3b.sh).
3. **[firmware/esp32_ids](firmware/esp32_ids)** — ESP-IDF v5.5.4 Zone 0 Firmware for **ESP32** and **ESP32-S3**:
   - Fail-closed hardware **STO GPIO** with `GPIO_MODE_INPUT_OUTPUT` electrical pin readback (`PIN_FB`), `esp_task_wdt` watchdog, static task allocation (`24576`-byte stack, sized from high-water-mark telemetry), and **UART + TWAI CAN + Wi-Fi UDP** transports.
   - Verification suites: [run_esp32sim_verify.sh](firmware/esp32_ids/sim_tests/run_esp32sim_verify.sh), [run_hil_uart_verify.sh](firmware/esp32_ids/sim_tests/run_hil_uart_verify.sh), [visual_hil_check.sh](firmware/esp32_ids/sim_tests/visual_hil_check.sh), and [verify_ros2_esp32_bridge.sh](firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh).
4. **[platform/linux_edge_ids](platform/linux_edge_ids)** *(Companion Linux Edge Gateway)* — Portable `systemd` C++20 daemon for **KoraOS / Raspberry Pi / NVIDIA Jetson / Linux**:
   - Raw **SocketCAN** (`can0`/`vcan0`), **UART** (`0x00`-delimited COBS + `WIRE:<hex>`), **UDP**, Linux `/proc/net/tcp` (`SYN_RECV`) & `/proc/net/dev` monitor, persistent HMAC audit continuation, Unix IPC (`edge_status` & `mcu_status` JSON), and optional `--bridge-udp-uart` ROS 2 bridge.
5. **[src/](src)** *(Companion ROS 2 Jazzy Middleware & SOC)* — `ids_msgs`, `ids_core`, `ids_network`, `ids_dashboard`, `ids_attacks`, `ids_bringup`:
   - `rclcpp_lifecycle::LifecycleNode`, inline **Safety Gate** (`/cmd_vel_raw -> /cmd_vel_safe`), **ROS 2 Graph / Publisher GID Policy Guard**, **SROS2** signed permissions, and zero-external-dep hardened C++20 HTTP+WebSocket SOC server.

---

## Verified Performance & Footprint

- **Embedded Core Throughput (`ids_benchmark`, `100,000` frames, Release):** `0.071 us` mean latency (`P99: 0.114 us`), **`10,579,455 frames/sec`**, `IdsEngine` state footprint `32,112 bytes`, `0` heap allocations on hot path (`ASan+UBSan` + `cppcheck` clean).
- **Classic ESP32 (`ESP32-D0WDQ6` 4MB flash):**
  - Default UART/HIL build: `217,712` bytes (`0x35270` B; `86%` app partition free).
  - Full UART + TWAI CAN + Wi-Fi UDP build: `802,581` bytes (`49%` app partition free), `70,864` B DRAM used (`109,872` B remaining), `102,275` B IRAM used (`28,797` B remaining).
- **Linux Edge Daemon:** `0 bytes in 0 blocks` leaked under `valgrind` (`68 allocs, 68 frees`, `0 errors`).

---

## Quick Verification

```bash
git clone https://github.com/YamaNarendraReddy/kore-ids.git
cd kore-ids

# Baremetal core + QEMU RPi3 baremetal verification
./scripts/verify_all.sh --suite core,rpi3

# All 5 multi-platform suites (core, rpi3 baremetal, esp32sim, edge, ros2)
./scripts/verify_all.sh

# Physical ESP32 DevKit sensorless HIL check + visual GPIO 2 LED cycle
./firmware/esp32_ids/sim_tests/visual_hil_check.sh --port /dev/ttyUSB0 --dwell 2.0

# Live Physical ESP32 <-> Host Edge Daemon <-> ROS 2 Jazzy + Hardened SOC Dashboard
./firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh /dev/ttyUSB0 1.5
```

---

## Documentation & Governance

- [System Architecture Overview](docs/ARCHITECTURE.md) / [日本語](docs/ja/ARCHITECTURE.md)
- [Threat Analysis & Risk Assessment (TARA)](docs/TARA.md) / [日本語](docs/ja/TARA.md)
- [Hardware-in-the-Loop Deployment & Flashing Guide](docs/HIL_DEPLOYMENT.md)
- [Security Policy](SECURITY.md) &middot; [Contributing](CONTRIBUTING.md) &middot; [Changelog](CHANGELOG.md) &middot; [License (Apache-2.0)](LICENSE)
