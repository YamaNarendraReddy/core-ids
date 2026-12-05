# System Architecture Overview

## 1. Layered Design

1. **Shared Portable Core (`libs/ids_core_embedded`)**
   - Pure C++20 (`-fno-exceptions -fno-rtti`), zero dynamic heap allocation in operational paths, deterministic $O(1)$ per-sample update.
   - Provides: `FixedRingBuffer`, `RateWindowTracker`, `LockFreeSpscQueue`, `KinematicKalmanGuard`, `CusumDetector`, `RangeConsistencyChecker`, `CanBusGuard`, `IdsWireFrame` (COBS+CRC32+HMAC-SHA256+`ReplayGuard`), `sha256` / `hmac_sha256`, `AuditLedgerEngine`, and unified `IdsEngine`.
2. **Zone 0 — Baremetal Safety & Bus Guard (`firmware/esp32_ids`, `firmware/rpi3_baremetal`)**
   - **ESP32 / ESP32-S3 (ESP-IDF v5.5.4):** Runs deterministic 100 Hz evaluation loop (`esp_task_wdt` 3s timeout, static 12 KiB task), physical fail-closed **STO GPIO** interlock with electrical pin-level readback (`GPIO_MODE_INPUT_OUTPUT` -> `PIN_FB`), and all three transports (**UART**, **TWAI CAN**, **WiFi UDP**). Verified in `esp32sim` and physical `ESP32-D0WDQ6` HIL.
   - **RPi3 Baremetal Reference (`firmware/rpi3_baremetal`):** Freestanding AArch64 MMIO target (`raspi3b` on `qemu-system-aarch64`) proving `ids_core_embedded` executes with zero OS/heap directly on BCM2837 UART/Timer/GPIO/PM-Watchdog hardware.
   - *Architectural Note:* Because baremetal MMIO layouts are strictly SoC-specific (BCM2837 `0x3F000000` vs BCM2711 `0xFE000000` vs BCM2712 RP1 vs NVIDIA Tegra/Jetson), a single baremetal image cannot run across all RPi generations and Jetson hardware. Therefore, cross-board Linux edge deployments use `platform/linux_edge_ids`.
3. **Zone 1/2 — Portable RPi / Jetson `systemd` Edge Daemon (`platform/linux_edge_ids`)**
   - Runs natively on any Raspberry Pi (3/4/5), NVIDIA Jetson (Nano/Xavier/Orin), or x86_64 Linux host with zero ROS 2 dependency.
   - Monitors **SocketCAN** (`can0`/`vcan0`), Linux **`/proc/net/tcp`** (`SYN_RECV`) & **`/proc/net/dev`**, communicates with ESP32 over **UART (`0x00`-delimited COBS & `WIRE:<hex>`) / CAN / UDP**, optionally bridges ROS 2 UDP $\leftrightarrow$ USB-UART (`--bridge-udp-uart`), maintains persistent keyed HMAC audit logs across restarts, and exposes local Unix IPC (`/tmp/ids_edge.sock` `edge_status` & `mcu_status` JSON) and UDP streams to ROS 2.
4. **Zone 2/3 — ROS 2 Jazzy Middleware & SOC (`src/`)**
   - `ids_msgs`: Typed ROS 2 messages & services (`DetectionEvent`, `SystemStatus`, `CanFrameAlert`, `SafetyCommand`).
   - `ids_core`: `rclcpp_lifecycle::LifecycleNode`, inline `SafetyGate` (`/cmd_vel_raw -> /cmd_vel`), ROS 2 Graph / Publisher GID policy monitor, `diagnostic_msgs/DiagnosticArray`, multi-transport Edge Bridge, and `verify_audit_log`.
   - `ids_network`: Zero-dependency Tier 0 `/proc` + `SocketCAN` anomaly detector.
   - `ids_dashboard`: Hardened zero-external-dep C++20 POSIX HTTP+WebSocket SOC server (enforced auth, offline charts, zero `system()` calls).
   - `ids_bringup` & `ids_attacks`: SROS2 keystore/policy scripts, launch configurations, and red-team test nodes.
