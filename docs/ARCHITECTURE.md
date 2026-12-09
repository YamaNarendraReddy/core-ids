# Core-IDS System Architecture Overview

English | [日本語](ja/ARCHITECTURE.md)

## 1. Layered Design (Baremetal-First)

1. **Shared Portable Baremetal Core (`libs/ids_core_embedded`)**
   - Pure C++20 (`-fno-exceptions -fno-rtti`), zero dynamic heap allocation in operational paths, deterministic $O(1)$ per-sample update, compile-time configurable `IDS_AUDIT_RING_CAP` (`64` Linux/ROS 2, `8` MCU) and `IDS_ENABLE_LIDAR` (`1` Linux/ROS 2, `0` LiDAR-free MCUs).
   - Provides: `FixedRingBuffer`, compact 64-bucket `RateWindowTracker`, `LockFreeSpscQueue`, `KinematicKalmanGuard`, `CusumDetector`, `RangeConsistencyChecker`, `CanBusGuard` (allowlist, DLC, min/max period timeout, E2E CRC-8 + alive counter, scalar bounds), `IdsWireFrame` (COBS+CRC32+HMAC-SHA256 `v1` + zero-heap RFC 8439 ChaCha20-Poly1305 AEAD `v2` + sliding-window `ReplayGuard`+epoch/challenge resync), `PreparedHmacKey` / `derive_domain_subkey` (HKDF-SHA256), `AuditLedgerEngine`, and unified `IdsEngine` (including semantic velocity guard and `kFaultLock` hardware STO weld/short latch).
2. **Zone 0 — Baremetal Safety & Bus Guard (`firmware/rpi3_baremetal`, `firmware/esp32_ids`)**
   - **RPi3 Baremetal Target (`firmware/rpi3_baremetal`):** Freestanding AArch64 MMIO target (`raspi3b` on `qemu-system-aarch64`) proving `ids_core_embedded` executes with zero OS/heap directly on BCM2837 UART/Timer/GPIO/PM-Watchdog hardware.
   - **ESP32 / ESP32-S3 (ESP-IDF v5.5.4):** Runs deterministic 100 Hz evaluation loop (`esp_task_wdt` 3s timeout, static 24 KiB task sized from high-water-mark telemetry, compact MCU engine footprint), NVS monotonic boot-epoch & provisioned key loading, optional cross-reboot NVS audit tail checkpoint (`CONFIG_IDS_NVS_PERSIST_AUDIT_TAIL`), physical fail-closed **STO GPIO** interlock with electrical pin readback (`PIN_FB -> kFaultLock` on sustained mismatch), TWAI bus-off/RX-missed monitoring, atomic shared VFS/UART TX ring buffering (`8192 B`), and all three transports (**UART**, **TWAI CAN**, **WiFi UDP**). Verified in `esp32sim` and physical `ESP32-D0WDQ6` HIL.
   - *Architectural Note:* Because baremetal MMIO layouts are strictly SoC-specific (BCM2837 `0x3F000000` vs BCM2711 `0xFE000000` vs BCM2712 RP1 vs NVIDIA Tegra/Jetson), a single baremetal image cannot run across all RPi generations and Jetson hardware. Therefore, cross-board Linux edge deployments (such as KoraOS) use `platform/linux_edge_ids`.
3. **Zone 1/2 — Portable RPi / Jetson `systemd` Edge Daemon (`platform/linux_edge_ids`)**
   - Runs natively on any Raspberry Pi (3/4/5), NVIDIA Jetson (Nano/Xavier/Orin), or x86_64 Linux host with zero ROS 2 dependency.
   - Monitors **SocketCAN** (`can0`/`vcan0` with kernel `SO_TIMESTAMP` steady-clock conversion), Linux **`/proc/net/tcp`** (`SYN_RECV`) & **`/proc/net/dev`**, communicates with ESP32 over **UART (`0x00`-delimited COBS & `WIRE:<hex>`) / CAN / UDP**, optionally bridges ROS 2 UDP $\leftrightarrow$ USB-UART (`--bridge-udp-uart`), supports HKDF master-key provisioning (`--key-file` / `--strict-keys` / `IDS_HMAC_KEY_HEX`), maintains async background-flushed keyed HMAC audit logs across restarts, and exposes local Unix IPC (`/tmp/ids_edge.sock` `edge_status` & `mcu_status` JSON) and UDP streams to ROS 2.
4. **Zone 2/3 — ROS 2 Jazzy Middleware & SOC (`src/`)**
   - `ids_msgs`: Typed ROS 2 messages & services (`DetectionEvent`, `SystemStatus`, `CanFrameAlert`, `SafetyCommand`).
   - `ids_core`: `rclcpp_lifecycle::LifecycleNode`, inline `SafetyGate` (`/cmd_vel_raw -> /cmd_vel_safe`; the plant consumes only the private gated topic), ROS 2 Graph node-name + DDS endpoint GID pinning policy monitor, `diagnostic_msgs/DiagnosticArray`, multi-transport Edge Bridge, and `verify_audit_log`.
   - `ids_network`: Zero-dependency Tier 0 `/proc` + `SocketCAN` anomaly detector.
   - `ids_dashboard`: Hardened zero-external-dep C++20 non-blocking `poll()` HTTP+WebSocket SOC server (per-client bounded TX buffers, CSWSH `Origin` validation, CSP `script-src 'self'`, failed-auth cooldown, enforced token auth, offline charts, zero `system()` calls).
   - `ids_bringup` & `ids_attacks`: SROS2 keystore + signed per-enclave `permissions.p7s` / `governance.p7s` provisioning, launch configurations, and red-team test nodes.
