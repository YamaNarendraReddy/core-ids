# Kore-IDS Threat Analysis & Risk Assessment (TARA) & Standards Traceability

English | [日本語](ja/TARA.md)

**System:** Kore-IDS (`kore-ids`) — Baremetal-First Cyber-Physical Intrusion Detection & Safe-Stop System  
**Target Environments:** Baremetal MCU (ESP32 / ESP32-S3), Baremetal SoC (BCM2837 RPi3), Embedded Linux Edge Daemon (Raspberry Pi 3/4/5 & NVIDIA Jetson), and ROS 2 Jazzy  
**Applicable Standards:**
- **IEC 62443-4-2** (Technical Security Requirements for IACS Components — SL-2 Target)
- **ISO/SAE 21434** (Road Vehicles / Mobile Robotics — Cybersecurity Engineering & TARA)
- **ISO 13849-1 / IEC 61508** (Functional Safety — Safety-Critical Interlock & STO Separation)
- **IPA / METI IoT Security Guidelines** (Japan — Secure Lifecycle, Fail-Closed Defaults, Auditability)
- **MISRA-C:2012 / AUTOSAR C++14** (Deterministic Zero-Heap Execution & Static Analysis Discipline)

---

## 1. System Assets & Trust Boundaries

| Asset ID | Asset | Trust Zone | Impact if Compromised |
| :--- | :--- | :--- | :--- |
| **A1** | Actuator Safety Interlock (STO GPIO / `cmd_vel_safe`) | Zone 0 (Baremetal MCU Safety Domain) | Unintended high-speed/collision motion; physical injury or hardware destruction (Safety Critical) |
| **A2** | Control & CAN/UART Bus (`TWAI`/`SocketCAN`/`UART`) | Zone 1 (Fieldbus / Edge Link) | Command hijacking, bus flooding (DoS), CAN frame spoofing, replay attacks |
| **A3** | Sensor Streams (IMU, Wheel/Motor Odom, LiDAR `/scan`) | Zone 1 -> Zone 2 | Blind navigation, fake obstacle avoidance crash, attitude destabilization |
| **A4** | ROS 2 DDS Middleware & Graph (`/cmd_vel_raw`, `/odom`) | Zone 2 (Companion Computer / ROS 2) | Unauthorized rogue publisher injection, DDS discovery spoof, resource exhaustion |
| **A5** | Tamper-Evident Forensic Audit Ledger & Key Material | Zone 0 / Zone 2 Storage | Repudiation, log deletion/forgery hiding intrusion root cause |
| **A6** | SOC Operator Interface (`ids_dashboard` HTTP/WS) | Zone 3 (Operator Network) | Unauthorized E-Stop, arbitrary command execution, false telemetry display |

---

## 2. Threat Matrix & Mitigation Controls

| Threat ID | STRIDE | Attack Vector | Target Zone | Severity / Risk | Implemented Control & Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | DoS | High-rate `/cmd_vel_raw` or `/cmd_vel_safe` flooding, or CAN frame flooding exhausting memory/CPU | A2, A4 | **Critical** | Fixed-capacity O(1) ring buffer (`FixedRingBuffer<N>`) with zero runtime heap allocation (`new`/`malloc` forbidden); deterministic `CanBusGuard` + rate threshold triggers `SAFE_STOP`. |
| **T-02** | Spoofing / Tampering | Rogue publisher node injecting `/cmd_vel_raw`, impersonating a trusted publisher name, or CAN frame ID masquerade | A2, A4 | **Critical** | **ROS 2:** SROS2 DDS mutual auth/encryption (`governance.xml`/`permissions.xml`) + Graph Publisher GID allowlist policy (self endpoints are GID-pinned, not name-trusted) + inline `SafetyGate` mux (`/cmd_vel_raw -> /cmd_vel_safe`). **Bus:** `CanBusGuard` ID/DLC allowlist + E2E CRC/alive-counter + physical MCU kinematic bounds. |
| **T-03** | Tampering / Replay | Replaying captured UART/UDP/CAN telemetry or command packets | A2 | **High** | `IdsWireFrame` protocol embeds monotonic 32-bit `seq_num`, CRC32, and truncated 128-bit **HMAC-SHA256** tag; stale/replayed/invalid frames dropped and counted as alerts. |
| **T-04** | Stealth Bias / Sensor Spoof | Slow velocity/IMU bias drift or LiDAR sudden obstacle injection | A1, A3 | **High** | Physics-based **Kalman Innovation $\chi^2$ Detector** (accounting for actuator ramp $\tau$) + **CUSUM** drift detector + ego-motion-gated `RangeConsistencyChecker`. |
| **T-05** | Elevation / RCE | Compromising companion OS (RPi/Jetson) to keep motors driving despite IDS alert | A1 | **Critical** | **Safety-Security Separation (ISO 13849-1):** Baremetal MCU maintains independent hardware watchdog (`TWDT`) and fail-closed **STO GPIO**. Missing heartbeats or boundary faults cut actuator enable independent of Linux/ROS 2. |
| **T-06** | Tampering / Repudiation | Modifying or truncating local forensic audit log across restarts | A5 | **Medium** | **Keyed HMAC-SHA256 Chained Audit Ledger** with boot-epoch tracking and tail-continuation recovery (`verify_audit_log` detects deletion, reordering, modification, and truncation). |
| **T-07** | Spoofing / RCE | Unauthenticated dashboard control & `system()` shell invocation | A6 | **High** | Enforced HMAC/token authentication on HTTP/WebSocket control commands; zero `system()`/`popen()` calls; no client-side attack triggers or synthetic telemetry (`Math.random()` removed). |
| **T-08** | DoS (Network) | TCP SYN flood / port scan / network flood on edge computer | A2, A4 | **Medium** | Native Linux `/proc/net/tcp` `TCP_SYN_RECV` (`0x03`) state counter + `/proc/net/dev` byte/packet rate EWMA+CUSUM monitor (`ids_network` / `linux_edge_ids`). |

---

## 3. Verification Mapping

| Control | Static / Unit Verification | Dynamic / Emulator Verification | Target Hardware Verification |
| :--- | :--- | :--- | :--- |
| Zero-heap & Bounds | `-Werror -Wconversion -Wshadow -fno-exceptions -fno-rtti`, `cppcheck` | GTest + `ASan`/`UBSan` + malloc-counter hook + `valgrind` | ESP32/ESP32-S3 RAM/stack watermark check |
| Wire Auth & Anti-Replay | GTest `test_crypto_wire` (NIST SHA-256 / RFC 4231 HMAC vectors) | `esp32sim` UART/UDP fault injection + `qemu-system-aarch64 -M raspi3b` | Physical ESP32 $\leftrightarrow$ RPi UART/CAN/UDP test |
| CAN / SocketCAN IDS | GTest `test_can_guard` | `linux_edge_ids` unit & virtual CAN socket tests (`vcan0` when enabled) | Physical TWAI + MCP2515/SocketCAN bus test |
| ROS 2 Safety Gate & SROS2 | `ament_cmake_gtest` inside `ros2-jazzy` | `colcon test` + live attack injection & SROS2 enclave launch | RPi/Jetson + ESP32 HIL run |
