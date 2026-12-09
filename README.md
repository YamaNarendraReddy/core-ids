# Kore-IDS (`kore-ids`) — Baremetal-First Cyber-Physical IDS

English | [日本語](README.ja.md)

**License:** `Apache-2.0` (see [LICENSE](LICENSE))  
**Website & Docs:** [yamanarendrareddy.github.io/kore-ids](https://yamanarendrareddy.github.io/kore-ids/)  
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

## Quick Integration (`#include <kore-ids.h>`)

Any external **Arduino IDE**, **ESP-IDF**, **PlatformIO**, **C11**, or **C++20** firmware project integrates Kore-IDS through a single header:

```cpp
#include <kore-ids.h>

kore_ids::Guard ids_guard;

void setup() {
  pinMode(2, OUTPUT); // Active DC buzzer on ESP32 Pin D2 (GPIO 2)
  ids_guard.begin(micros());
}

void loop() {
  const uint64_t now_us = micros();
  ids_guard.feed_drive(cmd_vx, cmd_wz, now_us);
  ids_guard.feed_odom(odom_vx, odom_wz, now_us);
  ids_guard.feed_imu(gyro_z, roll, pitch, now_us);
  ids_guard.step(now_us);

  const auto safe = ids_guard.filter_drive(cmd_vx, cmd_wz, now_us);
  digitalWrite(2, ids_guard.intrusion_active() ? HIGH : LOW); // Sound buzzer on intrusion
}
```

C firmware uses zero-heap static storage (`kore_ids_ctx_t`):

```c
#include <kore-ids.h>

static kore_ids_ctx_t g_ids;
kore_ids_config_t cfg;
kore_ids_config_init(&cfg);
kore_ids_init(&g_ids, &cfg, 1U, 0x0010U);
kore_ids_arm(&g_ids, now_us);
kore_ids_drive(&g_ids, cmd_vx, cmd_wz, now_us);
if (kore_ids_intrusion_active(&g_ids)) { /* cut motor STO + activate D2 buzzer */ }
```

- **Arduino IDE / `arduino-cli`:** Add `libs/ids_core_embedded` via `Sketch -> Include Library -> Add .ZIP Library...` (uses Arduino 1.5 `library.properties`) and open **Examples -> Kore-IDS -> ESP32_DevKit_Rover_Buzzer** (`--fqbn esp32:esp32:esp32`).
- **ESP-IDF + `esptool` CLI:** Set `EXTRA_COMPONENT_DIRS` to `libs/ids_core_embedded` — see the complete **[ESP32 DevKit Rover + Active DC Buzzer (`D2`) Example](examples/esp32_devkit_rover_buzzer/README.md)**, verified on connected `ESP32-D0WDQ6` silicon via `esptool`.

---

## Detectable Attacks & Safety Responses (4 Tiers, 17 Classes)

Kore-IDS detects **17 attack and hardware-fault types** (`ids::AttackType` in [types.hpp](libs/ids_core_embedded/include/ids_embedded/types.hpp)) across 4 defense-in-depth tiers:

### Tier 0 — Protocol, Bus & Network Intrusion Guards

| Attack Identifier | Detection Mechanism & Default Threshold | Platform Scope |
|---|---|---|
| `WIRE_AUTH_FAIL` (`kWireAuthFailure`) | COBS + CRC-32 + 128-bit **HMAC-SHA256** (and ChaCha20-Poly1305 AEAD v2); escalates when failures hit `wire_auth_fail_threshold` (`8`) inside `wire_auth_window_us` (`5 s`) to resist single-packet unauthenticated DoS trips. | Core / ESP32 |
| `WIRE_REPLAY` (`kWireReplay`) | `ReplayGuard` enforces monotonic `(node_id, boot_epoch, seq_num)` sliding window with challenge-nonce resync. | Core / ESP32 |
| `CAN_FLOOD` (`kCanFlood`) | 1-second sliding CAN rate monitor (`> can_max_rate_hz`, default `500 Hz`) and ESP32 TWAI RX error overflow detection. | Core / ESP32 TWAI / Linux SocketCAN |
| `CAN_UNAUTH_ID` (`kCanUnauthorizedId`) | Strict allowlist verification against configured CAN arbitration IDs (`0x101`, `0x201`, `0x301`, `0x180` default). | Core / ESP32 / Linux Edge |
| `CAN_DLC_MISMATCH` (`kCanDlcMismatch`) | Validates incoming CAN `dlc` against per-ID `expected_dlc`. | Core / ESP32 |
| `CAN_TIMING` (`kCanTimingAnomaly`) | Flags both early injection floods (`dt < min_period_us`, Warning) and silent ECU dropouts (`silent_us > max_period_us`, Critical). | Core / ESP32 |
| CAN E2E / Signal Bounds (`SEMANTIC_MISMATCH` / `ROGUE_BOUNDS`) | Validates low-nibble alive counter + CRC-8 J1850 (`check_e2e`) and signed 16-bit payload bounds `[min_i16, max_i16]`. | Core / ESP32 |
| `NET_SYN_FLOOD` (`kNetworkSynFlood`) & RX DoS (`kDosRate`) | Inspects `/proc/net/tcp` `SYN_RECV` socket queues and `/proc/net/dev` RX byte rate + traffic CUSUM. | Linux Edge (RPi / Jetson / KoraOS) |

### Tier 1 — Deterministic Command, Envelope & Publisher Guards

| Attack Identifier | Detection Mechanism & Default Threshold | Platform Scope |
|---|---|---|
| `DOS_RATE` (`kDosRate`) | `RateWindowTracker` triggers when `/cmd_vel` frequency exceeds `dos_rate_hz` (`100 Hz` default). | Core / ESP32 |
| `ROGUE_BOUNDS` (`kRogueBounds`) | Catches `NaN`/`Inf` velocity commands and envelope breaches (`|vx| > 1.0 m/s`, `|wz| > 2.5 rad/s`, UAV climb `> 2.5 m/s`). | Core / ESP32 |
| `IMU_DESTABILIZED` (`kImuDestabilized`) | Trips on roll/pitch gyro norm `> 4.5 rad/s` (`max_gyro_norm_rps`) or UAV attitude tilt `> 0.61 rad` (`max_tilt_rad`). | Core / ESP32 |
| `SEMANTIC_MISMATCH` (`kSemanticMismatch`) | Detects reverse command vs odometry sign (`cmd_vx * odom_vx < -0.15`, 2 ticks) or post-ramp steady-state mismatch `> 0.45 m/s` (6 ticks). | Core / ESP32 |
| `SENSOR_SPOOF` (`kSensorSpoof`) | Ego-motion-gated planar **LiDAR** scan-jump consistency checker (`RangeConsistencyChecker`, active when `IDS_ENABLE_LIDAR=1`). | Host / Gateway / RPi3 |
| `ROGUE_PUB` (`kRoguePublisher`) | Verifies ROS 2 topic publisher allowlists and enforces **DDS endpoint GID pinning** on `/cmd_vel_raw`, `/cmd_vel`, and `/cmd_vel_safe`. | ROS 2 Jazzy Companion |

### Tier 2 — Statistical Physics Anomaly Detectors

| Attack Identifier | Detection Mechanism & Default Threshold | Platform Scope |
|---|---|---|
| `KALMAN_CHI_SQ` (`kKalmanChiSq`) | 2-DOF (`linear_x`, `angular_z`) gated Kalman filter fusing command input, wheel odometry, and IMU yaw rate (`chi2 > 11.34`, $df=3, p=0.01$). | Core / ESP32 |
| `CUSUM_DRIFT` (`kCusumDrift`) | Two-sided cumulative sum (`CusumDetector`, `score > 1.8`) catching slow, sub-threshold kinematic/odometry drift attacks. | Core / ESP32 |

### Tier 3 — Hardware Watchdog & STO Interlock Faults

| Attack Identifier | Detection Mechanism & Default Threshold | Platform Scope |
|---|---|---|
| `WATCHDOG_TIMEOUT` (`kWatchdogTimeout`) | Fail-closed heartbeat timeout (`> heartbeat_timeout_us`, `1.5 s` default when `require_heartbeat=true`). | Core / ESP32 |
| `HW_FAULT` (`kHardwareFault`) | Two consecutive mismatches between commanded STO state and electrical GPIO pin readback (`report_sto_feedback()` -> `FAULT_LOCK`). | Core / ESP32 |

### State Machine & Physical Responses

- **Warning (`MONITORING -> DEGRADED`):** e.g., early `CUSUM_DRIFT` or `CAN_TIMING` early-frame — keeps actuators enabled while clamping output velocity to **50%**.
- **Critical (`-> SAFE_STOP`):** Cuts `sto_allow_actuators()` to `false` (motor `STO_EN` GPIO `LOW`, filtered output `(0, 0)`, or `-0.2 m/s` controlled UAV hover-descent), activates intrusion buzzer/alarm (e.g., **`D2` / `GPIO 2` `HIGH`**), and appends a chained **HMAC-SHA256 `AUDIT:` record**.
- **Hardware Tamper (`-> FAULT_LOCK`):** Latches motors off until `clear_hardware_fault()` and authorized `rearm()`.

Interactive ESP32 DevKit serial attack injection commands on `/dev/ttyUSB0`: `attack rogue`, `attack flood`, `attack spoof`, `attack drift`, `attack can`, `buzzer test`, and `rearm`.

---

## Verified Performance & Footprint

- **Embedded Core (`ids_benchmark`, `100,000` frames, Host Release):** `0.179 us` mean latency (`P50: 0.138 us`, `P99: 0.279 us`), **`4,332,632 frames/sec`**, `0` heap allocations on hot path (`ASan+UBSan` + strict ISO C11 `test_c_api` + `cppcheck` clean).
- **Classic ESP32 DevKit (`ESP32-D0WDQ6` @ `240 MHz`) — Rover + D2 Buzzer Example:**
  - `sizeof(ids::IdsEngine) = 5,792 B` (`sizeof(kore_ids::Guard) = 5,800 B`), `0 B` static DRAM/IRAM inside `libids_core_embedded.a` (`11,670 B` Flash).
  - Full image static DRAM: `18,524 B` (`10.2%`, leaving `162,212 B` + `290,460 B` runtime free heap); nominal loop latency `2,325 – 2,343 cycles` (`9.69 – 9.76 us`, `min 8.08 us`) on live silicon.
- **Arduino IDE (`esp32:esp32:esp32`):** `328,741 B` Flash (`25%`), `29,168 B` global DRAM (`8%`, leaving `298,512 B`).
- **Linux Edge Daemon:** `0 bytes in 0 blocks` leaked under `valgrind` (`221 allocs, 221 frees`, `0 errors`).

![Live ESP32-D0WDQ6 Hardware Telemetry, Intrusion Response, and Host Benchmark](docs/images/esp32_hw_benchmark_serial.png)

Full breakdown and before/after optimizations: **[docs/MEMORY_AND_PERF.md](docs/MEMORY_AND_PERF.md)**.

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
- [Memory Footprint & Performance Report (ESP32 & Core)](docs/MEMORY_AND_PERF.md)
- [ESP32 DevKit Rover + D2 Buzzer SDK Example](examples/esp32_devkit_rover_buzzer/README.md)
- [Security Policy](SECURITY.md) &middot; [Contributing](CONTRIBUTING.md) &middot; [Changelog](CHANGELOG.md) &middot; [License (Apache-2.0)](LICENSE)
