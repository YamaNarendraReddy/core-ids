# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Unified `#include <core-ids.h>` (`<core_ids.h>`) embedded SDK in
  `libs/ids_core_embedded` supporting strict ISO C11 (`core_ids_ctx_t`), C++20
  (`core_ids::Guard` / `ids::IdsEngine`), ESP-IDF (`EXTRA_COMPONENT_DIRS`),
  PlatformIO (`library.json`), and Arduino IDE 1.5 (`library.properties` +
  `src/` forwarders), verified with `ids_test_c_api` and `arduino-cli`.
- ESP32 DevKit Rover + Active DC Buzzer (`D2` / `GPIO 2`) integration example
  in both ESP-IDF (`examples/esp32_devkit_rover_buzzer/` +
  `verify_esp32sim_buzzer.sh`) and Arduino
  (`libs/ids_core_embedded/examples/ESP32_DevKit_Rover_Buzzer/`), verified live
  on `ESP32-D0WDQ6` hardware flashed with `esptool`.
- Measured memory and performance optimization report in
  [docs/MEMORY_AND_PERF.md](docs/MEMORY_AND_PERF.md).

### Changed
- Optimized MCU footprint and throughput in `libs/ids_core_embedded`: automatic
  compact MCU defaults (`IDS_ENABLE_LIDAR=0`, `IDS_AUDIT_RING_CAP=8`,
  `IDS_EVENT_QUEUE_CAP=8`, `IDS_CAN_MAX_RULES=16`,
  `IDS_WIRE_MAX_TRACKED_NODES=8` under `ESP_PLATFORM` / `ARDUINO`), hardware-FPU
  `float` Welford math in `RateWindowTracker`, and `constexpr` Flash `.rodata`
  CRC-32 LUT (`kCrc32IeeeTable`), reducing `sizeof(ids::IdsEngine)` to `5,792 B`
  and cutting `firmware/esp32_ids` static `.dram0.bss` by `3,416 B`.
- Rebranded project to **Core-IDS (`core-ids`)** with a baremetal-first
  positioning (`libs/ids_core_embedded`, `firmware/rpi3_baremetal`,
  `firmware/esp32_ids`) alongside companion Linux edge (`platform/linux_edge_ids`)
  and ROS 2 Jazzy (`src/`) bridge layers.
- Harmonized ROS 2 `package.xml` metadata licenses (`MIT` -> `Apache-2.0`) to
  match root `LICENSE` and added `SPDX-License-Identifier: Apache-2.0` headers
  across source files, CMake manifests, scripts, web assets, and GitHub CI.
- Replaced hardcoded `/home/indra/ids` paths in `e2e_verify_ros2.sh`,
  `setup_sros2.sh`, and `docs/HIL_DEPLOYMENT.md` with portable path discovery.
- Added `.github/PULL_REQUEST_TEMPLATE.md` and `.github/ISSUE_TEMPLATE/`
  (bug report form + private security advisory redirect).

## [2.0.1] - 2026-12-07

### Fixed
- CI: ESP-IDF container steps now run under bash; the image's default `sh`
  (dash) rejects `set -o pipefail`.
- CI: track `firmware/esp32_ids/partitions.csv` again. A broad `*.csv` ignore
  rule had kept it out of clean checkouts, so the firmware build failed with a
  missing partition table.
- RPi3 baremetal: define the newlib `end`/`_end` heap-boundary symbols so the
  ARM GNU `aarch64-none-elf` toolchain links with `--specs=nosys.specs`.
- ROS 2 E2E: poll for `/ids/status` and `/ids/safety_command` before use and
  dump node logs on failure, removing a cold-start graph-discovery race on CI
  runners.

## [2.0.0] - 2026-12-07

### Security
- Bad-HMAC wire frames no longer force an immediate E-STOP. Authentication
  failures are counted and only escalate after a configurable threshold
  (default: 8 failures / 5 s), preventing an unauthenticated LAN DoS that
  could stop the vehicle and fill the audit disk.
- The shipped systemd unit no longer runs on the public development key. It
  now loads the master key via `LoadCredential` and starts with
  `--strict-keys`, and runs as a dedicated `ids` user with a reduced
  capability set and additional sandboxing.
- Removed the hard-coded default safety token. `auth_token` now defaults to
  empty and the node fails closed; `strict_keys` defaults to `true`.
- Key files are opened with `O_NOFOLLOW`, validated with `fstat`, checked for
  ownership, and rejected when group/world-readable in strict mode. Key
  material is zeroized after use.
- Added a latched "key not provisioned" state so a strict-key failure cannot
  be undone by a default-key REARM.
- Publisher policy now covers `/cmd_vel` and the private `/cmd_vel_safe`
  actuator topic. The plant/actuator bridge consumes only `/cmd_vel_safe`, so
  a direct `/cmd_vel` injection can no longer command the plant. The former
  unconditional self-name bypass was removed; own endpoints are still
  GID-pinned, so a second publisher claiming the same node name trips the
  spoof detector.
- Audit log appends now use `fdatasync` and a POSIX `write` loop, so records
  survive power loss and partial writes are handled. A partial trailing
  record is repaired on startup, and a `fdatasync`'d `<log>.ckpt` checkpoint
  detects silent tail truncation/deletion of already-durable records.

### Changed
- ESP32 real-time task stack sized to 24 KiB (from 40 KiB) after the
  high-water-mark telemetry showed a 12 KiB stack had almost no headroom;
  this keeps a measured >1.4 KiB margin on ESP32/ESP32-S3 under attack and
  watchdog paths.
- Audit master key is domain-separated into wire and audit subkeys.
- Firmware/HIL attack vectors now send a burst of forged-HMAC frames so the
  tests exercise the new rate-limited authentication-failure path.

### Added
- `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md`, `CODEOWNERS`.
- `hmac_key_file`, `safety_token`, and `strict_keys` launch arguments for the
  ROS 2 bring-up.
- End-to-end verification now generates a 0600 test key and runs in strict
  mode.
- `firmware/esp32_ids/sdkconfig.production.defaults`: strict NVS key,
  audit-tail checkpoint, watchdog, and bench-CLI-off production overlay.
- SROS2 provisioning now writes a signed governance/policy set with
  per-enclave publish/subscribe/service permissions instead of default
  permissive enclaves.
- CAN guard supports E2E CRC-8 J1850 + alive-counter checks, per-ID scalar
  payload bounds, and max-period watchdogs; default rules are shared by the
  firmware, ROS 2 node, and edge daemon.
- Dashboard WebSocket control path adds `Origin`/CSWSH validation, CSP and
  frame-deny headers, bounded per-client TX queues, backpressure eviction,
  and a failed-auth cooldown.
- Japanese translations of the README, TARA, and architecture overview
  (`README.ja.md`, `docs/ja/`).
- `scripts/run_hardware_hil.sh` wrapper for physical-board preflight, optional
  flash, UART/visual HIL, ROS 2 bridge HIL, and timestamped evidence capture.
- `scripts/verify_all.sh --suite <name>` selection with CI-friendly overrides
  for ESP-IDF, esp32sim, the AArch64 toolchain prefix, and the ROS 2
  container; `.github/workflows/ci.yml` now invokes that entry point for every
  platform job on push/PR.

### Fixed
- SocketCAN frames are timestamped from the kernel `SO_TIMESTAMP` and mapped
  to the steady clock, so burst timing analysis no longer depends on poll
  scheduling jitter.
- Wire session-sync/challenge resynchronization and prepared-HMAC-key paths
  remove per-frame key setup and hard-coded node IDs.

## [0.1.0] - 2026-12-07

### Added
- Initial multi-platform IDS reference implementation: zero-heap embedded
  core, ESP32/ESP32-S3 firmware, RPi3 bare-metal, Linux edge daemon, and
  ROS 2 Jazzy packages.
