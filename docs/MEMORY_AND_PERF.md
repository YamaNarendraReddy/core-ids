<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (C) 2026 Yama Narendra Reddy -->

# Kore-IDS Memory Footprint & Performance Report (ESP32 & Baremetal Core)

This report documents the measured static RAM (`DRAM`), instruction RAM (`IRAM`), Flash (`.text` / `.rodata`), task stack headroom, heap behavior, and cycle-accurate latency of **Kore-IDS (`kore-ids`)** on real **ESP32 (`ESP32-D0WDQ6`, 240 MHz)** silicon, **Arduino (`esp32:esp32:esp32`)**, **`esp32sim`**, and the **Host C/C++ Engine**.

---

## 1. Optimization Summary & Before/After Delta (`firmware/esp32_ids`)

Comparing the full Zone 0 `firmware/esp32_ids` (`set-target esp32`) firmware before and after the v2.1.0 embedded SDK optimizations:

| Metric | Before (Baseline MCU CMake Flags Only) | After (Optimized MCU Defaults + FPU + LUT) | Delta / Impact |
|---|---|---|---|
| **Static `.dram0.bss`** | `19,384 B` | `15,968 B` | **`-3,416 B` DRAM saved** |
| **`libmain.a` Static RAM** | `16,677 B` | `13,261 B` | **`-3,416 B` DRAM saved** |
| **Static DRAM Total (`%` of 180 KB)** | `29,924 B` | `26,508 B` (`14.7%`) | **`-11.4%` DRAM reduction** |
| **`libids_core_embedded.a` Flash `.text`** | `20,252 B` | `20,032 B` | **`-220 B` Flash code** (`double` soft-float removed) |
| **`libids_core_embedded.a` Flash `.rodata`** | `439 B` | `1,463 B` | `+1,024 B` in Flash for 8x faster CRC-32 LUT (**`0 B` DRAM**) |
| **`libids_core_embedded.a` Static DRAM / IRAM** | `0 B` / `0 B` | `0 B` / `0 B` | Library holds zero global/static mutable state |

> [!NOTE]
> Unoptimized host/gateway builds allocate **`25,752 B`** for `IdsEngine` (64-entry audit ring, 24-entry event queue, 32 CAN rules, 16 replay nodes, 720-ray LiDAR checker). When compiled for `ESP_PLATFORM` or `ARDUINO`, MCU compile-time defaults automatically shrink `sizeof(ids::IdsEngine)` to **`5,792 B`** (**77.5% smaller** than host builds) without requiring manual compiler flags in Arduino sketches.

---

## 2. Implemented Performance & Memory Optimizations

1. **MCU-Aware Bounded Container Defaults (`detectors.hpp`, `ids_engine.hpp`, `audit_ledger.hpp`, `can_guard.hpp`, `wire_protocol.hpp`):**
   - Automatically selects compact static capacities whenever `ESP_PLATFORM` or `ARDUINO` is defined (while preserving full capacities on Linux/ROS 2 hosts and honoring explicit `-D` overrides):
     - `IDS_ENABLE_LIDAR`: `1` (host) → **`0` (MCU)** (eliminates `std::array<float, 720>` LiDAR scan array + rate tracker when no planar scanner is attached to the MCU)
     - `IDS_AUDIT_RING_CAP`: `64U` → **`8U`**
     - `IDS_EVENT_QUEUE_CAP`: `24U` → **`8U`**
     - `IDS_CAN_MAX_RULES`: `32U` → **`16U`**
     - `IDS_WIRE_MAX_TRACKED_NODES`: `16U` → **`8U`**
2. **Hardware-FPU Single-Precision Welford IAT Tracking (`ring_buffer.hpp`):**
   - Replaced `double` inter-arrival-time variance math inside `RateWindowTracker` with IEEE-754 `float` (`* 1.0e-6F`).
   - ESP32's Xtensa LX6 core accelerates `float` in its single-precision hardware FPU, whereas `double` falls back to software emulation routines. This removes soft-float helper dependencies (`-220 B` `.text`) and eliminates double-precision stall penalties on every incoming command, odometry, CAN, and heartbeat timestamp.
3. **`constexpr` Flash `.rodata` CRC-32 Lookup Table (`sha256_hmac.cpp`):**
   - Replaced the inner 8-iteration bit-by-bit loop in `crc32_ieee()` with a compile-time generated `std::array<uint32_t, 256>` (`kCrc32IeeeTable`, `1,024 B`).
   - `constexpr` storage places the table strictly in Flash `.rodata` (**`0 B` internal DRAM consumed**) while cutting CRC verification cost per wire frame by ~8x compared to bit-by-bit branching.
4. **Linker Section Garbage Collection (`-ffunction-sections -fdata-sections`):**
   - In `examples/esp32_devkit_rover_buzzer`, where the rover uses local CAN/odometry/IMU/command monitoring without `ingest_wire_frame` AEAD framing, ESP-IDF drops unused wire/AEAD functions automatically, shrinking `libids_core_embedded.a` from `21,495 B` (`firmware/esp32_ids`) down to **`11,670 B`** (`11,242 B` `.text` + `428 B` `.rodata`) and `wire_protocol.cpp.obj` to `50 B`.

---

## 3. ESP32 DevKit Rover + D2 Buzzer Footprint (`examples/esp32_devkit_rover_buzzer`)

Measured with `xtensa-esp32-elf-size` and `python3 -m esp_idf_size` after `idf.py build` (`CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240=y`):

### 3.1 Full Binary & Archive Breakdown

| Memory Region / Archive | Used | Remaining / Margin | Notes |
|---|---|---|---|
| **Total Image Size (`.bin`)** | `236,113 B` (`236,256 B` padded; `132,948 B` compressed over USB) | `1,336 KB` free in `1.5 MB` `factory` app partition | Flashed at `0x10000` via `esptool` |
| **Total Static DRAM** | **`18,524 B` (`10.2%`)** | **`162,212 B`** remain + IRAM/DRAM heap (`290,460 B` runtime free heap) | Includes FreeRTOS, UART, GPIO, newlib, rover plant & IDS |
| **Total Static IRAM** | **`57,083 B` (`43.6%`)** | **`73,989 B`** remain | Vectors `1,028 B` + IRAM `.text` `56,055 B` |
| **`libids_core_embedded.a`** | **`0 B` DRAM / `0 B` IRAM / `11,670 B` Flash** | — | `11,242 B` `.text` + `428 B` `.rodata` |
| **`libmain.a` (Rover + `g_ids`)** | **`5,976 B` DRAM / `3,645 B` Flash** | — | `sizeof(kore_ids::Guard) = 5,800 B` (`IdsEngine = 5,792 B`) + `176 B` app state |

### 3.2 Per-Object File Size (`libids_core_embedded.a` in Rover Buzzer Example)

| Object File | DRAM (`.data + .bss`) | Flash `.text` | Flash `.rodata` | Total Flash |
|---|---|---|---|---|
| `ids_engine.cpp.obj` | `0 B` | `5,073 B` | `0 B` | `5,073 B` |
| `can_guard.cpp.obj` | `0 B` | `2,227 B` | `140 B` | `2,367 B` |
| `sha256_hmac.cpp.obj` | `0 B` | `1,347 B` | `288 B` | `1,635 B` |
| `audit_ledger.cpp.obj` | `0 B` | `1,446 B` | `0 B` | `1,446 B` |
| `detectors.cpp.obj` | `0 B` | `1,099 B` | `0 B` | `1,099 B` |
| `wire_protocol.cpp.obj` | `0 B` | `50 B` | `0 B` | `50 B` |

### 3.3 Arduino IDE / `arduino-cli` (`esp32:esp32:esp32`) Build Footprint

Compiled cleanly with `arduino-cli compile --fqbn esp32:esp32:esp32` on `ESP32_DevKit_Rover_Buzzer.ino`:

| Metric | Measured Result | Margin |
|---|---|---|
| **Program Storage (Flash)** | **`328,741 bytes` (`25%`)** | Max `1,310,720 bytes` |
| **Dynamic Memory (Globals / DRAM)** | **`29,168 bytes` (`8%`)** | Leaves **`298,512 bytes`** for stack & local buffers (Max `327,680 bytes`) |

---

## 4. Measured Runtime Latency, Stack & Heap Stability (`ESP32-D0WDQ6` @ `240 MHz`)

Captured live over `/dev/ttyUSB0` on **`ESP32-D0WDQ6 (revision v1.0)` @ `240 MHz`** running `drive 0.5 0.0`, `attack rogue`, `attack spoof` (`CUSUM_DRIFT` -> `SEMANTIC_MISMATCH`), `attack can` (`CAN_UNAUTH_ID`), and `3x rearm`:

| Measurement | Observed Hardware Value | Meaning |
|---|---|---|
| **Best-case control tick (`min`)** | **`1,939 cycles` (`8.08 us`)** | Full `feed_drive + feed_odom + feed_imu + step` pass @ `240 MHz` |
| **Steady-state nominal tick** | **`2,325 – 2,343 cycles` (`9.69 – 9.76 us`)** | `< 0.05%` of a `20 ms` (`50 Hz`) rover control period |
| **Alert emission + HMAC chain + UART print** | `~42,643 cycles` (`esp32sim`) / `max 325,940 cycles` (real SPI flash XIP miss + FreeRTOS preemption) | Triggered only when emitting an `AUDIT:` SHA-256 HMAC record on attack |
| **Task stack peak usage (`uxTaskGetStackHighWaterMark`)** | **`2,784 B` used** (`3,360 B` remaining free out of `6,144 B`) | Peak includes `printf` / `sscanf` UART CLI formatting + HMAC SHA-256 |
| **Hot-path dynamic heap allocation** | **`0 B` leaked across 55 alerts & 3 rearms** | `free_heap = 290,460 B` after initial newlib stdio setup through end of test |
| **Host Release Benchmark (`100,000` frames)** | **`0.179 us` mean / `0.138 us` P50 / `0.279 us` P99** | **`4,332,632 frames/sec`** (`ASan+UBSan` + `cppcheck` clean) |

---

## 5. Recommended Further Optimizations & Compile-Time Tuning Knobs

Users integrating `<kore-ids.h>` can override these macros at compile time (`target_compile_definitions` or `-D` build flags) depending on mission requirements:

| Macro | Default (MCU) | Default (Host/ROS 2) | Effect of Tuning |
|---|---|---|---|
| `IDS_ENABLE_LIDAR` | `0` | `1` | Set to `1` only if ingesting planar laser scans on the MCU (`+~3.4 KB` DRAM) |
| `IDS_AUDIT_RING_CAP` | `8U` | `64U` | Pending HMAC audit ring depth (`~272 B` per slot) |
| `IDS_EVENT_QUEUE_CAP` | `8U` | `24U` | Buffered `DetectionEvent` slots (`~176 B` per slot) |
| `IDS_CAN_MAX_RULES` | `16U` | `32U` | CAN allowlist slot count (`~56 B` per rule) |
| `IDS_WIRE_MAX_TRACKED_NODES` | `8U` | `16U` | Replay-guard peer table size (`~24 B` per node) |
| `KORE_IDS_CTX_MAX_BYTES` | `12288U` | `32768U` | Static buffer size for `kore_ids_ctx_t` in pure C callers (C++ uses exact `5,792 B`) |

**Potential Future Optimizations (not yet needed for 50 Hz – 1 kHz loops):**
- **Hardware SHA-256 Accelerator (ESP32 / ESP32-S3):** Offloading `IdsEngine`'s `AuditRecord` SHA-256 compression to ESP32's peripheral SHA engine (`esp_sha`) can reduce intrusion-burst `~42k`-cycle HMAC latency further if logging >500 alerts/sec.
- **IRAM Placement for Critical Hot Paths (`IRAM_ATTR`):** If a hard real-time control loop runs >2 kHz concurrently with heavy Flash SPI writes (`NVS`), marking `IdsEngine::on_command` and `IdsEngine::tick` in `.iram0.text` avoids SPI flash cache-miss jitter (`~74 KB` IRAM remains available).
- **Compact Diagnostic String Mode:** Trimming `kMaxDetailLen` from `96` to `48` bytes on ultra-constrained (<32 KB RAM) Cortex-M0+ MCUs reduces `IdsEngine` below `3.5 KB`.
