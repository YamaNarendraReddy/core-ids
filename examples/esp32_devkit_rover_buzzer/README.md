<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (C) 2026 Yama Narendra Reddy -->

# ESP32 DevKit Rover + Active DC Buzzer (`D2`) Example

Demonstrates how a real ESP32 DevKit robotics application integrates **Core-IDS** using a single header:

```cpp
#include <core-ids.h>
```

## Hardware Wiring (ESP32 DevKit v1)

| Signal | ESP32 Pin | Behavior |
| :--- | :--- | :--- |
| **Active DC Buzzer (`+`)** | **`D2` (`GPIO 2`)** | `LOW` (`0 V`) when safe; **`HIGH` (`3.3 V`) on intrusion** (also lights onboard blue LED) |
| **DC Buzzer (`-`)** | `GND` | Common ground (do **not** pull `D2` to `3.3 V` during UART flash) |
| **Motor Driver `STO_EN`** | `D4` (`GPIO 4`) | `HIGH` while `MONITORING`; immediately driven `LOW` on `SAFE_STOP` / `FAULT_LOCK` |
| **Interactive Console / Upload** | Micro-USB (`UART0`) | `115200 baud, 8N1` |

## Build & Flash via `esptool` CLI

```bash
source ~/esp/esp-idf/export.sh
idf.py -C examples/esp32_devkit_rover_buzzer -B /tmp/build_esp32_rover_buzzer set-target esp32
idf.py -C examples/esp32_devkit_rover_buzzer -B /tmp/build_esp32_rover_buzzer build

esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 write-flash -z \
  0x1000 /tmp/build_esp32_rover_buzzer/bootloader/bootloader.bin \
  0x8000 /tmp/build_esp32_rover_buzzer/partition_table/partition-table.bin \
  0x10000 /tmp/build_esp32_rover_buzzer/esp32_devkit_rover_buzzer.bin
```

## Run Automated `esp32sim` Verification

```bash
./examples/esp32_devkit_rover_buzzer/verify_esp32sim_buzzer.sh
```

## Interactive Serial Commands (`115200 8N1`)

- `status` — state, `D2` buzzer, `D4` motor enable, cycle count telemetry, heap & stack high-water mark
- `drive 0.5 0.0` — nominal velocity command (`D2` stays silent, `D4 = 1`)
- `attack rogue` — rogue velocity command `3.5 m/s` (`SAFE_STOP`, `D4 = 0`, **`D2` buzzer ON**)
- `attack flood` — 150-frame DoS burst (`DOS_RATE`, **`D2` buzzer ON**)
- `attack spoof` — frozen odometry while driving (`KALMAN_CHI_SQ`, **`D2` buzzer ON**)
- `attack drift` — stealth bias drift (`CUSUM_DRIFT`, **`D2` buzzer ON**)
- `attack can` — unauthorized CAN ID `0x7FF` (`CAN_UNAUTH_ID`, **`D2` buzzer ON**)
- `buzzer test` — chirp `D2` active DC buzzer for 350 ms
- `rearm` — clear intrusion lock after cooldown and silence `D2`
