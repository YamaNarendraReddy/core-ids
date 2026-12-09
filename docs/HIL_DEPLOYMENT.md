# Core-IDS — Hardware-in-the-Loop (HIL) Deployment & Verification Guide

This guide covers flashing, wiring, deploying, and verifying **Core-IDS (`core-ids`)** across baremetal **ESP32 / ESP32-S3** and **RPi3 AArch64**, **KoraOS / Raspberry Pi (3/4/5) / NVIDIA Jetson**, and companion **ROS 2 Jazzy**.

---

## 1. ESP32 / ESP32-S3 Flashing (Zone 0 Safety MCU)

### Build & Flash Classic ESP32
```bash
source ~/esp/esp-idf/export.sh
cd firmware/esp32_ids
idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" set-target esp32
idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig build
idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig -p /dev/ttyUSB0 flash monitor
```

### Build & Flash ESP32-S3
```bash
source ~/esp/esp-idf/export.sh
cd firmware/esp32_ids
idf.py -B /tmp/build_esp32s3 -D SDKCONFIG=/tmp/build_esp32s3/sdkconfig \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" set-target esp32s3
idf.py -B /tmp/build_esp32s3 -D SDKCONFIG=/tmp/build_esp32s3/sdkconfig build
idf.py -B /tmp/build_esp32s3 -D SDKCONFIG=/tmp/build_esp32s3/sdkconfig -p /dev/ttyACM0 flash monitor
```

### Physical Safe Torque Off (STO) Wiring
- **STO Actuator Enable Pin** (Active HIGH = motors enabled, LOW = Safe-Stop, configured as `GPIO_MODE_INPUT_OUTPUT` for electrical pin readback `PIN_FB`):
  - **ESP32:** GPIO `2` (`CONFIG_IDS_STO_GPIO`, also wired to onboard blue DevKit LED, `CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y`)
  - **ESP32-S3:** GPIO `4` (`CONFIG_IDS_STO_GPIO`)
  - Wire STO GPIO to motor driver `ENABLE`/`STO` input (with 10 kOhm pull-down resistor so power-on reset keeps actuators de-energized until authenticated `kArm`).
- **Alert LED Pin:** ESP32 GPIO `15`, ESP32-S3 GPIO `48` (`CONFIG_IDS_LED_GPIO`).

### Automated & Visual Sensorless ESP32 HIL Verification
Run all sensorless hardware checks (`PIN_FB`, HMAC auth, anti-replay, overspeed, NaN, CAN ID/DLC, binary COBS flood, watchdog timeout, and HMAC audit ledger) on a connected ESP32 without external sensors:
```bash
# Fast automated physical HIL check (~14s)
./firmware/esp32_ids/sim_tests/visual_hil_check.sh --port /dev/ttyUSB0 --dwell 0.45

# Slow visual LED watch on your desk (2.0s per ON/OFF transition on GPIO 2 LED)
./firmware/esp32_ids/sim_tests/visual_hil_check.sh --port /dev/ttyUSB0 --dwell 2.0

# Minimal core-vector HIL UART check
./firmware/esp32_ids/sim_tests/run_hil_uart_verify.sh /dev/ttyUSB0

# Full live bridge: physical ESP32 <-> ids_edge_daemon --bridge-udp-uart <-> ROS 2 Jazzy + SOC Dashboard
./firmware/esp32_ids/sim_tests/verify_ros2_esp32_bridge.sh /dev/ttyUSB0 1.5
```

Or use the hardware-run wrapper, which performs the serial/chip preflight, optionally
builds and flashes the detected target, runs the UART and visual checks, and records
logs in a timestamped evidence directory:

```bash
./scripts/run_hardware_hil.sh --preflight-only          # detect board + chip, no checks
./scripts/run_hardware_hil.sh --port /dev/ttyUSB0       # UART + visual + ROS 2 bridge
./scripts/run_hardware_hil.sh --port /dev/ttyUSB0 --flash --dwell 2.0
./scripts/run_hardware_hil.sh --port /dev/ttyUSB0 --skip-ros2
```

The wrapper exits `2` when no board is attached or the chip cannot be identified,
`1` when a check fails, and `3` when UART/visual passed but the ROS 2 bridge was
skipped. Bench HIL images must keep `CONFIG_IDS_ALLOW_HEX_WIRE_CLI=y`; the production
overlay in section 5.1 disables it deliberately.

---

## 2. Transport Links Between ESP32 and Raspberry Pi / Jetson (All 3 Supported)

### Option A: UART (Serial COBS + CRC32 + HMAC-SHA256)
- Connect ESP32 `UART TX` / `RX` (or USB-UART `/dev/ttyUSB0`) to RPi/Jetson `/dev/ttyAMA0` or `/dev/ttyUSB0` (3.3V logic ONLY, common `GND`).
- Enable dedicated UART port in `idf.py menuconfig -> IDS Firmware Configuration -> UART Port` (`1` or `2` if reserving UART0 for logs).
- Launch RPi/Jetson daemon:
  ```bash
  ids_edge_daemon --uart /dev/ttyAMA0 --baud 115200 --audit /var/log/ids/edge_audit.log
  ```

### Option B: CAN 2.0 Bus (TWAI on ESP32 $\leftrightarrow$ SocketCAN on RPi/Jetson)
- Connect ESP32 `TWAI TX/RX` (ESP32: GPIO 5/4, ESP32-S3: GPIO 17/18) to a 3.3V CAN transceiver (SN65HVD230 / TJA1051T/3) wired `CANH`/`CANL` with 120 Ohm bus termination.
- On RPi (MCP2515 SPI HAT or USB-CAN) / Jetson (`mttcan`):
  ```bash
  sudo ip link set can0 type can bitrate 500000
  sudo ip link set can0 up
  ids_edge_daemon --can can0 --audit /var/log/ids/edge_audit.log
  ```
- For loopback verification without hardware (`vcan0`):
  ```bash
  sudo modprobe vcan && sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0
  ```

### Option C: WiFi / IP UDP (Authenticated `IdsWireFrame`)
- Copy `firmware/esp32_ids/sdkconfig.wifi.example` to `firmware/esp32_ids/sdkconfig.wifi.local` (gitignored), fill in your WiFi SSID, WPA2 passphrase, and host companion IPv4 (`CONFIG_IDS_UDP_TX_IP`), then build & flash:
  ```bash
  cd firmware/esp32_ids
  idf.py -B /tmp/build_esp32_wifi -D SDKCONFIG=/tmp/build_esp32_wifi/sdkconfig \
    -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32;sdkconfig.wifi.local" set-target esp32
  idf.py -B /tmp/build_esp32_wifi -D SDKCONFIG=/tmp/build_esp32_wifi/sdkconfig -p /dev/ttyUSB0 flash
  ```
- ESP32 receives signed control/heartbeat frames on UDP `:8888` and transmits signed alerts/status to RPi/ROS 2 on UDP `:8889`.

---

## 3. Raspberry Pi / NVIDIA Jetson `systemd` Edge Daemon

```bash
cd platform/linux_edge_ids
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
sudo cmake --install build
sudo mkdir -p /var/log/ids
sudo systemctl enable --now ids-edge.service
journalctl -u ids-edge.service -f
```

*(For cross-compiling on an x86_64 workstation with `g++-aarch64-linux-gnu` installed, pass `-DCMAKE_TOOLCHAIN_FILE=cmake/aarch64-linux-gnu.cmake`.)*

---

## 4. ROS 2 Jazzy (`ros2-jazzy` Distrobox) & SROS2 Security

```bash
distrobox enter ros2-jazzy
source /opt/ros/jazzy/setup.bash
cd core-ids
colcon build --symlink-install
colcon test --event-handlers console_direct+
source install/setup.bash

# Provision SROS2 DDS-Security keystore & enclaves
./install/ids_bringup/lib/ids_bringup/setup_sros2.sh ./sros2_keystore

# Create a development master key (production: use /etc/ids/master.key root:root 0400)
mkdir -p ~/.config/ids && chmod 700 ~/.config/ids
head -c 32 /dev/urandom > ~/.config/ids/master.key && chmod 600 ~/.config/ids/master.key

# The node fails closed on an empty safety token and on strict-key failure.
export IDS_SAFETY_TOKEN="$(head -c 24 /dev/urandom | base64)"

# Launch full IDS stack + Safety Gate + Network/CAN Monitor + SOC Server
ros2 launch ids_bringup ids_full.launch.xml \
  can_interface:=vcan0 \
  hmac_key_file:="$HOME/.config/ids/master.key" \
  safety_token:="$IDS_SAFETY_TOKEN"
```

Verify audit ledger integrity at any time:
```bash
./install/ids_core/lib/ids_core/verify_audit_log \
  --key-file "$HOME/.config/ids/master.key" --strict-keys ids_audit.log
```

Production deployment uses the same flags with the root-owned credential:
```bash
./install/ids_core/lib/ids_core/verify_audit_log \
  --key-file /etc/ids/master.key --strict-keys /var/log/ids/edge_audit.log
```

---

## 5. Production Hardening Profile

The defaults keep simulation and bench HIL convenient, but security-critical
inputs deliberately fail closed: an empty ROS 2 `auth_token` aborts configure,
and `strict_keys: true` requires a provisioned master key. Supply both for any
real launch. A production unit must also apply the following controls.

### 5.1 ESP32 / ESP32-S3 (Zone 0)

Apply the production overlay so strict key handling, the audit-tail
checkpoint, and the watchdog are on and the bench HEX CLI is off:

```bash
idf.py -B build_prod -D SDKCONFIG=build_prod/sdkconfig \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3;sdkconfig.production.defaults" \
  set-target esp32s3
idf.py -B build_prod -D SDKCONFIG=build_prod/sdkconfig build
```

1. **Provision a per-device master key** (never ship the development key).
   Build an NVS image with a 32-byte random value under namespace
   `ids_cfg`, key `master_key`, then flash it:

   ```bash
   # keys.csv
   #   key,type,encoding,value
   #   ids_cfg,namespace,,
   #   master_key,file,binary,master.key   # exactly 32 raw bytes, 0600
   python "$IDF_PATH/components/nvs_flash/nvs_partition_generator/nvs_partition_gen.py" \
     generate keys.csv nvs.bin 0x6000
   esptool.py --chip esp32s3 -p /dev/ttyACM0 write_flash 0x9000 nvs.bin
   ```

2. **Fail closed if the key is missing**: enable
   `CONFIG_IDS_STRICT_NVS_KEY=y`. With this set, an unprovisioned device
   boots into `KEY LOCKED` and rejects every ARM/REARM until a real key is
   present.
3. **Disable the development hex CLI** on production images:
   `CONFIG_IDS_ALLOW_HEX_WIRE_CLI=n` (the `HEX:` command interface is for
   bench HIL only).
4. **Secure boot v2 + flash encryption**: enable both in `menuconfig`
   (`Security features`) and burn the eFuses only after confirming the
   signing key and recovery path. Store the signing key offline; losing it
   bricks the fleet. Verify with `espefuse.py summary` that
   `SECURE_BOOT_EN` and `SPI_BOOT_CRYPT_CNT` are set.
5. **Enable the NVS audit-tail checkpoint**
   (`CONFIG_IDS_NVS_PERSIST_AUDIT_TAIL=y`) so the HMAC chain cannot be
   silently truncated across reboots.

### 5.2 Linux Edge Daemon (RPi / Jetson)

```bash
sudo useradd --system --home /var/lib/ids --shell /usr/sbin/nologin ids
sudo install -d -o ids -g ids -m 0700 /var/lib/ids
sudo install -d -o ids -g ids -m 0700 /var/log/ids
# master.key: exactly 32 random bytes, root:root 0400
sudo install -d -o root -g root -m 0755 /etc/ids
sudo install -o root -g root -m 0400 /dev/null /etc/ids/master.key
head -c 32 /dev/urandom | sudo tee /etc/ids/master.key >/dev/null
sudo install -m 0644 platform/linux_edge_ids/systemd/ids-edge.service \
  /etc/systemd/system/ids-edge.service
sudo systemctl daemon-reload && sudo systemctl enable --now ids-edge
```

The shipped unit already sets `User=ids`, `UMask=0077`,
`LoadCredential=ids_master_key:/etc/ids/master.key`, `--strict-keys`,
`NoNewPrivileges`, `ProtectSystem=strict`, a reduced capability set, and a
syscall filter. Do not add `IDS_HMAC_KEY_HEX` to the environment; the
credential file is the only production key path.

### 5.3 ROS 2 / DDS

- Enforce SROS2 (`ROS_SECURITY_ENABLE=true`,
  `ROS_SECURITY_STRATEGY=Enforce`) and use the generated enclaves. The
  runtime publisher allowlist/GID pinning is defense in depth, **not** a
  substitute for DDS security.
- Keep `strict_keys: true` and supply `hmac_key_file` (or
  `IDS_HMAC_KEY_FILE`). An empty `auth_token` makes the node fail closed.
- The actuator bridge must subscribe to `/cmd_vel_safe`; `/cmd_vel` and
  `/cmd_vel_safe` are both policed as self-only topics.

---

## 6. Integrating `#include <core-ids.h>` Into User ESP32 Projects & Flashing via `esptool` CLI

External firmware applications integrate Core-IDS directly via a single header (`#include <core-ids.h>` or `#include <core_ids.h>`) without coupling to `firmware/esp32_ids`:

### Option A: ESP-IDF C/C++ Component (`esptool` CLI)
1. Point your project's root `CMakeLists.txt` at `libs/ids_core_embedded`:
   ```cmake
   set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../libs/ids_core_embedded")
   ```
   and list `REQUIRES ids_core_embedded` in `main/CMakeLists.txt`.
2. Build and flash directly with `esptool`:
   ```bash
   source ~/esp/esp-idf/export.sh
   idf.py -C examples/esp32_devkit_rover_buzzer -B /tmp/build_esp32_rover_buzzer set-target esp32
   idf.py -C examples/esp32_devkit_rover_buzzer -B /tmp/build_esp32_rover_buzzer build
   esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 --before default-reset --after hard-reset write-flash -z \
     --flash-mode dio --flash-freq 40m --flash-size 4MB \
     0x1000 /tmp/build_esp32_rover_buzzer/bootloader/bootloader.bin \
     0x8000 /tmp/build_esp32_rover_buzzer/partition_table/partition-table.bin \
     0x10000 /tmp/build_esp32_rover_buzzer/esp32_devkit_rover_buzzer.bin
   ```

### Option B: Arduino IDE / `arduino-cli` (`#include <core-ids.h>`)
- `libs/ids_core_embedded` ships standard Arduino 1.5 metadata (`library.properties` + `src/` forwarders).
- Compile or upload `libs/ids_core_embedded/examples/ESP32_DevKit_Rover_Buzzer/ESP32_DevKit_Rover_Buzzer.ino`:
  ```bash
  arduino-cli compile --fqbn esp32:esp32:esp32 --library ./libs/ids_core_embedded \
    ./libs/ids_core_embedded/examples/ESP32_DevKit_Rover_Buzzer
  ```

See [examples/esp32_devkit_rover_buzzer/README.md](../examples/esp32_devkit_rover_buzzer/README.md) for the pin `D2` (`GPIO 2`) active DC buzzer wiring and [docs/MEMORY_AND_PERF.md](MEMORY_AND_PERF.md) for full DRAM/IRAM/Flash profiling.
