# Hardware-in-the-Loop (HIL) Deployment & Verification Guide

This guide covers flashing, wiring, deploying, and verifying the Cyber-Physical IDS across physical **ESP32 / ESP32-S3**, **Raspberry Pi (3/4/5)** / **NVIDIA Jetson**, and **ROS 2 Jazzy**.

---

## 1. ESP32 / ESP32-S3 Flashing (Zone 0 Safety MCU)

### Build & Flash Classic ESP32
```bash
source ~/esp/esp-idf/export.sh
cd /home/indra/ids/firmware/esp32_ids
idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" set-target esp32
idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig build
idf.py -B /tmp/build_esp32 -D SDKCONFIG=/tmp/build_esp32/sdkconfig -p /dev/ttyUSB0 flash monitor
```

### Build & Flash ESP32-S3
```bash
source ~/esp/esp-idf/export.sh
cd /home/indra/ids/firmware/esp32_ids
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
  cd /home/indra/ids/firmware/esp32_ids
  idf.py -B /tmp/build_esp32_wifi -D SDKCONFIG=/tmp/build_esp32_wifi/sdkconfig \
    -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32;sdkconfig.wifi.local" set-target esp32
  idf.py -B /tmp/build_esp32_wifi -D SDKCONFIG=/tmp/build_esp32_wifi/sdkconfig -p /dev/ttyUSB0 flash
  ```
- ESP32 receives signed control/heartbeat frames on UDP `:8888` and transmits signed alerts/status to RPi/ROS 2 on UDP `:8889`.

---

## 3. Raspberry Pi / NVIDIA Jetson `systemd` Edge Daemon

```bash
cd /home/indra/ids/platform/linux_edge_ids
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
cd /home/indra/ids
colcon build --symlink-install
colcon test --event-handlers console_direct+
source install/setup.bash

# Provision SROS2 DDS-Security keystore & enclaves
./install/ids_bringup/lib/ids_bringup/setup_sros2.sh /home/indra/ids/sros2_keystore

# Launch full IDS stack + Safety Gate + Network/CAN Monitor + SOC Server
ros2 launch ids_bringup ids_full.launch.xml can_interface:=vcan0
```

Verify audit ledger integrity at any time:
```bash
./install/ids_core/lib/ids_core/verify_audit_log ids_audit.log
```
