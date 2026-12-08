#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PORT="${1:-/dev/ttyUSB0}"
HOLD_SEC="${2:-1.2}"
DAEMON_BIN="${3:-/tmp/build_linux_edge/ids_edge_daemon}"

if [[ ! -e "$PORT" ]]; then
  echo "Serial device not found: $PORT"
  exit 1
fi

if [[ ! -x "$DAEMON_BIN" ]]; then
  cmake -S "$ROOT_DIR/platform/linux_edge_ids" -B /tmp/build_linux_edge -DCMAKE_BUILD_TYPE=RelWithDebInfo
  cmake --build /tmp/build_linux_edge -j4
fi

EDGE_AUDIT="/tmp/bridge_edge_audit.log"
ROS2_AUDIT="/tmp/bridge_ros2_audit_$$.log"
ROS2_AUDIT_P2="/tmp/bridge_ros2_p2_audit_$$.log"
IPC_SOCK="/tmp/ids_bridge_edge.sock"
IPC_LOG="/tmp/bridge_ipc_stream.jsonl"
rm -f "$EDGE_AUDIT" "$IPC_SOCK" "$IPC_LOG"
podman exec ros2-jazzy rm -f "$ROS2_AUDIT" "$ROS2_AUDIT_P2" >/dev/null 2>&1 || true

HOST_PIDS=()
cleanup_ros2() {
  podman exec ros2-jazzy bash -c '
    pkill -f "[e]dge_udp_rx_port:=18891" 2>/dev/null || true
    pkill -f "[d]rone_patrol_node" 2>/dev/null || true
    pkill -f "[n]etwork_monitor_node" 2>/dev/null || true
    pkill -f "[p]ort:=18080" 2>/dev/null || true
  ' >/dev/null 2>&1 || true
}
cleanup() {
  for p in "${HOST_PIDS[@]:-}"; do
    kill -TERM "$p" 2>/dev/null || true
  done
  cleanup_ros2
  sleep 0.4
  for p in "${HOST_PIDS[@]:-}"; do
    kill -KILL "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

reset_esp32() {
  python3 - "$PORT" <<'PYEOF'
import fcntl, os, struct, termios, time
fd = os.open(__import__("sys").argv[1], os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
try:
    TIOCM_DTR, TIOCM_RTS = 0x002, 0x004
    def set_lines(dtr, rts):
        bits = struct.unpack("I", fcntl.ioctl(fd, termios.TIOCMGET, struct.pack("I", 0)))[0]
        bits = (bits | TIOCM_DTR) if dtr else (bits & ~TIOCM_DTR)
        bits = (bits | TIOCM_RTS) if rts else (bits & ~TIOCM_RTS)
        fcntl.ioctl(fd, termios.TIOCMSET, struct.pack("I", bits))
    set_lines(False, True)
    time.sleep(0.1)
    set_lines(False, False)
finally:
    os.close(fd)
PYEOF
  sleep 0.9
}

start_daemon_and_ipc() {
  "$DAEMON_BIN" --uart "$PORT" --udp-rx 18892 --udp-tx 127.0.0.1:18891 \
    --ipc-sock "$IPC_SOCK" --audit "$EDGE_AUDIT" --bridge-udp-uart >/tmp/bridge_daemon.log 2>&1 &
  HOST_PIDS+=("$!")
  sleep 0.5

  python3 - "$IPC_SOCK" "$IPC_LOG" <<'PYEOF' &
import socket, sys, time
sock_path, log_path = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
for _ in range(20):
    try:
        s.connect(sock_path)
        break
    except OSError:
        time.sleep(0.1)
with s, open(log_path, "w", buffering=1) as out:
    while True:
        try:
            data = s.recv(4096)
            if not data:
                break
            text = data.decode("utf-8", errors="replace")
            out.write(text)
            for line in text.splitlines():
                if '"mcu_status"' in line:
                    print("  [ESP32->DAEMON IPC]", line, flush=True)
        except OSError:
            break
PYEOF
  HOST_PIDS+=("$!")
}

stop_daemons() {
  for p in "${HOST_PIDS[@]:-}"; do
    kill -TERM "$p" 2>/dev/null || true
  done
  HOST_PIDS=()
  cleanup_ros2
  sleep 0.5
}

rearm_ros2_and_wait() {
  podman exec ros2-jazzy bash -c '
    set +u
    source /opt/ros/jazzy/setup.bash
    source "'"$ROOT_DIR"'/install/setup.bash"
    set -u
    export ROS_DOMAIN_ID=78
    export RMW_IMPLEMENTATION=rmw_fastrtps_cpp
    ros2 service call /ids/safety_command ids_msgs/srv/SafetyCommand \
      "{action: \"REARM\", auth_token: \"HIL-TOKEN\", reason: \"bridge verify\"}" | grep -qi "accepted=True"
  '
  sleep 1.6
  tail -n 6 "$IPC_LOG" | grep -q '"type":"mcu_status".*"state":"MONITORING","sto":1'
}

echo "=== Phase A: Enforced Graph Policy + Hardened SOC WebSocket Control + Rogue Publisher ==="
cleanup_ros2
reset_esp32
start_daemon_and_ipc

echo "[1/7] Starting ROS 2 Jazzy ids_core_node (policy=true), drone_patrol_node, network_monitor_node, dashboard_bridge..."
podman exec -d ros2-jazzy bash -c "
  set +u
  source /opt/ros/jazzy/setup.bash
  source $ROOT_DIR/install/setup.bash
  set -u
  export ROS_DOMAIN_ID=78
  export RMW_IMPLEMENTATION=rmw_fastrtps_cpp
  $ROOT_DIR/install/ids_core/lib/ids_core/ids_core_node --ros-args \
    -p audit_log_path:=$ROS2_AUDIT \
    -p auth_token:=HIL-TOKEN \
    -p edge_udp_rx_port:=18891 \
    -p edge_udp_tx_ip:=127.0.0.1 \
    -p edge_udp_tx_port:=18892 >/tmp/bridge_ros2_core.log 2>&1 &
  $ROOT_DIR/install/ids_core/lib/ids_core/drone_patrol_node >/tmp/bridge_ros2_patrol.log 2>&1 &
  $ROOT_DIR/install/ids_network/lib/ids_network/network_monitor_node >/tmp/bridge_ros2_net.log 2>&1 &
  $ROOT_DIR/install/ids_dashboard/lib/ids_dashboard/dashboard_bridge --ros-args -p port:=18080 >/tmp/bridge_ros2_dash.log 2>&1 &
  wait
"
sleep 2.8

echo "[2/7] Verifying SOC Web UI + Live WebSocket Status/Control (Auth Fail + ESTOP + REARM)..."
curl -fsS http://127.0.0.1:18080/ | grep -q "CYBER-PHYSICAL IDS"
grep -q '"type":"mcu_status".*"state":"MONITORING","sto":1' "$IPC_LOG"

# Minimal RFC 6455 WebSocket client verification against 127.0.0.1:18080/ws
python3 - <<'PYEOF'
import base64, hashlib, json, os, socket, struct

s = socket.create_connection(("127.0.0.1", 18080), timeout=5.0)
key = base64.b64encode(os.urandom(16)).decode()
req = (
    f"GET /ws HTTP/1.1\r\n"
    f"Host: 127.0.0.1:18080\r\n"
    f"Upgrade: websocket\r\n"
    f"Connection: Upgrade\r\n"
    f"Sec-WebSocket-Key: {key}\r\n"
    f"Sec-WebSocket-Version: 13\r\n\r\n"
)
s.sendall(req.encode())
resp = s.recv(1024).decode("utf-8", errors="replace")
assert "101 Switching Protocols" in resp, resp

def send_ws_text(txt: str):
    data = txt.encode()
    mask = os.urandom(4)
    hdr = bytearray([0x81])
    n = len(data)
    if n < 126:
        hdr.append(0x80 | n)
    else:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    hdr.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    s.sendall(bytes(hdr) + masked)

def recv_ws_json(predicate, max_frames=20):
    buf = bytearray()
    for _ in range(max_frames):
        while len(buf) < 2:
            buf.extend(s.recv(4096))
        b0, b1 = buf[0], buf[1]
        plen = b1 & 0x7F
        idx = 2
        if plen == 126:
            while len(buf) < 4:
                buf.extend(s.recv(4096))
            plen = struct.unpack("!H", buf[2:4])[0]
            idx = 4
        while len(buf) < idx + plen:
            buf.extend(s.recv(4096))
        payload = bytes(buf[idx:idx + plen])
        del buf[:idx + plen]
        if (b0 & 0x0F) == 1:
            obj = json.loads(payload.decode())
            if predicate(obj):
                return obj
    raise AssertionError("Expected WebSocket JSON frame not received")

st = recv_ws_json(lambda o: o.get("msg_type") == "status" and o.get("state") == "MONITORING")
assert st["sto_allow"] is True

send_ws_text(json.dumps({"action": "ESTOP", "token": "WRONG"}))
ack_bad = recv_ws_json(lambda o: o.get("msg_type") == "control_ack")
assert ack_bad["accepted"] is False, ack_bad

send_ws_text(json.dumps({"action": "ESTOP", "token": "HIL-TOKEN"}))
ack_estop = recv_ws_json(lambda o: o.get("msg_type") == "control_ack")
assert ack_estop["accepted"] is True and ack_estop["state"] == "SAFE_STOP", ack_estop
print("  [OK] WebSocket SOC authenticated ESTOP -> SAFE_STOP", flush=True)
s.close()
PYEOF
sleep 1.6
tail -n 5 "$IPC_LOG" | grep -q '"type":"mcu_status".*"state":"SAFE_STOP","sto":0'
echo "  [OK] Physical ESP32 dropped sto=0 on SOC WebSocket ESTOP!"
rearm_ros2_and_wait
echo "  [OK] Physical ESP32 restored sto=1 after REARM!"
sleep "$HOLD_SEC"

echo "[3/7] Injecting ROS 2 rogue_cmd_node (ROGUE_PUBLISHER + ROGUE_BOUNDS) -> Physical ESP32 sto=0..."
podman exec ros2-jazzy bash -c "
  set +u; source /opt/ros/jazzy/setup.bash; source $ROOT_DIR/install/setup.bash; set -u
  export ROS_DOMAIN_ID=78 RMW_IMPLEMENTATION=rmw_fastrtps_cpp
  ros2 run ids_attacks rogue_cmd_node --ros-args -p duration_sec:=1.2 >/dev/null 2>&1 || true
"
sleep 1.6
tail -n 5 "$IPC_LOG" | grep -q '"type":"mcu_status".*"state":"SAFE_STOP","sto":0'
rearm_ros2_and_wait

echo "=== Phase B: Physics Kalman Chi2 (stealth_drift_node), LiDAR Spoof (spoof_scan_node), DoS Flood (dos_attack_node) ==="
stop_daemons
reset_esp32
rm -f "$IPC_SOCK" "$IPC_LOG"
start_daemon_and_ipc

podman exec -d ros2-jazzy bash -c "
  set +u
  source /opt/ros/jazzy/setup.bash
  source $ROOT_DIR/install/setup.bash
  set -u
  export ROS_DOMAIN_ID=78
  export RMW_IMPLEMENTATION=rmw_fastrtps_cpp
  $ROOT_DIR/install/ids_core/lib/ids_core/ids_core_node --ros-args \
    -p enforce_publisher_policy:=false \
    -p audit_log_path:=$ROS2_AUDIT_P2 \
    -p auth_token:=HIL-TOKEN \
    -p edge_udp_rx_port:=18891 \
    -p edge_udp_tx_ip:=127.0.0.1 \
    -p edge_udp_tx_port:=18892 >/tmp/bridge_ros2_p2_core.log 2>&1 &
  $ROOT_DIR/install/ids_core/lib/ids_core/drone_patrol_node >/tmp/bridge_ros2_patrol.log 2>&1 &
  wait
"
sleep 2.6
grep -q '"type":"mcu_status".*"state":"MONITORING","sto":1' "$IPC_LOG"

echo "[4/7] Injecting stealth_drift_node (/odom bias) -> Tier 2 KALMAN_CHISQ -> Physical ESP32 sto=0..."
podman exec ros2-jazzy bash -c "
  set +u; source /opt/ros/jazzy/setup.bash; source $ROOT_DIR/install/setup.bash; set -u
  export ROS_DOMAIN_ID=78 RMW_IMPLEMENTATION=rmw_fastrtps_cpp
  ros2 run ids_attacks stealth_drift_node --ros-args -p duration_sec:=1.5 >/dev/null 2>&1 || true
"
sleep 1.6
grep -q "KALMAN_CHISQ" /tmp/bridge_ros2_p2_core.log
tail -n 5 "$IPC_LOG" | grep -q '"type":"mcu_status".*"state":"SAFE_STOP","sto":0'
rearm_ros2_and_wait

echo "[5/7] Injecting spoof_scan_node (/scan jump) -> Tier 1 SENSOR_SPOOF -> Physical ESP32 sto=0..."
podman exec ros2-jazzy bash -c "
  set +u; source /opt/ros/jazzy/setup.bash; source $ROOT_DIR/install/setup.bash; set -u
  export ROS_DOMAIN_ID=78 RMW_IMPLEMENTATION=rmw_fastrtps_cpp
  ros2 run ids_attacks spoof_scan_node --ros-args -p duration_sec:=1.2 >/dev/null 2>&1 || true
"
sleep 1.6
grep -q "SENSOR_SPOOF" /tmp/bridge_ros2_p2_core.log
tail -n 5 "$IPC_LOG" | grep -q '"type":"mcu_status".*"state":"SAFE_STOP","sto":0'
rearm_ros2_and_wait

echo "[6/7] Injecting dos_attack_node (250 Hz /cmd_vel_raw) -> Tier 1 DOS_RATE -> Physical ESP32 sto=0..."
podman exec ros2-jazzy bash -c "
  set +u; source /opt/ros/jazzy/setup.bash; source $ROOT_DIR/install/setup.bash; set -u
  export ROS_DOMAIN_ID=78 RMW_IMPLEMENTATION=rmw_fastrtps_cpp
  ros2 run ids_attacks dos_attack_node --ros-args -p frequency_hz:=250 -p duration_sec:=1.5 >/dev/null 2>&1 || true
"
sleep 1.6
grep -q "DOS_RATE" /tmp/bridge_ros2_p2_core.log
tail -n 5 "$IPC_LOG" | grep -q '"type":"mcu_status".*"state":"SAFE_STOP","sto":0'
rearm_ros2_and_wait
sleep "$HOLD_SEC"

echo "[7/7] Verifying all Cryptographic Audit Ledgers (ROS 2 Phases A/B + Edge Daemon)..."
podman exec ros2-jazzy "$ROOT_DIR/install/ids_core/lib/ids_core/verify_audit_log" "$ROS2_AUDIT"
podman exec ros2-jazzy "$ROOT_DIR/install/ids_core/lib/ids_core/verify_audit_log" "$ROS2_AUDIT_P2"
podman exec ros2-jazzy "$ROOT_DIR/install/ids_core/lib/ids_core/verify_audit_log" "$EDGE_AUDIT"
echo "✅ FULL LIVE ESP32 <-> EDGE DAEMON <-> ROS 2 JAZZY MULTI-ATTACK + SOC WEBSOCKET BRIDGE PASSED!"
