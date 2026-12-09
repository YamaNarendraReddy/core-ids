#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
set -euo pipefail

_SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_WS="$(pwd)"
for _cand in "$(cd "$_SELF_DIR/../../../.." 2>/dev/null && pwd)" "$(cd "$_SELF_DIR/../../.." 2>/dev/null && pwd)" "$(pwd)"; do
  if [[ -f "$_cand/install/setup.bash" ]]; then
    DEFAULT_WS="$_cand"
    break
  fi
done
WS_DIR="${1:-$DEFAULT_WS}"
AUDIT_FILE="/tmp/ros2_e2e_audit.log"
KEY_FILE="/tmp/e2e_master.key"
rm -f "$AUDIT_FILE" "$KEY_FILE"
printf '%s' '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff' > "$KEY_FILE"
chmod 600 "$KEY_FILE"

export ROS_DOMAIN_ID=77
export RMW_IMPLEMENTATION=rmw_fastrtps_cpp

set +u
source /opt/ros/jazzy/setup.bash
source "$WS_DIR/install/setup.bash"
set -u

cleanup() {
  for p in ${PIDS:-}; do
    kill -TERM "$p" 2>/dev/null || true
  done
  sleep 0.3
  for p in ${PIDS:-}; do
    kill -KILL "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

dump_logs() {
  echo "--- E2E failure; recent node logs ---" >&2
  for f in /tmp/e2e_core.log /tmp/e2e_patrol.log /tmp/e2e_net.log \
           /tmp/e2e_dash.log /tmp/e2e_rogue.log /tmp/e2e_dos.log; do
    [[ -f "$f" ]] || continue
    echo "=== $f ===" >&2
    tail -40 "$f" >&2 || true
  done
}
trap dump_logs ERR

# ROS 2 graph discovery is asynchronous. CI runners are slower than a warm
# local shell, so poll the graph instead of assuming a fixed sleep is enough.
wait_for_topic() {
  local topic="$1"
  local timeout="${2:-30}"
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    if ros2 topic list -t 2>/dev/null | grep -q "^${topic} "; then
      return 0
    fi
    sleep 0.25
  done
  echo "Timed out waiting for topic ${topic}" >&2
  return 1
}

# Each `ros2 topic echo` invocation is a fresh node that must re-discover the
# publisher endpoint; under CI load it can fail with "Could not determine the
# type for the passed topic" even after `ros2 topic list` saw the topic.
# /ids/status is published every 500 ms, so retry echo until the expected
# status text appears instead of asserting on a single one-shot invocation.
wait_for_status() {
  local pattern="$1"
  local timeout="${2:-30}"
  local deadline=$((SECONDS + timeout))
  local out=""
  while (( SECONDS < deadline )); do
    out="$(timeout 5 ros2 topic echo /ids/status --once 2>/dev/null || true)"
    if grep -q "$pattern" <<<"$out"; then
      return 0
    fi
    sleep 0.25
  done
  echo "Timed out waiting for /ids/status matching: $pattern" >&2
  [[ -n "$out" ]] && echo "$out" >&2
  return 1
}

wait_for_service() {
  local service="$1"
  local timeout="${2:-30}"
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    if ros2 service list 2>/dev/null | grep -qx "${service}"; then
      return 0
    fi
    sleep 0.25
  done
  echo "Timed out waiting for service ${service}" >&2
  return 1
}

# Ensure no stale test instances occupy test ports
pkill -f "[e]dge_udp_rx_port:=18891" 2>/dev/null || true
pkill -f "[p]ort:=18080" 2>/dev/null || true
sleep 0.3

echo "[1/6] Starting IDS Core, Network Monitor, Patrol+Plant, and Hardened SOC Bridge..."
"$WS_DIR/install/ids_core/lib/ids_core/ids_core_node" --ros-args \
  -p audit_log_path:="$AUDIT_FILE" \
  -p auth_token:="E2E-TOKEN" \
  -p hmac_key_file:="$KEY_FILE" \
  -p strict_keys:=true \
  -p edge_udp_rx_port:=18891 \
  -p edge_udp_tx_port:=18892 >/tmp/e2e_core.log 2>&1 &
PIDS="$!"

"$WS_DIR/install/ids_core/lib/ids_core/drone_patrol_node" >/tmp/e2e_patrol.log 2>&1 &
PIDS="$PIDS $!"

"$WS_DIR/install/ids_network/lib/ids_network/network_monitor_node" >/tmp/e2e_net.log 2>&1 &
PIDS="$PIDS $!"

"$WS_DIR/install/ids_dashboard/lib/ids_dashboard/dashboard_bridge" --ros-args -p port:=18080 >/tmp/e2e_dash.log 2>&1 &
PIDS="$PIDS $!"

sleep 2.0

echo "[2/6] Verifying Hardened SOC HTTP server (no python http.server)..."
curl -fsS http://127.0.0.1:18080/ | grep -q "CORE-IDS"
curl -fsS http://127.0.0.1:18080/dashboard.js | grep -q "sendSafetyCmd"

echo "[3/6] Verifying normal MONITORING state and /cmd_vel SafetyGate pass-through..."
wait_for_topic /ids/status
wait_for_status "state: MONITORING"
wait_for_status "sto_allow_actuators: true"

echo "[4/6] Injecting Rogue Node + Kinematic Breach -> expecting SAFE_STOP & STO=false..."
ros2 run ids_attacks rogue_cmd_node --ros-args -p duration_sec:=1.2 >/tmp/e2e_rogue.log 2>&1 || true
sleep 0.5
wait_for_status "state: SAFE_STOP"
wait_for_status "sto_allow_actuators: false"

echo "[5/6] Testing authenticated SafetyCommand service (reject bad token, accept E2E-TOKEN)..."
wait_for_service /ids/safety_command
ros2 service call /ids/safety_command ids_msgs/srv/SafetyCommand \
  "{action: 'REARM', auth_token: 'BAD', reason: 'test'}" | grep -qi "accepted=False"
ros2 service call /ids/safety_command ids_msgs/srv/SafetyCommand \
  "{action: 'REARM', auth_token: 'E2E-TOKEN', reason: 'operator verified'}" | grep -qi "accepted=True"
wait_for_status "state: MONITORING"

echo "[6/6] Injecting DoS flood + verifying Keyed HMAC Audit Ledger..."
ros2 run ids_attacks dos_attack_node --ros-args -p frequency_hz:=250 -p duration_sec:=1.5 >/tmp/e2e_dos.log 2>&1 || true
sleep 0.4
"$WS_DIR/install/ids_core/lib/ids_core/verify_audit_log" --key-file "$KEY_FILE" --strict-keys "$AUDIT_FILE"

echo "[Bonus] Verifying SROS2 Keystore, Signed Governance/Permissions & Enforced DDS-Security Execution..."
"$WS_DIR/install/ids_bringup/lib/ids_bringup/setup_sros2.sh" /tmp/test_sros2_keystore
test -f /tmp/test_sros2_keystore/enclaves/ids_core/permissions.p7s
test -f /tmp/test_sros2_keystore/enclaves/ids_core/governance.p7s
test -f /tmp/test_sros2_keystore/enclaves/drone_patrol/permissions.p7s

ROS_SECURITY_KEYSTORE=/tmp/test_sros2_keystore \
ROS_SECURITY_ENABLE=true \
ROS_SECURITY_STRATEGY=Enforce \
  "$WS_DIR/install/ids_core/lib/ids_core/ids_core_node" --ros-args --enclave /ids_core \
    -p audit_log_path:=/tmp/e2e_sros2_audit.log \
    -p auth_token:="E2E-TOKEN" \
    -p hmac_key_file:="$KEY_FILE" \
    -p strict_keys:=true \
    -p enforce_publisher_policy:=false \
    -p edge_udp_rx_port:=18893 \
    -p edge_udp_tx_port:=18894 >/tmp/e2e_sros2_core.log 2>&1 &
SROS_CORE_PID="$!"

ROS_SECURITY_KEYSTORE=/tmp/test_sros2_keystore \
ROS_SECURITY_ENABLE=true \
ROS_SECURITY_STRATEGY=Enforce \
  "$WS_DIR/install/ids_dashboard/lib/ids_dashboard/dashboard_bridge" --ros-args --enclave /ids_dashboard \
    -p port:=18081 >/tmp/e2e_sros2_dash.log 2>&1 &
SROS_DASH_PID="$!"

sleep 1.4
curl -fsS http://127.0.0.1:18081/ | grep -q "CORE-IDS"
kill -TERM "$SROS_CORE_PID" "$SROS_DASH_PID" 2>/dev/null || true
wait "$SROS_CORE_PID" "$SROS_DASH_PID" 2>/dev/null || true
grep -q "Found security directory: /tmp/test_sros2_keystore/enclaves/ids_core" /tmp/e2e_sros2_core.log
grep -q "IDS Lifecycle ACTIVE" /tmp/e2e_sros2_core.log
grep -q "Found security directory: /tmp/test_sros2_keystore/enclaves/ids_dashboard" /tmp/e2e_sros2_dash.log
rm -rf /tmp/test_sros2_keystore "$AUDIT_FILE" /tmp/e2e_sros2_audit.log /tmp/e2e_sros2_core.log /tmp/e2e_sros2_dash.log

echo "✅ ROS 2 JAZZY END-TO-END VERIFICATION PASSED ALL CHECKS!"
