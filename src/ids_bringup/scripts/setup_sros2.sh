#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy
set -euo pipefail

KEYSTORE_DIR="${1:-$(pwd)/sros2_keystore}"

if ! command -v ros2 >/dev/null 2>&1; then
  echo "ros2 CLI not found in PATH — source /opt/ros/jazzy/setup.bash first."
  exit 1
fi

rm -rf "$KEYSTORE_DIR"
ros2 security create_keystore "$KEYSTORE_DIR"

POLICY_FILE="$KEYSTORE_DIR/ids_sros2_policy.xml"
cat > "$POLICY_FILE" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<policy version="0.2.0">
  <enclaves>
    <enclave path="/ids_core">
      <profiles>
        <profile ns="/" node="ids_core_node">
          <topics publish="ALLOW">
            <topic>/cmd_vel_safe</topic>
            <topic>/ids/events</topic>
            <topic>/ids/status</topic>
            <topic>/ids/threat_marker</topic>
            <topic>/ids_core_node/transition_event</topic>
            <topic>/diagnostics</topic>
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <topics subscribe="ALLOW">
            <topic>/cmd_vel_raw</topic>
            <topic>/odom</topic>
            <topic>/imu</topic>
            <topic>/scan</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services reply="ALLOW">
            <service>/ids/safety_command</service>
            <service>/ids_core_node/*</service>
          </services>
        </profile>
      </profiles>
    </enclave>
    <enclave path="/network_monitor">
      <profiles>
        <profile ns="/" node="network_monitor_node">
          <topics publish="ALLOW">
            <topic>/ids/events</topic>
            <topic>/ids/can_alerts</topic>
            <topic>/diagnostics</topic>
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services reply="ALLOW">
            <service>/network_monitor_node/*</service>
          </services>
        </profile>
      </profiles>
    </enclave>
    <enclave path="/ids_dashboard">
      <profiles>
        <profile ns="/" node="ids_dashboard_bridge">
          <topics publish="ALLOW">
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <topics subscribe="ALLOW">
            <topic>/ids/events</topic>
            <topic>/ids/status</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services request="ALLOW">
            <service>/ids/safety_command</service>
          </services>
          <services reply="ALLOW">
            <service>/ids_dashboard_bridge/*</service>
          </services>
        </profile>
      </profiles>
    </enclave>
    <enclave path="/drone_patrol">
      <profiles>
        <profile ns="/" node="drone_patrol_node">
          <topics publish="ALLOW">
            <topic>/cmd_vel_raw</topic>
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services reply="ALLOW">
            <service>/drone_patrol_node/*</service>
          </services>
        </profile>
        <profile ns="/" node="drone_kinematics_sim">
          <topics publish="ALLOW">
            <topic>/odom</topic>
            <topic>/imu</topic>
            <topic>/scan</topic>
            <topic>/tf</topic>
            <topic>/rosout</topic>
            <topic>/parameter_events</topic>
          </topics>
          <topics subscribe="ALLOW">
            <topic>/cmd_vel_safe</topic>
            <topic>/parameter_events</topic>
          </topics>
          <services reply="ALLOW">
            <service>/drone_kinematics_sim/*</service>
          </services>
        </profile>
      </profiles>
    </enclave>
  </enclaves>
</policy>
EOF

for enclave in /ids_core /network_monitor /ids_dashboard /drone_patrol; do
  ros2 security create_enclave "$KEYSTORE_DIR" "$enclave"
  ros2 security create_permission "$KEYSTORE_DIR" "$enclave" "$POLICY_FILE"
done

echo "✅ SROS2 keystore, DDS-Security enclaves & signed permissions provisioned at: $KEYSTORE_DIR"
echo "Usage example:"
echo "  export ROS_SECURITY_KEYSTORE=$KEYSTORE_DIR"
echo "  export ROS_SECURITY_ENABLE=true"
echo "  export ROS_SECURITY_STRATEGY=Enforce"
echo "  ros2 run ids_core ids_core_node --ros-args --enclave /ids_core"
