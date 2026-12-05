#!/usr/bin/env bash
set -euo pipefail

KEYSTORE_DIR="${1:-/home/indra/ids/sros2_keystore}"

if ! command -v ros2 >/dev/null 2>&1; then
  echo "ros2 CLI not found in PATH — source /opt/ros/jazzy/setup.bash first."
  exit 1
fi

rm -rf "$KEYSTORE_DIR"
ros2 security create_keystore "$KEYSTORE_DIR"

for enclave in /ids_core /network_monitor /ids_dashboard /drone_patrol /drone_kinematics; do
  ros2 security create_enclave "$KEYSTORE_DIR" "$enclave"
done

echo "✅ SROS2 keystore & DDS-Security enclaves provisioned at: $KEYSTORE_DIR"
echo "Usage example:"
echo "  export ROS_SECURITY_KEYSTORE=$KEYSTORE_DIR"
echo "  export ROS_SECURITY_ENABLE=true"
echo "  export ROS_SECURITY_STRATEGY=Enforce"
echo "  ros2 run ids_core ids_core_node --ros-args --enclave /ids_core"
