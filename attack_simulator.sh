#!/bin/bash

# Source ROS 2 environment
export ROS_DOMAIN_ID=42
export RMW_IMPLEMENTATION=rmw_cyclonedds_cpp
source /opt/ros/jazzy/setup.bash
source /home/indra/project/install/setup.bash

echo "======================================================="
echo "☠️  ADVANCED THREAT SIMULATOR FOR IDS EVALUATION ☠️"
echo "======================================================="
echo "Select a scenario to inject into the cyber-mesh:"
echo "  1) Denial of Service (DoS) Attack"
echo "  2) Sensor Spoofing Attack"
echo "  3) Rogue Node Injection (Kinematic Hijack)"
echo "  4) Extreme Weather Disturbance (Hurricance Gusts)"
echo "  5) Exit"
echo "======================================================="

read -p "Enter scenario number (1-5): " choice

case $choice in
  1)
    echo "🔥 Triggering DoS Attack... (Flooding /cmd_vel at 500Hz)"
    ros2 run ids_attacks dos_attack_node
    ;;
  2)
    echo "📡 Triggering Sensor Spoof Attack... (Injecting fake LiDAR walls)"
    ros2 run ids_attacks spoof_scan_node
    ;;
  3)
    echo "🏴‍☠️ Triggering Rogue Node Injection... (Hijacking drone kinematics)"
    ros2 run ids_attacks rogue_cmd_node
    ;;
  4)
    echo "🌪️ Triggering Extreme Weather... (Simulating hurricane wind shear)"
    ros2 run ids_attacks weather_disturbance_node
    ;;
  5)
    echo "Exiting."
    exit 0
    ;;
  *)
    echo "Invalid choice."
    ;;
esac
