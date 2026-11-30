#!/bin/bash
# ==============================================================================
# GLOBAL IDS COMMAND CENTER LAUNCHER
# STRICT C++ BINARIES & PURE BASH SCRIPTING (0% PYTHON)
# ==============================================================================

# Source ROS 2 environment
source /opt/ros/jazzy/setup.bash
source /home/indra/project/install/setup.bash

URDF_FILE="/home/indra/project/src/ids_bringup/resource/drone_primitive.urdf"
RVIZ_FILE="/home/indra/project/src/ids_bringup/rviz/soc_dashboard.rviz"

echo "======================================================="
echo "🚀 STARTING AUTONOMOUS MULTI-UAV SECURITY SWARM 🚀"
echo "======================================================="

echo " [0/6] Cleaning up any old processes..."
pkill -9 -f rviz2 2>/dev/null
pkill -9 -f robot_state_publisher 2>/dev/null
pkill -9 -f ids_core_node 2>/dev/null
pkill -9 -f network_monitor_node 2>/dev/null
pkill -9 -f drone_patrol_node 2>/dev/null
pkill -9 -f dashboard_bridge 2>/dev/null
pkill -9 -f dos_attack_node 2>/dev/null
pkill -9 -f spoof_scan_node 2>/dev/null
sleep 1

echo " [1/6] Launching RViz2 Cyber Security 3D Visualizer (C++)..."
ros2 run rviz2 rviz2 -d "$RVIZ_FILE" >/dev/null 2>&1 &
PID_RVIZ=$!
sleep 2

echo " [2/6] Publishing Drone Cyber-Mesh (C++)..."
ros2 run robot_state_publisher robot_state_publisher "$URDF_FILE" >/dev/null 2>&1 &
PID_RSP=$!
sleep 1

echo " [3/6] Launching IDS Core Node (Tier 1 & Tier 2 C++ Engine)..."
ros2 run ids_core ids_core_node --ros-args -p platform_type:=uav &
PID_CORE=$!

echo " [4/6] Launching ROSPaCe ML Network Monitor (Tier 0 C++ Inference)..."
ros2 run ids_network network_monitor_node network_model.bin &
PID_NET=$!

echo " [5/6] Launching Autonomous Drone Patrol & Odometry Engine (C++)..."
ros2 run ids_core drone_patrol_node &
PID_PATROL=$!

echo " [6/7] Launching SOC Dashboard WebSocket Bridge (C++)..."
ros2 run ids_dashboard dashboard_bridge &
PID_DASH=$!

echo " [7/7] Hosting Web Dashboard on Local Network..."
cd /home/indra/project/src/ids_dashboard/web && python3 -m http.server 8080 >/dev/null 2>&1 &
PID_WEB=$!
cd /home/indra/project

echo ""
echo "======================================================="
echo "🌍 DASHBOARD LIVE ON YOUR NETWORK!"
echo "   -> From this PC: http://localhost:8080"
echo "   -> From Phone/Laptop: http://172.16.14.235:8080"
echo "🔒 Global Auth: UID = admin | Password = password"
echo "🎮 Press Ctrl+C in this terminal to safely stop all nodes"
echo "======================================================="

# Trap Ctrl+C (SIGINT) and kill all child processes
trap 'echo ""; echo "Shutting down all nodes..."; pkill -9 -f rviz2; pkill -9 -f robot_state_publisher; pkill -9 -f ids_core_node; pkill -9 -f network_monitor_node; pkill -9 -f drone_patrol_node; pkill -9 -f dashboard_bridge; pkill -9 -P $PID_WEB; exit 0' SIGINT SIGTERM

# Keep the script running
wait
