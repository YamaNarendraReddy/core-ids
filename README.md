# Intelligent Attack Detection for ROS 2 Jazzy Systems

A multi-tiered Intrusion Detection System (IDS) for autonomous Unmanned Aerial Vehicles (UAVs) built purely on **Robot Operating System 2 (ROS 2 Jazzy Jalisco)** in C++17. 

This project provides real-time deterministic and semantic anomaly detection, a C++ WebSocket bridge, a secure Web-based Security Operations Center (SOC) dashboard, and an Active Mitigation engine that autonomously enforces "Safe-Stop" physical safety overrides upon detecting cyber-attacks.

---

## 🌟 Key Features

*   **Multi-Tiered Intrusion Detection:** Accurately detects high-frequency Denial of Service (DoS), LiDAR Sensor Spoofing, and Rogue Node Kinematic Hijacking.
*   **Active Autonomous Mitigation (Kill Switch):** Instantly freezes drone actuators the millisecond a high-confidence cyber threat is detected, protecting the physical system.
*   **Interactive Web Dashboard (SOC):** A lightning-fast C++ WebSocket bridge streams real-time threat telemetry to a locally hosted, dynamic HTML/JS dashboard accessible over the network.
*   **3D Threat Auras in RViz:** Visually alerts evaluators to active attacks using pulsating red `visualization_msgs::Marker` auras rendered directly over the drone in 3D space.
*   **Weather/Drift Detection:** ML-powered Tier 2 detection for non-malicious physical disturbances (e.g., hurricane wind shear), triggering a yellow caution aura and Degraded Mode operations.
*   **Zero Python Dependency:** The core robotic defense loop, kinematics, and networking are built entirely in highly optimized C++ for millisecond latency.

---

## 📂 Project Structure

*   `src/ids_core/`: The brain of the IDS. Subscribes to telemetry, performs semantic cross-validation, and enforces mitigation locks.
*   `src/ids_dashboard/`: C++ WebSocket bridge (`dashboard_bridge`) and the `web/` directory containing the SOC frontend.
*   `src/ids_attacks/`: Malicious nodes simulating DoS, Spoofing, Kinematic Hijacking, and Weather disturbances.
*   `src/ids_bringup/`: Launch files, URDF models, and customized RViz configurations.
*   `src/ids_network/`: Tier 0 Machine Learning monitor for OS-level network analytics using `mlpack`.
*   `src/ids_msgs/`: Custom ROS 2 message definitions for alerts and system status.

---

## 🚀 Quick Start Guide

### 1. Build the Workspace
Ensure you have sourced your ROS 2 environment (Jazzy/Humble).
```bash
colcon build
```

### 2. Launch the Cyber-Physical System
Launch the RViz simulation, the IDS Core, the Network Monitor, and the Web Server all at once using the master script:
```bash
./launch_all.sh
```

### 3. Access the Security Dashboard
Open your web browser (on your PC or mobile phone on the same Wi-Fi network) and navigate to:
```
http://localhost:8080
```
**Login credentials:** `admin` / `password`

### 4. Simulate Cyber Attacks
Open a **second terminal** and launch the interactive hacker CLI to inject threats into the ROS network:
```bash
./attack_simulator.sh
```
Choose from DoS, Sensor Spoofing, Rogue Node Hijack, or Extreme Weather. Watch the web dashboard and RViz for the system's real-time autonomous defense response!

---

## ⚙️ Dependencies
*   **ROS 2** (Jazzy)
*   **C++17** compiler
*   `mlpack` (Machine Learning library)
*   `websocketpp` (C++ WebSocket library)
*   `nlohmann-json` (C++ JSON library)
