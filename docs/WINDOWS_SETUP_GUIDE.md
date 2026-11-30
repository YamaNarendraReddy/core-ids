# Windows 10/11 Deployment Guide: ROS 2 Jazzy, Gazebo Harmonic & IDS Stack

**Author:** Yama Narendra Reddy (narendrayama602@gmail.com)  
**Project:** ROS 2 Multi-Tier Intrusion Detection System (IDS)  
**Target Environment:** Windows 10 (Version 2004 / Build 19044+) or Windows 11  
**Execution Architecture:** Windows Subsystem for Linux 2 (WSL2) with Ubuntu 24.04 (Noble) & WSLg Hardware-Accelerated 3D Graphics  

---

## Why WSL2 is the Standard for ROS 2 & Gazebo on Windows

Running ROS 2 Jazzy and Gazebo Harmonic natively on Windows via `.msi` installers is notoriously fragile due to missing native Gazebo Harmonic binaries and complex Visual Studio compilation quirks.

The **official, industry-recommended approach** (used by Microsoft, Open Robotics, and major robotics firms) is **WSL2 with WSLg**:
* **Native 3D Acceleration:** Gazebo Harmonic renders directly through your Windows GPU (NVIDIA, AMD, or Intel) with zero frame drops.
* **Seamless Window Integration:** Gazebo and RViz pop up as normal Windows application windows on your desktop (no virtual machine desktop border).
* **Transparent Networking:** Windows shares the `localhost` network stack with WSL2. You can open Chrome/Edge on Windows and connect straight to the C++ WebSocket server (`ws://localhost:9090`) running inside WSL2.
* **Direct File Access:** You can view, edit, and double-click files in Windows Explorer via `\\wsl$\Ubuntu-24.04`.

---

## Step 1: Enable WSL2 & Install Ubuntu 24.04 on Windows

1. Open **PowerShell as Administrator** on your Windows laptop:
   * Press `Windows Key`, type `PowerShell`, right-click and choose **"Run as Administrator"**.

2. Run the install command:
   ```powershell
   wsl --install -d Ubuntu-24.04
   ```
   *(If you already have WSL installed, ensure it is updated: `wsl --update`)*.

3. **Restart your Windows laptop** when prompted.

4. After rebooting, open **Ubuntu 24.04** from your Windows Start Menu:
   * It will ask you to create a **UNIX username and password** (e.g., `indra`). Set your credentials.

---

## Step 2: Install ROS 2 Jazzy Jalisco & Gazebo Harmonic

Inside your Ubuntu 24.04 terminal window on Windows, run the following commands:

```bash
# 1. Update package lists and install basic tools
sudo apt update && sudo apt install -y software-properties-common curl git

# 2. Add the official ROS 2 repository
sudo add-apt-repository universe -y
sudo curl -sSL https://raw.githubusercontent.com/ros/rosdistro/master/ros.key -o /usr/share/keyrings/ros-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/ros-archive-keyring.gpg] http://packages.ros.org/ros2/ubuntu noble main" | sudo tee /etc/apt/sources.list.d/ros2.list > /dev/null

# 3. Install ROS 2 Jazzy Desktop and Gazebo Harmonic
sudo apt update
sudo apt install -y ros-jazzy-desktop ros-jazzy-ros-gz
```

---

## Step 3: Install C++ IDS Dependencies

Install the machine learning, WebSocket, and linear algebra libraries required by our pure C++ nodes:

```bash
sudo apt update && sudo apt install -y \
  build-essential \
  cmake \
  python3-colcon-common-extensions \
  libwebsocketpp-dev \
  nlohmann-json3-dev \
  libmlpack-dev \
  libensmallen-dev \
  libcereal-dev \
  libarmadillo-dev
```

---

## Step 4: Transfer / Clone Project Workspace

### Option A: Accessing existing project files from Windows
If your project files are already on Windows, you can access your Windows `C:` drive from inside Ubuntu at `/mnt/c/`. 

To create the project in your Linux home directory:
```bash
# Create project folder
cd ~
git clone <your-repo-url> project   # OR copy your project folder here
cd ~/project
```

*(Tip: In Windows File Explorer, you can type `\\wsl$\Ubuntu-24.04\home\<username>\project` in the address bar to drag-and-drop files directly from Windows!)*

---

## Step 5: Auto-Source ROS 2 in Bash

Add auto-sourcing so you never have to type `source` every time you open a terminal:

```bash
echo "source /opt/ros/jazzy/setup.bash" >> ~/.bashrc
echo "source ~/project/install/setup.bash" >> ~/.bashrc
source ~/.bashrc
```

---

## Step 6: Build the Entire IDS Stack

Compile all 6 packages using `colcon`:

```bash
cd ~/project
colcon build --symlink-install
source ~/.bashrc
```

You should see:
```text
Summary: 6 packages finished
```

---

## Step 7: Launching on Windows (Step-by-Step)

### Terminal 1: Launch Full 3-Tier IDS & Gazebo Simulator
Open Ubuntu 24.04 and run:
```bash
cd ~/project
ros2 launch ids_bringup full_system.launch.xml
```
* **What happens:** The **Gazebo Harmonic 3D GUI will pop up as a native Windows desktop window** showing your orange Warehouse AGV in the obstacle world. The C++ IDS Core, Tier 0 Network Monitor, and WebSocket Bridge will start automatically.

### Terminal 2: Open the Web SOC Dashboard
Because WSL2 automatically forwards network ports to Windows, you don't even need to run a web browser inside Linux!

1. Open **Google Chrome** or **Microsoft Edge** on your Windows laptop.
2. In Windows File Explorer, navigate to:
   `\\wsl$\Ubuntu-24.04\home\<username>\project\src\ids_dashboard\web\index.html`
3. Drag and drop `index.html` into your Windows browser, or enter the file URL.
4. **Result:** The connection badge will instantly turn green (**`WS Connected`** to `ws://localhost:9090`), displaying live telemetry and real-time threat detection feeds!

### Terminal 3: Fire Test Attacks
Open a new Ubuntu tab/terminal in Windows:
```bash
# 1. Test DoS Flooding Attack:
ros2 run ids_attacks dos_attack_node --ros-args -p frequency_hz:=500

# 2. Test Rogue Velocity Command Attack:
ros2 run ids_attacks rogue_cmd_node

# 3. Test LiDAR Sensor Spoofing Attack:
ros2 run ids_attacks spoof_scan_node --ros-args -p mode:=wall
```

---

## Step 8: Verifying the Tamper-Proof Audit Log

In your terminal, test the cryptographic SHA-256 integrity verifier:
```bash
cd ~/project
./install/ids_core/lib/ids_core/verify_audit_log ids_audit.log
```
**Output:**
```text
=======================================================
   IDS CRYPTOGRAPHIC AUDIT LOG INTEGRITY VERIFIER    
=======================================================
Auditing ledger file: ids_audit.log

✅ [AUDIT SUCCESS] All security events verified successfully.
   Cryptographic chain is unbroken and 100% tamper-evident.
```

---

## Windows Troubleshooting & Performance Tuning

### 1. GPU Acceleration (NVIDIA / AMD / Intel)
* Ensure you have installed the **latest graphics driver on your Windows host** from NVIDIA/AMD/Intel. Windows passes GPU acceleration directly into WSL2 without needing Linux GPU drivers.
* To verify GPU acceleration inside WSL2:
  ```bash
  sudo apt install -y mesa-utils
  glxinfo -B
  ```
  Look for `OpenGL renderer string: D3D12 (...)`.

### 2. Gazebo Rendering Optimization (If window is black or slow)
If your laptop has switchable graphics (integrated Intel + dedicated NVIDIA), run Gazebo using software or Ogre fallback:
```bash
export LIBGL_ALWAYS_SOFTWARE=0
export GZ_RENDERING_ENGINE=ogre2
```
Add these to `~/.bashrc` if required.

### 3. Accessing Project Files from Windows IDE (VS Code)
Install the **WSL extension in Visual Studio Code** on Windows. Open Ubuntu terminal and simply type:
```bash
cd ~/project
code .
```
This launches VS Code on Windows editing files directly inside the high-performance Linux environment with full IntelliSense and C++ debugging!
