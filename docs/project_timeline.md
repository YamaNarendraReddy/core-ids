# Project Timeline & Milestones

This document outlines the milestones for building a simulation-only ROS 2 Intrusion Detection System (IDS). The timeline assumes a typical final-year project duration of ~6-8 months.

## Phase 1: Literature Review & Setup (Weeks 1-4)
- **Objective**: Understand ROS 2 DDS security, common attack vectors, and establish the development environment.
- **Tasks**:
  - Review literature on ROS 2 security, IoT security in Japan (METI/IPA guidelines), and ML-based IDS.
  - Install Ubuntu (22.04/24.04), ROS 2 (Humble/Jazzy), and Gazebo on the development machine.
  - Test run the TurtleBot3 simulation in Gazebo (teleoperation and autonomous navigation).
- **Deliverables**: Literature review chapter draft, functional ROS 2 + Gazebo environment.

## Phase 2: Normal Traffic Generation & Capture (Weeks 5-7)
- **Objective**: Understand the baseline behavior of the robotic system.
- **Tasks**:
  - Run the simulated TurtleBot3 performing standard tasks (e.g., SLAM, navigation).
  - Use `tcpdump` or Wireshark to capture DDS/RTPS network traffic over the loopback interface (`lo`).
  - Analyze the captured `.pcap` files to understand topic frequencies, packet sizes, and RTPS headers.
- **Deliverables**: A dataset of "Normal" ROS 2 traffic.

## Phase 3: Attack Generation & Injection (Weeks 8-11)
- **Objective**: Simulate cyberattacks against the ROS 2 network.
- **Tasks**:
  - **Denial of Service (DoS)**: Use `hping3` or custom Python scripts to flood the network and observe the impact on the robot.
  - **Message Injection/Spoofing**: Use `Scapy` to craft and inject malicious ROS 2 velocity commands (`cmd_vel`) to hijack the robot.
  - **Replay Attacks**: Capture valid movement commands and replay them out of context.
  - Capture traffic for all attack scenarios.
- **Deliverables**: Scripts for generating attacks, and a labeled dataset combining "Normal" and "Attack" traffic.

## Phase 4: Feature Extraction & Data Processing (Weeks 12-14)
- **Objective**: Prepare the network data for machine learning models.
- **Tasks**:
  - Develop Python scripts to parse `.pcap` files and extract relevant features (e.g., packet rate, payload size, inter-arrival time).
  - Format the extracted features into labeled CSV datasets.
  - Handle class imbalances (since normal traffic usually heavily outweighs attack traffic).
- **Deliverables**: Processed, ML-ready datasets in `data/processed/`.

## Phase 5: Detector Training & Optimization (Weeks 15-20)
- **Objective**: Build and train machine learning models to detect attacks.
- **Tasks**:
  - Train classical ML models (Random Forest, SVM, Isolation Forest) using `scikit-learn`.
  - (Optional) Train deep learning models (LSTMs or Autoencoders) for time-series anomaly detection.
  - Tune hyperparameters and evaluate using Cross-Validation.
- **Deliverables**: Trained models saved in `models/`.

## Phase 6: Evaluation & Thesis Writing (Weeks 21-26)
- **Objective**: Finalize the results and write the project thesis.
- **Tasks**:
  - Evaluate models on a holdout test set using metrics like Accuracy, Precision, Recall, F1-Score, and False Positive Rate (FPR).
  - Ensure the False Positive Rate is low, which is critical for industrial robotics.
  - Write up the methodology, results, and discussion chapters.
- **Deliverables**: Final thesis report, project presentation, and documented code repository.
