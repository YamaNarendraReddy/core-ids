// =============================================================================
// ids_core_node.cpp — Tiered, Latency-Aware Intrusion Detection System
// Tier 1: Deterministic (frequency analysis + semantic consistency)
// Tier 2: ML inference placeholder (LibTorch / mlpack integration point)
// =============================================================================

#include <rclcpp/rclcpp.hpp>
#include <geometry_msgs/msg/twist.hpp>
#include <sensor_msgs/msg/laser_scan.hpp>
#include <sensor_msgs/msg/imu.hpp>
#include <nav_msgs/msg/odometry.hpp>
#include <std_msgs/msg/string.hpp>
#include <visualization_msgs/msg/marker.hpp>
#include <rcl_interfaces/msg/set_parameters_result.hpp>
#include "ids_core/audit_logger.hpp"

#include <chrono>
#include <deque>
#include <cmath>
#include <fstream>
#include <sstream>
#include <mutex>
#include <numeric>
#include <algorithm>

using namespace std::chrono_literals;
using SteadyClock = std::chrono::steady_clock;
using TimePoint   = SteadyClock::time_point;

// -----------------------------------------------------------------------------
// Sliding window for message frequency tracking
// -----------------------------------------------------------------------------
struct FrequencyTracker {
    std::deque<TimePoint> timestamps;
    double window_sec = 1.0;

    void record() {
        auto now = SteadyClock::now();
        timestamps.push_back(now);
        // Evict old entries outside the window
        auto cutoff = now - std::chrono::duration<double>(window_sec);
        while (!timestamps.empty() && timestamps.front() < cutoff) {
            timestamps.pop_front();
        }
    }

    [[nodiscard]] int rate() const {
        return static_cast<int>(timestamps.size());
    }

    // Inter-arrival time variance (high variance = suspicious bursts)
    [[nodiscard]] double iat_variance() const {
        if (timestamps.size() < 3) return 0.0;
        std::vector<double> iats;
        iats.reserve(timestamps.size() - 1);
        for (size_t i = 1; i < timestamps.size(); ++i) {
            auto dt = std::chrono::duration<double>(
                timestamps[i] - timestamps[i - 1]).count();
            iats.push_back(dt);
        }
        double mean = std::accumulate(iats.begin(), iats.end(), 0.0)
                     / static_cast<double>(iats.size());
        double var = 0.0;
        for (auto v : iats) {
            var += (v - mean) * (v - mean);
        }
        return var / static_cast<double>(iats.size());
    }
};

// -----------------------------------------------------------------------------
// Detection event structure
// -----------------------------------------------------------------------------
struct DetectionEvent {
    std::string attack_type;   // DOS, SENSOR_SPOOF, ROGUE_NODE, SEMANTIC
    int         tier;          // 1 or 2
    double      confidence;    // 0.0 - 1.0
    std::string topic;
    double      metric_value;
    double      threshold;
    std::string detail;
    TimePoint   detected_at;
};

// -----------------------------------------------------------------------------
// IDS Core Node
// -----------------------------------------------------------------------------
class IDSCoreNode : public rclcpp::Node
{
public:
    IDSCoreNode() : Node("ids_core_node")
    {
        RCLCPP_INFO(get_logger(),
            "=== IDS Core Node Initializing (C++ Tiered Detection) ===");

        // Declare parameters with defaults
        declare_parameter("dos_threshold",       100);    // msgs/sec
        declare_parameter("max_linear_vel",      1.0);    // m/s
        declare_parameter("max_angular_vel",     2.5);    // rad/s
        declare_parameter("semantic_tolerance",  0.3);    // m/s allowable error
        declare_parameter("scan_jump_threshold", 5.0);    // meters sudden change
        declare_parameter("log_csv",             false);
        declare_parameter("csv_path",            std::string("ids_telemetry.csv"));
        declare_parameter("auto_mitigate",       true);
        declare_parameter("tier2_threshold",     9.21); // chi-sq (p=0.01, df=2)
        declare_parameter("platform_type",       std::string("ground_agv")); // "ground_agv" or "uav"
        declare_parameter("max_climb_rate",      2.5); // m/s (UAV)
        declare_parameter("max_tilt_angle",      0.61); // rad (~35 deg, UAV)
        declare_parameter("audit_log_path",      std::string("ids_audit.log"));

        dos_threshold_      = get_parameter("dos_threshold").as_int();
        max_linear_vel_     = get_parameter("max_linear_vel").as_double();
        max_angular_vel_    = get_parameter("max_angular_vel").as_double();
        semantic_tolerance_ = get_parameter("semantic_tolerance").as_double();
        scan_jump_threshold_= get_parameter("scan_jump_threshold").as_double();
        log_csv_            = get_parameter("log_csv").as_bool();
        csv_path_           = get_parameter("csv_path").as_string();
        auto_mitigate_      = get_parameter("auto_mitigate").as_bool();
        tier2_threshold_    = get_parameter("tier2_threshold").as_double();
        platform_type_      = get_parameter("platform_type").as_string();
        max_climb_rate_     = get_parameter("max_climb_rate").as_double();
        max_tilt_angle_     = get_parameter("max_tilt_angle").as_double();
        audit_log_path_     = get_parameter("audit_log_path").as_string();

        audit_ledger_ = std::make_unique<ids_security::CryptographicAuditLedger>(audit_log_path_);

        // Dynamic Parameter Reconfiguration Callback (Live Runtime Tuning)
        param_callback_handle_ = this->add_on_set_parameters_callback(
            [this](const std::vector<rclcpp::Parameter>& params) {
                auto result = rcl_interfaces::msg::SetParametersResult();
                result.successful = true;
                for (const auto& param : params) {
                    if (param.get_name() == "dos_threshold") {
                        dos_threshold_ = param.as_int();
                        RCLCPP_INFO(get_logger(), ">> [PARAM RECONFIG] dos_threshold set to: %d", dos_threshold_);
                    } else if (param.get_name() == "max_linear_vel") {
                        max_linear_vel_ = param.as_double();
                        RCLCPP_INFO(get_logger(), ">> [PARAM RECONFIG] max_linear_vel set to: %.2f", max_linear_vel_);
                    } else if (param.get_name() == "semantic_tolerance") {
                        semantic_tolerance_ = param.as_double();
                        RCLCPP_INFO(get_logger(), ">> [PARAM RECONFIG] semantic_tolerance set to: %.2f", semantic_tolerance_);
                    } else if (param.get_name() == "auto_mitigate") {
                        auto_mitigate_ = param.as_bool();
                        RCLCPP_INFO(get_logger(), ">> [PARAM RECONFIG] auto_mitigate set to: %s", auto_mitigate_ ? "true" : "false");
                    } else if (param.get_name() == "platform_type") {
                        platform_type_ = param.as_string();
                        RCLCPP_INFO(get_logger(), ">> [PARAM RECONFIG] platform_type set to: %s", platform_type_.c_str());
                    }
                }
                return result;
            });

        // QoS profiles
        rclcpp::QoS sensor_qos(10);
        sensor_qos.best_effort();

        rclcpp::QoS reliable_qos(10);
        reliable_qos.reliable();

        // Subscribers
        cmd_vel_sub_ = create_subscription<geometry_msgs::msg::Twist>(
            "/cmd_vel", reliable_qos,
            std::bind(&IDSCoreNode::onCmdVel, this, std::placeholders::_1));

        scan_sub_ = create_subscription<sensor_msgs::msg::LaserScan>(
            "/scan", sensor_qos,
            std::bind(&IDSCoreNode::onScan, this, std::placeholders::_1));

        odom_sub_ = create_subscription<nav_msgs::msg::Odometry>(
            "/odom", sensor_qos,
            std::bind(&IDSCoreNode::onOdom, this, std::placeholders::_1));

        imu_sub_ = create_subscription<sensor_msgs::msg::Imu>(
            "/imu", sensor_qos,
            std::bind(&IDSCoreNode::onImu, this, std::placeholders::_1));

        // Re-arm command subscriber (from dashboard or operator)
        rearm_sub_ = create_subscription<std_msgs::msg::String>(
            "/ids/rearm", reliable_qos,
            [this](const std_msgs::msg::String::SharedPtr msg) {
                (void)msg;
                current_state_ = State::MONITORING;
                RCLCPP_INFO(get_logger(), ">>> [RE-ARM] System re-armed by operator. Resuming MONITORING.");
            });

        // Manual E-STOP subscriber (from dashboard)
        estop_sub_ = create_subscription<std_msgs::msg::String>(
            "/ids/estop", 10,
            [this](std_msgs::msg::String::SharedPtr msg) {
                (void)msg;
                current_state_ = State::MITIGATING;
                RCLCPP_WARN(get_logger(), ">>> [E-STOP] Manual E-STOP triggered! System locked in SAFE-STOP.");
            });

        // Publisher for detection alerts
        alert_pub_ = create_publisher<std_msgs::msg::String>(
            "/ids/alerts", reliable_qos);

        // Status publisher (for dashboard)
        status_pub_ = create_publisher<std_msgs::msg::String>(
            "/ids/status", reliable_qos);

        // Marker publisher (for RViz animation)
        marker_pub_ = create_publisher<visualization_msgs::msg::Marker>(
            "/ids/threat_marker", 10);

        // Mitigation publisher — actively commands zero velocity / hover during attack
        mitigation_pub_ = create_publisher<geometry_msgs::msg::Twist>(
            "/cmd_vel", reliable_qos);

        // Analysis timer — runs every second
        analysis_timer_ = create_wall_timer(
            1000ms, std::bind(&IDSCoreNode::runAnalysis, this));

        // Active multi-stage mitigation timer — 20Hz loop enforcing safe state
        mitigation_timer_ = create_wall_timer(
            50ms, [this]() {
                if (current_state_ == State::MITIGATING) {
                    geometry_msgs::msg::Twist safe_twist;
                    if (platform_type_ == "uav") {
                        // UAV Safe Action: Controlled hover with gentle descent to prevent freefall crash
                        safe_twist.linear.x = 0.0;
                        safe_twist.linear.y = 0.0;
                        safe_twist.linear.z = -0.2; // -0.2 m/s controlled landing
                        safe_twist.angular.x = 0.0;
                        safe_twist.angular.y = 0.0;
                        safe_twist.angular.z = 0.0;
                    } else {
                        // Ground AGV Safe Action: Instant wheel freeze
                        safe_twist.linear.x = 0.0;
                        safe_twist.linear.y = 0.0;
                        safe_twist.linear.z = 0.0;
                        safe_twist.angular.z = 0.0;
                    }
                    mitigation_pub_->publish(safe_twist);
                }
            });

        // CSV logging
        if (log_csv_) {
            csv_file_.open(csv_path_, std::ios::out | std::ios::trunc);
            if (csv_file_.is_open()) {
                csv_file_ << "timestamp_ms,cmd_vel_rate,scan_rate,odom_rate,"
                          << "cmd_vel_iat_var,last_linear_x,last_angular_z,"
                          << "odom_linear_x,odom_angular_z,"
                          << "scan_min,scan_max,scan_mean,scan_jump_count,"
                          << "attack_label\n";
                RCLCPP_INFO(get_logger(), "CSV logging enabled: %s",
                           csv_path_.c_str());
            }
        }

        start_time_ = SteadyClock::now();
        RCLCPP_INFO(get_logger(), "=== IDS Core Node Ready (Multi-Platform: %s) ===", platform_type_.c_str());
        RCLCPP_INFO(get_logger(), "  DoS threshold:      %d msgs/sec", dos_threshold_);
        RCLCPP_INFO(get_logger(), "  Max linear vel:     %.2f m/s", max_linear_vel_);
        RCLCPP_INFO(get_logger(), "  Max angular vel:    %.2f rad/s", max_angular_vel_);
        if (platform_type_ == "uav") {
            RCLCPP_INFO(get_logger(), "  UAV Climb limit:    %.2f m/s", max_climb_rate_);
            RCLCPP_INFO(get_logger(), "  UAV Max tilt limit: %.2f rad", max_tilt_angle_);
        }
        RCLCPP_INFO(get_logger(), "  Tier 2 threshold:   %.2f (Mahalanobis)", tier2_threshold_);
        RCLCPP_INFO(get_logger(), "  Auto-mitigation:    %s", auto_mitigate_ ? "ENABLED" : "DISABLED");
        RCLCPP_INFO(get_logger(), "  Crypto Audit Log:   %s (SHA-256 Chained)", audit_log_path_.c_str());
    }

    ~IDSCoreNode() override {
        if (csv_file_.is_open()) csv_file_.close();
    }

private:
    // =========================================================================
    // CALLBACKS
    // =========================================================================

    void onCmdVel(const geometry_msgs::msg::Twist::SharedPtr msg)
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        cmd_vel_tracker_.record();
        last_cmd_vel_ = *msg;
        last_cmd_vel_time_ = SteadyClock::now();

        // --- Tier 1: Immediate physical bounds check ---
        bool bounds_violated = false;
        std::string bound_detail;

        if (std::abs(msg->linear.x) > max_linear_vel_ ||
            std::abs(msg->angular.z) > max_angular_vel_) {
            bounds_violated = true;
            bound_detail = "Actuator bounds exceeded: linear=" + std::to_string(msg->linear.x)
                         + " angular=" + std::to_string(msg->angular.z);
        } else if (platform_type_ == "uav") {
            // UAV 3D 6-DOF Kinematic Bounds
            if (std::abs(msg->linear.z) > max_climb_rate_) {
                bounds_violated = true;
                bound_detail = "UAV Climb/Descent rate limit exceeded: z=" + std::to_string(msg->linear.z)
                             + " > max=" + std::to_string(max_climb_rate_);
            } else if (std::abs(msg->angular.x) > max_angular_vel_ || std::abs(msg->angular.y) > max_angular_vel_) {
                bounds_violated = true;
                bound_detail = "UAV Roll/Pitch angular rate limit exceeded: roll=" + std::to_string(msg->angular.x)
                             + " pitch=" + std::to_string(msg->angular.y);
            }
        }

        if (bounds_violated) {
            raiseAlert({
                .attack_type = (platform_type_ == "uav") ? "UAV_ROGUE_KINEMATICS" : "ROGUE_NODE",
                .tier = 1,
                .confidence = 0.95,
                .topic = "/cmd_vel",
                .metric_value = std::max({std::abs(msg->linear.x), std::abs(msg->linear.z), std::abs(msg->angular.z)}),
                .threshold = max_linear_vel_,
                .detail = bound_detail,
                .detected_at = SteadyClock::now()
            });
        }
    }

    void onScan(const sensor_msgs::msg::LaserScan::SharedPtr msg)
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        scan_tracker_.record();

        // --- Tier 1: Scan consistency check ---
        // Check for sudden impossible jumps in range data
        int jump_count = 0;
        double min_range = msg->range_max;
        double max_range = msg->range_min;
        double sum = 0.0;
        int valid = 0;

        #pragma GCC ivdep
        for (size_t i = 0; i < msg->ranges.size(); ++i) {
            float r = msg->ranges[i];
            if (std::isfinite(r) && r >= msg->range_min && r <= msg->range_max) {
                min_range = std::min(min_range, static_cast<double>(r));
                max_range = std::max(max_range, static_cast<double>(r));
                sum += r;
                valid++;
            }
        }

        double mean_range = (valid > 0) ? sum / valid : 0.0;

        // Compare with previous scan for sudden jumps
        if (!prev_scan_ranges_.empty() &&
            prev_scan_ranges_.size() == msg->ranges.size()) {
            for (size_t i = 0; i < msg->ranges.size(); ++i) {
                float curr = msg->ranges[i];
                float prev = prev_scan_ranges_[i];
                if (std::isfinite(curr) && std::isfinite(prev)) {
                    if (std::abs(curr - prev) > scan_jump_threshold_) {
                        jump_count++;
                    }
                }
            }
        }

        scan_stats_ = {min_range, max_range, mean_range, static_cast<double>(jump_count)};

        // If more than 20% of rays jumped dramatically, flag spoofing
        int threshold_count =
            static_cast<int>(msg->ranges.size()) / 5;
        if (jump_count > threshold_count && !prev_scan_ranges_.empty()) {
            raiseAlert({
                .attack_type = "SENSOR_SPOOF",
                .tier = 1,
                .confidence = 0.85,
                .topic = "/scan",
                .metric_value = static_cast<double>(jump_count),
                .threshold = static_cast<double>(threshold_count),
                .detail = "Sudden LiDAR range jumps: "
                         + std::to_string(jump_count) + " rays changed > "
                         + std::to_string(scan_jump_threshold_) + "m",
                .detected_at = SteadyClock::now()
            });
        }

        prev_scan_ranges_ = msg->ranges;
    }

    void onOdom(const nav_msgs::msg::Odometry::SharedPtr msg)
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        odom_tracker_.record();
        last_odom_ = *msg;
        last_odom_time_ = SteadyClock::now();
    }

    void onImu(const sensor_msgs::msg::Imu::SharedPtr msg)
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        last_imu_ = *msg;

        if (platform_type_ == "uav") {
            // Check for excessive angular rates (aerodynamic stall or tumble)
            double gyro_norm = std::sqrt(msg->angular_velocity.x * msg->angular_velocity.x +
                                         msg->angular_velocity.y * msg->angular_velocity.y);
            if (gyro_norm > 4.5) { // rad/s
                raiseAlert({
                    .attack_type = "UAV_ATTITUDE_DESTABILIZATION",
                    .tier = 1,
                    .confidence = 0.90,
                    .topic = "/imu",
                    .metric_value = gyro_norm,
                    .threshold = 4.5,
                    .detail = "UAV Attitude destabilization detected: gyro_norm=" + std::to_string(gyro_norm) + " rad/s",
                    .detected_at = SteadyClock::now()
                });
            }
        }
    }

    // =========================================================================
    // PERIODIC ANALYSIS (1 Hz)
    // =========================================================================

    void runAnalysis()
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        auto now = SteadyClock::now();

        int cmd_rate  = cmd_vel_tracker_.rate();
        int scan_rate = scan_tracker_.rate();
        int odom_rate = odom_tracker_.rate();

        // --- Tier 1: DoS frequency check ---
        bool is_dos = false;
        if (cmd_rate > dos_threshold_) {
            is_dos = true;
            raiseAlert({
                .attack_type = "DOS",
                .tier = 1,
                .confidence = std::min(1.0,
                    static_cast<double>(cmd_rate) / dos_threshold_),
                .topic = "/cmd_vel",
                .metric_value = static_cast<double>(cmd_rate),
                .threshold = static_cast<double>(dos_threshold_),
                .detail = "High-frequency flooding: "
                         + std::to_string(cmd_rate) + " msgs/sec",
                .detected_at = now
            });
        }

        // Suppress cascading Semantic and Anomaly Drift alerts if the network is actively being flooded
        if (!is_dos) {
            // --- Tier 1: Semantic consistency (cmd_vel vs odom) ---
            auto cmd_age = std::chrono::duration<double>(
                now - last_cmd_vel_time_).count();
            auto odom_age = std::chrono::duration<double>(
                now - last_odom_time_).count();

            // Only check if both are fresh (within last 2 seconds)
            if (cmd_age < 2.0 && odom_age < 2.0) {
                double cmd_linear  = last_cmd_vel_.linear.x;
                double odom_linear = last_odom_.twist.twist.linear.x;
                double vel_error   = std::abs(cmd_linear - odom_linear);

                // If commanding motion but robot isn't moving (or vice versa)
                if (vel_error > semantic_tolerance_ &&
                    std::abs(cmd_linear) > 0.05) {
                    raiseAlert({
                        .attack_type = "SEMANTIC",
                        .tier = 1,
                        .confidence = std::min(1.0,
                            vel_error / (semantic_tolerance_ * 3.0)),
                        .topic = "/cmd_vel + /odom",
                        .metric_value = vel_error,
                        .threshold = semantic_tolerance_,
                        .detail = "Semantic mismatch: cmd_vel.x="
                                 + std::to_string(cmd_linear)
                                 + " but odom.x="
                                 + std::to_string(odom_linear),
                        .detected_at = now
                    });
                }
            }

            // --- Tier 2: Multivariate Anomaly Detection (Statistical ML) ---
            // Catches coordinated, subtle drift across multiple features before
            // any single feature breaches hard Tier 1 thresholds.
            double f_cmd_z   = (cmd_rate > 15) ? (static_cast<double>(cmd_rate) - 10.0) / 10.0 : 0.0;
            double f_vel_z   = (cmd_age < 2.0 && odom_age < 2.0) ?
                std::abs(last_cmd_vel_.linear.x - last_odom_.twist.twist.linear.x) / semantic_tolerance_ : 0.0;
            double f_iat_z   = cmd_vel_tracker_.iat_variance() / 0.1;
            double f_scan_z  = scan_stats_[3] / 20.0; // jump count normalized

            // Mahalanobis / Chi-Square Anomaly Distance squared
            double d2_score = (f_cmd_z * f_cmd_z) + (f_vel_z * f_vel_z) +
                              (f_iat_z * f_iat_z) + (f_scan_z * f_scan_z);

            if (d2_score > tier2_threshold_) {
                raiseAlert({
                    .attack_type = "ANOMALY_DRIFT",
                    .tier = 2,
                    .confidence = std::min(0.99, d2_score / (tier2_threshold_ * 2.0)),
                    .topic = "/telemetry_multivariate",
                    .metric_value = d2_score,
                    .threshold = tier2_threshold_,
                    .detail = "Tier 2 multivariate anomaly score exceeded: D2="
                             + std::to_string(d2_score),
                    .detected_at = now
                });
            }
        }

        // --- Publish status ---
        publishStatus(cmd_rate, scan_rate, odom_rate);

        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now - start_time_).count();

        // --- Publish RViz Threat Animation ---
        auto marker = visualization_msgs::msg::Marker();
        marker.header.frame_id = "base_link";
        marker.header.stamp = this->now();
        marker.ns = "threat_aura";
        marker.id = 0;
        marker.type = visualization_msgs::msg::Marker::SPHERE;
        marker.action = visualization_msgs::msg::Marker::ADD;
        marker.pose.position.x = 0;
        marker.pose.position.y = 0;
        marker.pose.position.z = 0;
        marker.pose.orientation.w = 1.0;
        marker.scale.x = 1.0;
        marker.scale.y = 1.0;
        marker.scale.z = 1.0;

        if (current_state_ == State::MITIGATING) {
            // Giant flashing red aura for Cyber Attacks
            marker.color.r = 1.0f;
            marker.color.g = 0.0f;
            marker.color.b = 0.0f;
            marker.color.a = 0.6f + 0.4f * std::sin(elapsed_ms / 100.0); // pulse
        } else if (current_state_ == State::DEGRADED) {
            // Flashing Yellow/Orange aura for Weather/Drift
            marker.color.r = 1.0f;
            marker.color.g = 0.6f;
            marker.color.b = 0.0f;
            marker.color.a = 0.5f + 0.3f * std::sin(elapsed_ms / 150.0); // slower pulse
        } else {
            // Invisible when safe
            marker.color.a = 0.0f;
        }
        marker_pub_->publish(marker);

        // --- CSV logging ---
        if (log_csv_ && csv_file_.is_open()) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                now - start_time_).count();
            csv_file_ << elapsed << ","
                      << cmd_rate << ","
                      << scan_rate << ","
                      << odom_rate << ","
                      << cmd_vel_tracker_.iat_variance() << ","
                      << last_cmd_vel_.linear.x << ","
                      << last_cmd_vel_.angular.z << ","
                      << last_odom_.twist.twist.linear.x << ","
                      << last_odom_.twist.twist.angular.z << ","
                      << scan_stats_[0] << ","
                      << scan_stats_[1] << ","
                      << scan_stats_[2] << ","
                      << static_cast<int>(scan_stats_[3]) << ","
                      << (current_state_ == State::MITIGATING ? "ATTACK" : "NORMAL")
                      << "\n";
            csv_file_.flush();
        }

        // Log summary every cycle
        std::string state_str = (current_state_ == State::MITIGATING) ? "MITIGATING (SAFE-STOP)" : "MONITORING";
        RCLCPP_INFO(get_logger(),
            "[IDS] State: %s | Rates: cmd=%d scan=%d odom=%d | Alerts: %zu total",
            state_str.c_str(), cmd_rate, scan_rate, odom_rate, total_alerts_);
    }

    // =========================================================================
    // ALERT SYSTEM & ACTIVE MITIGATION
    // =========================================================================

    void raiseAlert(const DetectionEvent& event)
    {
        total_alerts_++;
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            event.detected_at - start_time_).count();

        // --- Multi-Stage Defense Policy ---
        // Level 2 (Critical): Immediate Autonomous Safe-Stop / Hover
        if (auto_mitigate_ && event.confidence >= 0.90) {
            if (current_state_ != State::MITIGATING) {
                current_state_ = State::MITIGATING;
                RCLCPP_WARN(get_logger(),
                    "🚨 [DEFENSE STAGE 2: SAFE-STOP] Threat detected with %.1f%% confidence! "
                    "Autonomous %s commanded on /cmd_vel.",
                    event.confidence * 100.0,
                    (platform_type_ == "uav") ? "Controlled Hover/Descent" : "Safe-Stop Lock");
            }
        }
        // Level 1 (Warning): Degraded Mode (Throttle speed / issue caution)
        else if (auto_mitigate_ && event.confidence >= 0.60 && current_state_ == State::MONITORING) {
            current_state_ = State::DEGRADED;
            RCLCPP_WARN(get_logger(),
                "⚠️ [DEFENSE STAGE 1: DEGRADED] Mild anomaly detected (%.1f%% confidence). "
                "System entering Degraded Monitoring Mode.",
                event.confidence * 100.0);
        }

        // Log to console with severity
        RCLCPP_ERROR(get_logger(),
            "[ALERT T%d] %s on %s | confidence=%.2f | metric=%.2f > threshold=%.2f | %s",
            event.tier,
            event.attack_type.c_str(),
            event.topic.c_str(),
            event.confidence,
            event.metric_value,
            event.threshold,
            event.detail.c_str());

        // Publish alert as JSON string (consumed by dashboard bridge)
        auto msg = std_msgs::msg::String();
        msg.data = "{\"time_ms\":" + std::to_string(elapsed)
                 + ",\"type\":\"" + event.attack_type + "\""
                 + ",\"tier\":" + std::to_string(event.tier)
                 + ",\"confidence\":" + std::to_string(event.confidence)
                 + ",\"topic\":\"" + event.topic + "\""
                 + ",\"metric\":" + std::to_string(event.metric_value)
                 + ",\"threshold\":" + std::to_string(event.threshold)
                 + ",\"detail\":\"" + event.detail + "\""
                 + ",\"platform\":\"" + platform_type_ + "\""
                 + "}";
        alert_pub_->publish(msg);

        // --- Cryptographic Tamper-Proof Audit Logging (SHA-256 Chained) ---
        if (audit_ledger_) {
            audit_ledger_->appendEvent(elapsed, msg.data);
        }
    }

    void publishStatus(int cmd_rate, int scan_rate, int odom_rate)
    {
        auto msg = std_msgs::msg::String();
        std::string state_str = "MONITORING";
        if (current_state_ == State::MITIGATING) state_str = "MITIGATING";
        else if (current_state_ == State::DEGRADED) state_str = "DEGRADED";

        msg.data = "{\"cmd_vel_rate\":" + std::to_string(cmd_rate)
                 + ",\"scan_rate\":" + std::to_string(scan_rate)
                 + ",\"odom_rate\":" + std::to_string(odom_rate)
                 + ",\"ids_active\":true"
                 + ",\"current_state\":\"" + state_str + "\""
                 + ",\"platform\":\"" + platform_type_ + "\""
                 + ",\"total_alerts\":" + std::to_string(total_alerts_)
                 + "}";
        status_pub_->publish(msg);
    }

    // =========================================================================
    // MEMBER VARIABLES
    // =========================================================================
    enum class State { MONITORING, DEGRADED, MITIGATING };
    State current_state_ = State::MONITORING;

    // Subscribers
    rclcpp::Subscription<geometry_msgs::msg::Twist>::SharedPtr     cmd_vel_sub_;
    rclcpp::Subscription<sensor_msgs::msg::LaserScan>::SharedPtr   scan_sub_;
    rclcpp::Subscription<nav_msgs::msg::Odometry>::SharedPtr       odom_sub_;
    rclcpp::Subscription<sensor_msgs::msg::Imu>::SharedPtr         imu_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr         rearm_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr         estop_sub_;

    // Publishers
    rclcpp::Publisher<std_msgs::msg::String>::SharedPtr alert_pub_;
    rclcpp::Publisher<std_msgs::msg::String>::SharedPtr status_pub_;
    rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr mitigation_pub_;
    rclcpp::Publisher<visualization_msgs::msg::Marker>::SharedPtr marker_pub_;

    // Timers
    rclcpp::TimerBase::SharedPtr analysis_timer_;
    rclcpp::TimerBase::SharedPtr mitigation_timer_;

    // Dynamic parameter callback handle
    rclcpp::node_interfaces::OnSetParametersCallbackHandle::SharedPtr param_callback_handle_;

    // Cryptographic audit ledger
    std::unique_ptr<ids_security::CryptographicAuditLedger> audit_ledger_;

    // Frequency trackers
    FrequencyTracker cmd_vel_tracker_;
    FrequencyTracker scan_tracker_;
    FrequencyTracker odom_tracker_;

    // Last received data
    geometry_msgs::msg::Twist    last_cmd_vel_;
    nav_msgs::msg::Odometry      last_odom_;
    sensor_msgs::msg::Imu        last_imu_;
    TimePoint                    last_cmd_vel_time_ = SteadyClock::now();
    TimePoint                    last_odom_time_    = SteadyClock::now();
    std::vector<float>           prev_scan_ranges_;
    std::array<double, 4>        scan_stats_ = {0, 0, 0, 0};

    // Parameters
    int         dos_threshold_;
    double      max_linear_vel_;
    double      max_angular_vel_;
    double      semantic_tolerance_;
    double      scan_jump_threshold_;
    bool        log_csv_;
    std::string csv_path_;
    bool        auto_mitigate_{true};
    double      tier2_threshold_{9.21};
    std::string platform_type_{"ground_agv"};
    double      max_climb_rate_{2.5};
    double      max_tilt_angle_{0.61};
    std::string audit_log_path_{"ids_audit.log"};

    // State
    std::mutex   data_mutex_;
    size_t       total_alerts_ = 0;
    TimePoint    start_time_;
    std::ofstream csv_file_;
};

// =============================================================================
// MAIN
// =============================================================================
int main(int argc, char* argv[])
{
    rclcpp::init(argc, argv);
    auto node = std::make_shared<IDSCoreNode>();
    RCLCPP_INFO(node->get_logger(),
        "IDS Core spinning — monitoring /cmd_vel, /scan, /odom, /imu");
    rclcpp::spin(node);
    rclcpp::shutdown();
    return 0;
}
